//! Обновление баз угроз.
//!
//! Конвейер для каждого источника:
//! 1. условный GET (`If-None-Match` / `If-Modified-Since`) — при `304` ничего не качаем;
//! 2. потоковое скачивание во временный файл с лимитом размера;
//! 3. валидация в blocking-пуле (формат хешей/IP/CIDR/доменов, доля мусора);
//! 4. атомарное применение: одна транзакция SQLite (данные + `ETag`) и
//!    подмена снимка разведки в памяти через `ArcSwap` — без перезапуска демона.
//!
//! Нет сети — источник тихо откладывается (лог уровня `debug`), без спама ошибками.

pub mod parse;

use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use arc_swap::ArcSwap;
use heimdall_core::config::{DaemonConfig, FeedAuth, FeedFormat, FeedKind, FeedSchedule, FeedSource, UpdateMode};
use heimdall_core::Timestamp;
use reqwest::header::{ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED};
use reqwest::StatusCode;
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot, watch};

use crate::intel::IntelStore;
use crate::secrets::{self, Secrets};
use crate::storage::{self, FeedPayload, Storage};
use parse::{ParsedFeed, ValidationError};

use heimdall_core::i18n::t;
use heimdall_core::tr;
/// Как часто планировщик проверяет, не пора ли обновить какой-то источник.
const SCHEDULER_TICK: Duration = Duration::from_secs(60);
/// Повтор при отсутствии сети.
const OFFLINE_RETRY: Duration = Duration::from_secs(5 * 60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10 * 60);

#[derive(Debug)]
pub enum FeedTrigger {
    /// Кнопка «Обновить сейчас» — все включённые источники, игнорируя расписание.
    All,
    /// Один источник (например, сразу после ввода ключа доступа).
    One(String),
    /// Офлайн-импорт: файл уже открыт от имени клиента (права проверены при открытии).
    Import { source_id: String, file: std::fs::File, reply: oneshot::Sender<Result<u64, String>> },
}

#[derive(Debug)]
pub enum UpdateOutcome {
    NotModified,
    Updated { items: u64 },
    /// Источник сейчас не обновляется (формат не поддержан или нет ключа).
    Skipped(&'static str),
}

#[derive(Debug, thiserror::Error)]
pub enum FeedError {
    #[error("{}", heimdall_core::i18n::t("нет сети", "no network"))]
    Offline(#[source] reqwest::Error),
    #[error("HTTP {0}")]
    Http(StatusCode),
    #[error("{p}{limit}", p = heimdall_core::i18n::t("ответ больше лимита, байт: ", "response exceeds the limit, bytes: "))]
    TooLarge { limit: u64 },
    #[error("{p}{0}", p = heimdall_core::i18n::t("валидация: ", "validation: "))]
    Validation(#[from] ValidationError),
    #[error("{p}{0}", p = heimdall_core::i18n::t("сеть: ", "network: "))]
    Network(#[source] reqwest::Error),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl From<reqwest::Error> for FeedError {
    fn from(e: reqwest::Error) -> Self {
        // URL может содержать ключ доступа (abuse.ch кладёт его в путь) —
        // из ошибки он вырезается до того, как она попадёт в лог или БД.
        let e = e.without_url();
        if e.is_connect() || e.is_timeout() { Self::Offline(e) } else { Self::Network(e) }
    }
}

pub struct FeedUpdater {
    http: reqwest::Client,
    storage: Storage,
    intel: Arc<IntelStore>,
    config: Arc<ArcSwap<DaemonConfig>>,
    secrets: Secrets,
    tmp_dir: PathBuf,
    /// Правила YARA каждого источника (`<source_id>.yarc`) и собранные из них наборы.
    yara_dir: PathBuf,
}

/// Во сколько раз распакованный архив может превышать лимит скачивания.
const UNPACK_RATIO: u64 = 8;

impl FeedUpdater {
    pub fn new(
        storage: Storage,
        intel: Arc<IntelStore>,
        config: Arc<ArcSwap<DaemonConfig>>,
        secrets: Secrets,
        tmp_dir: PathBuf,
        yara_dir: PathBuf,
    ) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("Heimdall/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .https_only(true)
            .build()
            .context(t("HTTP-клиент", "HTTP client"))?;
        Ok(Self { http, storage, intel, config, secrets, tmp_dir, yara_dir })
    }

    /// Главный цикл: тик расписания + ручные триггеры + остановка.
    pub async fn run(self, mut triggers: mpsc::Receiver<FeedTrigger>, mut shutdown: watch::Receiver<bool>) {
        if let Err(e) = tokio::fs::create_dir_all(&self.tmp_dir).await {
            tracing::error!(error = %e, "не удалось создать каталог временных файлов фидов");
        }
        // Остатки прерванных загрузок (демон был остановлен посреди скачивания).
        cleanup_partial(&self.tmp_dir).await;
        if let Err(e) = self.renew_old_rules().await {
            tracing::error!(error = %e, "проверка собранных наборов YARA");
        }

        let mut tick = tokio::time::interval(SCHEDULER_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = tick.tick() => self.update_due(false, None).await,
                Some(t) = triggers.recv() => match t {
                    FeedTrigger::All => self.update_due(true, None).await,
                    FeedTrigger::One(id) => self.update_due(true, Some(id)).await,
                    FeedTrigger::Import { source_id, file, reply } => {
                        let res = self.import(&source_id, file).await;
                        match &res {
                            Ok(items) => tracing::info!(source = %source_id, items, "база импортирована из файла"),
                            Err(e) => tracing::warn!(source = %source_id, error = %e, "импорт базы отклонён"),
                        }
                        let _ = reply.send(res.map_err(|e| e.to_string()));
                    }
                },
                _ = shutdown.changed() => break,
            }
        }
        tracing::debug!("feed_updater остановлен");
    }

    /// Наборы YARA, собранные прежней версией, работают, но медленнее. Сервер ответил бы
    /// «не изменилось», и они остались бы до выхода новых правил.
    async fn renew_old_rules(&self) -> anyhow::Result<()> {
        for set in self.storage.yara_rulesets().await? {
            if crate::scanner::yara::outdated(Path::new(&set.compiled_path)) {
                tracing::info!(source = %set.source_id, "набор YARA собран прежней версией — скачиваем заново");
                self.storage.forget_feed_version(set.source_id).await?;
            }
        }
        Ok(())
    }

    async fn update_due(&self, force: bool, only: Option<String>) {
        let config = self.config.load_full();
        let now = Timestamp::now();
        let mut intel_dirty = false;

        for source in config.feeds.sources.iter().filter(|s| s.enabled) {
            if only.as_ref().is_some_and(|id| *id != source.id) {
                continue;
            }
            let state = match self.storage.feed_state(source.id.clone()).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!(source = %source.id, error = %e, "чтение состояния фида");
                    continue;
                }
            };
            if !force && state.next_check_at > now {
                continue;
            }
            let interval = Duration::from_secs(match source.schedule {
                FeedSchedule::Light => config.feeds.light_interval_secs,
                FeedSchedule::Heavy => config.feeds.heavy_interval_secs,
            });

            let result = self.update_one(source, &state, interval).await;
            let now = Timestamp::now();
            let record = match &result {
                Ok(UpdateOutcome::Updated { items }) => {
                    tracing::info!(source = %source.id, items, "фид обновлён");
                    intel_dirty |= matches!(source.kind, FeedKind::NetIndicators { .. });
                    None // состояние уже записано в транзакции применения
                }
                Ok(UpdateOutcome::NotModified) => {
                    tracing::debug!(source = %source.id, "304 Not Modified");
                    Some((now.saturating_add(interval), None))
                }
                Ok(UpdateOutcome::Skipped(why)) => {
                    tracing::debug!(source = %source.id, why, "источник пропущен");
                    Some((now.saturating_add(interval), None))
                }
                Err(FeedError::Offline(_)) => {
                    // Тихо: офлайн — нормальное состояние для local-first продукта.
                    tracing::debug!(source = %source.id, "нет сети, обновление отложено");
                    Some((now.saturating_add(OFFLINE_RETRY), None))
                }
                // 401/403/404/410: сервер ответил осмысленно, частые повторы бесполезны —
                // ждём штатный интервал (или пока пользователь поправит URL/ключ).
                Err(e @ FeedError::Http(s)) if s.is_client_error() && *s != StatusCode::REQUEST_TIMEOUT && *s != StatusCode::TOO_MANY_REQUESTS => {
                    tracing::warn!(source = %source.id, error = %e, "источник отклонил запрос");
                    Some((now.saturating_add(interval), Some(e.to_string())))
                }
                Err(e) => {
                    // 10 мин → 20 → 40 → 80 → 160, но не реже штатного интервала.
                    let backoff = (Duration::from_secs(600) * 2u32.pow(state.consecutive_failures.min(4))).min(interval);
                    tracing::warn!(source = %source.id, error = %e, retry_in_secs = backoff.as_secs(), "ошибка обновления фида");
                    Some((now.saturating_add(backoff), Some(e.to_string())))
                }
            };
            if let Some((next, err)) = record
                && let Err(e) = self.storage.record_feed_check(source.id.clone(), now, next, err).await
            {
                tracing::error!(source = %source.id, error = %e, "запись состояния фида");
            }
            // Офлайн — не перебираем остальные источники впустую.
            if matches!(result, Err(FeedError::Offline(_))) && !force {
                break;
            }
        }

        if intel_dirty && let Err(e) = self.intel.reload(&self.storage).await {
            tracing::error!(error = %e, "перезагрузка индикаторов в память");
        }
    }

    async fn update_one(
        &self,
        source: &FeedSource,
        state: &storage::FeedState,
        interval: Duration,
    ) -> Result<UpdateOutcome, FeedError> {
        let key = match &source.auth {
            None => None,
            Some(_) => match self.secrets.get(secrets::feed_key(&source.id)).await? {
                Some(k) => Some(k),
                None => return Ok(UpdateOutcome::Skipped(t("не задан ключ доступа (SetFeedAuthKey)", "no access key set (SetFeedAuthKey)"))),
            },
        };

        let mut req = match (&source.auth, &key) {
            (Some(FeedAuth::UrlPlaceholder), Some(k)) => {
                self.http.get(source.url.replace(FeedAuth::PLACEHOLDER, &url_path_escape(k.expose())))
            }
            (Some(FeedAuth::Header { name }), Some(k)) => {
                let mut v = reqwest::header::HeaderValue::from_str(k.expose()).context(t("ключ содержит недопустимые символы", "the key contains invalid characters"))?;
                v.set_sensitive(true);
                self.http.get(&source.url).header(name.as_str(), v)
            }
            _ => self.http.get(&source.url),
        };
        // Условный GET имеет смысл, только если прошлое применение было успешным.
        if state.item_count > 0 {
            if let Some(etag) = &state.etag {
                req = req.header(IF_NONE_MATCH, etag);
            }
            if let Some(lm) = &state.last_modified {
                req = req.header(IF_MODIFIED_SINCE, lm);
            }
        }
        let resp = req.send().await?;
        match resp.status() {
            StatusCode::NOT_MODIFIED => return Ok(UpdateOutcome::NotModified),
            s if s.is_success() => {}
            s => return Err(FeedError::Http(s)),
        }
        let header = |name| resp.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_owned);
        let etag = header(ETAG);
        let last_modified = header(LAST_MODIFIED);

        let tmp = self.tmp_dir.join(format!("{}.{}.part", source.id, uuid::Uuid::new_v4()));
        let _guard = TempFile(tmp.clone());
        download_to(resp, &tmp, source.max_bytes).await?;
        self.apply_file(source, &tmp, etag, last_modified, interval).await
    }

    /// Офлайн-импорт: копирует файл во временный и прогоняет тот же конвейер
    /// проверки и применения, что и скачанный. Ключ доступа и сеть не нужны;
    /// источник может быть выключен (например, тяжёлый полный дамп).
    async fn import(&self, source_id: &str, file: std::fs::File) -> Result<u64, FeedError> {
        let config = self.config.load_full();
        let source = config
            .feeds
            .sources
            .iter()
            .find(|s| s.id == source_id)
            .ok_or_else(|| anyhow::anyhow!("{}", tr!("источник {source_id} не найден", "source {source_id} not found")))?;
        tokio::fs::create_dir_all(&self.tmp_dir).await.context(t("каталог временных файлов", "temporary files folder"))?;
        let tmp = self.tmp_dir.join(format!("{}.{}.part", source.id, uuid::Uuid::new_v4()));
        let _guard = TempFile(tmp.clone());
        let (dst, limit) = (tmp.clone(), source.max_bytes);
        tokio::task::spawn_blocking(move || copy_limited(file, &dst, limit))
            .await
            .map_err(|e| anyhow::anyhow!("{}", tr!("копирование прервано: {e}", "copy interrupted: {e}")))??;
        let interval = Duration::from_secs(match source.schedule {
            FeedSchedule::Light => config.feeds.light_interval_secs,
            FeedSchedule::Heavy => config.feeds.heavy_interval_secs,
        });
        let items = match self.apply_file(source, &tmp, None, None, interval).await? {
            UpdateOutcome::Updated { items } => items,
            _ => 0,
        };
        if matches!(source.kind, FeedKind::NetIndicators { .. })
            && let Err(e) = self.intel.reload(&self.storage).await
        {
            tracing::error!(error = %e, "перезагрузка индикаторов в память");
        }
        Ok(items)
    }

    /// Проверка и применение файла фида (скачанного или импортированного).
    async fn apply_file(
        &self,
        source: &FeedSource,
        tmp: &Path,
        etag: Option<String>,
        last_modified: Option<String>,
        interval: Duration,
    ) -> Result<UpdateOutcome, FeedError> {
        if let FeedFormat::YaraZip { subdir } = &source.format {
            let items = self.apply_yara(source, tmp, subdir.clone(), etag, last_modified, interval).await?;
            return Ok(UpdateOutcome::Updated { items });
        }

        // Валидация — CPU-работа, уводим с рантайма.
        let (kind, format) = (source.kind.clone(), source.format.clone());
        let path = tmp.to_path_buf();
        let unpacked_limit = source.max_bytes.saturating_mul(UNPACK_RATIO);
        let (parsed, stats) = tokio::task::spawn_blocking(move || {
            let file = BufReader::new(std::fs::File::open(&path)?);
            match &format {
                FeedFormat::Zip { inner } => parse::parse_zip_feed(&kind, inner, file, unpacked_limit),
                _ => parse::parse_feed(&kind, &format, file),
            }
        })
        .await
        .map_err(|e| anyhow::anyhow!("{}", tr!("валидация прервана: {e}", "validation interrupted: {e}")))??;
        if stats.rejected > 0 {
            tracing::debug!(source = %source.id, rejected = stats.rejected, samples = ?stats.sample_errors, "отброшены строки фида");
        }

        let items = self.apply(source, parsed, etag, last_modified, interval).await?;
        Ok(UpdateOutcome::Updated { items })
    }

    /// Компилирует архив правил YARA и атомарно подменяет набор источника.
    async fn apply_yara(
        &self,
        source: &FeedSource,
        archive: &Path,
        subdir: Option<String>,
        etag: Option<String>,
        last_modified: Option<String>,
        interval: Duration,
    ) -> Result<u64, FeedError> {
        let path = archive.to_path_buf();
        let limit = source.max_bytes.saturating_mul(UNPACK_RATIO);
        let started = std::time::Instant::now();
        let (compiled, content_sha256) = tokio::task::spawn_blocking(move || -> Result<_, FeedError> {
            let bytes = std::fs::read(&path).context(t("чтение архива", "reading the archive"))?;
            let sha = heimdall_core::Sha256(<sha2::Sha256 as sha2::Digest>::digest(&bytes).into());
            let compiled = crate::scanner::yara::compile_any(bytes, subdir.as_deref(), limit)?;
            Ok((compiled, sha))
        })
        .await
        .map_err(|e| anyhow::anyhow!("{}", tr!("компиляция прервана: {e}", "compilation interrupted: {e}")))??;
        tracing::info!(
            source = %source.id,
            rules = compiled.rule_count,
            files = compiled.files_ok,
            skipped_files = compiled.files_failed,
            secs = started.elapsed().as_secs_f32(),
            "набор YARA скомпилирован"
        );
        if !compiled.sample_errors.is_empty() {
            tracing::debug!(source = %source.id, samples = ?compiled.sample_errors, "файлы YARA пропущены");
        }

        tokio::fs::create_dir_all(&self.yara_dir).await.context(t("каталог наборов YARA", "YARA rule set folder"))?;
        let target = self.yara_dir.join(format!("{}.yarc", source.id));
        let part = self.yara_dir.join(format!("{}.yarc.part", source.id));
        tokio::fs::write(&part, &compiled.serialized).await.context(t("запись набора YARA", "writing the YARA rule set"))?;
        // Подмена одним rename: сканер не увидит наполовину записанный файл.
        tokio::fs::rename(&part, &target).await.context(t("подмена набора YARA", "replacing the YARA rule set"))?;

        let now = Timestamp::now();
        let row = storage::YaraRulesetRow {
            source_id: source.id.clone(),
            compiled_path: target.to_string_lossy().into_owned(),
            rule_count: compiled.rule_count as u64,
            skipped_files: compiled.files_failed as u64,
            applied_at: now,
        };
        // Общие наборы собираются до того, как новые правила вступят в силу: иначе их
        // сборки ждала бы первая же проверка файла.
        let mut rows = self.storage.yara_rulesets().await?;
        rows.retain(|r| r.source_id != row.source_id && !crate::scanner::yara::outdated(Path::new(&r.compiled_path)));
        rows.push(row.clone());
        let dir = self.yara_dir.clone();
        let built = tokio::task::spawn_blocking(move || crate::scanner::combine_rules(&dir, &rows.iter().collect::<Vec<_>>())).await;
        match built {
            Ok(Ok(_)) => {}
            // Соберёт первая проверка; она же разберётся с испорченным источником.
            Ok(Err((_, e))) => tracing::warn!(error = %e, "общие наборы YARA не собраны заранее"),
            Err(e) => tracing::warn!(error = %e, "общие наборы YARA не собраны заранее"),
        }
        self.storage.apply_yara(row, content_sha256, etag, last_modified, now.saturating_add(interval)).await?;
        Ok(compiled.rule_count as u64)
    }

    /// Атомарное применение распарсенного фида (используется и офлайн-импортом).
    pub async fn apply(
        &self,
        source: &FeedSource,
        parsed: ParsedFeed,
        etag: Option<String>,
        last_modified: Option<String>,
        interval: Duration,
    ) -> anyhow::Result<u64> {
        let now = Timestamp::now();
        let (replace, retention_cutoff) = match source.update_mode {
            UpdateMode::Replace => (true, None),
            UpdateMode::Merge { retention_days } => (
                false,
                Some(Timestamp(now.0 - i64::from(retention_days) * 86_400_000)),
            ),
        };
        let payload = match parsed {
            ParsedFeed::Hashes { algo, items } => FeedPayload::Hashes { algo, items },
            ParsedFeed::Net { category, items } => FeedPayload::Net { category, items },
        };
        let source_id = source.id.clone();
        let next = now.saturating_add(interval);
        self.storage
            .call(move |c| {
                let tx = c.transaction()?;
                let n = storage::apply_feed(
                    &tx,
                    &source_id,
                    &payload,
                    replace,
                    retention_cutoff,
                    etag.as_deref(),
                    last_modified.as_deref(),
                    now,
                    next,
                )?;
                tx.commit()?;
                Ok(n)
            })
            .await
    }
}

/// Копирует открытый файл во временный, не больше `limit` байт.
fn copy_limited(file: std::fs::File, dst: &Path, limit: u64) -> Result<(), FeedError> {
    use std::io::Read;
    if file.metadata().context(t("размер файла", "file size"))?.len() > limit {
        return Err(FeedError::TooLarge { limit });
    }
    let mut out = std::fs::File::create(dst).context(t("создание временного файла", "creating a temporary file"))?;
    // +1 байт: файл мог вырасти после проверки размера.
    let copied = std::io::copy(&mut file.take(limit + 1), &mut out).context(t("копирование файла", "copying the file"))?;
    if copied > limit {
        return Err(FeedError::TooLarge { limit });
    }
    Ok(())
}

/// Экранирует ключ для подстановки в сегмент пути URL (ключи abuse.ch — hex, но не доверяем).
fn url_path_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

async fn download_to(mut resp: reqwest::Response, path: &Path, limit: u64) -> Result<(), FeedError> {
    if resp.content_length().is_some_and(|len| len > limit) {
        return Err(FeedError::TooLarge { limit });
    }
    let mut file = tokio::fs::File::create(path).await.context(t("создание временного файла", "creating a temporary file"))?;
    let mut written: u64 = 0;
    while let Some(chunk) = resp.chunk().await? {
        written += chunk.len() as u64;
        if written > limit {
            return Err(FeedError::TooLarge { limit });
        }
        file.write_all(&chunk).await.context(t("запись временного файла", "writing a temporary file"))?;
    }
    file.flush().await.context(t("сброс временного файла", "flushing a temporary file"))?;
    Ok(())
}

/// Удаляет временный файл при выходе из области видимости (успех или ошибка).
struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn cleanup_partial(dir: &Path) {
    let Ok(mut rd) = tokio::fs::read_dir(dir).await else { return };
    while let Ok(Some(entry)) = rd.next_entry().await {
        if entry.path().extension().is_some_and(|e| e == "part") {
            let _ = tokio::fs::remove_file(entry.path()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn updater(dir: &Path) -> FeedUpdater {
        let storage = Storage::open_in_memory().unwrap();
        let config = Arc::new(ArcSwap::from_pointee(DaemonConfig::default()));
        FeedUpdater::new(
            storage.clone(),
            Arc::new(IntelStore::default()),
            config,
            Secrets::new(storage),
            dir.join("tmp"),
            dir.join("yara"),
        )
        .unwrap()
    }

    fn file_with(dir: &Path, name: &str, body: &str) -> std::fs::File {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::File::open(p).unwrap()
    }

    #[tokio::test]
    async fn offline_import_validates_and_applies_like_a_download() {
        let dir = std::env::temp_dir().join(format!("heimdall-import-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let u = updater(&dir);

        // Feodo: список IP. Источник без ключа, импорт не ходит в сеть.
        let ips = "# feodo\n198.51.100.7\n203.0.113.9\n";
        let n = u.import("feodo-ip", file_with(&dir, "ips.txt", ips)).await.unwrap();
        assert_eq!(n, 2);
        assert_eq!(u.storage.feed_state("feodo-ip".into()).await.unwrap().item_count, 2);
        assert_eq!(u.intel.snapshot().len(), 2, "индикаторы сразу в памяти");

        // Мусор вместо списка — отклоняется, прошлые данные остаются.
        assert!(u.import("feodo-ip", file_with(&dir, "junk.txt", "not an ip\nhello\nworld\n")).await.is_err());
        assert_eq!(u.storage.feed_state("feodo-ip".into()).await.unwrap().item_count, 2);

        // Одиночный файл YARA для источника-репозитория.
        let rule = "rule Imported { strings: $a = \"HEIMDALL\" condition: $a }";
        assert_eq!(u.import("yara-signature-base", file_with(&dir, "r.yar", rule)).await.unwrap(), 1);
        let set = dir.join("yara").join("yara-signature-base.yarc");
        assert!(set.exists());

        // Свежий набор остаётся до срока, набор прежней версии скачивается заново.
        let next = async || u.storage.feed_state("yara-signature-base".into()).await.unwrap().next_check_at;
        u.renew_old_rules().await.unwrap();
        assert!(next().await > Timestamp::now());
        std::fs::write(&set, b"YARA-X old single set").unwrap();
        u.renew_old_rules().await.unwrap();
        assert_eq!(next().await, Timestamp(0));

        assert!(u.import("no-such-source", file_with(&dir, "x.txt", ips)).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
