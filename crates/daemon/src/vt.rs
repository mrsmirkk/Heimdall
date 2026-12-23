//! VirusTotal: строго по желанию пользователя и только с его ключом.
//!
//! - Выключено по умолчанию; при выключенном модуле наружу не уходит ничего.
//! - Проверяется только хеш. Файл уходит лишь по команде «Отправить файл»
//!   с подтверждением, и только содержимое — без пути и исходного имени.
//! - Ответы кешируются; без сети показывается сохранённый вердикт, а хеш
//!   встаёт в очередь и проверяется, когда сеть появится.
//! - Лимиты публичного API (в минуту и в сутки) соблюдаются; суточный
//!   счётчик хранится в БД и переживает перезапуск.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use heimdall_core::alert::{AlertAction, AlertKind, DedupKey, SecurityAlert, Severity};
use heimdall_core::config::DaemonConfig;
use heimdall_core::ipc::{IpcError, Privilege, ResponseBody, SecretString, VtStatus, VtVerdict};
use heimdall_core::{Sha256, Timestamp};
use reqwest::StatusCode;
use sha2::Digest;
use tokio::sync::{mpsc, watch, Notify};

use crate::ipc::ClientIdentity;
use crate::secrets::{self, Secrets};
use crate::storage::{utc_day, Storage, VtQueueItem};

use heimdall_core::i18n::t;
use heimdall_core::tr;
const API: &str = "https://www.virustotal.com/api/v3";
const FOUND_TTL_MS: i64 = 7 * 86_400_000;
const NOT_FOUND_TTL_MS: i64 = 86_400_000;
/// Предел простой загрузки `POST /files`; больше — через upload_url, этого не делаем.
const MAX_UPLOAD: u64 = 32 << 20;
const QUEUE_TICK: Duration = Duration::from_secs(30);
/// Сколько раз перепроверять отправленный файл, пока VT его не досчитает.
const SUBMITTED_ATTEMPTS: u32 = 10;
/// С какого числа «вредоносных» срабатываний тревога становится критической.
const CRITICAL_ENGINES: u32 = 5;

#[derive(Debug, thiserror::Error)]
enum VtError {
    #[error("{}", heimdall_core::i18n::t("нет связи с VirusTotal", "cannot reach VirusTotal"))]
    Offline,
    #[error("{}", heimdall_core::i18n::t("VirusTotal ограничил частоту запросов", "VirusTotal rate-limited the requests"))]
    RateLimited,
    #[error("{}", heimdall_core::i18n::t("VirusTotal отклонил ключ API", "VirusTotal rejected the API key"))]
    BadKey,
    #[error("{p}{0}", p = heimdall_core::i18n::t("VirusTotal ответил HTTP ", "VirusTotal responded with HTTP "))]
    Http(StatusCode),
    #[error("{p}{0}", p = heimdall_core::i18n::t("непонятный ответ VirusTotal: ", "unexpected VirusTotal response: "))]
    Parse(String),
}

impl From<reqwest::Error> for VtError {
    fn from(e: reqwest::Error) -> Self {
        if e.is_connect() || e.is_timeout() || e.is_request() { Self::Offline } else { Self::Parse(e.without_url().to_string()) }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Limit {
    Minute,
    Day,
}

pub struct VtService {
    storage: Storage,
    secrets: Secrets,
    config: Arc<ArcSwap<DaemonConfig>>,
    alerts: mpsc::Sender<SecurityAlert>,
    http: reqwest::Client,
    minute: Mutex<VecDeque<Instant>>,
    wake: Notify,
}

impl VtService {
    pub fn new(
        storage: Storage,
        secrets: Secrets,
        config: Arc<ArcSwap<DaemonConfig>>,
        alerts: mpsc::Sender<SecurityAlert>,
    ) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("Heimdall/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .https_only(true)
            .build()?;
        Ok(Self { storage, secrets, config, alerts, http, minute: Mutex::new(VecDeque::new()), wake: Notify::new() })
    }

    pub async fn status(&self) -> anyhow::Result<VtStatus> {
        let cfg = self.config.load().virustotal.clone();
        Ok(VtStatus {
            enabled: cfg.enabled,
            key_set: self.storage.has_secret(secrets::VT_API_KEY.into()).await?,
            queued: self.storage.vt_queue_len().await?,
            requests_today: self.storage.vt_usage(utc_day(Timestamp::now())).await?,
            daily_limit: cfg.requests_per_day,
        })
    }

    /// Сохранённый вердикт (для деталей процесса) — без запросов в сеть.
    pub async fn cached(&self, sha256: Sha256) -> anyhow::Result<Option<VtVerdict>> {
        self.storage.vt_cache_get(sha256).await
    }

    /// Проверка хеша: свежий кеш, иначе запрос; без сети или лимита — очередь.
    pub async fn check(&self, sha256: Sha256) -> Result<ResponseBody, IpcError> {
        self.ensure_enabled()?;
        let cached = self.storage.vt_cache_get(sha256).await.map_err(internal)?;
        let now = Timestamp::now();
        if let Some(v) = &cached
            && is_fresh(v, now)
        {
            return Ok(ResponseBody::Vt(v.clone()));
        }
        let key = self.key().await?;
        if self.acquire().await.map_err(internal)?.is_err() {
            return self.enqueue(sha256, None, cached).await;
        }
        match self.fetch(&key, sha256).await {
            Ok(Some(v)) => {
                self.storage.vt_cache_put(v.clone()).await.map_err(internal)?;
                Ok(ResponseBody::Vt(v))
            }
            // Файл есть, но анализ ещё идёт: досчитается — придёт тревогой.
            Ok(None) => self.enqueue(sha256, None, cached).await,
            Err(VtError::Offline | VtError::RateLimited) => self.enqueue(sha256, None, cached).await,
            Err(e) => Err(IpcError::BadRequest(e.to_string())),
        }
    }

    pub async fn queue(&self, sha256: Sha256) -> Result<ResponseBody, IpcError> {
        self.ensure_enabled()?;
        self.enqueue(sha256, None, None).await
    }

    /// Отправка файла на анализ. Только по явному подтверждению пользователя;
    /// файл читается от его имени, уходит только содержимое.
    pub async fn submit(&self, client: &ClientIdentity, path: PathBuf, confirmed: bool) -> Result<ResponseBody, IpcError> {
        if !confirmed {
            return Err(IpcError::BadRequest(t("отправка файла в VirusTotal требует явного подтверждения", "uploading a file to VirusTotal requires explicit confirmation").into()));
        }
        self.ensure_enabled()?;
        crate::scanner::check_path(&path)?;
        let key = self.key().await?;
        let token = client.token.clone().ok_or(IpcError::PermissionDenied { required: Privilege::User })?;
        let data = {
            let path = path.clone();
            tokio::task::spawn_blocking(move || crate::scanner::read_as(&token, &path, MAX_UPLOAD))
                .await
                .map_err(|e| IpcError::Internal(e.to_string()))?
                .map_err(|e| match e {
                    IpcError::BadRequest(m) if m.starts_with(t("файл больше", "file is larger")) => {
                        IpcError::BadRequest(tr!("VirusTotal принимает файлы до {} МБ", "VirusTotal accepts files up to {} MB", MAX_UPLOAD >> 20))
                    }
                    e => e,
                })?
        };
        let sha256 = Sha256(sha2::Sha256::digest(&data).into());
        if let Err(limit) = self.acquire().await.map_err(internal)? {
            return Err(IpcError::BadRequest(match limit {
                Limit::Minute => t("лимит запросов VirusTotal в минуту исчерпан, повторите через минуту", "the VirusTotal per-minute request limit is reached; try again in a minute").into(),
                Limit::Day => t("суточный лимит запросов VirusTotal исчерпан", "the VirusTotal daily request limit is reached").into(),
            }));
        }
        // Имя не отправляем: в нём бывают персональные данные. Только расширение.
        let name = match path.extension() {
            Some(ext) => format!("sample.{}", ext.to_string_lossy()),
            None => "sample".into(),
        };
        let form = reqwest::multipart::Form::new().part("file", reqwest::multipart::Part::bytes(data).file_name(name));
        let resp = self
            .http
            .post(format!("{API}/files"))
            .header("x-apikey", key.expose())
            .multipart(form)
            .send()
            .await
            .map_err(|e| IpcError::BadRequest(VtError::from(e).to_string()))?;
        status_error(resp.status()).map_err(|e| IpcError::BadRequest(e.to_string()))?;
        self.storage
            .vt_queue_add(sha256, Some(path.to_string_lossy().into_owned()), true, Timestamp::now())
            .await
            .map_err(internal)?;
        tracing::info!(path = %path.display(), %sha256, account = ?client.account, "файл отправлен в VirusTotal по подтверждению пользователя");
        Ok(ResponseBody::VtQueued)
    }

    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::sleep(QUEUE_TICK) => {}
                _ = self.wake.notified() => {}
            }
            if let Err(e) = self.process_queue().await {
                tracing::warn!(error = %format!("{e:#}"), "очередь VirusTotal");
            }
        }
    }

    async fn process_queue(&self) -> anyhow::Result<()> {
        let cfg = self.config.load().virustotal.clone();
        if !cfg.enabled || !cfg.process_queue_on_reconnect {
            return Ok(());
        }
        let Some(key) = self.secrets.get(secrets::VT_API_KEY.into()).await? else { return Ok(()) };
        let now = Timestamp::now();
        for item in self.storage.vt_queue_due(now, cfg.requests_per_minute.max(1)).await? {
            if self.acquire().await?.is_err() {
                break;
            }
            match self.fetch(&key, item.sha256).await {
                Ok(Some(v)) if v.found || !item.submitted || item.attempts >= SUBMITTED_ATTEMPTS => {
                    self.storage.vt_cache_put(v.clone()).await?;
                    self.storage.vt_queue_remove(item.sha256).await?;
                    let _ = self.alerts.send(queued_result_alert(&item, &v)).await;
                }
                // Отправленный файл ещё не проанализирован — подождём.
                Ok(_) => self.storage.vt_queue_attempt(item.sha256, now, Some(t("анализ ещё идёт", "analysis is still running").into())).await?,
                Err(e @ (VtError::Offline | VtError::RateLimited | VtError::BadKey)) => {
                    self.storage.vt_queue_attempt(item.sha256, now, Some(e.to_string())).await?;
                    break;
                }
                Err(e) => self.storage.vt_queue_attempt(item.sha256, now, Some(e.to_string())).await?,
            }
        }
        Ok(())
    }

    async fn enqueue(&self, sha256: Sha256, path: Option<String>, cached: Option<VtVerdict>) -> Result<ResponseBody, IpcError> {
        self.storage.vt_queue_add(sha256, path, false, Timestamp::now()).await.map_err(internal)?;
        self.wake.notify_one();
        // Офлайн показываем последний известный вердикт, пусть и устаревший.
        Ok(match cached {
            Some(v) => ResponseBody::Vt(v),
            None => ResponseBody::VtQueued,
        })
    }

    fn ensure_enabled(&self) -> Result<(), IpcError> {
        if self.config.load().virustotal.enabled {
            Ok(())
        } else {
            Err(IpcError::BadRequest(t("VirusTotal выключен: включите его в настройках", "VirusTotal is off: turn it on in Settings").into()))
        }
    }

    async fn key(&self) -> Result<SecretString, IpcError> {
        self.secrets
            .get(secrets::VT_API_KEY.into())
            .await
            .map_err(internal)?
            .ok_or_else(|| IpcError::BadRequest(t("не задан ключ API VirusTotal (Настройки)", "no VirusTotal API key set (Settings)").into()))
    }

    /// Занимает место в лимитах. Внешний `Result` — ошибка БД, внутренний — лимит.
    async fn acquire(&self) -> anyhow::Result<Result<(), Limit>> {
        let cfg = self.config.load().virustotal.clone();
        let day = utc_day(Timestamp::now());
        if self.storage.vt_usage(day).await? >= cfg.requests_per_day {
            return Ok(Err(Limit::Day));
        }
        {
            let mut window = self.minute.lock().unwrap_or_else(|p| p.into_inner());
            if !take_slot(&mut window, Instant::now(), cfg.requests_per_minute) {
                return Ok(Err(Limit::Minute));
            }
        }
        self.storage.vt_usage_inc(day).await?;
        Ok(Ok(()))
    }

    /// `Ok(None)` — файл известен, но анализ ещё не завершён.
    async fn fetch(&self, key: &SecretString, sha256: Sha256) -> Result<Option<VtVerdict>, VtError> {
        let resp = self.http.get(format!("{API}/files/{sha256}")).header("x-apikey", key.expose()).send().await?;
        let now = Timestamp::now();
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(Some(VtVerdict {
                sha256,
                found: false,
                malicious: 0,
                suspicious: 0,
                undetected: 0,
                harmless: 0,
                analysis_date: None,
                fetched_at: now,
                from_cache: false,
            }));
        }
        status_error(resp.status())?;
        let body: serde_json::Value = resp.json().await?;
        parse_file_report(sha256, &body, now)
    }
}

fn status_error(status: StatusCode) -> Result<(), VtError> {
    match status {
        s if s.is_success() => Ok(()),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(VtError::BadKey),
        StatusCode::TOO_MANY_REQUESTS => Err(VtError::RateLimited),
        s => Err(VtError::Http(s)),
    }
}

fn parse_file_report(sha256: Sha256, body: &serde_json::Value, now: Timestamp) -> Result<Option<VtVerdict>, VtError> {
    let attrs = &body["data"]["attributes"];
    let stats = attrs.get("last_analysis_stats").ok_or_else(|| VtError::Parse(t("нет last_analysis_stats", "no last_analysis_stats").into()))?;
    let count = |k: &str| stats.get(k).and_then(serde_json::Value::as_u64).unwrap_or(0) as u32;
    let Some(date) = attrs.get("last_analysis_date").and_then(serde_json::Value::as_i64) else {
        return Ok(None);
    };
    Ok(Some(VtVerdict {
        sha256,
        found: true,
        malicious: count("malicious"),
        suspicious: count("suspicious"),
        undetected: count("undetected"),
        harmless: count("harmless"),
        analysis_date: Some(Timestamp(date * 1000)),
        fetched_at: now,
        from_cache: false,
    }))
}

fn is_fresh(v: &VtVerdict, now: Timestamp) -> bool {
    now.0 - v.fetched_at.0 < if v.found { FOUND_TTL_MS } else { NOT_FOUND_TTL_MS }
}

/// Скользящее окно в минуту.
fn take_slot(window: &mut VecDeque<Instant>, now: Instant, per_minute: u32) -> bool {
    while window.front().is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60)) {
        window.pop_front();
    }
    if window.len() >= per_minute as usize {
        return false;
    }
    window.push_back(now);
    true
}

/// Результат из очереди: пользователь не ждёт ответа на экране, поэтому — тревогой.
fn queued_result_alert(item: &VtQueueItem, v: &VtVerdict) -> SecurityAlert {
    let name = item
        .path
        .as_deref()
        .and_then(|p| std::path::Path::new(p).file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| format!("{}…", &v.sha256.to_string()[..12]));
    let total = v.malicious + v.suspicious + v.undetected + v.harmless;
    let (severity, title) = if !v.found {
        (Severity::Info, tr!("VirusTotal не знает файл {name}", "VirusTotal does not know the file {name}"))
    } else if v.malicious > 0 {
        let sev = if v.malicious >= CRITICAL_ENGINES { Severity::Critical } else { Severity::Warning };
        (sev, tr!("VirusTotal: {name} — вредоносный по мнению {} из {total}", "VirusTotal: {name} is malicious according to {} of {total}", v.malicious))
    } else {
        (Severity::Info, tr!("VirusTotal: {name} — угроз не найдено (0 из {total})", "VirusTotal: {name}: no threats found (0 of {total})"))
    };
    let mut a = SecurityAlert::new(severity, AlertKind::VirusTotalVerdict, title, DedupKey::Custom(format!("vt:{}", v.sha256)), Timestamp::now());
    a.sha256 = Some(v.sha256);
    a.details = tr!(
        "вредоносный: {}, подозрительный: {}, чисто: {}, безвредный: {}", "malicious: {}, suspicious: {}, clean: {}, harmless: {}",
        v.malicious, v.suspicious, v.undetected, v.harmless
    );
    if let Some(p) = &item.path {
        a.process_path = Some(p.into());
        if v.malicious > 0 {
            a.actions = vec![AlertAction::Quarantine];
        }
    }
    a
}

fn internal(e: anyhow::Error) -> IpcError {
    IpcError::Internal(format!("{e:#}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_is_parsed_and_pending_detected() {
        let sha = Sha256([1; 32]);
        let body = serde_json::json!({"data": {"attributes": {
            "last_analysis_date": 1_700_000_000,
            "last_analysis_stats": {"malicious": 3, "suspicious": 1, "undetected": 60, "harmless": 0, "timeout": 2}
        }}});
        let v = parse_file_report(sha, &body, Timestamp(5)).unwrap().unwrap();
        assert_eq!((v.found, v.malicious, v.suspicious, v.undetected), (true, 3, 1, 60));
        assert_eq!(v.analysis_date, Some(Timestamp(1_700_000_000_000)));

        let pending = serde_json::json!({"data": {"attributes": {"last_analysis_stats": {}}}});
        assert_eq!(parse_file_report(sha, &pending, Timestamp(5)).unwrap(), None);
        assert!(parse_file_report(sha, &serde_json::json!({}), Timestamp(5)).is_err());
    }

    #[test]
    fn minute_window_limits_requests() {
        let mut w = VecDeque::new();
        let t0 = Instant::now();
        assert!((0..4).all(|_| take_slot(&mut w, t0, 4)));
        assert!(!take_slot(&mut w, t0 + Duration::from_secs(30), 4));
        assert!(take_slot(&mut w, t0 + Duration::from_secs(61), 4));
    }

    #[test]
    fn cache_freshness_depends_on_verdict() {
        let mut v = VtVerdict {
            sha256: Sha256([0; 32]),
            found: true,
            malicious: 0,
            suspicious: 0,
            undetected: 0,
            harmless: 0,
            analysis_date: None,
            fetched_at: Timestamp(0),
            from_cache: true,
        };
        assert!(is_fresh(&v, Timestamp(2 * 86_400_000)));
        v.found = false;
        assert!(!is_fresh(&v, Timestamp(2 * 86_400_000)));
    }

    #[test]
    fn queued_alert_severity() {
        let item = VtQueueItem {
            sha256: Sha256([2; 32]),
            path: Some(r"C:\x\evil.exe".into()),
            submitted: false,
            attempts: 0,
            requested_at: Timestamp(0),
        };
        let mut v = VtVerdict {
            sha256: item.sha256,
            found: true,
            malicious: 7,
            suspicious: 0,
            undetected: 50,
            harmless: 0,
            analysis_date: None,
            fetched_at: Timestamp(0),
            from_cache: false,
        };
        let a = queued_result_alert(&item, &v);
        assert_eq!((a.severity, a.actions.as_slice()), (Severity::Critical, &[AlertAction::Quarantine][..]));
        assert!(a.title.contains("evil.exe") && a.title.contains("7 из 57"));
        v.malicious = 0;
        let a = queued_result_alert(&item, &v);
        assert_eq!((a.severity, a.actions.len()), (Severity::Info, 0));
    }
}
