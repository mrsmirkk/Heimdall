//! Сканер по запросу: локальный мульти-скан «N из M модулей» в стиле VirusTotal.
//!
//! Модули: хеш-база (фиды SHA-256/MD5), YARA, статический анализ PE и ClamAV
//! (если запущен `clamd`). Недоступный модуль не входит в знаменатель.
//!
//! Безопасность:
//! * файлы и папки из запроса открываются **от имени клиента** (токен имперсонации),
//!   иначе пользователь мог бы руками службы прочитать чужие файлы;
//! * быстрая проверка выбирает места сама; обычному пользователю — только его
//!   профиль, администратору — все профили;
//! * содержимое файлов никуда не отправляется (ClamAV — только loopback).
//!
//! Проверка занимает половину ядер с пониженным приоритетом: см. [`job`].

pub mod archive;
pub mod clamd;
pub mod inspect;
pub(crate) mod job;
pub mod memory;
pub mod pe;
mod idle;
mod pool;
pub mod yara;
mod yara_split;

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use heimdall_core::alert::{AlertAction, AlertKind, DedupKey, SecurityAlert, Severity};
use heimdall_core::config::DaemonConfig;
use heimdall_core::ipc::{DaemonEvent, IpcError};
use heimdall_core::scan::{
    shannon_entropy, ArchiveHit, ArchiveScan, ArchiveStop, ModuleResult, ModuleState, ModuleVerdict, MultiScanReport, ScanJobState,
    ScanJobStatus, ScanModule, ScanTarget, ScannerModuleInfo, MAX_ARCHIVE_HITS,
};
use heimdall_core::inspect::FileInspection;
use heimdall_core::{AutorunEntry, AutorunLocation, BaselineDiff, Md5, SignatureStatus, Sha256, Timestamp};
use sha2::Digest;
use tokio::sync::{broadcast, mpsc};

use crate::ipc::{ClientIdentity, ClientToken};
use crate::monitor::MonitorView;
use crate::storage::{self, Storage};
use crate::streams;
use job::{Plan, Runner};
use memory::{Contents, FileRecord};
use pool::{Archive, Pool};
#[cfg(windows)]
use crate::win::trust::Microsoft;

use heimdall_core::i18n::t;
use heimdall_core::tr;
/// Наборы YARA выгружаются из памяти, если проверок не было столько времени.
const YARA_IDLE_UNLOAD: Duration = Duration::from_secs(10 * 60);
/// Сколько помнить результат проверки clamd: подключение к закрытому порту
/// на Windows ждёт таймаута, и без кеша каждая проверка файла теряла бы на этом время.
const CLAMD_PROBE_TTL: Duration = Duration::from_secs(60);
/// Сколько времени тратить на содержимое одного архива.
const ARCHIVE_TIME: Duration = Duration::from_secs(60);
/// То же в проверке по запросу: её видно и можно остановить.
const ARCHIVE_TIME_JOB: Duration = Duration::from_secs(60 * 60);
const ARCHIVE_MEMBERS: u64 = 20_000;
const ARCHIVE_MEMBERS_JOB: u64 = 5_000_000;
/// Проверка по запросу распаковывает больше, если и сам архив большой. Во сколько раз
/// содержимое может превышать архив, пока это не похоже на «zip-бомбу».
const ARCHIVE_RATIO: u64 = 50;
/// Память словаря распаковщика: 256 МиБ — обычная настройка 7-Zip для больших архивов.
const ARCHIVE_DICTIONARY: u64 = 256 * 1024 * 1024;
const ARCHIVE_DICTIONARY_JOB: u64 = 1024 * 1024 * 1024;
/// Файл до этого размера читается целиком, даже если лимит в настройках меньше;
/// больший — по частям.
const WHOLE_FILE_JOB: u64 = 1024 * 1024 * 1024;
/// Такими частями читается файл, который не помещается в память.
const HUGE_PART: usize = 256 * 1024 * 1024;
/// Больший файл не читается в память, а отображается: система сама отдаёт эти страницы,
/// когда память нужна другим.
const MAP_FROM: u64 = 32 * 1024 * 1024;
/// MD5 не считали: сверять его было не с чем.
const NO_MD5: Md5 = Md5([0; 16]);
/// Предел списка файлов одной задачи (защита памяти при проверке целого диска).
const MAX_FILES: usize = 20_000_000;

// ───────────── Движок ─────────────

struct YaraCache {
    key: Vec<(String, i64)>,
    sets: Arc<Vec<yara::LoadedRuleset>>,
    last_used: Instant,
}

/// Там, где подписи Microsoft проверить нечем, на слово не верим.
#[cfg(not(windows))]
#[derive(Default)]
pub struct Microsoft;

#[cfg(not(windows))]
impl Microsoft {
    fn with_catalogs(_threads: usize) -> Self {
        Self
    }

    fn made(&self, _data: &[u8], _sha256: &[u8; 32]) -> bool {
        false
    }
}

/// Базы, загруженные на время одной проверки.
pub struct ScanContext {
    yara: Arc<Vec<yara::LoadedRuleset>>,
    yara_state: ModuleState,
    hash_entries: u64,
    /// В базе есть MD5; иначе вместо него всюду `NO_MD5`.
    needs_md5: bool,
    /// `Ok((адрес, версия))` или причина недоступности.
    clamd: Result<(String, String), String>,
    max_file_size: u64,
    yara_timeout: Duration,
    generation: i64,
    /// Сколько распаковывать из одного архива; `None` — внутрь не заходить.
    archive_max_unpacked: Option<u64>,
    archive_time: Duration,
    archive_members: u64,
    archive_ratio: u64,
    archive_dictionary: u64,
    /// Задано у проверок по запросу: им можно занять и больше, если память свободна.
    free_memory: Option<fn() -> u64>,
    microsoft: Arc<Microsoft>,
    /// Прерывает распаковку: отмена проверки или остановка службы.
    cancel: Arc<AtomicBool>,
    /// Наборы правил, на которых держатся вердикты.
    rules: Vec<(String, i64)>,
    hash_generation: i64,
    /// Проверенное раньше; только у проверок по запросу.
    memory: Option<memory::Memory>,
}

/// Проверенный файл.
pub struct Scanned {
    pub report: MultiScanReport,
    /// Внутри есть архив, а разбирать его сейчас не просили.
    pub deferred: bool,
    /// Файл и его содержимое не изменились с прошлой проверки.
    pub unchanged: bool,
}

impl ScanContext {
    pub fn with_cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel = cancel;
        self
    }

    pub fn max_file_size(&self) -> u64 {
        self.max_file_size
    }

    /// Сколько распаковывать из архива такого размера.
    fn max_unpacked(&self, limit: u64, archive: u64) -> u64 {
        limit.max(archive.saturating_mul(self.archive_ratio))
    }

    fn md5(&self, data: &[u8]) -> Md5 {
        if self.needs_md5 { Md5(md5::Md5::digest(data).into()) } else { NO_MD5 }
    }

    /// Файл запомнен, когда хешей MD5 в базе ещё не было.
    fn lacks_md5(&self, md5: &Md5) -> bool {
        self.needs_md5 && *md5 == NO_MD5
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// Поколение баз: меняется с обновлением хеш-базы или наборов YARA.
    pub fn generation(&self) -> i64 {
        self.generation
    }

    pub fn yara_sets(&self) -> &[yara::LoadedRuleset] {
        &self.yara
    }

    pub fn yara_timeout(&self) -> Duration {
        self.yara_timeout
    }
}

/// Проверяет файлы, которые находит обходчик архива, или отдаёт их другим потокам.
struct Inspector<'e, 's, 'r> {
    engine: &'e ScanEngine,
    ctx: &'e ScanContext,
    scanners: &'s mut yara::Scanners<'r>,
    pool: Option<&'e Pool>,
    archive: Arc<Archive>,
}

impl archive::Visitor for Inspector<'_, '_, '_> {
    fn file(&mut self, name: &str, data: &archive::Bytes<'_>) {
        let given = self.pool.is_some_and(|p| p.offer(name, data.len(), || data.to_shared(), &self.archive));
        if !given {
            self.engine.scan_member(self.ctx, self.scanners, name, data, &self.archive);
        }
    }

    fn huge(&mut self, name: &str, data: &mut dyn Read) -> std::io::Result<bool> {
        self.engine.scan_huge_member(self.ctx, self.scanners, name, data, &self.archive)
    }

    /// Подпись программы покрывает и всё, что в неё вложено.
    fn trusted(&self, data: &[u8]) -> bool {
        data.starts_with(b"MZ") && self.ctx.microsoft.made(data, &[0; 32])
    }
}

/// Файл, проверенный по частям.
struct Parts {
    sha256: Sha256,
    md5: Md5,
    size: u64,
    results: Vec<ModuleResult>,
    /// Архивы, начало которых видно в первой части.
    containers: Vec<(archive::Kind, std::ops::Range<usize>)>,
}

/// Что нашлось внутри архива.
struct Inside {
    scan: ArchiveScan,
    /// Имя и вердикты худшего файла.
    worst: Option<(String, Vec<ModuleResult>)>,
    /// Хеши всех файлов; `None`, если какой-то модуль с файлом не справился.
    members: Option<Vec<u8>>,
}

type ClamdProbe = Result<(String, String), String>;

pub struct ScanEngine {
    storage: Storage,
    config: Arc<ArcSwap<DaemonConfig>>,
    yara: Mutex<Option<YaraCache>>,
    clamd: Mutex<Option<(Instant, Option<String>, ClamdProbe)>>,
    microsoft: Arc<Microsoft>,
}

/// Общие наборы всех источников и отдельно — собранные прежней версией программы.
/// Второе — источники, файл которых не читается.
fn load_rules(rows: &[storage::YaraRulesetRow]) -> (Vec<yara::LoadedRuleset>, Vec<(String, String)>) {
    let (mut loaded, mut broken) = (Vec::new(), Vec::new());
    let (old, mut new): (Vec<_>, Vec<_>) = rows.iter().partition(|r| yara::outdated(Path::new(&r.compiled_path)));
    for r in old {
        match yara::load_old(&r.source_id, Path::new(&r.compiled_path), r.rule_count as usize) {
            Ok(set) => loaded.push(set),
            Err(e) => broken.push((r.source_id.clone(), e.to_string())),
        }
    }
    while let Some(dir) = new.first().and_then(|r| Path::new(&r.compiled_path).parent()) {
        let total = new.iter().map(|r| r.rule_count as usize).sum();
        let built = combine_rules(dir, &new).and_then(|path| yara::load(&path, total).map_err(|e| (None, e)));
        match built {
            Ok(set) => {
                loaded.push(set);
                break;
            }
            Err((Some(source), e)) => {
                new.retain(|r| r.source_id != source);
                broken.push((source, e.to_string()));
            }
            Err((None, e)) => {
                tracing::error!(error = %e, "общие наборы YARA не собраны");
                break;
            }
        }
    }
    (loaded, broken)
}

/// Собирает общие наборы, если они ещё не собраны: заранее — после обновления правил.
pub fn combine_rules(dir: &Path, rows: &[&storage::YaraRulesetRow]) -> Result<PathBuf, (Option<String>, anyhow::Error)> {
    let mut rules: Vec<_> = rows.iter().map(|r| (r.source_id.clone(), r.applied_at.0)).collect();
    rules.sort();
    let files: Vec<_> = rows.iter().map(|r| (r.source_id.clone(), PathBuf::from(&r.compiled_path))).collect();
    yara::combine(dir, &memory::epoch(&rules), &files)
}

fn rule_word(n: u64) -> &'static str {
    heimdall_core::i18n::plural_form(n, t("правило", "rule"), t("правила", "rules"), t("правил", "rules"))
}

fn hash_word(n: u64) -> &'static str {
    heimdall_core::i18n::plural_form(n, t("хеш", "hash"), t("хеша", "hashes"), t("хешей", "hashes"))
}

impl ScanEngine {
    pub fn new(storage: Storage, config: Arc<ArcSwap<DaemonConfig>>) -> Self {
        Self { storage, config, yara: Mutex::new(None), clamd: Mutex::new(None), microsoft: Arc::default() }
    }

    /// Доступность clamd с кешем на [`CLAMD_PROBE_TTL`] (адрес из настроек мог смениться).
    async fn clamd(&self, fresh: bool) -> ClamdProbe {
        let addr = self.config.load().scanner.clamd_address.clone();
        if !fresh
            && let Some((at, a, probe)) = lock(&self.clamd).as_ref()
            && at.elapsed() < CLAMD_PROBE_TTL
            && *a == addr
        {
            return probe.clone();
        }
        let a = addr.clone();
        let probe = tokio::task::spawn_blocking(move || probe_clamd(a)).await.unwrap_or(Err(t("ошибка проверки", "scan error").into()));
        *lock(&self.clamd) = Some((Instant::now(), addr, probe.clone()));
        probe
    }

    /// Готовность модулей без загрузки баз (для экрана «Сканер»).
    pub async fn info(&self) -> Vec<ScannerModuleInfo> {
        let hashes = self.storage.call(|c| Ok(storage::known_hash_count(c)?)).await.unwrap_or(0);
        let rows = self.storage.yara_rulesets().await.unwrap_or_default();
        // Экран «Сканер» показывает актуальное состояние: без кеша.
        let clamd = self.clamd(true).await;
        vec![
            ScannerModuleInfo { module: ScanModule::HashDatabase, state: hash_state(hashes) },
            ScannerModuleInfo { module: ScanModule::Yara, state: yara_state_from_rows(&rows) },
            ScannerModuleInfo {
                module: ScanModule::StaticPe,
                state: ModuleState::Ready { detail: t("упаковщики, внедрение кода, аномалии заголовков", "packers, code injection, header anomalies").into() },
            },
            ScannerModuleInfo {
                module: ScanModule::ClamAv,
                state: match clamd {
                    Ok((_, v)) => ModuleState::Ready { detail: v },
                    Err(reason) => ModuleState::Unavailable { reason },
                },
            },
        ]
    }

    /// Загружает базы для проверки (наборы YARA — из кеша, если не менялись).
    pub async fn context(&self) -> ScanContext {
        let (hash_entries, hash_generation, needs_md5) = self
            .storage
            .call(|c| Ok((storage::known_hash_count(c)?, storage::known_hash_generation(c)?, storage::has_md5_hashes(c)?)))
            .await
            .unwrap_or_default();
        let rows = self.storage.yara_rulesets().await.unwrap_or_default();
        let key: Vec<(String, i64)> = rows.iter().map(|r| (r.source_id.clone(), r.applied_at.0)).collect();
        let generation = key.iter().map(|(_, t)| *t).max().unwrap_or(0) ^ hash_generation;
        let rules = key.clone();

        let cached = {
            let mut guard = self.yara.lock().unwrap_or_else(|p| p.into_inner());
            match guard.as_mut() {
                Some(c) if c.key == key => {
                    c.last_used = Instant::now();
                    Some(Arc::clone(&c.sets))
                }
                _ => None,
            }
        };
        let sets = match cached {
            Some(s) => s,
            None => {
                let load_rows = rows.clone();
                let (loaded, broken) = tokio::task::spawn_blocking(move || load_rules(&load_rows)).await.unwrap_or_default();
                for (source, error) in broken {
                    tracing::warn!(%source, %error, "набор YARA не читается — будет скачан и скомпилирован заново");
                    let _ = self.storage.drop_yara_ruleset(source).await;
                }
                let sets = Arc::new(loaded);
                tracing::info!(sets = sets.len(), rules = sets.iter().map(|s| s.rule_count).sum::<usize>(), "наборы YARA загружены");
                *self.yara.lock().unwrap_or_else(|p| p.into_inner()) =
                    Some(YaraCache { key, sets: Arc::clone(&sets), last_used: Instant::now() });
                sets
            }
        };

        let clamd = self.clamd(false).await;
        let cfg = self.config.load();
        let rule_total: usize = sets.iter().map(|s| s.rule_count).sum();
        let yara_state = if sets.is_empty() {
            yara_state_from_rows(&[])
        } else {
            ModuleState::Ready { detail: format!("{rule_total} {}", rule_word(rule_total as u64)) }
        };
        ScanContext {
            yara: sets,
            yara_state,
            hash_entries,
            needs_md5,
            clamd,
            max_file_size: cfg.scanner.max_file_size_mib.saturating_mul(1024 * 1024),
            yara_timeout: Duration::from_secs(cfg.scanner.yara_timeout_secs.max(1)),
            generation,
            archive_max_unpacked: cfg.scanner.scan_archives.then(|| cfg.scanner.archive_max_unpacked_mib.saturating_mul(1024 * 1024)),
            archive_time: ARCHIVE_TIME,
            archive_members: ARCHIVE_MEMBERS,
            archive_ratio: 0,
            archive_dictionary: ARCHIVE_DICTIONARY,
            free_memory: None,
            microsoft: Arc::clone(&self.microsoft),
            cancel: Arc::new(AtomicBool::new(false)),
            rules,
            hash_generation,
            memory: None,
        }
    }

    /// То же для проверки по запросу: вместе с памятью о проверенном раньше.
    async fn job_context(&self, cancel: Arc<AtomicBool>) -> ScanContext {
        let mut ctx = self.context().await;
        let epoch = memory::epoch(&ctx.rules);
        let storage = self.storage.clone();
        ctx.memory = tokio::task::spawn_blocking(move || memory::Memory::open(epoch, storage)).await.ok();
        ctx.cancel = cancel;
        ctx.archive_time = ARCHIVE_TIME_JOB;
        ctx.archive_members = ARCHIVE_MEMBERS_JOB;
        ctx.archive_ratio = ARCHIVE_RATIO;
        ctx.archive_dictionary = ARCHIVE_DICTIONARY_JOB;
        ctx.free_memory = Some(|| memory().0);
        ctx.max_file_size = ctx.max_file_size.max(WHOLE_FILE_JOB);
        if let Ok(all) = tokio::task::spawn_blocking(|| Microsoft::with_catalogs(job::thread_count())).await {
            ctx.microsoft = Arc::new(all);
        }
        ctx
    }

    /// Освобождает память наборов YARA после простоя.
    pub fn release_idle(&self) {
        let mut guard = self.yara.lock().unwrap_or_else(|p| p.into_inner());
        if guard.as_ref().is_some_and(|c| c.last_used.elapsed() > YARA_IDLE_UNLOAD && Arc::strong_count(&c.sets) == 1) {
            *guard = None;
            tracing::info!("наборы YARA выгружены из памяти после простоя");
        }
    }

    /// Мульти-скан данных файла вместе с содержимым архива (blocking).
    pub fn scan_data(&self, ctx: &ScanContext, scanners: &mut yara::Scanners<'_>, path: &Path, data: &[u8]) -> MultiScanReport {
        self.scan_program(ctx, scanners, None, path, data, true, None).report
    }

    /// То же, но содержимое архива внутри файла можно отложить (`contents = false`), а при
    /// `pool` — разделить с другими потоками.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_program(
        &self,
        ctx: &ScanContext,
        scanners: &mut yara::Scanners<'_>,
        pool: Option<&Pool>,
        path: &Path,
        data: &[u8],
        contents: bool,
        mark: Option<Vec<u8>>,
    ) -> Scanned {
        let sha256 = Sha256(sha2::Sha256::digest(data).into());
        self.scan_hashed(ctx, scanners, pool, path, (data, None), sha256, contents, mark)
    }

    /// Файл проверяется целиком, но своей памяти не занимает. `None` — отобразить его
    /// нельзя (флешка, сеть, открыт на запись): его надо прочитать.
    #[allow(clippy::too_many_arguments)]
    fn scan_mapped(
        &self,
        ctx: &ScanContext,
        scanners: &mut yara::Scanners<'_>,
        pool: Option<&Pool>,
        path: &Path,
        file: &mut std::fs::File,
        size: u64,
        contents: bool,
        mark: Option<Vec<u8>>,
    ) -> std::io::Result<Option<Scanned>> {
        let Some((map, locked)) = map_file(file).filter(|(m, _)| m.len() as u64 == size) else { return Ok(None) };
        // Сначала обычное чтение: о сбое диска оно сообщит ошибкой, а обращение к
        // отображённой странице завершило бы службу.
        let mut sha256 = sha2::Sha256::new();
        let read = hash_from(ctx, file, size, &mut |part| sha256.update(part))?;
        if read != size {
            // И при отмене тоже: хеш части нельзя запомнить как хеш всего файла.
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        Ok(Some(self.scan_hashed(ctx, scanners, pool, path, (&map, Some(locked)), Sha256(sha256.finalize().into()), contents, mark)))
    }

    /// `source` — сам файл, если данные отображены из него.
    #[allow(clippy::too_many_arguments)]
    fn scan_hashed(
        &self,
        ctx: &ScanContext,
        scanners: &mut yara::Scanners<'_>,
        pool: Option<&Pool>,
        path: &Path,
        (data, source): (&[u8], Option<std::fs::File>),
        sha256: Sha256,
        contents: bool,
        mark: Option<Vec<u8>>,
    ) -> Scanned {
        // Поток NTFS оценивается вместе с файлом-хозяином — его не запоминаем. Без проверки
        // архивов неизвестно, есть ли архив внутри, — тоже.
        let memory = ctx.memory.as_ref().filter(|_| streams::split(path).is_none() && ctx.archive_max_unpacked.is_some());
        let known = memory.and_then(|m| m.file(path)).filter(|f| f.sha256 == sha256);
        let md5 = ctx.md5(data);
        let genuine = known.as_ref().map_or_else(|| ctx.microsoft.made(data, &sha256.0), |f| f.genuine);
        // Подпись программы покрывает и всё, что в неё вложено.
        let look_inside = ctx.archive_max_unpacked.is_some() && !genuine;
        let containers = if look_inside { archive::containers(data) } else { Vec::new() };
        let mut results = vec![self.hash_module(ctx, &sha256, &md5)];
        // Треть файлов на диске — копии: одни и те же библиотеки, сборки, шрифты.
        let leaf = path.file_name().unwrap_or_default().to_string_lossy();
        let mut copy = || {
            !genuine
                && memory.is_some_and(|m| m.is_copy(&leaf, &sha256))
                && scanners.silent_about_path(&yara::FileVars { path, data })
        };
        match &known {
            Some(f) => results.extend(known_modules(ctx, &f.hits, genuine)),
            None if copy() => results.extend(known_modules(ctx, &[], false)),
            None => {
                results.extend(rule_modules(ctx, scanners, path, data, genuine));
                if let Some(m) = memory
                    && !genuine
                    && rules_finished(&results)
                    && !results[1..].iter().any(|r| r.matched())
                {
                    m.remember_copy(&leaf, &sha256);
                }
            }
        }
        if let Some(m) = memory
            && (genuine || rules_finished(&results))
            && known.as_ref().is_none_or(|f| f.mark != mark || ctx.lacks_md5(&f.md5))
        {
            let hits = results[1..].iter().filter(|r| r.matched()).cloned().collect();
            m.remember_file(path, FileRecord { sha256, md5, mark, container: !containers.is_empty(), hits, genuine });
        }
        mark_hidden_program(&mut results, path, data);
        // Архивы ClamAV разбирает сам — файлы изнутри ему отдельно не передаём.
        results.push(clam_module(ctx, data));

        let mut unchanged = known.is_some();
        let archive = match ctx.archive_max_unpacked {
            Some(max_total) if contents && !containers.is_empty() => {
                let max_total = ctx.max_unpacked(max_total, data.len() as u64);
                if let Some(outcome) = self.known_archive(ctx, &sha256, max_total) {
                    Some(outcome)
                } else {
                    unchanged = false;
                    Some(self.unpack(ctx, scanners, pool, &containers, (data, source), (&sha256, max_total), &mut results))
                }
            }
            _ => None,
        };

        let report = MultiScanReport {
            sha256,
            size: data.len() as u64,
            scanned_at: Timestamp::now(),
            results,
            entropy: known.is_none().then(|| shannon_entropy(data)),
            archive,
            genuine,
        };
        Scanned { report, deferred: !contents && !containers.is_empty(), unchanged }
    }

    /// Итог прошлой проверки того же архива, если он ещё верен: правила те же (иначе
    /// памяти нет), а в новой базе хешей нет ни одного файла изнутри.
    fn known_archive(&self, ctx: &ScanContext, sha256: &Sha256, max_total: u64) -> Option<ArchiveScan> {
        let memory = ctx.memory.as_ref()?;
        let known = memory.archive(sha256, ctx.max_file_size, max_total)?;
        if known.hash_generation != ctx.hash_generation {
            if ctx.needs_md5 && known.hashes().any(|(_, md5)| md5 == NO_MD5) {
                return None;
            }
            let bad = self.storage.blocking(|c| {
                known.hashes().find_map(|(sha, md5)| storage::known_hash_any(c, &sha, &md5).map(|h| h.map(|_| ())).transpose())
            });
            if bad.is_some() {
                return None;
            }
            let fresh = Contents { hash_generation: ctx.hash_generation, ..(*known).clone() };
            memory.remember_archive(sha256, ctx.max_file_size, max_total, fresh);
        }
        Some(known.outcome.clone())
    }

    /// Проверяет содержимое архива, переносит худшее в его вердикт и запоминает итог.
    #[allow(clippy::too_many_arguments)]
    fn unpack(
        &self,
        ctx: &ScanContext,
        scanners: &mut yara::Scanners<'_>,
        pool: Option<&Pool>,
        containers: &[(archive::Kind, std::ops::Range<usize>)],
        data: (&[u8], Option<std::fs::File>),
        (sha256, max_total): (&Sha256, u64),
        results: &mut [ModuleResult],
    ) -> ArchiveScan {
        let Inside { scan, worst, members } = self.scan_archive(ctx, scanners, pool, containers, data, max_total);
        if let Some((name, inner)) = worst
            && rank(&inner) > rank(results)
        {
            adopt(results, &name, inner);
        }
        if let Some(m) = &ctx.memory
            && let Some(members) = members
            && Contents::repeatable(&scan)
            && !ctx.cancelled()
        {
            let contents = Contents { outcome: scan.clone(), members, hash_generation: ctx.hash_generation };
            m.remember_archive(sha256, ctx.max_file_size, max_total, contents);
        }
        scan
    }

    /// Проверяет файлы внутри архива.
    fn scan_archive(
        &self,
        ctx: &ScanContext,
        scanners: &mut yara::Scanners<'_>,
        pool: Option<&Pool>,
        containers: &[(archive::Kind, std::ops::Range<usize>)],
        (data, source): (&[u8], Option<std::fs::File>),
        max_total: u64,
    ) -> Inside {
        let archive = Arc::new(Archive::default());
        let limits = archive::Limits {
            max_member: ctx.max_file_size,
            max_total,
            max_members: ctx.archive_members,
            max_held: ctx.max_file_size.max(512 * 1024 * 1024),
            max_dictionary: ctx.archive_dictionary,
            free_memory: ctx.free_memory,
            deadline: Instant::now() + ctx.archive_time,
            cancel: Arc::clone(&ctx.cancel),
        };
        let mut inspector = Inspector { engine: self, ctx, scanners: &mut *scanners, pool, archive: Arc::clone(&archive) };
        let mut walker = archive::Walker::new(limits, &mut inspector);
        walker.source = source.filter(|_| matches!(containers, [(archive::Kind::Rar, _)]));
        // Ошибка в распаковщике на чужих данных не должна останавливать защиту.
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| walker.run(containers, data)));
        let starved = walker.starved;
        let mut scan = std::mem::take(&mut walker.scan);
        if run.is_err() {
            tracing::error!(?containers, "распаковщик упал на архиве — содержимое проверено не полностью");
            scan.stopped = Some(ArchiveStop::Damaged);
            scanners.reset();
        }
        // Пока остальные потоки доделывают этот архив, помогаем им.
        while let Some(pool) = pool.filter(|_| !archive.finished()) {
            match pool.take() {
                Some(member) => self.scan_shared(ctx, scanners, pool, &member),
                None => _ = pool.wait(),
            }
        }
        let found = std::mem::take(&mut *lock(&archive.found));
        scan.hits = found.hits;
        scan.hits.sort_by(|a, b| a.name.cmp(&b.name));
        scan.hits_total = found.hits_total;
        Inside { scan, worst: found.worst, members: (!found.failed && !starved).then_some(found.hashes) }
    }

    /// Файл из общей очереди: паника на нём не должна остановить ни поток, ни архив.
    fn scan_shared(&self, ctx: &ScanContext, scanners: &mut yara::Scanners<'_>, pool: &Pool, member: &pool::Member) {
        let one = std::panic::AssertUnwindSafe(|| {
            if !ctx.cancelled() {
                self.scan_member(ctx, scanners, &member.name, &member.data, &member.archive);
            }
        });
        if std::panic::catch_unwind(one).is_err() {
            tracing::error!(name = member.name, "сканер упал на файле из архива");
            lock(&member.archive.found).failed = true;
            scanners.reset();
        }
        pool.done(&member.archive);
    }

    /// Проверяет один файл из архива и записывает найденное.
    fn scan_member(&self, ctx: &ScanContext, scanners: &mut yara::Scanners<'_>, name: &str, data: &[u8], archive: &Archive) {
        let sha256 = Sha256(sha2::Sha256::digest(data).into());
        // Правилам YARA нужны имя и расширение самого файла, а не путь внутри архива.
        let leaf = name.rsplit(['/', '\\']).next().unwrap_or(name);
        // Одни и те же библиотеки лежат во многих установщиках.
        let known = ctx.memory.as_ref().is_some_and(|m| m.is_clean_member(leaf, &sha256));
        let md5 = ctx.md5(data);
        let mut results = vec![self.hash_module(ctx, &sha256, &md5)];
        let genuine = !known && ctx.microsoft.made(data, &sha256.0);
        if known {
            results.extend(known_modules(ctx, &[], false));
        } else {
            results.extend(rule_modules(ctx, scanners, Path::new(leaf), data, genuine));
        }
        self.record(ctx, (name, leaf), (sha256, md5), results, (known, genuine), archive);
    }

    /// То же для файла, который не помещается в память. `true` — внутри него тоже архив.
    fn scan_huge_member(
        &self,
        ctx: &ScanContext,
        scanners: &mut yara::Scanners<'_>,
        name: &str,
        data: &mut dyn Read,
        archive: &Archive,
    ) -> std::io::Result<bool> {
        let leaf = name.rsplit(['/', '\\']).next().unwrap_or(name);
        let Parts { sha256, md5, results, containers, .. } = self.scan_parts(ctx, scanners, Path::new(leaf), data)?;
        if !ctx.cancelled() {
            self.record(ctx, (name, leaf), (sha256, md5), results, (false, false), archive);
        }
        Ok(!containers.is_empty())
    }

    /// Записывает вердикты файла из архива.
    fn record(
        &self,
        ctx: &ScanContext,
        (name, leaf): (&str, &str),
        (sha256, md5): (Sha256, Md5),
        results: Vec<ModuleResult>,
        (known, genuine): (bool, bool),
        archive: &Archive,
    ) {
        let mut failed = false;
        if !known && let Some(m) = &ctx.memory {
            if genuine || (rules_finished(&results) && !results[1..].iter().any(|r| r.matched())) {
                m.remember_member(leaf, &sha256);
            } else {
                // Необычное тоже не запоминаем: иначе в следующий раз о нём бы не сказали.
                failed = results.iter().any(|r| r.unusual() || matches!(r.verdict, ModuleVerdict::Error { .. }));
            }
        }
        let detections: Vec<(ScanModule, String)> = results
            .iter()
            .filter_map(|r| match &r.verdict {
                ModuleVerdict::Detected { name, .. } => Some((r.module, name.clone())),
                _ => None,
            })
            .collect();
        let mut found = lock(&archive.found);
        found.failed |= failed;
        if ctx.memory.is_some() {
            found.hashes.extend(memory::member_hashes(&sha256, &md5));
        }
        if !results.iter().any(|r| r.matched()) {
            return;
        }
        if !detections.is_empty() {
            found.hits_total += 1;
            if found.hits.len() < MAX_ARCHIVE_HITS {
                found.hits.push(ArchiveHit { name: name.to_owned(), sha256, detections });
            }
        }
        if found.worst.as_ref().is_none_or(|(_, w)| rank(&results) > rank(w)) {
            found.worst = Some((name.to_owned(), results));
        }
    }

    /// Хеши считаются по всем данным, а правила смотрят их частями внахлёст.
    fn scan_parts(&self, ctx: &ScanContext, scanners: &mut yara::Scanners<'_>, path: &Path, data: &mut dyn Read) -> std::io::Result<Parts> {
        let mut parts = PartScan::new();
        let mut part = Vec::with_capacity(HUGE_PART);
        loop {
            let kept = part.len();
            (&mut *data).take((HUGE_PART - kept) as u64).read_to_end(&mut part)?;
            if ctx.cancelled() || (part.len() == kept && parts.size > 0) {
                break;
            }
            parts.hash(ctx, &part[kept..]);
            parts.scan(ctx, scanners, path, &part);
            part.drain(..part.len() - PART_OVERLAP.min(part.len()));
        }
        Ok(parts.finish(self, ctx))
    }

    /// То же для отображённого файла: части не копируются. Каждая сначала читается обычным
    /// образом — ради хеша и чтобы сбой диска стал ошибкой, а не концом службы.
    fn scan_mapped_parts(
        &self,
        ctx: &ScanContext,
        scanners: &mut yara::Scanners<'_>,
        path: &Path,
        file: &mut std::fs::File,
        map: &[u8],
    ) -> std::io::Result<Parts> {
        let mut parts = PartScan::new();
        let mut start = 0;
        while start < map.len() && !ctx.cancelled() {
            let end = (start + HUGE_PART - PART_OVERLAP).min(map.len());
            let want = (end - start) as u64;
            if hash_from(ctx, file, want, &mut |new| parts.hash(ctx, new))? != want {
                if ctx.cancelled() {
                    break;
                }
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            parts.scan(ctx, scanners, path, &map[start.saturating_sub(PART_OVERLAP)..end]);
            start = end;
        }
        Ok(parts.finish(self, ctx))
    }

    /// Файл слишком велик, чтобы держать его в памяти: хеши считаются по всему файлу, а
    /// правила смотрят его частями внахлёст. Архив такого размера распаковывается прямо с
    /// диска; если так нельзя (флешка, сеть, файл открыт на запись), это видно в отчёте.
    #[allow(clippy::too_many_arguments)]
    fn scan_huge(
        &self,
        ctx: &ScanContext,
        scanners: &mut yara::Scanners<'_>,
        pool: Option<&Pool>,
        path: &Path,
        file: &mut std::fs::File,
        mark: Option<Vec<u8>>,
        // Вызывается, если части придётся держать в своей памяти.
        reserve: &mut dyn FnMut(),
    ) -> std::io::Result<Scanned> {
        let mapped = map_file(file);
        let Parts { sha256, md5, size, mut results, containers } = match &mapped {
            Some((map, _)) => self.scan_mapped_parts(ctx, scanners, path, file, map)?,
            None => {
                reserve();
                self.scan_parts(ctx, scanners, path, file)?
            }
        };
        if let Some(m) = &ctx.memory
            && !ctx.cancelled()
            && rules_finished(&results)
        {
            let hits = results[1..].iter().filter(|r| r.matched()).cloned().collect();
            m.remember_file(path, FileRecord { sha256, md5, mark, container: !containers.is_empty(), hits, genuine: false });
        }
        let archive = ctx.archive_max_unpacked.filter(|_| !containers.is_empty() && !ctx.cancelled()).map(|max_total| {
            let max_total = ctx.max_unpacked(max_total, size);
            if let Some(outcome) = self.known_archive(ctx, &sha256, max_total) {
                return outcome;
            }
            let Some((map, locked)) = mapped.filter(|(m, _)| m.len() as u64 == size) else {
                return ArchiveScan { stopped: Some(ArchiveStop::TotalSize), ..Default::default() };
            };
            // По первой части границы архивов внутри программы видны не полностью.
            self.unpack(ctx, scanners, pool, &archive::containers(&map), (&map, Some(locked)), (&sha256, max_total), &mut results)
        });
        results.push(ModuleResult { module: ScanModule::ClamAv, verdict: ModuleVerdict::Unavailable { reason: too_big() }, db_version: None });
        let report = MultiScanReport { sha256, size, scanned_at: Timestamp::now(), results, entropy: None, archive, genuine: false };
        Ok(Scanned { report, deferred: false, unchanged: false })
    }

    /// Файл не менялся с прошлой проверки (отметка журнала прежняя) — отчёт без чтения.
    /// `None` — читать всё-таки надо.
    fn recheck(&self, ctx: &ScanContext, path: &Path, mark: &[u8], size: u64, contents: bool) -> Option<Scanned> {
        // ClamAV проверяет сами данные, а его базы живут своей жизнью.
        if ctx.clamd.is_ok() || streams::split(path).is_some() {
            return None;
        }
        let known = ctx.memory.as_ref()?.file(path).filter(|f| f.mark.as_deref() == Some(mark) && !ctx.lacks_md5(&f.md5))?;
        let archive = match ctx.archive_max_unpacked {
            Some(max_total) if contents && known.container => {
                Some(self.known_archive(ctx, &known.sha256, ctx.max_unpacked(max_total, size))?)
            }
            _ => None,
        };
        let mut results = vec![self.hash_module(ctx, &known.sha256, &known.md5)];
        results.extend(known_modules(ctx, &known.hits, known.genuine));
        results.push(clam_module(ctx, &[]));
        let report = MultiScanReport { sha256: known.sha256, size, scanned_at: Timestamp::now(), results, entropy: None, archive, genuine: known.genuine };
        Some(Scanned { report, deferred: false, unchanged: true })
    }

    fn hash_module(&self, ctx: &ScanContext, sha256: &Sha256, md5: &Md5) -> ModuleResult {
        let verdict = if ctx.hash_entries == 0 {
            ModuleVerdict::Unavailable { reason: t("база хешей пуста (нужен ключ abuse.ch)", "the hash database is empty (an abuse.ch key is required)").into() }
        } else {
            match self.storage.blocking(|c| storage::known_hash_any(c, sha256, md5)) {
                Ok(Some(family)) => ModuleVerdict::Detected { name: family, details: vec![format!("SHA-256 {sha256}")] },
                Ok(None) => ModuleVerdict::Clean,
                Err(e) => ModuleVerdict::Error { message: e.to_string() },
            }
        };
        ModuleResult {
            module: ScanModule::HashDatabase,
            verdict,
            db_version: (ctx.hash_entries > 0).then(|| format!("{} {}", ctx.hash_entries, hash_word(ctx.hash_entries))),
        }
    }
}

/// Части перекрываются, чтобы не разрезать то, что ищут правила.
const PART_OVERLAP: usize = 1024 * 1024;

/// Проверка данных по частям.
struct PartScan {
    sha256: sha2::Sha256,
    md5: md5::Md5,
    size: u64,
    program: bool,
    containers: Vec<(archive::Kind, std::ops::Range<usize>)>,
    yara: Option<ModuleResult>,
}

impl PartScan {
    fn new() -> Self {
        Self { sha256: sha2::Sha256::new(), md5: md5::Md5::new(), size: 0, program: false, containers: Vec::new(), yara: None }
    }

    /// Новые данные: всё, кроме перекрытия с прошлой частью.
    fn hash(&mut self, ctx: &ScanContext, new: &[u8]) {
        self.sha256.update(new);
        if ctx.needs_md5 {
            self.md5.update(new);
        }
        self.size += new.len() as u64;
    }

    fn scan(&mut self, ctx: &ScanContext, scanners: &mut yara::Scanners<'_>, path: &Path, part: &[u8]) {
        // Первая часть: перекрываться ещё не с чем.
        if self.size == part.len() as u64 {
            self.containers = archive::containers(part);
            self.program = part.starts_with(b"MZ");
        }
        let [mut found, _] = rule_modules(ctx, scanners, path, part, false);
        if !self.program {
            found.verdict = coincidence(found.verdict);
        }
        let weight = |r: &ModuleResult| match r.verdict {
            ModuleVerdict::Detected { .. } => 3,
            ModuleVerdict::Error { .. } => 2,
            ModuleVerdict::Unusual { .. } => 1,
            _ => 0,
        };
        if self.yara.as_ref().is_none_or(|y| weight(&found) > weight(y)) {
            self.yara = Some(found);
        }
    }

    fn finish(self, engine: &ScanEngine, ctx: &ScanContext) -> Parts {
        let sha256 = Sha256(self.sha256.finalize().into());
        let md5 = if ctx.needs_md5 { Md5(self.md5.finalize().into()) } else { NO_MD5 };
        let mut results = vec![engine.hash_module(ctx, &sha256, &md5)];
        results.extend(self.yara);
        results.push(ModuleResult { module: ScanModule::StaticPe, verdict: ModuleVerdict::Unavailable { reason: too_big() }, db_version: None });
        Parts { sha256, md5, size: self.size, results, containers: self.containers }
    }
}

/// Читает до `size` байт небольшими порциями; возвращает, сколько прочитал до отмены.
fn hash_from(ctx: &ScanContext, file: &mut std::fs::File, size: u64, take: &mut dyn FnMut(&[u8])) -> std::io::Result<u64> {
    let mut buf = vec![0; 1024 * 1024];
    let mut read = 0;
    while read < size && !ctx.cancelled() {
        let want = (size - read).min(buf.len() as u64) as usize;
        let n = match file.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        take(&buf[..n]);
        read += n as u64;
    }
    Ok(read)
}

/// YARA и эвристика PE. Их ответ зависит только от данных, имени и правил, поэтому его
/// можно запомнить.
fn rule_modules(ctx: &ScanContext, scanners: &mut yara::Scanners<'_>, path: &Path, data: &[u8], genuine: bool) -> [ModuleResult; 2] {
    if genuine {
        return not_needed();
    }
    let (mut verdict, db_version) = match &ctx.yara_state {
        ModuleState::Unavailable { reason } => (ModuleVerdict::Unavailable { reason: reason.clone() }, None),
        ModuleState::Ready { detail } => (scanners.scan(&yara::FileVars { path, data }), Some(detail.clone())),
    };
    if archive::is_disk(data) || archive::is_memory_dump(data) {
        verdict = coincidence(verdict);
    }
    [
        ModuleResult { module: ScanModule::Yara, verdict, db_version },
        ModuleResult { module: ScanModule::StaticPe, verdict: pe::scan(data), db_version: None },
    ]
}

/// Правила написаны для одного файла. В образе диска, снимке памяти и огромном файле лежит
/// много чужого, и слова из разных мест сходятся случайно: это видно, но не угроза.
fn coincidence(verdict: ModuleVerdict) -> ModuleVerdict {
    let ModuleVerdict::Detected { name, mut details } = verdict else { return verdict };
    details.insert(0, t("Совпали слова из разных мест большого файла, образа диска или снимка памяти", "Words from different places of a large file, disk image or memory dump matched").into());
    ModuleVerdict::Unusual { name, details }
}

/// Нетронутому файлу Microsoft правила не нужны: на нём они ошибаются, а не находят.
fn not_needed() -> [ModuleResult; 2] {
    [ScanModule::Yara, ScanModule::StaticPe].map(|module| ModuleResult {
        module,
        verdict: ModuleVerdict::Unavailable { reason: t("не нужно: файл подписан Microsoft и не изменён", "not needed: the file is signed by Microsoft and unmodified").into() },
        db_version: None,
    })
}

fn too_big() -> String {
    t("файл слишком велик для этого модуля", "the file is too large for this module").into()
}

/// То же по памяти: сработавшее из `hits`, остальное чисто.
fn known_modules(ctx: &ScanContext, hits: &[ModuleResult], genuine: bool) -> [ModuleResult; 2] {
    if genuine {
        return not_needed();
    }
    let db_version = match &ctx.yara_state {
        ModuleState::Ready { detail } => Some(detail.clone()),
        ModuleState::Unavailable { .. } => None,
    };
    [(ScanModule::Yara, db_version), (ScanModule::StaticPe, None)].map(|(module, db_version)| {
        let hit = hits.iter().find(|r| r.module == module);
        ModuleResult { module, verdict: hit.map_or(ModuleVerdict::Clean, |r| r.verdict.clone()), db_version }
    })
}

/// Правила отработали до конца: ответ можно запомнить.
fn rules_finished(results: &[ModuleResult]) -> bool {
    results.iter().all(|r| match r.module {
        ScanModule::Yara => r.matched() || r.verdict == ModuleVerdict::Clean,
        // У файла, который не программа, эвристике нечего смотреть.
        ScanModule::StaticPe => !matches!(r.verdict, ModuleVerdict::Error { .. }),
        _ => true,
    })
}

/// Программа в скрытом потоке NTFS подозрительна сама по себе: обычные программы так
/// не хранят.
fn mark_hidden_program(results: &mut [ModuleResult], path: &Path, data: &[u8]) {
    let Some((host, _)) = streams::split(path).filter(|_| data.starts_with(b"MZ")) else { return };
    let Some(pe) = results.iter_mut().find(|r| r.module == ScanModule::StaticPe) else { return };
    let mut details = match &mut pe.verdict {
        ModuleVerdict::Detected { details, .. } | ModuleVerdict::Unusual { details, .. } => std::mem::take(details),
        _ => Vec::new(),
    };
    details.insert(0, tr!("Спрятана в потоке NTFS, прицепленном к {}", "Hidden in an NTFS stream attached to {}", host.display()));
    pe.verdict = ModuleVerdict::Detected { name: t("Программа в скрытом потоке", "Program in a hidden stream").into(), details };
}

fn clam_module(ctx: &ScanContext, data: &[u8]) -> ModuleResult {
    let (verdict, db_version) = match &ctx.clamd {
        Ok((addr, version)) => (
            clamd::scan(addr, data).unwrap_or_else(|e| ModuleVerdict::Error { message: e.to_string() }),
            Some(version.clone()),
        ),
        Err(reason) => (ModuleVerdict::Unavailable { reason: reason.clone() }, None),
    };
    ModuleResult { module: ScanModule::ClamAv, verdict, db_version }
}

/// Насколько плох набор вердиктов: точное совпадение, число модулей, затем необычное.
fn rank(results: &[ModuleResult]) -> (bool, usize, usize) {
    let hit = |m: ScanModule| results.iter().any(|r| r.module == m && r.detected());
    (
        hit(ScanModule::HashDatabase) || hit(ScanModule::ClamAv),
        results.iter().filter(|r| r.detected()).count(),
        results.iter().filter(|r| r.unusual()).count(),
    )
}

/// Переносит в отчёт об архиве срабатывания одного файла изнутри. Складывать
/// срабатывания разных файлов нельзя: два слабых признака у двух файлов не равны
/// двум модулям, сработавшим на один.
fn adopt(results: &mut [ModuleResult], member: &str, inner: Vec<ModuleResult>) {
    for r in inner {
        if !r.matched() {
            continue;
        }
        if let Some(own) = results.iter_mut().find(|x| x.module == r.module && !(x.detected() && r.unusual())) {
            own.verdict = r.verdict;
            if let ModuleVerdict::Detected { details, .. } | ModuleVerdict::Unusual { details, .. } = &mut own.verdict {
                details.insert(0, tr!("В архиве: {member}", "In the archive: {member}"));
            }
            own.db_version = r.db_version;
        }
    }
}

fn hash_state(entries: u64) -> ModuleState {
    if entries == 0 {
        ModuleState::Unavailable { reason: t("база хешей пуста: задайте ключ abuse.ch в настройках", "the hash database is empty: set an abuse.ch key in Settings").into() }
    } else {
        ModuleState::Ready { detail: format!("{entries} {}", hash_word(entries)) }
    }
}

fn yara_state_from_rows(rows: &[storage::YaraRulesetRow]) -> ModuleState {
    if rows.is_empty() {
        return ModuleState::Unavailable { reason: t("наборы правил ещё не загружены (обновите базы)", "rule sets are not loaded yet (update the databases)").into() };
    }
    let rules: u64 = rows.iter().map(|r| r.rule_count).sum();
    ModuleState::Ready { detail: tr!("{rules} {} из {} наборов", "{rules} {} from {} sets", rule_word(rules), rows.len()) }
}

fn probe_clamd(addr: Option<String>) -> Result<(String, String), String> {
    let addr = addr.ok_or_else(|| t("отключён в настройках", "disabled in Settings").to_owned())?;
    clamd::version(&addr).map(|v| (addr, v)).map_err(|e| match e {
        clamd::ClamdError::NotRunning => t("clamd не запущен (ClamAV не установлен или служба остановлена)", "clamd is not running (ClamAV is not installed or the service is stopped)").into(),
        other => other.to_string(),
    })
}

// ───────────── Тревоги ─────────────

fn module_title(m: ScanModule) -> &'static str {
    match m {
        ScanModule::HashDatabase => t("Хеш-база", "Hash database"),
        ScanModule::Yara => "YARA",
        ScanModule::StaticPe => t("Эвристика PE", "PE heuristics"),
        ScanModule::ClamAv => "ClamAV",
        ScanModule::FuzzyHash => t("Нечёткие хеши", "Fuzzy hashes"),
    }
}

/// Тревога по результату проверки. Одна эвристика PE тревогу не поднимает:
/// она остаётся в отчёте, но слишком часто срабатывает на легитимные упаковщики.
/// Исключение — программа в скрытом потоке NTFS.
pub fn alert_for(path: &Path, report: &MultiScanReport) -> Option<SecurityAlert> {
    let detected: Vec<&ModuleResult> = report.results.iter().filter(|r| r.detected()).collect();
    let by = |m: ScanModule| detected.iter().any(|r| r.module == m);
    let strong = by(ScanModule::HashDatabase) || by(ScanModule::ClamAv);
    let hidden = by(ScanModule::StaticPe) && streams::split(path).is_some();
    if !strong && !hidden && !by(ScanModule::Yara) {
        return None;
    }
    let (d, p) = report.detection_ratio();
    // Правило на вирус и упаковка вместе — уже не случайность.
    let packed = report.results.iter().any(|r| r.module == ScanModule::StaticPe && r.unusual());
    let severity = if strong || d >= 2 || packed { Severity::Critical } else { Severity::Warning };
    let kind = match (strong, by(ScanModule::Yara)) {
        (true, _) => AlertKind::KnownMalwareHash,
        (false, true) => AlertKind::YaraMatch,
        (false, false) => AlertKind::Other,
    };
    let name = path.file_name().map_or_else(|| path.to_string_lossy(), |n| n.to_string_lossy());
    let mut a = SecurityAlert::new(
        severity,
        kind,
        if hidden && d == 1 {
            tr!("Программа в скрытом потоке файла: {name}", "Program in a hidden file stream: {name}")
        } else {
            tr!("Обнаружена угроза: {name} ({d}/{p})", "Threat detected: {name} ({d}/{p})")
        },
        DedupKey::scan(path, &report.sha256),
        report.scanned_at,
    );
    let mut lines = vec![tr!("Файл: {}", "File: {}", path.display())];
    for r in &detected {
        if let ModuleVerdict::Detected { name, .. } = &r.verdict {
            lines.push(format!("{}: {name}", module_title(r.module)));
        }
    }
    if let Some(archive) = report.archive.as_ref().filter(|a| a.hits_total > 0) {
        const SHOWN: usize = 5;
        for h in archive.hits.iter().take(SHOWN) {
            lines.push(tr!("В архиве: {}", "In the archive: {}", h.name));
        }
        let more = archive.hits_total.saturating_sub(SHOWN as u64);
        if more > 0 {
            lines.push(tr!("и ещё {more}", "and {more} more"));
        }
    }
    a.details = lines.join("\n");
    a.process_path = Some(path.to_path_buf());
    a.sha256 = Some(report.sha256);
    a.rule_ids = detected.iter().map(|r| format!("scan.{:?}", r.module).to_lowercase()).collect();
    a.actions = vec![AlertAction::OpenDetails, AlertAction::Quarantine, AlertAction::Allow];
    Some(a)
}

/// Подписи, которыми Microsoft подписывает части Windows. Драйверы других
/// производителей («Hardware Compatibility Publisher») сюда намеренно не входят.
const WINDOWS_SIGNERS: [&str; 3] = ["Microsoft Windows", "Microsoft Corporation", "Microsoft Windows Publisher"];

/// Часть Windows: лежит в её папке и подписана самой Microsoft.
fn is_windows_file(path: &Path) -> bool {
    let Some(windows) = std::env::var_os("SystemRoot") else { return false };
    let normal = |p: &Path| heimdall_core::scoring::normalize_path(&p.to_string_lossy());
    normal(path).starts_with(&format!("{}\\", normal(Path::new(&windows))))
        && matches!(signature_of(path), SignatureStatus::Valid { signer } if WINDOWS_SIGNERS.contains(&signer.as_str()))
}

/// Тревога с поправкой на ложные срабатывания: в средствах защиты самой Windows лежат
/// образцы вирусов, и правила YARA их находят. Точных совпадений (хеш, ClamAV) и
/// спрятанных программ поправка не касается. Проверяет подпись — вызывать вне async.
pub fn threat(path: &Path, report: &MultiScanReport) -> Option<SecurityAlert> {
    let alert = alert_for(path, report)?;
    if alert.kind == AlertKind::YaraMatch && streams::split(path).is_none() && is_windows_file(path) {
        tracing::info!(path = %path.display(), rules = ?alert.details, "правило YARA сработало на файл Windows — тревоги нет");
        return None;
    }
    Some(alert)
}

// ───────────── Задачи проверки ─────────────

pub struct ScanService {
    engine: Arc<ScanEngine>,
    storage: Storage,
    job: Arc<Mutex<Option<ScanJobStatus>>>,
    cancel: Arc<AtomicBool>,
    events: broadcast::Sender<DaemonEvent>,
    alerts: mpsc::Sender<SecurityAlert>,
    monitor: Arc<ArcSwap<MonitorView>>,
    baseline: Arc<ArcSwap<Vec<BaselineDiff>>>,
    allowlist: Arc<ArcSwap<HashSet<Sha256>>>,
    config: Arc<ArcSwap<DaemonConfig>>,
    /// Проверка во время простоя.
    ahead: tokio::sync::Mutex<Option<idle::Running>>,
    own: Vec<PathBuf>,
}

pub struct ScanDeps {
    pub storage: Storage,
    pub config: Arc<ArcSwap<DaemonConfig>>,
    pub events: broadcast::Sender<DaemonEvent>,
    pub alerts: mpsc::Sender<SecurityAlert>,
    pub monitor: Arc<ArcSwap<MonitorView>>,
    pub baseline: Arc<ArcSwap<Vec<BaselineDiff>>>,
    pub allowlist: Arc<ArcSwap<HashSet<Sha256>>>,
    /// Папки службы с правилами и карантином: проверка в них не заходит.
    pub own: Vec<PathBuf>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl ScanService {
    pub fn new(d: ScanDeps) -> Self {
        Self {
            engine: Arc::new(ScanEngine::new(d.storage.clone(), Arc::clone(&d.config))),
            storage: d.storage,
            job: Arc::new(Mutex::new(None)),
            cancel: Arc::new(AtomicBool::new(false)),
            events: d.events,
            alerts: d.alerts,
            monitor: d.monitor,
            baseline: d.baseline,
            allowlist: d.allowlist,
            config: d.config,
            own: d.own,
            ahead: Default::default(),
        }
    }

    /// Подхватывает итог последней проверки из БД (после перезапуска службы).
    pub async fn restore_last(&self) {
        match self.storage.last_scan_job().await {
            Ok(Some(last)) => {
                let mut guard = lock(&self.job);
                if guard.is_none() {
                    *guard = Some(last);
                }
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "история проверок не прочитана"),
        }
    }

    pub async fn info(&self) -> Vec<ScannerModuleInfo> {
        self.engine.info().await
    }

    /// Общий движок: базы YARA загружаются один раз для проверок по запросу и на лету.
    pub fn engine(&self) -> Arc<ScanEngine> {
        Arc::clone(&self.engine)
    }

    pub fn job(&self) -> Option<ScanJobStatus> {
        lock(&self.job).clone()
    }

    /// Забывает завершённую проверку (после очистки журнала); идущую не трогает.
    pub fn forget_finished(&self) {
        let mut job = lock(&self.job);
        if job.as_ref().is_some_and(|j| !j.state.is_active()) {
            *job = None;
        }
    }

    pub fn cancel(&self) -> bool {
        let active = lock(&self.job).as_ref().is_some_and(|j| j.state.is_active());
        if active {
            self.cancel.store(true, Ordering::Relaxed);
        }
        active
    }

    /// Фоновая уборка: выгрузка YARA после простоя.
    pub async fn run(self: Arc<Self>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        let (mut idle, mut meter) = (idle::Idle::default(), idle::Meter::default());
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    self.engine.release_idle();
                    self.scan_ahead(&mut idle, meter.others()).await;
                }
                _ = shutdown.changed() => {
                    self.cancel.store(true, Ordering::Relaxed);
                    if let Some(r) = self.ahead.lock().await.as_ref() {
                        r.cancel.store(true, Ordering::Relaxed);
                    }
                    break;
                }
            }
        }
    }

    async fn scan_ahead(&self, idle: &mut idle::Idle, busy: f64) {
        let mut ahead = self.ahead.lock().await;
        if ahead.as_ref().is_some_and(|r| r.task.is_finished())
            && let Some(r) = ahead.take()
            && r.task.await.unwrap_or(false)
        {
            idle.finished(r.version);
        }
        let rows = self.storage.yara_rulesets().await.unwrap_or_default();
        let hashes = self.storage.call(|c| Ok(storage::known_hash_generation(c)?)).await.unwrap_or_default();
        let version = (rows.into_iter().map(|r| (r.source_id, r.applied_at.0)).collect(), hashes);
        let user_scan = lock(&self.job).as_ref().is_some_and(|j| j.state.is_active());
        let allowed = self.config.load().scanner.idle_scan && idle::on_mains() && !user_scan;
        match idle.step(allowed, busy, ahead.is_some(), &version) {
            idle::Step::Wait => {}
            idle::Step::Stop => {
                if let Some(r) = ahead.as_ref() {
                    r.cancel.store(true, Ordering::Relaxed);
                }
            }
            idle::Step::Start => {
                let cancel = Arc::new(AtomicBool::new(false));
                let plan = self.quick_plan(None, Vec::new()).await;
                let ctx = self.engine.job_context(Arc::clone(&cancel)).await;
                let job = Arc::new(Mutex::new(Some(new_job(ScanTarget::Quick))));
                let runner = self.runner(job).quiet();
                tracing::info!("проверка во время простоя запущена");
                let task = tokio::task::spawn_blocking(move || {
                    runner.run(&plan, &ctx);
                    !ctx.cancelled()
                });
                *ahead = Some(idle::Running { cancel, task, version });
            }
        }
    }

    fn runner(&self, job: Arc<Mutex<Option<ScanJobStatus>>>) -> Runner {
        Runner::new(
            Arc::clone(&self.engine),
            self.storage.clone(),
            job,
            self.events.clone(),
            self.alerts.clone(),
            Arc::clone(&self.allowlist),
        )
    }

    /// Проверка одного файла с немедленным отчётом.
    pub async fn scan_file(&self, client: &ClientIdentity, path: PathBuf) -> Result<MultiScanReport, IpcError> {
        let token = client.token.clone().ok_or(IpcError::PermissionDenied { required: heimdall_core::ipc::Privilege::User })?;
        check_path(&path)?;
        let ctx = self.engine.context().await;
        let engine = Arc::clone(&self.engine);
        let max = ctx.max_file_size;
        let (report, data_path) = tokio::task::spawn_blocking(move || {
            let data = read_as(&token, &path, max)?;
            let mut scanners = yara::Scanners::new(&ctx.yara, ctx.yara_timeout);
            let report = engine.scan_data(&ctx, &mut scanners, &path, &data);
            drop(scanners);
            Ok::<_, IpcError>((report, (path, ctx.generation)))
        })
        .await
        .map_err(|e| IpcError::Internal(e.to_string()))??;
        let (path, generation) = data_path;
        self.record(&path, &report, generation).await;
        Ok(report)
    }

    /// Подписи нескольких программ, в том же порядке.
    pub async fn signatures(&self, client: &ClientIdentity, paths: Vec<PathBuf>) -> Result<Vec<SignatureStatus>, IpcError> {
        let token = client.token.clone().ok_or(IpcError::PermissionDenied { required: heimdall_core::ipc::Privilege::User })?;
        if paths.len() > heimdall_core::ipc::MAX_SIGNATURE_PATHS {
            return Err(IpcError::BadRequest(t("слишком много файлов в одном запросе", "too many files in one request").into()));
        }
        tokio::task::spawn_blocking(move || signatures_as(&token, &paths)).await.map_err(|e| IpcError::Internal(e.to_string()))
    }

    /// Структура файла для инспектора: читается от имени клиента, как и при проверке.
    pub async fn inspect(&self, client: &ClientIdentity, path: PathBuf) -> Result<FileInspection, IpcError> {
        let token = client.token.clone().ok_or(IpcError::PermissionDenied { required: heimdall_core::ipc::Privilege::User })?;
        check_path(&path)?;
        let max = self.config.load().scanner.max_file_size_mib * 1024 * 1024;
        tokio::task::spawn_blocking(move || {
            let data = read_as(&token, &path, max)?;
            // WinVerifyTrust открывает файл сам — тоже от имени клиента.
            let signature = token.run_as(|| signature_of(&path)).unwrap_or(SignatureStatus::Unknown);
            let (pe, not_pe) = match inspect::inspect(&data) {
                Ok(r) => (Some(r), None),
                Err(e) => (None, Some(e)),
            };
            Ok(FileInspection {
                sha256: Sha256(sha2::Sha256::digest(&data).into()),
                size: data.len() as u64,
                entropy: shannon_entropy(&data),
                signature,
                pe,
                not_pe,
                inspected_at: Timestamp::now(),
                strings: heimdall_core::inspect::extract_strings(&data),
                path,
            })
        })
        .await
        .map_err(|e| IpcError::Internal(e.to_string()))?
    }

    /// Сохраняет отчёт и при срабатывании поднимает тревогу.
    async fn record(&self, path: &Path, report: &MultiScanReport, generation: i64) {
        let r = report.clone();
        if let Err(e) = self.storage.call(move |c| storage::save_scan_result(c, &r, generation)).await {
            tracing::warn!(error = %e, "сохранение результата проверки");
        }
        if self.allowlist.load().contains(&report.sha256) {
            return;
        }
        let (p, r) = (path.to_path_buf(), report.clone());
        if let Ok(Some(alert)) = tokio::task::spawn_blocking(move || threat(&p, &r)).await {
            let _ = self.alerts.send(alert).await;
        }
    }

    pub async fn start(&self, client: &ClientIdentity, target: ScanTarget) -> Result<ScanJobStatus, IpcError> {
        let plan = match &target {
            ScanTarget::Path(root) => {
                check_path(root)?;
                let token =
                    client.token.clone().ok_or(IpcError::PermissionDenied { required: heimdall_core::ipc::Privilege::User })?;
                Plan::Path { root: root.clone(), token }
            }
            ScanTarget::Quick => self.quick_plan(Some(client), Vec::new()).await,
            ScanTarget::Full => self.quick_plan(Some(client), fixed_drives()).await,
        };

        let status = {
            let mut guard = lock(&self.job);
            if guard.as_ref().is_some_and(|j| j.state.is_active()) {
                return Err(IpcError::BadRequest(t("проверка уже идёт", "a scan is already running").into()));
            }
            let status = new_job(target);
            *guard = Some(status.clone());
            status
        };
        self.cancel.store(false, Ordering::Relaxed);
        tracing::info!(target = ?status.target, account = ?client.account, "проверка запущена");
        let _ = self.events.send(DaemonEvent::ScanProgress(Box::new(status.clone())));

        let ahead = self.ahead.lock().await.take();
        let mut runner = self.runner(Arc::clone(&self.job));
        if matches!(plan, Plan::Path { .. }) {
            runner = runner.client_only();
        }
        let (job, storage) = (Arc::clone(&self.job), self.storage.clone());
        let (engine, cancel) = (Arc::clone(&self.engine), Arc::clone(&self.cancel));
        tokio::spawn(async move {
            // Она уступает и записывает то, что успела: это уже не понадобится проверять.
            idle::stop(ahead).await;
            let ctx = engine.job_context(cancel).await;
            if let Err(e) = tokio::task::spawn_blocking(move || runner.run(&plan, &ctx)).await {
                tracing::error!(error = %e, "проверка прервана ошибкой");
                if let Some(j) = lock(&job).as_mut() {
                    j.state = ScanJobState::Failed { message: t("внутренняя ошибка сканера", "internal scanner error").into() };
                    j.finished_at = Some(Timestamp::now());
                }
            }
            let done = lock(&job).clone().filter(|j| !j.state.is_active());
            if let Some(done) = done
                && let Err(e) = storage.save_scan_job(&done).await
            {
                tracing::warn!(error = %e, "итог проверки не сохранён");
            }
        });
        Ok(status)
    }

    /// Без клиента — для самой службы.
    async fn quick_plan(&self, client: Option<&ClientIdentity>, drives: Vec<PathBuf>) -> Plan {
        let mut images: Vec<PathBuf> = self.monitor.load().rows.iter().filter_map(|r| r.info.exe_path.clone()).collect();
        if let Ok(Some(base)) = self.storage.active_baseline().await {
            images.extend(base.entries.iter().flat_map(autorun_files));
        }
        for d in self.baseline.load().iter() {
            let e = match d {
                BaselineDiff::Added { entry, .. } => entry,
                BaselineDiff::Modified { after, .. } => after,
                BaselineDiff::Removed { .. } => continue,
            };
            images.extend(autorun_files(e));
        }
        let limited = client.filter(|c| c.privilege < heimdall_core::ipc::Privilege::Admin);
        let profiles = user_profiles(limited.map(|c| c.sid.as_deref().unwrap_or_default()));
        let extensions = self.config.load().scanner.quick_extensions();
        // Общие папки обычный пользователь проверяет со своими правами: чужих имён
        // файлов в отчёте быть не должно.
        let shared_as = limited.and_then(|c| c.token.clone());
        Plan::Quick { images, profiles, extensions, shared_as, drives, own: self.own.clone() }
    }
}

fn new_job(target: ScanTarget) -> ScanJobStatus {
    ScanJobStatus {
        id: uuid::Uuid::new_v4(),
        target,
        state: ScanJobState::Collecting,
        started_at: Timestamp::now(),
        finished_at: None,
        scanned: 0,
        total: None,
        listed: 0,
        skipped: 0,
        skipped_files: Vec::new(),
        current: None,
        findings: Vec::new(),
        findings_total: 0,
        unchecked_archives: Vec::new(),
        unchecked_total: 0,
        notes: Vec::new(),
        notes_total: 0,
        inside: 0,
        unchanged: 0,
        genuine: 0,
    }
}

/// Файлы записи автозагрузки: программа и, если это ярлык, он сам.
fn autorun_files(e: &AutorunEntry) -> impl Iterator<Item = PathBuf> {
    let own = match &e.location {
        AutorunLocation::StartupFolder { path } => Some(Path::new(path).join(&e.name)),
        _ => None,
    };
    let image = e.image_path.as_ref().map(PathBuf::from).filter(|i| own.as_ref() != Some(i));
    own.into_iter().chain(image)
}

#[cfg(windows)]
use crate::win::fixed_drives;

#[cfg(not(windows))]
fn fixed_drives() -> Vec<PathBuf> {
    vec![PathBuf::from("/")]
}

/// Профили для быстрой проверки: `None` — все, `Some(sid)` — только этот.
#[cfg(windows)]
fn user_profiles(only: Option<&str>) -> Vec<PathBuf> {
    crate::win::autorun::user_profiles()
        .into_iter()
        .filter(|(sid, _)| only.is_none_or(|o| o.eq_ignore_ascii_case(sid)))
        .map(|(_, p)| PathBuf::from(p))
        .collect()
}

#[cfg(not(windows))]
fn user_profiles(_: Option<&str>) -> Vec<PathBuf> {
    Vec::new()
}

/// Проверяет подписи файлов от имени клиента.
fn signatures_as(token: &crate::ipc::ClientToken, paths: &[PathBuf]) -> Vec<SignatureStatus> {
    /// Проверка читает файл целиком: больше потоков только мешали бы работе диска.
    const THREADS: usize = 4;
    let check = |path: &PathBuf| {
        check_path(path).ok()?;
        // Файл, который клиенту не открыть, — «не проверено», а не «подпись неверна».
        token.run_as(|| std::fs::File::open(path).is_ok().then(|| signature_of(path))).ok()?
    };
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results = std::sync::Mutex::new(vec![SignatureStatus::Unknown; paths.len()]);
    std::thread::scope(|s| {
        for _ in 0..THREADS.min(paths.len()) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(path) = paths.get(i) else { break };
                    if let Some(status) = check(path) {
                        results.lock().unwrap_or_else(|e| e.into_inner())[i] = status;
                    }
                }
            });
        }
    });
    results.into_inner().unwrap_or_else(|e| e.into_inner())
}

#[cfg(windows)]
fn signature_of(path: &Path) -> SignatureStatus {
    crate::win::signature::verify(path)
}

#[cfg(not(windows))]
fn signature_of(_: &Path) -> SignatureStatus {
    SignatureStatus::Unknown
}

pub(crate) fn check_path(path: &Path) -> Result<(), IpcError> {
    if !path.is_absolute() {
        return Err(IpcError::BadRequest(t("нужен полный путь", "a full path is required").into()));
    }
    // \\?\GLOBALROOT, \\.\PhysicalDrive и подобное — не файлы для проверки.
    let s = path.to_string_lossy();
    if s.starts_with(r"\\.\") || s.starts_with(r"\\?\GLOBALROOT") {
        return Err(IpcError::BadRequest(t("путь к устройству не поддерживается", "device paths are not supported").into()));
    }
    Ok(())
}

/// Читает файл от имени клиента, не больше `max` байт.
pub(crate) fn read_as(token: &ClientToken, path: &Path, max: u64) -> Result<Vec<u8>, IpcError> {
    let res = token.run_as(|| read_limited(path, max)).map_err(|e| IpcError::Internal(e.to_string()))?;
    res.map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => {
            IpcError::AccessDenied(tr!("у вашей учётной записи нет прав на чтение {}", "your account has no permission to read {}", path.display()))
        }
        std::io::ErrorKind::NotFound => IpcError::NotFound,
        std::io::ErrorKind::FileTooLarge => IpcError::BadRequest(tr!("файл больше {} МБ", "the file is larger than {} MB", max / 1024 / 1024)),
        _ => IpcError::BadRequest(e.to_string()),
    })
}

fn read_limited(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    let (mut file, size) = open_limited(path, max)?;
    let mut data = Vec::with_capacity(size as usize);
    file.read_to_end(&mut data)?;
    Ok(data)
}

#[cfg(windows)]
use crate::win::{map_file, memory, release_mapped};

#[cfg(not(windows))]
fn map_file(_: &std::fs::File) -> Option<(memmap2::Mmap, std::fs::File)> {
    None
}

#[cfg(not(windows))]
fn release_mapped() {}

/// Свободная и вся память.
#[cfg(not(windows))]
fn memory() -> (u64, u64) {
    (0, 0)
}

fn open_limited(path: &Path, max: u64) -> std::io::Result<(std::fs::File, u64)> {
    let Some(meta) = streams::readable(path)? else {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, t("не файл", "not a file")));
    };
    if meta.len() > max {
        return Err(std::io::Error::from(std::io::ErrorKind::FileTooLarge));
    }
    Ok((std::fs::File::open(path)?, meta.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(verdicts: &[(ScanModule, ModuleVerdict)]) -> MultiScanReport {
        MultiScanReport {
            sha256: Sha256([9; 32]),
            size: 1,
            scanned_at: Timestamp(1),
            results: verdicts
                .iter()
                .map(|(m, v)| ModuleResult { module: *m, verdict: v.clone(), db_version: None })
                .collect(),
            entropy: None,
            archive: None,
            genuine: false,
        }
    }

    fn hit(name: &str) -> ModuleVerdict {
        ModuleVerdict::Detected { name: name.into(), details: vec![] }
    }

    /// Ответ идёт в порядке запроса, а недоступный файл не выдаётся за неподписанный.
    #[cfg(windows)]
    #[test]
    fn signatures_come_back_in_order() {
        let token = crate::ipc::ClientToken::low_for_tests().unwrap();
        let system = PathBuf::from(std::env::var("SystemRoot").unwrap()).join("System32");
        let mut paths = vec![system.join("no-such-program.exe"), PathBuf::from("relative.exe")];
        paths.extend(["svchost.exe", "notepad.exe", "cmd.exe", "services.exe", "lsass.exe"].map(|n| system.join(n)));
        let got = signatures_as(&token, &paths);
        assert_eq!(got.len(), paths.len());
        assert_eq!(got[..2], [SignatureStatus::Unknown, SignatureStatus::Unknown]);
        assert!(got[2..].iter().all(|s| matches!(s, SignatureStatus::Valid { signer } if signer.starts_with("Microsoft"))), "{got:?}");
        assert!(signatures_as(&token, &[]).is_empty());
    }

    #[test]
    fn alert_severity_follows_modules() {
        let path = Path::new(r"C:\Users\u\Downloads\x.exe");
        let unusual = || ModuleVerdict::Unusual { name: "Эвристика PE".into(), details: vec![] };
        let hints = report(&[(ScanModule::StaticPe, unusual()), (ScanModule::Yara, unusual())]);
        assert!(alert_for(path, &hints).is_none(), "необычное тревогу не поднимает");
        let packed = report(&[(ScanModule::StaticPe, unusual()), (ScanModule::Yara, hit("sb: Rule"))]);
        assert_eq!(alert_for(path, &packed).unwrap().severity, Severity::Critical);

        let yara = report(&[(ScanModule::Yara, hit("sb: Rule")), (ScanModule::HashDatabase, ModuleVerdict::Clean)]);
        let a = alert_for(path, &yara).unwrap();
        assert_eq!((a.severity, a.kind), (Severity::Warning, AlertKind::YaraMatch));
        assert!(a.title.contains("x.exe (1/2)"));

        let known = report(&[(ScanModule::HashDatabase, hit("AgentTesla")), (ScanModule::ClamAv, ModuleVerdict::Unavailable { reason: "-".into() })]);
        let a = alert_for(path, &known).unwrap();
        assert_eq!((a.severity, a.kind), (Severity::Critical, AlertKind::KnownMalwareHash));
        assert!(!a.actions.contains(&AlertAction::Kill));
    }

    #[test]
    #[cfg(windows)]
    fn program_in_a_hidden_stream_raises_an_alert() {
        let clean = || vec![ModuleResult { module: ScanModule::StaticPe, verdict: ModuleVerdict::Clean, db_version: None }];
        let path = Path::new(r"C:\Users\u\Downloads\a.txt:evil.exe");
        let mut r = report(&[]);
        r.results = clean();
        mark_hidden_program(&mut r.results, path, b"MZ...");
        let a = alert_for(path, &r).unwrap();
        assert_eq!((a.severity, a.kind), (Severity::Warning, AlertKind::Other));
        assert!(a.title.ends_with("a.txt:evil.exe"), "{}", a.title);
        // Данные в потоке и обычная программа тревоги не поднимают.
        for (path, data) in [(path, b"text".as_slice()), (Path::new(r"C:\Users\u\a.exe"), b"MZ...")] {
            r.results = clean();
            mark_hidden_program(&mut r.results, path, data);
            assert!(alert_for(path, &r).is_none());
        }
    }

    /// Архив уже проверен и не изменился, но файл из него попал в новую базу хешей.
    #[tokio::test]
    async fn new_hash_is_found_inside_a_remembered_archive() {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zip.start_file("a/tool.exe", zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(b"payload").unwrap();
        let data = zip.finish().unwrap().into_inner();
        let storage = Storage::open_in_memory().unwrap();
        let mut config = DaemonConfig::default();
        config.scanner.clamd_address = None;
        let engine = Arc::new(ScanEngine::new(storage.clone(), Arc::new(ArcSwap::from_pointee(config))));
        let add = |hash: Vec<u8>, algo: i64| {
            storage.call(move |c| {
                Ok(c.execute("INSERT INTO known_hashes VALUES (?1, ?2, 'mb', 'AgentTesla', 0, 0)", rusqlite::params![hash, algo])?)
            })
        };
        let scan = async || {
            let ctx = engine.job_context(Arc::default()).await;
            let (engine, data) = (Arc::clone(&engine), data.clone());
            tokio::task::spawn_blocking(move || {
                let known = engine.known_archive(&ctx, &Sha256(sha2::Sha256::digest(&data).into()), ctx.max_unpacked(ctx.archive_max_unpacked.unwrap(), data.len() as u64));
                let mut scanners = yara::Scanners::new(&ctx.yara, ctx.yara_timeout);
                let s = engine.scan_program(&ctx, &mut scanners, None, Path::new(r"C:\x.zip"), &data, true, None);
                ctx.memory.as_ref().unwrap().finish();
                (known.is_some(), s.report.archive.unwrap())
            })
            .await
            .unwrap()
        };
        let first = scan().await;
        assert_eq!((first.0, first.1.checked, first.1.hits_total), (false, 1, 0));
        assert_eq!(scan().await, (true, first.1.clone()), "второй раз не распаковывается");
        add(vec![9; 32], 0).await.unwrap();
        assert_eq!(scan().await, (true, first.1.clone()), "в базе появился посторонний хеш");
        add(md5::Md5::digest(b"payload").to_vec(), 1).await.unwrap();
        let (known, found) = scan().await;
        assert_eq!((known, found.hits_total), (false, 1));
        assert_eq!(found.hits[0].name, "a/tool.exe");
        assert!(!scan().await.0, "архив с находкой не запоминается");
    }

    /// Копия чистого файла правилами заново не проверяется, но правила о пути спрашиваются.
    /// Файл с другим именем и найденная угроза проверяются каждый раз.
    #[tokio::test]
    async fn copies_of_a_clean_file_are_not_scanned_again() {
        let storage = Storage::open_in_memory().unwrap();
        let mut config = DaemonConfig::default();
        config.scanner.clamd_address = None;
        let engine = Arc::new(ScanEngine::new(storage, Arc::new(ArcSwap::from_pointee(config))));
        let mut ctx = engine.job_context(Arc::default()).await;
        ctx.yara_state = ModuleState::Ready { detail: String::new() };
        ctx.yara = Arc::new(vec![yara::loaded_for_tests(
            r#"rule Here { condition: filepath contains "Temp" }
               rule Evil { strings: $a = "EVIL" condition: $a }"#,
        )]);
        tokio::task::spawn_blocking(move || {
            let mut scanners = yara::Scanners::new(&ctx.yara, ctx.yara_timeout);
            let mut threat = |path: &str, data: &[u8]| {
                engine.scan_program(&ctx, &mut scanners, None, Path::new(path), data, true, None).report.results.iter().any(|r| r.detected())
            };
            let memory = ctx.memory.as_ref().unwrap();
            let is_copy = |name, data: &[u8]| memory.is_copy(name, &Sha256(sha2::Sha256::digest(data).into()));
            assert!(!threat(r"C:\A\x.dll", b"text") && is_copy("x.dll", b"text"));
            assert!(!is_copy("y.dll", b"text") && !is_copy("x.dll", b"other"));
            assert!(!threat(r"C:\B\x.dll", b"text"));
            assert!(threat(r"C:\Temp\x.dll", b"text"), "правило о пути видит и копию");
            for path in [r"C:\A\bad.dll", r"C:\B\bad.dll"] {
                assert!(threat(path, b"EVIL") && !is_copy("bad.dll", b"EVIL"));
            }
        })
        .await
        .unwrap();
    }

    /// Файл сверх обычного предела: архив распаковывается с диска, а открытый на запись —
    /// нет, и это видно.
    #[tokio::test]
    #[cfg(windows)]
    async fn huge_archive_is_unpacked_from_the_disk() {
        let path = std::env::temp_dir().join(format!("heimdall-huge-{}.zip", std::process::id()));
        std::fs::write(&path, archive::tests::zip_of(&[("a/tool.exe", b"payload"), ("b.txt", b"text")])).unwrap();
        let storage = Storage::open_in_memory().unwrap();
        storage
            .call(|c| {
                let hash = sha2::Sha256::digest(b"payload").to_vec();
                Ok(c.execute("INSERT INTO known_hashes VALUES (?1, 0, 'mb', 'AgentTesla', 0, 0)", [hash])?)
            })
            .await
            .unwrap();
        let mut config = DaemonConfig::default();
        config.scanner.clamd_address = None;
        let engine = Arc::new(ScanEngine::new(storage, Arc::new(ArcSwap::from_pointee(config))));
        let ctx = engine.job_context(Arc::default()).await;
        let file = path.clone();
        let (locked, open) = tokio::task::spawn_blocking(move || {
            let mut scanners = yara::Scanners::new(&ctx.yara, ctx.yara_timeout);
            let reserved = std::cell::Cell::new(0);
            let mut scan = || engine.scan_huge(&ctx, &mut scanners, None, &file, &mut std::fs::File::open(&file).unwrap(), None, &mut || reserved.set(reserved.get() + 1)).unwrap().report;
            let writer = std::fs::OpenOptions::new().append(true).open(&file).unwrap();
            let locked = scan();
            assert_eq!(reserved.get(), 1);
            let mut read = std::fs::File::open(&file).unwrap();
            let size = read.metadata().unwrap().len();
            let mut scanners = yara::Scanners::new(&ctx.yara, ctx.yara_timeout);
            let mut mapped = || engine.scan_mapped(&ctx, &mut scanners, None, &file, &mut read, size, true, None).unwrap();
            assert!(mapped().is_none(), "файл меняют — отображать нельзя");
            drop(writer);
            // Отображённый файл даёт тот же отчёт, что и прочитанный.
            let (mapped, data) = (mapped().unwrap().report, std::fs::read(&file).unwrap());
            let whole = engine.scan_data(&ctx, &mut yara::Scanners::new(&ctx.yara, ctx.yara_timeout), &file, &data);
            assert_eq!((mapped.sha256, mapped.size, mapped.results), (whole.sha256, whole.size, whole.results));
            assert_eq!(mapped.archive, whole.archive);
            ctx.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
            let mut read = std::fs::File::open(&file).unwrap();
            let mut scanners = yara::Scanners::new(&ctx.yara, ctx.yara_timeout);
            assert!(engine.scan_mapped(&ctx, &mut scanners, None, &file, &mut read, size, true, None).is_err(), "отменено — отчёта нет");
            ctx.cancel.store(false, std::sync::atomic::Ordering::Relaxed);
            let open = scan();
            assert_eq!(reserved.get(), 1, "отображённому память не нужна");
            (locked, open)
        })
        .await
        .unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(locked.archive.unwrap().stopped, Some(ArchiveStop::TotalSize));
        let inside = open.archive.unwrap();
        assert_eq!((inside.checked, inside.hits_total, inside.stopped), (2, 1, None));
        assert!(open.results.iter().any(|r| r.module == ScanModule::HashDatabase && r.detected()));
    }

    /// Проверка целиком: закрытое от пользователя читает служба, называет только угрозы, а
    /// не открывшееся — с причиной. Папку, выбранную вручную, своими правами не читает.
    #[tokio::test]
    #[cfg(windows)]
    async fn closed_files_are_scanned_and_only_threats_are_named() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join(format!("heimdall-job-{}", uuid::Uuid::new_v4()));
        let closed = dir.join("closed");
        std::fs::create_dir_all(&closed).unwrap();
        std::fs::write(closed.join("bad.exe"), b"payload").unwrap();
        std::fs::write(closed.join("mine.txt"), b"text").unwrap();
        std::fs::write(dir.join("private.txt"), b"private").unwrap();
        std::fs::write(dir.join("busy.txt"), b"busy").unwrap();
        for path in [&closed, &dir.join("private.txt")] {
            crate::win::security::label_for_tests(path, "S:(ML;OICI;NRNWNX;;;ME)").unwrap();
        }
        let storage = Storage::open_in_memory().unwrap();
        let hash = sha2::Sha256::digest(b"payload").to_vec();
        storage.call(|c| Ok(c.execute("INSERT INTO known_hashes VALUES (?1, 0, 'mb', 'AgentTesla', 0, 0)", [hash])?)).await.unwrap();
        let mut config = DaemonConfig::default();
        config.scanner.clamd_address = None;
        let engine = Arc::new(ScanEngine::new(storage.clone(), Arc::new(ArcSwap::from_pointee(config))));
        let (events, _keep) = broadcast::channel(16);
        let (alerts, mut raised) = mpsc::channel(16);
        let token = Arc::new(ClientToken::low_for_tests().unwrap());
        let busy = std::fs::OpenOptions::new().read(true).share_mode(0).open(dir.join("busy.txt")).unwrap();
        let mut done = Vec::new();
        for by_hand in [false, true] {
            let job = Arc::new(Mutex::new(Some(new_job(ScanTarget::Path(dir.clone())))));
            let mut runner =
                Runner::new(Arc::clone(&engine), storage.clone(), Arc::clone(&job), events.clone(), alerts.clone(), Default::default());
            if by_hand {
                runner = runner.client_only();
            }
            let ctx = engine.job_context(Arc::default()).await;
            let plan = Plan::Path { root: dir.clone(), token: Arc::clone(&token) };
            tokio::task::spawn_blocking(move || runner.run(&plan, &ctx)).await.unwrap();
            let job = lock(&job).take().unwrap();
            assert_eq!((job.state.clone(), job.total), (ScanJobState::Completed, Some(job.scanned + job.skipped)));
            done.push(job);
        }
        drop(busy);
        std::fs::remove_dir_all(&dir).unwrap();

        let names = |j: &ScanJobStatus| {
            let mut n: Vec<_> = j.skipped_files.iter().map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
            n.sort();
            n
        };
        let button = &done[0];
        assert_eq!((button.scanned, button.skipped, button.findings_total), (3, 1, 1));
        assert_eq!(button.findings[0].path, closed.join("bad.exe"));
        assert_eq!(raised.recv().await.unwrap().severity, Severity::Critical);
        assert_eq!(names(button), ["busy.txt"]);
        assert_eq!(button.skipped_files[0].1, "занят системой или другой программой");
        let by_hand = &done[1];
        assert_eq!((by_hand.scanned, by_hand.findings_total), (0, 0));
        assert_eq!(names(by_hand), ["busy.txt", "closed", "private.txt"]);
    }

    /// Во второй раз неизменённый чистый файл даже не открывается на чтение: другая программа
    /// держит его закрытым, а он всё равно учтён. Изменённый и найденный читаются снова.
    #[tokio::test]
    #[cfg(windows)]
    async fn unchanged_files_are_not_opened_for_reading() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join(format!("heimdall-again-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, data) in [("same.txt", "text"), ("changed.txt", "old"), ("bad.ps1", "EVIL")] {
            std::fs::write(dir.join(name), data).unwrap();
        }
        let storage = Storage::open_in_memory().unwrap();
        let mut config = DaemonConfig::default();
        config.scanner.clamd_address = None;
        let engine = Arc::new(ScanEngine::new(storage.clone(), Arc::new(ArcSwap::from_pointee(config))));
        let (events, _keep) = broadcast::channel(16);
        let (alerts, _raised) = mpsc::channel(16);
        let mut done = Vec::new();
        let mut locked = Vec::new();
        for again in [false, true] {
            if again {
                std::fs::write(dir.join("changed.txt"), "new").unwrap();
                let lock = |name| std::fs::OpenOptions::new().read(true).share_mode(0).open(dir.join(name)).unwrap();
                locked = ["same.txt", "changed.txt", "bad.ps1"].map(lock).into();
            }
            let job = Arc::new(Mutex::new(Some(new_job(ScanTarget::Path(dir.clone())))));
            let runner = Runner::new(Arc::clone(&engine), storage.clone(), Arc::clone(&job), events.clone(), alerts.clone(), Default::default());
            let mut ctx = engine.job_context(Arc::default()).await;
            ctx.yara = Arc::new(vec![yara::loaded_for_tests(r#"rule Trojan { strings: $a = "EVIL" condition: $a }"#)]);
            ctx.yara_state = ModuleState::Ready { detail: String::new() };
            let plan = Plan::Path { root: dir.clone(), token: Arc::new(ClientToken::current_for_tests().unwrap()) };
            tokio::task::spawn_blocking(move || runner.run(&plan, &ctx)).await.unwrap();
            done.push(lock(&job).take().unwrap());
        }
        let has_journal = job::Marks::new(false).of(&dir, &open_folder(&dir)).is_some();
        drop(locked);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!((done[0].scanned, done[0].findings_total), (3, 1));
        if has_journal {
            assert_eq!((done[1].scanned, done[1].unchanged, done[1].skipped), (1, 1, 2));
        }
    }

    #[cfg(windows)]
    fn open_folder(dir: &Path) -> std::fs::File {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().read(true).custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS).open(dir).unwrap()
    }

    /// Правила исправили — тревога на тот же файл снимается. На изменённый файл, на угрозу и
    /// без правил — остаётся.
    #[tokio::test]
    #[cfg(windows)]
    async fn false_alarm_is_withdrawn_only_when_the_same_file_is_cleared() {
        let dir = std::env::temp_dir().join(format!("heimdall-refute-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, data) in [("same.txt", "text"), ("changed.txt", "new"), ("bad.ps1", "EVIL"), ("known.txt", "known")] {
            std::fs::write(dir.join(name), data).unwrap();
        }
        let storage = Storage::open_in_memory().unwrap();
        let before = [
            ("same.txt", "text", AlertKind::YaraMatch),
            ("changed.txt", "old", AlertKind::YaraMatch),
            ("bad.ps1", "EVIL", AlertKind::YaraMatch),
            ("known.txt", "known", AlertKind::KnownMalwareHash),
        ];
        for (name, data, kind) in before {
            let key = DedupKey::scan(&dir.join(name), &Sha256(sha2::Sha256::digest(data).into()));
            storage.insert_alert(SecurityAlert::new(Severity::Warning, kind, name, key, Timestamp(1))).await.unwrap();
        }
        let mut config = DaemonConfig::default();
        config.scanner.clamd_address = None;
        let engine = Arc::new(ScanEngine::new(storage.clone(), Arc::new(ArcSwap::from_pointee(config))));
        let (events, _keep) = broadcast::channel(16);
        let (alerts, mut raised) = mpsc::channel(16);
        let titles = || async {
            let mut t: Vec<_> = storage.list_alerts(None, 10).await.unwrap().into_iter().map(|a| a.title).collect();
            t.sort();
            t
        };
        let mut left = Vec::new();
        for rules in [false, true] {
            let job = Arc::new(Mutex::new(Some(new_job(ScanTarget::Path(dir.clone())))));
            let runner = Runner::new(Arc::clone(&engine), storage.clone(), job, events.clone(), alerts.clone(), Default::default());
            let mut ctx = engine.job_context(Arc::default()).await;
            if rules {
                ctx.yara = Arc::new(vec![yara::loaded_for_tests(r#"rule Trojan { strings: $a = "EVIL" condition: $a }"#)]);
                ctx.yara_state = ModuleState::Ready { detail: String::new() };
            }
            let plan = Plan::Path { root: dir.clone(), token: Arc::new(ClientToken::current_for_tests().unwrap()) };
            tokio::task::spawn_blocking(move || runner.run(&plan, &ctx)).await.unwrap();
            left.push(titles().await);
        }
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(left[0].len(), 4, "правил не было — снимать нельзя");
        assert_eq!(left[1], ["bad.ps1", "changed.txt", "known.txt"]);
        let mut raised = std::iter::from_fn(|| raised.try_recv().ok()).collect::<Vec<_>>();
        raised.retain(|a| a.severity == Severity::Info);
        assert_eq!(raised.len(), 1);
        assert!(raised[0].acknowledged && raised[0].title.ends_with(": 1") && raised[0].details.contains("same.txt"));
    }

    #[test]
    fn words_met_in_a_disk_image_or_memory_dump_are_not_a_threat() {
        let path = Path::new(r"D:\WSL\ext4.vhdx");
        assert!(archive::is_disk(b"vhdxfile\0\0") && !archive::is_disk(b"MZ..."));
        for dump in [b"PAGEDU64\x0F\0\0\0".as_slice(), b"PAGEDUMP\x0F\0\0\0", b"MDMP\x93\xA7\xF4\xA0\x0D\0\0\0"] {
            assert!(archive::is_memory_dump(dump));
        }
        assert!(!archive::is_memory_dump(b"MZ...") && !archive::is_memory_dump(b"MDMP"));
        // Сценарий с таким началом выполнится, поэтому одного имени формата мало.
        assert!(!archive::is_memory_dump(b"PAGEDUMP\r\npowershell") && !archive::is_memory_dump(b"MDMP\x93\xA7\r\npowershell"));
        assert!(!archive::is_disk(b"conectix\r\npowershell") && !archive::is_packed(b"7z\xBC\xAF\x27\x1C\r\npowershell"));
        let verdict = coincidence(hit("elastic: Windows_Trojan_Kronos"));
        assert!(alert_for(path, &report(&[(ScanModule::Yara, verdict.clone())])).is_none());
        assert!(matches!(verdict, ModuleVerdict::Unusual { details, .. } if details.len() == 1));
        assert_eq!(coincidence(ModuleVerdict::Clean), ModuleVerdict::Clean);
        let known = report(&[(ScanModule::HashDatabase, hit("AgentTesla")), (ScanModule::Yara, ModuleVerdict::Clean)]);
        assert!(alert_for(path, &known).is_some(), "совпадение хеша — по-прежнему тревога");
    }

    #[test]
    #[cfg(windows)]
    fn yara_hit_on_a_windows_file_is_not_a_threat() {
        let windows = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let yara = report(&[(ScanModule::Yara, hit("sb: Rule"))]);
        let known = report(&[(ScanModule::HashDatabase, hit("AgentTesla"))]);
        let notepad = windows.join(r"System32\notepad.exe");
        assert!(threat(&notepad, &yara).is_none());
        assert!(threat(&notepad, &known).is_some(), "точное совпадение важнее подписи");
        // Чужой файл в папке Windows и копия вне её — на общих основаниях.
        assert!(threat(&windows.join("Temp").join("x.exe"), &yara).is_some());
        assert!(threat(Path::new(r"C:\Users\u\notepad.exe"), &yara).is_some());
    }

    /// Находки разных файлов архива не складываются, а худшая попадает в вердикт.
    #[test]
    fn archive_verdict_is_its_worst_file() {
        let clean = |m| ModuleResult { module: m, verdict: ModuleVerdict::Clean, db_version: None };
        let bad = |m, n: &str| ModuleResult { module: m, verdict: hit(n), db_version: Some("v1".into()) };
        let (hash, yara, pe) = (ScanModule::HashDatabase, ScanModule::Yara, ScanModule::StaticPe);
        assert!(rank(&[bad(hash, "x")]) > rank(&[bad(yara, "a"), bad(pe, "b")]));
        let odd = ModuleResult { module: pe, verdict: ModuleVerdict::Unusual { name: "b".into(), details: vec![] }, db_version: None };
        assert!(rank(&[bad(yara, "a")]) > rank(std::slice::from_ref(&odd)) && rank(&[odd]) > rank(&[clean(pe)]));

        let mut outer = vec![clean(hash), clean(yara), clean(pe)];
        adopt(&mut outer, "in/evil.exe", vec![bad(hash, "AgentTesla"), clean(yara), clean(pe)]);
        let ModuleVerdict::Detected { name, details } = &outer[0].verdict else { panic!() };
        assert_eq!((name.as_str(), details[0].as_str()), ("AgentTesla", "В архиве: in/evil.exe"));

        let mut r = report(&[]);
        r.results = outer;
        r.archive = Some(ArchiveScan {
            checked: 9,
            hits_total: 7,
            hits: (0..7).map(|i| ArchiveHit { name: format!("{i}.exe"), sha256: Sha256([0; 32]), detections: vec![] }).collect(),
            ..Default::default()
        });
        let a = alert_for(Path::new(r"C:\x.zip"), &r).unwrap();
        assert_eq!(a.severity, Severity::Critical);
        assert!(a.details.contains("В архиве: 4.exe\nи ещё 2") && !a.details.contains("5.exe"), "{}", a.details);
    }

    #[test]
    fn device_and_relative_paths_are_rejected() {
        assert!(check_path(Path::new("relative.exe")).is_err());
        assert!(check_path(Path::new(r"\\.\PhysicalDrive0")).is_err());
        assert!(check_path(Path::new(r"C:\Users\u\x.exe")).is_ok());
    }

    #[test]
    fn russian_plural_for_rules() {
        assert_eq!([1, 2, 5, 11, 21, 104].map(rule_word), ["правило", "правила", "правил", "правил", "правило", "правила"]);
    }
}
