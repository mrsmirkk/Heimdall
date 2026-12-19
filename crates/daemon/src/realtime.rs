//! Защита на лету: проверка запускаемых программ и новых файлов в папках пользователей.
//!
//! Источники:
//! * запуск процессов — события ядра ETW, без прав на них — опрос списка процессов;
//! * папки пользователей («Загрузки», «Рабочий стол», временные, автозапуск) —
//!   `ReadDirectoryChangesW`.
//!
//! Файл проверяется тем же мульти-сканом, что и по запросу. Результат помнится по
//! `(путь, размер, mtime)` до смены баз — повторный запуск программы не перечитывает её.
//! Новый файл проверяется, когда запись в него стихла: иначе браузер ещё качает,
//! а мы уже читаем половину.
//!
//! Реакция: тревога всегда; при уверенном обнаружении (хеш-база, ClamAV или два
//! модуля) процесс замораживается — обратимо, решение остаётся за пользователем.
//! Критические процессы системы не замораживаются никогда.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use arc_swap::ArcSwap;
use heimdall_core::alert::{AlertAction, DedupKey, SecurityAlert, Severity};
use heimdall_core::config::{DaemonConfig, RealtimeConfig};
use heimdall_core::ipc::{ProcessEventSource, RealtimeStatus};
use heimdall_core::scan::MultiScanReport;
use heimdall_core::scoring::normalize_path;
use heimdall_core::{Sha256, Timestamp};
use tokio::sync::{mpsc, watch};

use crate::scanner::{self, yara, ScanContext, ScanEngine};
use crate::storage::{self, Storage};

/// Сколько ждать тишины после последнего изменения файла.
const SETTLE: Duration = Duration::from_millis(1500);
const FLUSH_EVERY: Duration = Duration::from_millis(250);
/// Как часто сверять источники с настройками и списком профилей.
const RECONCILE_EVERY: Duration = Duration::from_secs(5);
const PROFILES_EVERY: Duration = Duration::from_secs(10 * 60);
/// Файл занят другим процессом — сколько раз пробовать снова.
const MAX_RETRIES: u8 = 8;
const CACHE_LIMIT: usize = 50_000;
/// Опрос списка процессов, если ETW недоступен.
const POLL_EVERY: Duration = Duration::from_secs(1);

/// Что пришло от источников.
#[derive(Debug)]
enum Trigger {
    Process { pid: u32, image: Option<PathBuf> },
    File(PathBuf),
}

/// Чем закончилась проверка одного объекта.
struct Outcome {
    path: PathBuf,
    pid: Option<u32>,
    /// Отчёт, если хотя бы один модуль сработал.
    report: Option<Arc<MultiScanReport>>,
    /// Файл реально читался (не из кеша).
    scanned: bool,
}

type Key = (String, u64, i64);

#[derive(Clone)]
struct Cached {
    generation: i64,
    detected: Option<Arc<MultiScanReport>>,
}

/// Состояние, которое уходит в blocking-пул на время пачки и возвращается обратно.
struct Worker {
    engine: Arc<ScanEngine>,
    storage: Storage,
    cache: HashMap<Key, Cached>,
}

fn file_key(path: &Path) -> Option<(Key, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_millis() as i64;
    Some(((normalize_path(&path.to_string_lossy()), meta.len(), mtime), meta.len()))
}

enum Check {
    Done(Outcome),
    /// Файл занят (ещё пишется) — повторить позже.
    Busy,
    /// Нечего проверять: исчез, папка, слишком большой.
    Skip,
}

impl Worker {
    fn check(&mut self, ctx: &ScanContext, scanners: &mut yara::Scanners<'_>, path: &Path, pid: Option<u32>) -> Check {
        let Some((key, size)) = file_key(path) else { return Check::Skip };
        if size > ctx.max_file_size() {
            return Check::Skip;
        }
        if let Some(c) = self.cache.get(&key)
            && c.generation == ctx.generation()
        {
            let report = c.detected.clone();
            return Check::Done(Outcome { path: path.to_path_buf(), pid, report, scanned: false });
        }
        let data = match std::fs::read(path) {
            Ok(d) => d,
            // ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION: файл ещё пишут.
            Err(e) if matches!(e.raw_os_error(), Some(32 | 33)) => return Check::Busy,
            Err(_) => return Check::Skip,
        };
        let report = self.engine.scan_data(ctx, scanners, path, &data);
        drop(data);
        if let Err(e) = self.storage.blocking(|c| storage::save_scan_result(c, &report, ctx.generation())) {
            tracing::warn!(error = %e, "сохранение результата проверки");
        }
        let detected = report.results.iter().any(|r| r.detected()).then(|| Arc::new(report));
        if self.cache.len() >= CACHE_LIMIT {
            self.cache.clear();
        }
        self.cache.insert(key, Cached { generation: ctx.generation(), detected: detected.clone() });
        Check::Done(Outcome { path: path.to_path_buf(), pid, report: detected, scanned: true })
    }
}

/// Работающие источники событий.
#[derive(Default)]
struct Sources {
    #[cfg(windows)]
    etw: Option<crate::win::etw::ProcessTrace>,
    poller: Option<tokio::task::JoinHandle<()>>,
    #[cfg(windows)]
    folders: Vec<crate::win::dirwatch::FolderWatch>,
    /// Что было запрошено при последней сверке (чтобы не перезапускать без нужды).
    applied: Option<(RealtimeConfig, Vec<PathBuf>)>,
    /// Почему запуск программ отслеживается хуже, чем мог бы.
    process_problem: Option<String>,
    folder_problem: Option<String>,
}

impl Sources {
    fn process_source(&self) -> Option<ProcessEventSource> {
        #[cfg(windows)]
        if self.etw.is_some() {
            return Some(ProcessEventSource::Etw);
        }
        self.poller.as_ref().map(|_| ProcessEventSource::Polling)
    }

    fn folder_count(&self) -> u32 {
        #[cfg(windows)]
        return self.folders.len() as u32;
        #[cfg(not(windows))]
        0
    }

    fn stop_processes(&mut self) {
        #[cfg(windows)]
        {
            self.etw = None;
        }
        if let Some(p) = self.poller.take() {
            p.abort();
        }
        self.process_problem = None;
    }

    fn problems(&self) -> Vec<String> {
        self.process_problem.iter().chain(&self.folder_problem).cloned().collect()
    }
}

pub struct RealtimeService {
    engine: Arc<ScanEngine>,
    storage: Storage,
    config: Arc<ArcSwap<DaemonConfig>>,
    alerts: mpsc::Sender<SecurityAlert>,
    allowlist: Arc<ArcSwap<HashSet<Sha256>>>,
    status: Arc<ArcSwap<RealtimeStatus>>,
    /// Нормализованные префиксы путей, которые не проверяются (данные и бинарники службы).
    excluded: Vec<String>,
}

pub struct RealtimeDeps {
    pub engine: Arc<ScanEngine>,
    pub storage: Storage,
    pub config: Arc<ArcSwap<DaemonConfig>>,
    pub alerts: mpsc::Sender<SecurityAlert>,
    pub allowlist: Arc<ArcSwap<HashSet<Sha256>>>,
    pub status: Arc<ArcSwap<RealtimeStatus>>,
    pub excluded: Vec<PathBuf>,
}

impl RealtimeService {
    pub fn new(d: RealtimeDeps) -> Self {
        let excluded = d
            .excluded
            .iter()
            .map(|p| {
                let mut s = normalize_path(&p.to_string_lossy());
                if !s.ends_with('\\') {
                    s.push('\\');
                }
                s
            })
            .collect();
        Self {
            engine: d.engine,
            storage: d.storage,
            config: d.config,
            alerts: d.alerts,
            allowlist: d.allowlist,
            status: d.status,
            excluded,
        }
    }

    fn is_excluded(&self, path: &Path) -> bool {
        let p = normalize_path(&path.to_string_lossy());
        self.excluded.iter().any(|e| p.starts_with(e.as_str()))
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        let (tx, mut rx) = mpsc::unbounded_channel::<Trigger>();
        let mut sources = Sources::default();
        let mut profiles: Vec<PathBuf> = Vec::new();
        let mut profiles_at: Option<Instant> = None;
        let mut worker = Some(Worker { engine: Arc::clone(&self.engine), storage: self.storage.clone(), cache: HashMap::new() });
        let mut files: HashMap<PathBuf, (Instant, u8)> = HashMap::new();
        let mut procs: Vec<(u32, PathBuf)> = Vec::new();
        let mut counters = (0u64, 0u64, None::<Timestamp>);

        let mut reconcile = tokio::time::interval(RECONCILE_EVERY);
        let mut flush = tokio::time::interval(FLUSH_EVERY);
        flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = reconcile.tick() => {
                    if profiles_at.is_none_or(|t| t.elapsed() >= PROFILES_EVERY) {
                        profiles = tokio::task::spawn_blocking(user_profiles).await.unwrap_or_default();
                        profiles_at = Some(Instant::now());
                    }
                    let cfg = self.config.load().realtime.clone();
                    self.reconcile(&mut sources, &cfg, &profiles, &tx).await;
                    self.publish(&cfg, &sources, counters);
                }
                Some(t) = rx.recv() => match t {
                    Trigger::Process { pid, image } => {
                        if let Some(image) = image.or_else(|| image_of(pid))
                            && !self.is_excluded(&image)
                        {
                            procs.push((pid, image));
                        }
                    }
                    Trigger::File(path) => {
                        if self.wanted_file(&path) {
                            files.entry(path).and_modify(|e| e.0 = Instant::now()).or_insert((Instant::now(), 0));
                        }
                    }
                },
                _ = flush.tick() => {
                    let now = Instant::now();
                    let mut batch: Vec<(PathBuf, Option<u32>, u8)> = procs.drain(..).map(|(pid, p)| (p, Some(pid), 0)).collect();
                    files.retain(|path, (at, tries)| {
                        if now.duration_since(*at) >= SETTLE {
                            batch.push((path.clone(), None, *tries));
                            false
                        } else {
                            true
                        }
                    });
                    if batch.is_empty() {
                        continue;
                    }
                    let Some(w) = worker.take() else { continue };
                    let ctx = self.engine.context().await;
                    let res = tokio::task::spawn_blocking(move || {
                        let mut w = w;
                        let mut scanners = yara::Scanners::new(ctx.yara_sets(), ctx.yara_timeout());
                        let mut done = Vec::new();
                        let mut retry = Vec::new();
                        for (path, pid, tries) in batch {
                            match w.check(&ctx, &mut scanners, &path, pid) {
                                Check::Done(o) => done.push(o),
                                Check::Busy if tries < MAX_RETRIES => retry.push((path, tries + 1)),
                                Check::Busy | Check::Skip => {}
                            }
                        }
                        drop(scanners);
                        (w, done, retry)
                    })
                    .await;
                    let (w, done, retry) = match res {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::error!(error = %e, "проверка на лету упала — защита на лету остановлена");
                            break;
                        }
                    };
                    worker = Some(w);
                    for (path, tries) in retry {
                        files.insert(path, (Instant::now(), tries));
                    }
                    let cfg = self.config.load().realtime.clone();
                    for o in done {
                        counters.0 += o.scanned as u64;
                        if self.respond(&cfg, o).await {
                            counters.1 += 1;
                            counters.2 = Some(Timestamp::now());
                        }
                    }
                    self.publish(&cfg, &sources, counters);
                }
            }
        }
        sources.stop_processes();
        #[cfg(windows)]
        sources.folders.clear();
    }

    /// Нужен ли файл из папки: исполняемые и опасные расширения из настроек сканера.
    fn wanted_file(&self, path: &Path) -> bool {
        if self.is_excluded(path) {
            return false;
        }
        let Some(ext) = path.extension() else { return false };
        let ext = ext.to_string_lossy().to_ascii_lowercase();
        self.config.load().scanner.quick_scan_extensions.iter().any(|e| e.eq_ignore_ascii_case(&ext))
    }

    /// Запускает и останавливает источники по настройкам.
    async fn reconcile(&self, s: &mut Sources, cfg: &RealtimeConfig, profiles: &[PathBuf], tx: &mpsc::UnboundedSender<Trigger>) {
        let wanted = (cfg.clone(), profiles.to_vec());
        if s.applied.as_ref() == Some(&wanted) {
            return;
        }

        // Запуск процессов.
        let want_processes = cfg.enabled && cfg.scan_process_starts;
        if !want_processes {
            s.stop_processes();
        } else if s.process_source().is_none() {
            self.start_processes(s, tx).await;
        }

        // Папки пользователей: набор зависит и от настроек, и от профилей — пересоздаём целиком.
        #[cfg(windows)]
        {
            s.folders.clear();
            s.folder_problem = None;
            if cfg.enabled && cfg.watch_user_folders {
                for profile in profiles {
                    for sub in &cfg.watched_folders {
                        let dir = profile.join(sub);
                        if !dir.is_dir() {
                            continue;
                        }
                        let (ftx, mut frx) = mpsc::unbounded_channel::<PathBuf>();
                        match crate::win::dirwatch::FolderWatch::start(&dir, ftx) {
                            Ok(w) => {
                                let tx = tx.clone();
                                tokio::spawn(async move {
                                    while let Some(p) = frx.recv().await {
                                        if tx.send(Trigger::File(p)).is_err() {
                                            break;
                                        }
                                    }
                                });
                                s.folders.push(w);
                            }
                            Err(e) => tracing::debug!(dir = %dir.display(), error = %e, "папка не наблюдается"),
                        }
                    }
                }
                if s.folders.is_empty() {
                    s.folder_problem = Some("не удалось начать наблюдение ни за одной папкой пользователей".into());
                }
            }
        }

        tracing::info!(
            enabled = cfg.enabled,
            processes = ?s.process_source(),
            folders = s.folder_count(),
            "защита на лету: источники обновлены"
        );
        s.applied = Some(wanted);
    }

    async fn start_processes(&self, s: &mut Sources, tx: &mpsc::UnboundedSender<Trigger>) {
        #[cfg(windows)]
        {
            let (etx, mut erx) = mpsc::unbounded_channel::<crate::win::etw::ProcessStart>();
            match tokio::task::spawn_blocking(move || crate::win::etw::ProcessTrace::start(etx)).await {
                Ok(Ok(trace)) => {
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        while let Some(ev) = erx.recv().await {
                            let image = ev.device_path.as_deref().and_then(crate::win::etw::dos_path);
                            if tx.send(Trigger::Process { pid: ev.pid, image }).is_err() {
                                break;
                            }
                        }
                    });
                    s.etw = Some(trace);
                    return;
                }
                Ok(Err(e)) => {
                    tracing::info!(error = %e, "ETW недоступен (нужны права администратора) — запуск программ отслеживается опросом");
                    s.process_problem =
                        Some("события ядра недоступны без прав администратора — запуск программ отслеживается опросом".into());
                }
                Err(e) => tracing::warn!(error = %e, "запуск ETW"),
            }
        }
        let tx = tx.clone();
        s.poller = Some(tokio::spawn(poll_processes(tx)));
    }

    /// Тревога и заморозка. `true` — угроза засчитана.
    async fn respond(&self, cfg: &RealtimeConfig, o: Outcome) -> bool {
        let Some(report) = o.report else { return false };
        if self.allowlist.load().contains(&report.sha256) {
            return false;
        }
        let Some(mut alert) = scanner::alert_for(&o.path, &report) else { return false };
        let confident = alert.severity == Severity::Critical;
        let mut lines = vec![alert.details.clone()];
        match o.pid {
            Some(pid) => {
                alert.pid = Some(pid);
                // Свой ключ на каждый запуск: у повторного запуска свой PID и свои кнопки.
                alert.dedup_key = DedupKey::path_rule(&o.path, format!("realtime:{}:{pid}", report.sha256));
                let frozen = cfg.freeze_on_detection && confident && freeze(pid);
                lines.push(if frozen {
                    format!("Защита на лету: запуск программы (PID {pid}). Процесс заморожен — завершите его, уберите файл в карантин или возобновите, если это ложная тревога.")
                } else {
                    format!("Защита на лету: запуск программы (PID {pid}).")
                });
                alert.actions = if frozen {
                    vec![AlertAction::Kill, AlertAction::Quarantine, AlertAction::Resume, AlertAction::Allow]
                } else {
                    vec![AlertAction::Freeze, AlertAction::Kill, AlertAction::Quarantine, AlertAction::Allow]
                };
            }
            None => {
                lines.push("Защита на лету: новый файл в папке пользователя.".into());
                alert.actions = vec![AlertAction::Quarantine, AlertAction::OpenDetails, AlertAction::Allow];
            }
        }
        alert.details = lines.join("\n");
        tracing::warn!(path = %o.path.display(), pid = ?o.pid, sha256 = %report.sha256, "защита на лету: угроза");
        let _ = self.alerts.send(alert).await;
        true
    }

    fn publish(&self, cfg: &RealtimeConfig, s: &Sources, (scanned, threats, last): (u64, u64, Option<Timestamp>)) {
        self.status.store(Arc::new(RealtimeStatus {
            enabled: cfg.enabled,
            process_events: s.process_source(),
            watched_folders: s.folder_count(),
            files_scanned: scanned,
            threats,
            last_detection: last,
            problems: s.problems(),
        }));
    }
}

/// Опрос: новые PID по сравнению с прошлым снимком. Первый снимок — точка отсчёта.
async fn poll_processes(tx: mpsc::UnboundedSender<Trigger>) {
    let mut known: Option<HashSet<u32>> = None;
    let mut tick = tokio::time::interval(POLL_EVERY);
    loop {
        tick.tick().await;
        let Ok(Ok(now)) = tokio::task::spawn_blocking(pids).await else { continue };
        let now: HashSet<u32> = now.into_iter().collect();
        if let Some(prev) = &known {
            for &pid in now.difference(prev) {
                if tx.send(Trigger::Process { pid, image: None }).is_err() {
                    return;
                }
            }
        }
        known = Some(now);
    }
}

#[cfg(windows)]
fn pids() -> std::io::Result<Vec<u32>> {
    crate::win::process::pids()
}

#[cfg(not(windows))]
fn pids() -> std::io::Result<Vec<u32>> {
    Ok(Vec::new())
}

#[cfg(windows)]
fn image_of(pid: u32) -> Option<PathBuf> {
    crate::win::process::image_of(pid)
}

#[cfg(not(windows))]
fn image_of(_: u32) -> Option<PathBuf> {
    None
}

/// Заморозка, если процесс не критический для системы.
#[cfg(windows)]
fn freeze(pid: u32) -> bool {
    if crate::win::process::is_critical(pid) {
        tracing::warn!(pid, "критический процесс системы не замораживается");
        return false;
    }
    match crate::win::process::suspend(pid) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(pid, error = %e, "заморозка не удалась");
            false
        }
    }
}

#[cfg(not(windows))]
fn freeze(_: u32) -> bool {
    false
}

#[cfg(windows)]
fn user_profiles() -> Vec<PathBuf> {
    crate::win::autorun::user_profiles().into_iter().map(|(_, p)| PathBuf::from(p)).collect()
}

#[cfg(not(windows))]
fn user_profiles() -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_needs_a_working_source() {
        let mut st = RealtimeStatus { enabled: true, ..Default::default() };
        assert!(!st.active());
        st.watched_folders = 2;
        assert!(st.active());
        st.enabled = false;
        assert!(!st.active());
    }
}
