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
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use arc_swap::ArcSwap;
use heimdall_core::alert::{AlertAction, DedupKey, SecurityAlert, Severity};
use heimdall_core::config::{DaemonConfig, RealtimeConfig};
use heimdall_core::ipc::{ProcessEventSource, RealtimeStatus};
use heimdall_core::scan::MultiScanReport;
use heimdall_core::scoring::normalize_path;
use heimdall_core::{Sha256, Timestamp};
use tokio::sync::{mpsc, watch};

use crate::scanner::{self, yara, ScanContext, ScanEngine, Scanned};
use crate::scanner::job::Marks;
use crate::storage::{self, Storage};

use heimdall_core::i18n::t;
use heimdall_core::tr;
/// Сколько ждать тишины после последнего изменения файла.
const SETTLE: Duration = Duration::from_millis(1500);
const FLUSH_EVERY: Duration = Duration::from_millis(250);
/// Как часто сверять источники с настройками и списком профилей.
const RECONCILE_EVERY: Duration = Duration::from_secs(5);
const PROFILES_EVERY: Duration = Duration::from_secs(10 * 60);
/// Файл занят другим процессом — сколько раз пробовать снова.
const MAX_RETRIES: u8 = 8;
const CACHE_LIMIT: usize = 50_000;
/// Столько запущенных программ держим открытыми, пока до них не дошла очередь.
const MAX_OPEN: usize = 512;
/// Опрос списка процессов, если ETW недоступен.
const POLL_EVERY: Duration = Duration::from_secs(1);

/// Что пришло от источников.
#[derive(Debug)]
enum Trigger {
    /// `file` — программа, открытая в момент запуска.
    Process { pid: u32, image: Option<PathBuf>, file: Option<File> },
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

/// Путь, размер, дата и отметка журнала изменений: одной даты мало, её легко вернуть.
type Key = (String, u64, i64, Option<Vec<u8>>);

#[derive(Clone)]
struct Cached {
    generation: i64,
    detected: Option<Arc<MultiScanReport>>,
}

/// Проверка файлов с общим кешем. Копии работают параллельно: запуск программ и
/// новые файлы идут разными очередями, чтобы распаковка большого архива из
/// «Загрузок» не задерживала проверку запущенной программы.
#[derive(Clone)]
struct Worker {
    engine: Arc<ScanEngine>,
    storage: Storage,
    cache: Arc<Mutex<HashMap<Key, Cached>>>,
    marks: Arc<Marks>,
}

/// Файл в очереди.
struct Job {
    path: PathBuf,
    /// Для запущенной программы.
    pid: Option<u32>,
    /// Уже открытый файл: по пути его может не быть.
    file: Option<File>,
    tries: u8,
}

/// Итог пачки: проверенное и занятые файлы, к которым надо вернуться.
type BatchResult = (Vec<Outcome>, Vec<(PathBuf, u8)>);

fn file_key(path: &Path, file: Option<&File>, marks: &Marks) -> Option<(Key, u64)> {
    let meta = match file {
        Some(f) => f.metadata().ok()?,
        None => crate::streams::readable(path).ok()??,
    };
    let mtime = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_millis() as i64;
    let mark = match file {
        Some(f) => marks.of(path, f),
        None => File::open(path).ok().and_then(|f| marks.of(path, &f)),
    };
    Some(((normalize_path(&path.to_string_lossy()), meta.len(), mtime, mark), meta.len()))
}

enum Check {
    Done(Outcome),
    /// Программа чиста, но несёт архив: он ещё не проверен.
    Later(Outcome),
    /// Файл занят (ещё пишется) — повторить позже.
    Busy,
    /// Нечего проверять: исчез, папка, слишком большой.
    Skip,
}

impl Worker {
    fn cache(&self) -> std::sync::MutexGuard<'_, HashMap<Key, Cached>> {
        self.cache.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn batch(&self, ctx: &ScanContext, batch: Vec<Job>) -> BatchResult {
        let mut scanners = yara::Scanners::new(ctx.yara_sets(), ctx.yara_timeout());
        let mut done = Vec::new();
        let mut retry = Vec::new();
        for Job { path, pid, file, tries } in batch {
            if ctx.cancelled() {
                break;
            }
            match self.check(ctx, &mut scanners, &path, pid, file) {
                Check::Done(o) => done.push(o),
                Check::Later(o) => {
                    done.push(o);
                    retry.push((path, 0));
                }
                Check::Busy if tries < MAX_RETRIES => retry.push((path, tries + 1)),
                Check::Busy | Check::Skip => {}
            }
        }
        (done, retry)
    }

    fn check(
        &self,
        ctx: &ScanContext,
        scanners: &mut yara::Scanners<'_>,
        path: &Path,
        pid: Option<u32>,
        file: Option<File>,
    ) -> Check {
        let Some((key, size)) = file_key(path, file.as_ref(), &self.marks) else { return Check::Skip };
        if size > ctx.max_file_size() {
            return Check::Skip;
        }
        let cached = self.cache().get(&key).filter(|c| c.generation == ctx.generation()).cloned();
        if let Some(c) = cached {
            return Check::Done(Outcome { path: path.to_path_buf(), pid, report: c.detected, scanned: false });
        }
        let data = match file {
            Some(mut f) => {
                let mut data = Vec::with_capacity(size as usize);
                f.read_to_end(&mut data).map(|_| data)
            }
            None => std::fs::read(path),
        };
        let data = match data {
            Ok(d) => d,
            // ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION: файл ещё пишут.
            Err(e) if matches!(e.raw_os_error(), Some(32 | 33)) => return Check::Busy,
            Err(_) => return Check::Skip,
        };
        // Распаковка большого установщика задержала бы проверку других запусков:
        // сначала сама программа, а её содержимое — в очереди файлов. Если файл уже
        // удалён, другого случая не будет.
        let Scanned { report, deferred, .. } = self.engine.scan_program(ctx, scanners, None, path, &data, pid.is_none() || !path.exists(), None);
        drop(data);
        if deferred && !report.results.iter().any(|r| r.detected()) {
            return Check::Later(Outcome { path: path.to_path_buf(), pid, report: None, scanned: false });
        }
        if ctx.cancelled() {
            return Check::Skip;
        }
        if let Err(e) = self.storage.blocking(|c| storage::save_scan_result(c, &report, ctx.generation())) {
            tracing::warn!(error = %e, "сохранение результата проверки");
        }
        let detected = report.results.iter().any(|r| r.detected()).then(|| Arc::new(report));
        let mut cache = self.cache();
        if cache.len() >= CACHE_LIMIT {
            cache.clear();
        }
        cache.insert(key, Cached { generation: ctx.generation(), detected: detected.clone() });
        drop(cache);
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
        let worker = Worker { engine: Arc::clone(&self.engine), storage: self.storage.clone(), cache: Arc::default(), marks: Arc::new(Marks::new(false)) };
        // Проверка новых файлов, которая идёт сейчас (не больше одной).
        let mut file_job: Option<tokio::task::JoinHandle<BatchResult>> = None;
        let cancel = Arc::new(AtomicBool::new(false));
        let mut files: HashMap<PathBuf, (Instant, u8)> = HashMap::new();
        let mut procs: Vec<Job> = Vec::new();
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
                    Trigger::Process { pid, image, file } => {
                        if let Some(image) = image.or_else(|| image_of(pid))
                            && !self.is_excluded(&image)
                        {
                            let file = file.filter(|_| procs.len() < MAX_OPEN);
                            procs.push(Job { path: image, pid: Some(pid), file, tries: 0 });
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
                    if file_job.is_none() {
                        let mut batch: Vec<Job> = Vec::new();
                        files.retain(|path, (at, tries)| {
                            if now.duration_since(*at) >= SETTLE {
                                batch.push(Job { path: path.clone(), pid: None, file: None, tries: *tries });
                                false
                            } else {
                                true
                            }
                        });
                        if !batch.is_empty() {
                            let ctx = self.engine.context().await.with_cancel(Arc::clone(&cancel));
                            let w = worker.clone();
                            file_job = Some(tokio::task::spawn_blocking(move || w.batch(&ctx, batch)));
                        }
                    }
                    if procs.is_empty() {
                        continue;
                    }
                    let batch = std::mem::take(&mut procs);
                    let ctx = self.engine.context().await.with_cancel(Arc::clone(&cancel));
                    let w = worker.clone();
                    match tokio::task::spawn_blocking(move || w.batch(&ctx, batch)).await {
                        // Занятый файл запущенной программы досмотрит очередь файлов.
                        Ok((done, retry)) => {
                            files.extend(retry.into_iter().map(|(path, tries)| (path, (Instant::now(), tries))));
                            self.finish(done, &mut counters).await;
                            self.publish(&self.config.load().realtime, &sources, counters);
                        }
                        Err(e) => tracing::error!(error = %e, "проверка запущенных программ упала — пачка пропущена"),
                    }
                }
                res = async { file_job.as_mut().expect("ветка включена только при идущей проверке").await }, if file_job.is_some() => {
                    file_job = None;
                    match res {
                        Ok((done, retry)) => {
                            for (path, tries) in retry {
                                files.entry(path).or_insert((Instant::now(), tries));
                            }
                            self.finish(done, &mut counters).await;
                            self.publish(&self.config.load().realtime, &sources, counters);
                        }
                        Err(e) => tracing::error!(error = %e, "проверка новых файлов упала — пачка пропущена"),
                    }
                }
            }
        }
        // Распаковка архива не должна задерживать остановку службы.
        cancel.store(true, Ordering::Relaxed);
        sources.stop_processes();
        #[cfg(windows)]
        sources.folders.clear();
    }

    async fn finish(&self, done: Vec<Outcome>, counters: &mut (u64, u64, Option<Timestamp>)) {
        let cfg = self.config.load().realtime.clone();
        for o in done {
            counters.0 += o.scanned as u64;
            if self.respond(&cfg, o).await {
                counters.1 += 1;
                counters.2 = Some(Timestamp::now());
            }
        }
    }

    /// Нужен ли файл из папки: исполняемые и опасные расширения из настроек сканера.
    fn wanted_file(&self, path: &Path) -> bool {
        if self.is_excluded(path) {
            return false;
        }
        // Скрытый поток важен с любым именем, кроме пометки браузера.
        if let Some((_, stream)) = crate::streams::split(path) {
            return !std::fs::metadata(path).is_ok_and(|m| crate::streams::is_mark(&stream, m.len()));
        }
        let Some(ext) = path.extension() else { return false };
        let ext = ext.to_string_lossy().to_ascii_lowercase();
        self.config.load().scanner.quick_extensions().contains(&ext)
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
                    s.folder_problem = Some(t("не удалось начать наблюдение ни за одной папкой пользователей", "could not start watching any user folder").into());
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
                            if tx.send(Trigger::Process { pid: ev.pid, image: ev.image, file: ev.file }).is_err() {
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
                        Some(t("события ядра недоступны без прав администратора — запуск программ отслеживается опросом", "kernel events are unavailable without administrator rights; program starts are tracked by polling").into());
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
        let (path, scanned) = (o.path.clone(), Arc::clone(&report));
        let threat = tokio::task::spawn_blocking(move || scanner::threat(&path, &scanned)).await;
        let Ok(Some(mut alert)) = threat else { return false };
        let confident = alert.severity == Severity::Critical;
        let mut lines = vec![alert.details.clone()];
        match o.pid {
            Some(pid) => {
                alert.pid = Some(pid);
                // Свой ключ на каждый запуск: у повторного запуска свой PID и свои кнопки.
                alert.dedup_key = DedupKey::path_rule(&o.path, format!("realtime:{}:{pid}", report.sha256));
                let frozen = cfg.freeze_on_detection && confident && freeze(pid);
                lines.push(if frozen {
                    tr!("Защита на лету: запуск программы (PID {pid}). Процесс заморожен — завершите его, уберите файл в карантин или возобновите, если это ложная тревога.", "Real-time protection: program start (PID {pid}). The process is frozen: end it, quarantine the file, or resume it if this is a false alarm.")
                } else {
                    tr!("Защита на лету: запуск программы (PID {pid}).", "Real-time protection: program start (PID {pid}).")
                });
                alert.actions = if frozen {
                    vec![AlertAction::Kill, AlertAction::Quarantine, AlertAction::Resume, AlertAction::Allow]
                } else {
                    vec![AlertAction::Freeze, AlertAction::Kill, AlertAction::Quarantine, AlertAction::Allow]
                };
            }
            None => {
                lines.push(t("Защита на лету: новый файл или содержимое запущенной программы.", "Real-time protection: new file or contents of a started program.").into());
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
                if tx.send(Trigger::Process { pid, image: None, file: None }).is_err() {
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
