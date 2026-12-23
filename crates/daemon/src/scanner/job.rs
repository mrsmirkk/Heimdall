//! Задача проверки: сбор файлов и работа в несколько потоков.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::hash::BuildHasher;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use heimdall_core::alert::SecurityAlert;
use heimdall_core::ipc::DaemonEvent;
use heimdall_core::scan::{ScanFinding, ScanJobState, ScanJobStatus, ModuleVerdict, MultiScanReport, ScanModule, MAX_FINDINGS, MAX_SCAN_NOTES, MAX_UNCHECKED_ARCHIVES};
use heimdall_core::scoring::normalize_path;
use heimdall_core::tr;
use heimdall_core::{Sha256, Timestamp};
use tokio::sync::{broadcast, mpsc};

use super::pool::Pool;
use super::{lock, threat, open_limited, yara, HUGE_PART, ScanContext, ScanEngine, Scanned, MAX_FILES};
use crate::ipc::ClientToken;
use crate::storage::{self, Storage};
use crate::streams;

const PROGRESS_INTERVAL: Duration = Duration::from_millis(300);
/// Глубина обхода папок пользователя при быстрой проверке.
const QUICK_DEPTH: usize = 3;
const MAX_THREADS: usize = 16;
const QUIET_THREADS: usize = 2;
/// Сколько данных держат в памяти все потоки вместе: четверть свободной памяти, но в
/// этих пределах.
const MEMORY_BUDGET: std::ops::RangeInclusive<u64> = 512 * 1024 * 1024..=1536 * 1024 * 1024;
/// Из них большим файлам не достанется: пока они ждут, остальные идут своим ходом.
const SMALL_SHARE: u64 = 128 * 1024 * 1024;
/// Дольше — в журнал отладки: видно, на чём стояла проверка.
const SLOW_FILE: Duration = Duration::from_secs(5);
/// Запас на распакованное из большого архива.
const UNPACKED_SHARE: u64 = 64 * 1024 * 1024;
/// Папки, куда попадает новое: берутся все типы файлов из настроек, с архивами.
const INBOX: [&str; 4] = ["Downloads", "Desktop", r"AppData\Local\Temp", r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"];
/// Папки, где программы обычно живут: только то, что запускается само. Архивы и
/// установщики здесь — кеши уже установленного, их содержимое остаётся полной проверке.
const HOMES: [&str; 3] = [r"AppData\Local", r"AppData\LocalLow", r"AppData\Roaming"];
const RUNNABLE: [&str; 18] = [
    "exe", "dll", "scr", "com", "sys", "cpl", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "hta", "bat", "cmd", "lnk", "jar",
];

/// Откуда брать файлы.
pub(super) enum Plan {
    Path { root: PathBuf, token: Arc<ClientToken> },
    Quick {
        images: Vec<PathBuf>,
        profiles: Vec<PathBuf>,
        extensions: HashSet<String>,
        /// От чьего имени смотреть папки, общие для всех; `None` — от имени службы.
        shared_as: Option<Arc<ClientToken>>,
        /// Полная проверка: диски целиком вместо отдельных папок.
        drives: Vec<PathBuf>,
    },
}

struct Item {
    path: PathBuf,
    size: u64,
    /// Заходить внутрь архивов.
    contents: bool,
    /// Программа из процессов или автозагрузки: её отчёт показывают детали процесса.
    image: bool,
    /// Искать у файла скрытые потоки NTFS, когда дойдёт очередь.
    streams: bool,
    token: Option<Arc<ClientToken>>,
}

impl Item {
    /// Сколько памяти займёт проверка. Распакованный файл тоже живёт в памяти, но по
    /// одному и обычно меньше архива.
    fn weight(&self, max_file_size: u64) -> u64 {
        let unpacked = if self.contents && self.heavy() { self.size.min(UNPACKED_SHARE) } else { 0 };
        // Огромный файл читается частями.
        self.size.min(if self.size > max_file_size { HUGE_PART as u64 } else { u64::MAX }) + unpacked
    }

    fn heavy(&self) -> bool {
        self.size > if self.contents { 8 * 1024 * 1024 } else { 64 * 1024 * 1024 }
    }
}

/// Папка для обхода.
struct Root<'a> {
    path: PathBuf,
    depth: usize,
    extensions: Option<&'a HashSet<String>>,
    contents: bool,
    token: Option<Arc<ClientToken>>,
    /// Не заходить: эти папки обходятся отдельно.
    except: Vec<PathBuf>,
}

fn has_extension(path: &Path, wanted: &HashSet<String>) -> bool {
    path.extension().is_some_and(|e| wanted.contains(&e.to_string_lossy().to_ascii_lowercase()))
}

/// Точка повторной обработки (симлинк, junction): не идём внутрь, чтобы не
/// зациклиться и не выйти за пределы выбранной папки.
fn is_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[derive(Default)]
struct Found {
    files: Vec<(PathBuf, u64)>,
    /// Папки и неподходящие файлы: у них тоже бывают скрытые потоки NTFS. У файлов,
    /// которые и так проверяются, потоки ищут вместе с проверкой.
    hosts: Vec<PathBuf>,
    /// Папки, которые не открылись.
    skipped: u64,
}

fn file_size(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |m| m.len())
}

/// Обход папки без перехода по ссылкам. Скрытые потоки ищутся у всех файлов и папок,
/// если заходим в содержимое, иначе — у папок и подходящих файлов.
fn walk(root: &Root<'_>, cancel: &AtomicBool) -> Found {
    let wanted = |p: &Path| root.extensions.is_none_or(|e| has_extension(p, e));
    let mut found = Found::default();
    let Ok(meta) = std::fs::symlink_metadata(&root.path) else { return Found { skipped: 1, ..Default::default() } };
    if meta.is_file() || streams::split(&root.path).is_some() {
        if wanted(&root.path) {
            found.files.push((root.path.clone(), meta.len()));
        }
        return found;
    }
    found.hosts.push(root.path.clone());
    let mut stack = vec![(root.path.clone(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) || found.files.len() >= MAX_FILES {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            found.skipped += 1;
            continue;
        };
        for entry in rd.flatten() {
            let Ok(meta) = entry.metadata() else {
                found.skipped += 1;
                continue;
            };
            if is_reparse(&meta) {
                continue;
            }
            let path = entry.path();
            let fits = meta.is_file() && wanted(&path);
            if meta.is_dir() {
                if depth >= root.depth || root.except.iter().any(|x| x.as_os_str().eq_ignore_ascii_case(path.as_os_str())) {
                    if root.contents {
                        found.hosts.push(path);
                    }
                    continue;
                }
                stack.push((path.clone(), depth + 1));
            }
            if !fits && (root.contents || meta.is_dir()) {
                found.hosts.push(path.clone());
            }
            if fits {
                found.files.push((path, meta.len()));
            }
        }
    }
    found
}

/// Делит работу между потоками; порядок результата не важен.
fn in_parallel<T: Sync, R: Send>(items: &[T], f: impl Fn(&T, &mut Vec<R>) + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let work = || {
            let mut out = Vec::new();
            while let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) {
                f(item, &mut out);
            }
            out
        };
        let running: Vec<_> = (0..thread_count().min(items.len())).map(|_| scope.spawn(work)).collect();
        running.into_iter().flat_map(|r| r.join().unwrap_or_default()).collect()
    })
}

/// Все потоки, кроме одного. Приоритет у них ниже обычного: занимают только то, что не
/// нужно другим программам.
pub(super) fn thread_count() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get() - 1).clamp(1, MAX_THREADS)
}

/// Отметки об изменениях файлов, где система их ведёт.
pub(crate) struct Marks {
    #[cfg(windows)]
    journals: crate::win::usn::Journals,
}

impl Marks {
    /// `flush` — сначала записать на диск всё, что ждёт в памяти: для проверки по запросу.
    pub(crate) fn new(flush: bool) -> Self {
        #[cfg(not(windows))]
        let _ = flush;
        Self {
            #[cfg(windows)]
            journals: crate::win::usn::Journals::new(flush),
        }
    }

    #[cfg(windows)]
    pub(crate) fn of(&self, path: &Path, file: &File) -> Option<Vec<u8>> {
        self.journals.mark(path, file).map(Vec::from)
    }

    #[cfg(not(windows))]
    pub(crate) fn of(&self, _: &Path, _: &File) -> Option<Vec<u8>> {
        None
    }
}

/// Общий лимит памяти потоков. Файл больше лимита проверяется в одиночку.
struct Budget {
    limit: u64,
    used: Mutex<u64>,
    freed: Condvar,
    /// Сколько миллисекунд потоки простояли в ожидании памяти.
    waited: AtomicU64,
}

struct Share<'b>(&'b Budget, u64);

impl Budget {
    fn new(limit: u64) -> Self {
        Self { limit, used: Mutex::default(), freed: Condvar::new(), waited: AtomicU64::new(0) }
    }

    /// Для небольшого файла: ждёт, пока место освободится.
    fn take(&self, bytes: u64) -> Share<'_> {
        let started = Instant::now();
        let mut used = lock(&self.used);
        while *used > 0 && *used + bytes > self.limit {
            used = self.freed.wait(used).unwrap_or_else(|p| p.into_inner());
        }
        *used += bytes;
        self.waited.fetch_add(started.elapsed().as_millis() as u64, Ordering::Relaxed);
        Share(self, bytes)
    }

    /// Для большого: не ждёт и оставляет место небольшим.
    fn try_take(&self, bytes: u64) -> Option<Share<'_>> {
        let mut used = lock(&self.used);
        if *used > 0 && *used + bytes > self.limit - SMALL_SHARE {
            return None;
        }
        *used += bytes;
        Some(Share(self, bytes))
    }
}

#[cfg(windows)]
fn memory_budget() -> u64 {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    // SAFETY: структура своя, размер указан, как требует функция.
    let free = unsafe {
        let mut m: MEMORYSTATUSEX = std::mem::zeroed();
        m.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut m) != 0 { m.ullAvailPhys } else { 0 }
    };
    (free / 4).clamp(*MEMORY_BUDGET.start(), *MEMORY_BUDGET.end())
}

#[cfg(not(windows))]
fn memory_budget() -> u64 {
    *MEMORY_BUDGET.start()
}

impl Drop for Share<'_> {
    fn drop(&mut self) {
        *lock(&self.0.used) -= self.1;
        self.0.freed.notify_all();
    }
}

/// Половина потоков начинает с больших файлов, чтобы такой файл не остался в конце один
/// на всех, остальные — с обычных. Большому не хватает памяти — берём обычный.
struct Queue {
    items: Vec<Item>,
    /// Большие стоят первыми.
    heavy: usize,
    next_heavy: Mutex<usize>,
    next_small: AtomicUsize,
}

enum Next<'q> {
    File(&'q Item, Share<'q>),
    /// Остались большие, но память пока занята.
    Later,
    Nothing,
}

impl Queue {
    fn new(mut items: Vec<Item>) -> Self {
        // Сортировка устойчивая: порядок обычных файлов (сначала программы) сохраняется.
        items.sort_by_key(|i| if i.heavy() { (0, std::cmp::Reverse(i.size)) } else { (1, std::cmp::Reverse(0)) });
        let heavy = items.iter().take_while(|i| i.heavy()).count();
        Self { items, heavy, next_heavy: Mutex::default(), next_small: AtomicUsize::new(heavy) }
    }

    fn pop<'q>(&'q self, worker: usize, budget: &'q Budget, max_file_size: u64) -> Next<'q> {
        if worker % 2 == 1
            && let Next::File(item, share) = self.pop_heavy(budget, max_file_size)
        {
            return Next::File(item, share);
        }
        match self.items.get(self.next_small.fetch_add(1, Ordering::Relaxed)) {
            Some(item) => Next::File(item, budget.take(item.weight(max_file_size))),
            None => self.pop_heavy(budget, max_file_size),
        }
    }

    fn pop_heavy<'q>(&'q self, budget: &'q Budget, max_file_size: u64) -> Next<'q> {
        let mut next = lock(&self.next_heavy);
        let Some(item) = self.items[..self.heavy].get(*next) else { return Next::Nothing };
        let Some(share) = budget.try_take(item.weight(max_file_size)) else { return Next::Later };
        *next += 1;
        Next::File(item, share)
    }
}

pub(super) struct Runner {
    engine: Arc<ScanEngine>,
    storage: Storage,
    job: Arc<Mutex<Option<ScanJobStatus>>>,
    events: broadcast::Sender<DaemonEvent>,
    alerts: mpsc::Sender<SecurityAlert>,
    allowlist: Arc<ArcSwap<HashSet<Sha256>>>,
    last_emit: Mutex<Instant>,
    /// Проверка во время простоя: незаметная и вполсилы.
    quiet: bool,
}

impl Runner {
    pub(super) fn new(
        engine: Arc<ScanEngine>,
        storage: Storage,
        job: Arc<Mutex<Option<ScanJobStatus>>>,
        events: broadcast::Sender<DaemonEvent>,
        alerts: mpsc::Sender<SecurityAlert>,
        allowlist: Arc<ArcSwap<HashSet<Sha256>>>,
    ) -> Self {
        Self { engine, storage, job, events, alerts, allowlist, last_emit: Mutex::new(Instant::now()), quiet: false }
    }

    pub(super) fn quiet(self) -> Self {
        Self { quiet: true, ..self }
    }

    fn update(&self, force: bool, f: impl FnOnce(&mut ScanJobStatus)) {
        let mut guard = lock(&self.job);
        let Some(job) = guard.as_mut() else { return };
        f(job);
        let mut last = lock(&self.last_emit);
        if !self.quiet && (force || last.elapsed() >= PROGRESS_INTERVAL) {
            *last = Instant::now();
            // Под замком: иначе старое состояние могло бы прийти после нового.
            let _ = self.events.send(DaemonEvent::ScanProgress(Box::new(job.clone())));
        }
    }

    /// Файлы без повторов и число папок, которые не открылись.
    fn collect(plan: &Plan, cancel: &AtomicBool) -> (Vec<Item>, u64) {
        let mut items = Vec::new();
        let runnable: HashSet<String>;
        let roots = match plan {
            Plan::Path { root, token } => vec![Root {
                path: root.clone(),
                depth: usize::MAX,
                extensions: None,
                contents: true,
                token: Some(Arc::clone(token)),
                except: Vec::new(),
            }],
            Plan::Quick { images, profiles, extensions, shared_as, drives } => {
                let program = |path: PathBuf| Item { size: file_size(&path), path, contents: true, image: true, streams: false, token: None };
                items.extend(in_parallel(images, |p, out| {
                    out.extend(std::iter::once(p.clone()).chain(streams::list(p)).map(program));
                }));
                let module = |path: PathBuf| Item { size: file_size(&path), path, contents: false, image: false, streams: false, token: None };
                items.extend(in_parallel(&modules(), |p, out| out.push(module(p.clone()))));
                runnable = RUNNABLE.iter().filter(|e| extensions.contains(**e)).map(|e| (*e).to_owned()).collect();
                if drives.is_empty() {
                    quick_roots(profiles, extensions, &runnable, shared_as.as_ref())
                } else {
                    drive_roots(drives, shared_as.as_ref())
                }
            }
        };
        let as_client = |root: &Root<'_>, f: &mut dyn FnMut()| match &root.token {
            Some(t) => t.run_as(f).is_ok(),
            None => {
                f();
                true
            }
        };
        let found = in_parallel(&roots.iter().collect::<Vec<_>>(), |root, out| {
            let mut found = Found { skipped: 1, ..Default::default() };
            as_client(root, &mut || found = walk(root, cancel));
            out.push((*root, found));
        });
        let mut skipped = 0;
        let mut hosts = Vec::new();
        for (root, f) in found {
            skipped += f.skipped;
            let item = |(path, size)| Item { path, size, contents: root.contents, image: false, streams: true, token: root.token.clone() };
            items.extend(f.files.into_iter().map(item));
            hosts.extend(f.hosts.into_iter().map(|h| (root, h)));
        }
        items.extend(in_parallel(&hosts, |(root, host), out| {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            as_client(root, &mut || {
                out.extend(streams::list(host).into_iter().map(|path| Item {
                    size: file_size(&path),
                    path,
                    contents: root.contents,
                    image: false,
                    streams: false,
                    token: root.token.clone(),
                }));
            });
        }));
        // Файл из нескольких мест проверяется один раз и так подробно, как просит любое из них.
        // Вместо пути — его хеш: на полной проверке файлов больше миллиона.
        let hasher = std::collections::hash_map::RandomState::new();
        let mut places: HashMap<u64, usize> = HashMap::with_capacity(items.len());
        let mut unique: Vec<Item> = Vec::with_capacity(items.len());
        for item in items {
            match places.entry(hasher.hash_one(normalize_path(&item.path.to_string_lossy()))) {
                Entry::Occupied(at) => {
                    let first = &mut unique[*at.get()];
                    first.contents |= item.contents;
                    first.streams |= item.streams;
                }
                Entry::Vacant(place) => {
                    place.insert(unique.len());
                    unique.push(item);
                }
            }
        }
        (unique, skipped)
    }

    pub(super) fn run(&self, plan: &Plan, ctx: &ScanContext) {
        let started = Instant::now();
        let (items, folders) = Self::collect(plan, &ctx.cancel);
        let (total, collected) = (items.len() as u64, started.elapsed());
        self.update(true, |j| {
            j.state = ScanJobState::Running;
            j.total = Some(total + folders);
            j.skipped += folders;
        });

        let queue = Queue::new(items);
        let budget = Budget::new(if self.quiet { *MEMORY_BUDGET.start() } else { memory_budget() });
        let marks = Marks::new(true);
        let bytes = AtomicU64::new(0);
        let threads = if self.quiet { QUIET_THREADS.min(thread_count()) } else { thread_count() };
        let pool = Pool::default();
        std::thread::scope(|scope| {
            for n in 0..threads {
                let (queue, budget, marks, bytes, pool) = (&queue, &budget, &marks, &bytes, &pool);
                scope.spawn(move || {
                    let _priority = LowPriority::enter(self.quiet);
                    let mut scanners = yara::Scanners::new(&ctx.yara, ctx.yara_timeout);
                    loop {
                        // Распакованное — вперёд: оно уже занимает память.
                        if let Some(member) = pool.take() {
                            self.engine.scan_shared(ctx, &mut scanners, pool, &member);
                            continue;
                        }
                        let busy = pool.enter();
                        let next = if ctx.cancelled() { Next::Nothing } else { queue.pop(n, budget, ctx.max_file_size) };
                        let (item, _share) = match next {
                            Next::File(item, share) => (item, share),
                            Next::Later => {
                                let started = Instant::now();
                                pool.wait();
                                budget.waited.fetch_add(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                                continue;
                            }
                            Next::Nothing => {
                                drop(busy);
                                if pool.wait() {
                                    continue;
                                }
                                break;
                            }
                        };
                        let one = std::panic::AssertUnwindSafe(|| self.check(ctx, &mut scanners, (marks, pool), item));
                        match std::panic::catch_unwind(one) {
                            Ok(read) => _ = bytes.fetch_add(read, Ordering::Relaxed),
                            Err(_) => {
                                tracing::error!(path = %item.path.display(), "сканер упал на файле — файл пропущен");
                                scanners.reset();
                                self.update(false, |j| j.skipped += 1);
                            }
                        }
                    }
                });
            }
        });

        if let Some(memory) = &ctx.memory {
            memory.finish();
        }
        let cancelled = ctx.cancelled();
        let mut done = None;
        self.update(true, |j| {
            j.state = if cancelled { ScanJobState::Cancelled } else { ScanJobState::Completed };
            j.current = None;
            j.finished_at = Some(Timestamp::now());
            done = Some((j.scanned, j.unchanged, j.genuine, j.inside, j.skipped, j.findings_total));
        });
        let (scanned, unchanged, genuine, inside, skipped, findings) = done.unwrap_or_default();
        tracing::info!(
            scanned, unchanged, genuine, inside, skipped, findings, cancelled, threads, quiet = self.quiet,
            mib = bytes.into_inner() >> 20,
            waited_ms = budget.waited.into_inner(),
            collect_ms = collected.as_millis() as u64,
            total_ms = started.elapsed().as_millis() as u64,
            "проверка завершена"
        );
    }

    /// Проверяет файл и его скрытые потоки; возвращает число прочитанных байт.
    fn check(&self, ctx: &ScanContext, scanners: &mut yara::Scanners<'_>, with: (&Marks, &Pool), item: &Item) -> u64 {
        let mut read = self.check_one(ctx, scanners, with, item);
        if item.streams {
            let list = || streams::list(&item.path);
            let hidden = match &item.token {
                Some(t) => t.run_as(list).unwrap_or_default(),
                None => list(),
            };
            for path in hidden {
                self.update(false, |j| j.total = j.total.map(|t| t + 1));
                let stream = Item { size: 0, path, contents: item.contents, image: false, streams: false, token: item.token.clone() };
                read += self.check_one(ctx, scanners, with, &stream);
            }
        }
        read
    }

    fn check_one(&self, ctx: &ScanContext, scanners: &mut yara::Scanners<'_>, (marks, pool): (&Marks, &Pool), item: &Item) -> u64 {
        let path = &item.path;
        self.update(false, |j| j.current = Some(path.clone()));
        let started = Instant::now();
        let open = || open_limited(path, u64::MAX);
        let opened = match &item.token {
            Some(t) => t.run_as(open).unwrap_or_else(Err),
            None => open(),
        };
        // Отметка снимается до чтения: изменится файл во время него — изменится и она.
        let mark = opened.as_ref().ok().and_then(|(file, _)| marks.of(path, file));
        if let Ok((_, size)) = &opened
            && let Some(mark) = &mark
            && let Some(known) = self.engine.recheck(ctx, path, mark, *size, item.contents)
        {
            self.count(ctx, item, known);
            return 0;
        }
        let opening = started.elapsed();
        let mut reading = Duration::ZERO;
        let scanned = opened.and_then(|(mut file, size)| {
            if size > ctx.max_file_size {
                return self.engine.scan_huge(ctx, scanners, Some(pool), path, &mut file, mark).map(|s| (s, size));
            }
            let mut data = Vec::with_capacity(size as usize);
            let before = Instant::now();
            file.read_to_end(&mut data)?;
            reading = before.elapsed();
            let scanned = self.engine.scan_program(ctx, scanners, Some(pool), path, &data, item.contents, mark);
            Ok((scanned, data.len() as u64))
        });
        let (scanned, read) = match scanned {
            Ok(s) => s,
            // Временный файл исчез, пока до него дошла очередь, — его больше нет и в счёте.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.update(false, |j| j.total = j.total.map(|t| t.saturating_sub(1)));
                return 0;
            }
            Err(e) => {
                tracing::debug!(path = %path.display(), error = %e, "файл не проверен");
                self.update(false, |j| j.skipped += 1);
                return 0;
            }
        };
        if started.elapsed() > SLOW_FILE {
            tracing::debug!(path = %path.display(), ?opening, ?reading, took = ?started.elapsed(), mib = read >> 20, "долгий файл");
        }
        self.count(ctx, item, scanned);
        read
    }

    /// Учитывает проверенный файл: счётчики, находки, тревоги.
    fn count(&self, ctx: &ScanContext, item: &Item, Scanned { report, unchanged, .. }: Scanned) {
        if ctx.cancelled() {
            // Архив мог быть проверен лишь частично — такой отчёт не сохраняем.
            return;
        }
        let path = &item.path;
        let genuine = report.genuine;
        let detected = report.results.iter().any(|r| r.matched());
        // Отчёт о чистом файле нужен только деталям процесса.
        if (detected || (item.image && !unchanged))
            && let Err(e) = self.storage.blocking(|c| storage::save_scan_result(c, &report, ctx.generation))
        {
            tracing::warn!(error = %e, "сохранение результата проверки");
        }
        let counted = detected && !self.allowlist.load().contains(&report.sha256);
        let alert = if counted { threat(path, &report) } else { None };
        let hit = alert.is_some();
        let note = (counted && !hit).then(|| note(&report));
        if let Some(alert) = alert {
            let _ = self.alerts.blocking_send(alert);
        }
        let inside = report.archive.as_ref().map_or(0, |a| a.checked);
        let unchecked = report.archive.as_ref().filter(|a| !a.complete()).map(|a| a.summary());
        self.update(hit, |j| {
            j.scanned += 1;
            j.unchanged += u64::from(unchanged);
            j.genuine += u64::from(genuine);
            j.inside += inside;
            if let Some(why) = unchecked {
                j.unchecked_total += 1;
                if j.unchecked_archives.len() < MAX_UNCHECKED_ARCHIVES {
                    j.unchecked_archives.push((path.clone(), why));
                }
            }
            if let Some(why) = note {
                j.notes_total += 1;
                if j.notes.len() < MAX_SCAN_NOTES {
                    j.notes.push((path.clone(), why));
                }
            }
            if hit {
                j.findings_total += 1;
                if j.findings.len() < MAX_FINDINGS {
                    j.findings.push(ScanFinding { path: path.clone(), report });
                }
            }
        });
    }
}

/// Почему срабатывание не считается угрозой.
fn note(report: &MultiScanReport) -> String {
    let mut out = Vec::new();
    for r in &report.results {
        let (ModuleVerdict::Detected { name, details } | ModuleVerdict::Unusual { name, details }) = &r.verdict else { continue };
        out.push(match r.module {
            ScanModule::Yara if r.detected() => tr!("Правило {name} сработало на файл Windows с подписью Microsoft", "Rule {name} matched a Windows file signed by Microsoft"),
            _ => details.join("; "),
        });
    }
    out.join("; ")
}

#[cfg(windows)]
fn modules() -> Vec<PathBuf> {
    crate::win::process::loaded_modules()
}

#[cfg(not(windows))]
fn modules() -> Vec<PathBuf> {
    Vec::new()
}

/// Диски, разбитые на папки, чтобы обходить их в несколько потоков.
fn drive_roots<'a>(drives: &[PathBuf], token: Option<&Arc<ClientToken>>) -> Vec<Root<'a>> {
    let root = |path, depth| Root { path, depth, extensions: None, contents: true, token: token.cloned(), except: Vec::new() };
    let mut out = Vec::new();
    let mut level: Vec<PathBuf> = drives.to_vec();
    for _ in 0..2 {
        let mut next = Vec::new();
        for dir in level {
            let list = || std::fs::read_dir(&dir).map(|rd| rd.flatten().filter(|e| e.metadata().is_ok_and(|m| m.is_dir() && !is_reparse(&m))).map(|e| e.path()).collect::<Vec<_>>());
            let inner = match token {
                Some(t) => t.run_as(list).unwrap_or_else(Err),
                None => list(),
            };
            next.extend(inner.unwrap_or_default());
            // Файлы самой папки; если она не открылась, это учтёт обход.
            out.push(root(dir, 0));
        }
        level = next;
    }
    out.extend(level.into_iter().map(|dir| root(dir, usize::MAX)));
    out
}

fn quick_roots<'a>(
    profiles: &[PathBuf],
    all: &'a HashSet<String>,
    runnable: &'a HashSet<String>,
    shared_as: Option<&Arc<ClientToken>>,
) -> Vec<Root<'a>> {
    let inbox = |path: PathBuf, token: Option<Arc<ClientToken>>| Root {
        path,
        depth: QUICK_DEPTH,
        extensions: Some(all),
        contents: true,
        token,
        except: Vec::new(),
    };
    let home = |path: PathBuf, depth, token: Option<Arc<ClientToken>>, except| Root {
        path,
        depth,
        extensions: Some(runnable),
        contents: false,
        token,
        except,
    };
    let mut out = Vec::new();
    for profile in profiles {
        let own: Vec<PathBuf> = INBOX.iter().map(|sub| profile.join(sub)).collect();
        out.extend(own.iter().map(|p| inbox(p.clone(), None)));
        out.extend(HOMES.iter().map(|sub| home(profile.join(sub), QUICK_DEPTH, None, own.clone())));
    }
    let var = |name: &str| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
    let shared = || shared_as.cloned();
    if let Some(windows) = var("SystemRoot") {
        for sub in ["", "System32", r"System32\drivers", "SysWOW64"] {
            out.push(home(windows.join(sub), 0, None, Vec::new()));
        }
        // Обычному пользователю эта папка закрыта.
        if shared_as.is_none() {
            out.push(inbox(windows.join("Temp"), None));
        }
    }
    out.extend(var("ProgramData").map(|p| home(p, QUICK_DEPTH, shared(), Vec::new())));
    out.extend(var("PUBLIC").map(|p| inbox(p, shared())));
    out.retain(|r| r.path.exists());
    out
}

/// Пониженный приоритет потока: работа пользователя важнее. Фоновый режим Windows
/// ограничивает ещё и диск, поэтому он только для проверки во время простоя.
struct LowPriority;

impl LowPriority {
    fn enter(background: bool) -> Self {
        #[cfg(windows)]
        // SAFETY: псевдохэндл текущего потока; поток свой и после проверки завершится.
        unsafe {
            use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN, THREAD_PRIORITY_BELOW_NORMAL};
            SetThreadPriority(GetCurrentThread(), if background { THREAD_MODE_BACKGROUND_BEGIN } else { THREAD_PRIORITY_BELOW_NORMAL });
        }
        Self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_gives_every_file_once_and_big_archives_first_to_half_of_threads() {
        let item = |size, contents| Item { path: PathBuf::from(format!("{size}")), size, contents, image: false, streams: false, token: None };
        let mb = 1024 * 1024;
        let queue = Queue::new(vec![item(1, true), item(20 * mb, true), item(50 * mb, false), item(90 * mb, true), item(2, true)]);
        let budget = Budget::new(SMALL_SHARE + 160 * mb);
        let size = |n: &Next<'_>| if let Next::File(i, _) = n { i.size } else { 0 };
        let first = queue.pop(0, &budget, u64::MAX);
        assert_eq!(size(&first), 1, "обычные файлы — в исходном порядке");
        let big = queue.pop(1, &budget, u64::MAX);
        assert_eq!(size(&big), 90 * mb);
        assert_eq!(size(&queue.pop(1, &budget, u64::MAX)), 50 * mb, "большому не хватило памяти — идёт обычный");
        assert_eq!(size(&queue.pop(1, &budget, u64::MAX)), 2);
        assert!(matches!(queue.pop(0, &budget, u64::MAX), Next::Later));
        drop((first, big));
        assert_eq!(size(&queue.pop(0, &budget, u64::MAX)), 20 * mb);
        assert!(matches!(queue.pop(1, &budget, u64::MAX), Next::Nothing));
        assert!(matches!(Queue::new(vec![]).pop(0, &budget, 1), Next::Nothing));
    }

    #[test]
    fn budget_admits_a_file_larger_than_itself_only_alone() {
        let budget = Budget::new(1024);
        let small = budget.take(1);
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| drop(budget.take(2048)));
            std::thread::sleep(Duration::from_millis(30));
            assert!(!waiting.is_finished());
            drop(small);
            waiting.join().unwrap();
        });
        assert_eq!(*lock(&budget.used), 0);
    }

    #[test]
    fn full_scan_covers_every_file_once_and_finds_hidden_streams() {
        let dir = std::env::temp_dir().join(format!("heimdall-full-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join(r"a\b\c\d")).unwrap();
        for f in ["top.txt", r"a\one", r"a\b\two.bin", r"a\b\c\d\deep.dat"] {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        std::fs::write(format!("{}:hidden", dir.join("a").display()), b"MZ").unwrap();
        let plan = Plan::Quick { images: vec![dir.join("top.txt")], profiles: vec![], extensions: HashSet::new(), shared_as: None, drives: vec![dir.clone()] };
        let (items, skipped) = Runner::collect(&plan, &AtomicBool::new(false));
        let mut names: Vec<_> =
            items.iter().filter_map(|i| i.path.strip_prefix(&dir).ok()).map(|p| p.to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, [r"a:hidden", r"a\b\c\d\deep.dat", r"a\b\two.bin", r"a\one", "top.txt"]);
        let top = items.iter().find(|i| i.path.ends_with("top.txt")).unwrap();
        assert!(top.image && top.streams && top.contents, "программа из процессов остаётся программой");
        assert_eq!(skipped, 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn walk_skips_reparse_points_and_respects_depth() {
        let dir = std::env::temp_dir().join(format!("heimdall-walk-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join(r"a\b\c")).unwrap();
        for f in ["top.exe", r"a\one.exe", r"a\b\two.txt", r"a\b\c\deep.exe"] {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        let cancel = AtomicBool::new(false);
        let exe = HashSet::from(["exe".to_owned()]);
        let root = |path: PathBuf, depth, extensions, except| Root { path, depth, extensions, contents: false, token: None, except };
        let out = walk(&root(dir.clone(), 1, Some(&exe), vec![]), &cancel).files;
        let mut names: Vec<_> = out.iter().map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, ["one.exe", "top.exe"]);

        let out = walk(&root(dir.clone(), 3, Some(&exe), vec![dir.join("A")]), &cancel).files;
        assert_eq!(out.len(), 1, "исключённая папка: {out:?}");

        let out = walk(&root(dir.join("top.exe"), 0, None, vec![]), &cancel).files;
        assert_eq!(out.len(), 1, "одиночный файл");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
