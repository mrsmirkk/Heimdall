//! Задача проверки: сбор файлов и работа в несколько потоков.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::hash::BuildHasher;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use heimdall_core::alert::{AlertKind, DedupKey, SecurityAlert, Severity};
use heimdall_core::ipc::DaemonEvent;
use heimdall_core::scan::{ScanFinding, ScanJobState, ScanJobStatus, ModuleVerdict, MultiScanReport, ScanModule, MAX_FINDINGS, MAX_SCAN_NOTES, MAX_SKIPPED_FILES, MAX_UNCHECKED_ARCHIVES};
use heimdall_core::scoring::normalize_path;
use heimdall_core::i18n::t;
use heimdall_core::tr;
use heimdall_core::{Sha256, Timestamp};
use tokio::sync::{broadcast, mpsc};

use super::pool::Pool;
use super::{memory, release_mapped, fixed_drives, lock, threat, open_limited, yara, HUGE_PART, MAP_FROM, ScanContext, ScanEngine, Scanned, MAX_FILES};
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
        /// Папки службы с правилами и карантином: правила находят в них сами себя.
        own: Vec<PathBuf>,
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
    /// Из папки, закрытой от того, кто запустил проверку: имя показываем, только если
    /// это угроза.
    closed: bool,
}

/// Файл или папка, которые не открылись.
struct Missed {
    path: PathBuf,
    closed: bool,
    why: String,
}

fn why(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(32 | 33) => t("занят системой или другой программой", "in use by the system or another program").into(),
        _ if e.kind() == std::io::ErrorKind::PermissionDenied => t("нет доступа даже у службы", "no access, not even for the service").into(),
        _ => e.to_string(),
    }
}

impl Item {
    /// Сколько памяти займёт проверка. Распакованный файл тоже живёт в памяти, но по
    /// одному и обычно меньше архива.
    fn weight(&self, max_file_size: u64) -> u64 {
        let unpacked = if self.contents && self.heavy() { self.size.min(UNPACKED_SHARE) } else { 0 };
        // Отображённое система заберёт назад, как только память понадобится: бюджет — четверть
        // свободной памяти, поэтому вчетверо меньший вес не даёт занять больше, чем её есть.
        let held = held(self.size, max_file_size);
        (if self.size > MAP_FROM { held / 4 } else { held }) + unpacked
    }

    fn heavy(&self) -> bool {
        self.size > if self.contents { 8 * 1024 * 1024 } else { 64 * 1024 * 1024 }
    }
}

/// Сколько файла видно одновременно: огромный смотрят частями.
fn held(size: u64, max_file_size: u64) -> u64 {
    if size > max_file_size { HUGE_PART as u64 } else { size }
}

/// Папка для обхода.
#[derive(Clone)]
struct Root<'a> {
    path: PathBuf,
    depth: usize,
    extensions: Option<&'a HashSet<String>>,
    contents: bool,
    token: Option<Arc<ClientToken>>,
    /// Не заходить: эти папки обходятся отдельно.
    except: Vec<PathBuf>,
    /// Закрыта от того, кто запустил проверку, и читается правами службы.
    closed: bool,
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

/// Очередная порция обхода.
#[derive(Default)]
struct Found {
    files: Vec<(PathBuf, u64)>,
    /// Папки и неподходящие файлы: у них тоже бывают скрытые потоки NTFS. У файлов,
    /// которые и так проверяются, потоки ищут вместе с проверкой.
    hosts: Vec<PathBuf>,
    missed: Vec<(PathBuf, std::io::Error)>,
    /// Папки, закрытые от пользователя, и оставшаяся глубина обхода.
    closed: Vec<(PathBuf, usize)>,
}

/// Столько записей отдаём проверке разом, не дожидаясь конца обхода.
const PORTION: usize = 2_000;

fn file_size(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |m| m.len())
}

/// Обход папки без перехода по ссылкам. Скрытые потоки ищутся у всех файлов и папок,
/// если заходим в содержимое, иначе — у папок и подходящих файлов.
fn walk(root: &Root<'_>, cancel: &AtomicBool, give: &mut dyn FnMut(Found)) {
    let wanted = |p: &Path| root.extensions.is_none_or(|e| has_extension(p, e));
    let mut found = Found::default();
    let meta = match std::fs::symlink_metadata(&root.path) {
        Ok(m) => m,
        Err(e) => {
            found.missed.push((root.path.clone(), e));
            return give(found);
        }
    };
    if meta.is_file() || streams::split(&root.path).is_some() {
        if wanted(&root.path) {
            found.files.push((root.path.clone(), meta.len()));
        }
        return give(found);
    }
    found.hosts.push(root.path.clone());
    let mut stack = vec![(root.path.clone(), 0usize)];
    let mut count = 0;
    while let Some((dir, depth)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) || count >= MAX_FILES {
            break;
        }
        if found.files.len() + found.hosts.len() >= PORTION {
            give(std::mem::take(&mut found));
        }
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && root.token.is_some() => {
                found.closed.push((dir, root.depth.saturating_sub(depth)));
                continue;
            }
            Err(e) => {
                found.missed.push((dir, e));
                continue;
            }
        };
        for entry in rd.flatten() {
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(e) => {
                    found.missed.push((entry.path(), e));
                    continue;
                }
            };
            if is_reparse(&meta) {
                continue;
            }
            let path = entry.path();
            let fits = meta.is_file() && wanted(&path);
            if meta.is_dir() {
                if depth >= root.depth || one_of(&path, &root.except) {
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
                count += 1;
                found.files.push((path, meta.len()));
            }
        }
    }
    give(found);
}

/// Обходит папку от имени её пользователя, а закрытые от него части — правами службы.
/// `local` — постоянные диски: в сеть служба своими правами не ходит.
fn gather(root: &Root<'_>, cancel: &AtomicBool, local: &[PathBuf], give: &dyn Fn(Vec<Item>, Vec<Missed>)) {
    let mut roots = vec![root.clone()];
    while let Some(root) = roots.pop() {
        let mut closed = Vec::new();
        let mut take = |found: Found| {
            let item = |path, size, streams| Item {
                path,
                size,
                contents: root.contents,
                image: false,
                streams,
                token: root.token.clone(),
                closed: root.closed,
            };
            let mut items: Vec<_> = found.files.into_iter().map(|(path, size)| item(path, size, true)).collect();
            for host in found.hosts {
                items.extend(streams::list(&host).into_iter().map(|path| item(path.clone(), file_size(&path), false)));
            }
            let mut missed: Vec<_> = found
                .missed
                .into_iter()
                // Имя самой закрытой папки видно снаружи.
                .map(|(path, e)| Missed { closed: root.closed && path != root.path, path, why: why(&e) })
                .collect();
            for (path, depth) in found.closed {
                if is_local(&path, local) {
                    closed.push(Root { path, depth, token: None, closed: true, ..root.clone() });
                } else {
                    missed.push(Missed { path, closed: false, why: t("нет доступа", "no access").into() });
                }
            }
            give(items, missed);
        };
        let done = match &root.token {
            Some(token) => token.run_as(|| walk(&root, cancel, &mut take)),
            None => {
                walk(&root, cancel, &mut take);
                Ok(())
            }
        };
        if let Err(e) = done {
            give(Vec::new(), vec![Missed { path: root.path.clone(), closed: false, why: why(&e) }]);
        }
        roots.extend(closed);
    }
}

fn one_of(path: &Path, list: &[PathBuf]) -> bool {
    list.iter().any(|x| x.as_os_str().eq_ignore_ascii_case(path.as_os_str()))
}

fn is_local(path: &Path, local: &[PathBuf]) -> bool {
    let path = path.to_string_lossy().to_ascii_uppercase();
    local.iter().any(|d| path.starts_with(&d.to_string_lossy().to_ascii_uppercase()))
}

/// Делит работу между потоками; порядок результата не важен.
fn in_parallel<T: Sync, R: Send>(threads: usize, items: &[T], f: impl Fn(&T, &mut Vec<R>) + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let work = || {
            let mut out = Vec::new();
            while let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) {
                f(item, &mut out);
            }
            out
        };
        let running: Vec<_> = (0..threads.min(items.len())).map(|_| scope.spawn(work)).collect();
        running.into_iter().flat_map(|r| r.join().unwrap_or_default()).collect()
    })
}

/// Сколько снятых тревог перечисляем в записи журнала.
const MAX_WITHDRAWN: usize = 20;

/// Как часто смотрим, сколько памяти свободно.
const MEMORY_CHECK: Duration = Duration::from_millis(250);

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

impl Share<'_> {
    /// Понадобилось больше, чем думали. Своё сначала отдаёт: ждать, держа его, нельзя.
    fn grow(&mut self, bytes: u64) {
        if bytes > self.1 {
            let budget = self.0;
            *lock(&budget.used) -= std::mem::take(&mut self.1);
            budget.freed.notify_all();
            let more = budget.take(bytes);
            self.1 = bytes;
            std::mem::forget(more);
        }
    }
}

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

fn memory_budget() -> u64 {
    (memory().0 / 4).clamp(*MEMORY_BUDGET.start(), *MEMORY_BUDGET.end())
}

/// Пока идёт проверка, следит, чтобы другим программам хватало памяти: страницы проверяемых
/// файлов система сама отдаёт поздно. Останавливается, когда закончат все потоки.
fn keep_memory_free(workers: std::sync::mpsc::Receiver<()>) {
    let (_, total) = memory();
    while workers.recv_timeout(MEMORY_CHECK) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
        if memory().0 < total / 8 {
            release_mapped();
        }
    }
}

impl Drop for Share<'_> {
    fn drop(&mut self) {
        *lock(&self.0.used) -= self.1;
        self.0.freed.notify_all();
    }
}

/// Половина потоков начинает с самых больших файлов, чтобы такой файл не остался в конце
/// один на всех, остальные — с обычных, а потом с меньших из больших. Не хватает памяти на
/// большой — берём обычный. Пополняется, пока собирается список.
struct Queue(Mutex<Waiting>);

struct Waiting {
    /// По размеру; номер отличает файлы одного размера.
    heavy: BTreeMap<(u64, u64), Item>,
    added: u64,
    small: VecDeque<Item>,
    /// Список ещё собирается.
    open: bool,
}

enum Next<'b> {
    File(Item, Share<'b>),
    /// Остались большие, но память пока занята, или список ещё собирается.
    Later,
    Nothing,
}

/// Закрывает очередь, даже если сбор списка упал: иначе потоки ждали бы вечно.
struct Filling<'q>(&'q Queue);

impl Drop for Filling<'_> {
    fn drop(&mut self) {
        lock(&self.0.0).open = false;
    }
}

impl Queue {
    fn new() -> Self {
        Self(Mutex::new(Waiting { heavy: BTreeMap::new(), added: 0, small: VecDeque::new(), open: true }))
    }

    fn push(&self, items: Vec<Item>) {
        let mut waiting = lock(&self.0);
        for item in items {
            if item.heavy() {
                waiting.added += 1;
                let key = (item.size, waiting.added);
                waiting.heavy.insert(key, item);
            } else {
                waiting.small.push_back(item);
            }
        }
    }

    fn pop<'b>(&self, worker: usize, budget: &'b Budget, max_file_size: u64) -> Next<'b> {
        let mut waiting = lock(&self.0);
        if worker % 2 == 1
            && let Next::File(item, share) = waiting.pop_heavy(worker % 2 == 1, budget, max_file_size)
        {
            return Next::File(item, share);
        }
        if let Some(item) = waiting.small.pop_front() {
            // Ждать память — уже без замка.
            drop(waiting);
            let share = budget.take(item.weight(max_file_size));
            return Next::File(item, share);
        }
        match waiting.pop_heavy(worker % 2 == 1, budget, max_file_size) {
            Next::Nothing if waiting.open => Next::Later,
            next => next,
        }
    }
}

impl Waiting {
    fn pop_heavy<'b>(&mut self, largest: bool, budget: &'b Budget, max_file_size: u64) -> Next<'b> {
        let next = if largest { self.heavy.last_entry() } else { self.heavy.first_entry() };
        let Some(next) = next else { return Next::Nothing };
        match budget.try_take(next.get().weight(max_file_size)) {
            Some(share) => Next::File(next.remove(), share),
            None => Next::Later,
        }
    }
}

/// Файл из нескольких мест проверяется один раз и так подробно, как просит любое из них.
fn merge(items: Vec<Item>) -> Vec<Item> {
    let mut places: HashMap<String, usize> = HashMap::with_capacity(items.len());
    let mut unique: Vec<Item> = Vec::with_capacity(items.len());
    for item in items {
        match places.entry(normalize_path(&item.path.to_string_lossy())) {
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
    unique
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
    /// Постоянные диски: только на них служба читает своими правами закрытое от пользователя.
    local: Vec<PathBuf>,
    refuted: Mutex<Refuted>,
}

/// Прежние тревоги, которые эта проверка не подтвердила.
#[derive(Default)]
struct Refuted {
    /// Ключи тревог, которые ещё можно снять.
    open: HashSet<String>,
    keys: Vec<String>,
    /// Для записи в журнале; файлов из закрытых папок здесь нет.
    names: Vec<String>,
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
        Self { engine, storage, job, events, alerts, allowlist, last_emit: Mutex::new(Instant::now()), quiet: false, local: fixed_drives(), refuted: Mutex::default() }
    }

    /// Папку, выбранную вручную, служба читает только с правами того, кто её выбрал.
    pub(super) fn client_only(self) -> Self {
        Self { local: Vec::new(), ..self }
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

    /// Собирает файлы без повторов и отдаёт их порциями.
    fn collect(plan: &Plan, cancel: &AtomicBool, local: &[PathBuf], give: &(dyn Fn(Vec<Item>, Vec<Missed>) + Sync)) {
        let program = |path: PathBuf, contents, image, streams| Item { size: file_size(&path), path, contents, image, streams, token: None, closed: false };
        match plan {
            Plan::Path { root, token } => {
                let root = Root {
                    path: root.clone(),
                    depth: usize::MAX,
                    extensions: None,
                    contents: true,
                    token: Some(Arc::clone(token)),
                    except: Vec::new(),
                    closed: false,
                };
                gather(&root, cancel, local, give);
            }
            Plan::Quick { images, drives, shared_as, own, .. } if !drives.is_empty() => {
                // Вместо пути — его хеш: файлов больше миллиона. Повтор можно просто
                // отбросить: каждый файл здесь и так проверяется целиком.
                let hasher = std::collections::hash_map::RandomState::new();
                let seen = Mutex::new(HashSet::new());
                let give = |mut items: Vec<Item>, missed| {
                    let keys: Vec<u64> = items.iter().map(|i| hasher.hash_one(normalize_path(&i.path.to_string_lossy()))).collect();
                    let mut keys = keys.into_iter();
                    let mut seen = lock(&seen);
                    items.retain(|_| keys.next().is_none_or(|k| seen.insert(k)));
                    drop(seen);
                    give(items, missed);
                };
                give(images.iter().map(|p| program(p.clone(), true, true, true)).collect(), Vec::new());
                give(modules().into_iter().map(|p| program(p, true, false, true)).collect(), Vec::new());
                let roots = drive_roots(drives, shared_as.as_ref(), own);
                // Остальные потоки в это время уже проверяют.
                in_parallel::<_, ()>(thread_count().div_ceil(2), &roots, |root, _| gather(root, cancel, local, &give));
            }
            Plan::Quick { images, profiles, extensions, shared_as, own, .. } => {
                let threads = thread_count();
                let mut items = in_parallel(threads, images, |p, out| {
                    out.extend(std::iter::once(p.clone()).chain(streams::list(p)).map(|p| program(p, true, true, false)));
                });
                items.extend(in_parallel(threads, &modules(), |p, out| out.push(program(p.clone(), false, false, false))));
                let runnable = RUNNABLE.iter().filter(|e| extensions.contains(**e)).map(|e| (*e).to_owned()).collect();
                let roots = quick_roots(profiles, extensions, &runnable, shared_as.as_ref(), own);
                let found = in_parallel(threads, &roots, |root, out| {
                    let part = Mutex::new(Vec::new());
                    gather(root, cancel, local, &|items, missed| lock(&part).push((items, missed)));
                    out.extend(part.into_inner().unwrap_or_else(|p| p.into_inner()));
                });
                let mut missed = Vec::new();
                for (part, not_opened) in found {
                    items.extend(part);
                    missed.extend(not_opened);
                }
                give(merge(items), missed);
            }
        }
    }

    pub(super) fn run(&self, plan: &Plan, ctx: &ScanContext) {
        let started = Instant::now();
        match self.storage.blocking(|c| storage::refutable_alerts(c)) {
            Ok(open) => lock(&self.refuted).open = open,
            Err(e) => tracing::warn!(error = %e, "прежние тревоги не прочитаны"),
        }
        let queue = Queue::new();
        let budget = Budget::new(if self.quiet { *MEMORY_BUDGET.start() } else { memory_budget() });
        let marks = Marks::new(true);
        let bytes = AtomicU64::new(0);
        let threads = if self.quiet { QUIET_THREADS.min(thread_count()) } else { thread_count() };
        let pool = Pool::default();
        let mut collected = Duration::ZERO;
        let (working, workers) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|scope| {
            scope.spawn(|| keep_memory_free(workers));
            for n in 0..threads {
                let working = working.clone();
                let (queue, budget, marks, bytes, pool) = (&queue, &budget, &marks, &bytes, &pool);
                scope.spawn(move || {
                    let _working = working;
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
                        let (item, mut share) = match next {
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
                        let one = std::panic::AssertUnwindSafe(|| self.check(ctx, &mut scanners, (marks, pool), &item, &mut share));
                        match std::panic::catch_unwind(one) {
                            Ok(read) => _ = bytes.fetch_add(read, Ordering::Relaxed),
                            Err(_) => {
                                tracing::error!(path = %item.path.display(), "сканер упал на файле — файл пропущен");
                                scanners.reset();
                                self.miss(Missed { path: item.path, closed: item.closed, why: t("ошибка сканера", "scanner error").into() });
                            }
                        }
                    }
                });
            }
            drop(working);
            let filling = Filling(&queue);
            Self::collect(plan, &ctx.cancel, &self.local, &|items, missed| {
                let found = (items.len() + missed.len()) as u64;
                queue.push(items);
                self.update(false, |j| {
                    j.state = ScanJobState::Running;
                    j.listed += found;
                });
                missed.into_iter().for_each(|m| self.miss(m));
            });
            drop(filling);
            collected = started.elapsed();
            self.update(true, |j| {
                j.state = ScanJobState::Running;
                j.total = Some(j.listed);
            });
        });

        if let Some(memory) = &ctx.memory {
            memory.finish();
        }
        self.withdraw();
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

    /// Снимает тревоги, которые проверка не подтвердила. След остаётся одной записью.
    fn withdraw(&self) {
        let Refuted { keys, names, .. } = std::mem::take(&mut *lock(&self.refuted));
        if keys.is_empty() {
            return;
        }
        if let Err(e) = self.storage.blocking(|c| storage::withdraw_alerts(c, &keys)) {
            tracing::warn!(error = %e, "прежние тревоги не сняты");
            return;
        }
        let now = Timestamp::now();
        let mut alert = SecurityAlert::new(
            Severity::Info,
            AlertKind::Other,
            tr!("Сняты ложные тревоги: {}", "False alarms withdrawn: {}", keys.len()),
            DedupKey::Custom(format!("withdrawn:{}", now.0)),
            now,
        );
        let mut lines = vec![t("Эти файлы не изменились, а новые правила угрозой их не считают.", "These files have not changed, and the current rules no longer treat them as threats.").to_owned()];
        lines.extend(names.iter().take(MAX_WITHDRAWN).cloned());
        if keys.len() > lines.len() - 1 {
            lines.push(tr!("и ещё {}", "and {} more", keys.len() + 1 - lines.len()));
        }
        alert.details = lines.join("\n");
        alert.acknowledged = true;
        let _ = self.alerts.blocking_send(alert);
    }

    /// Запоминает, что прежняя тревога на этот файл не подтвердилась. Только если проверено
    /// всё, что и тогда: правила отработали, архив раскрыт целиком.
    fn refute(&self, ctx: &ScanContext, item: &Item, closed: bool, report: &MultiScanReport) {
        let whole = item.contents && ctx.archive_max_unpacked.is_some() && report.archive.as_ref().is_none_or(|a| a.complete());
        let mut refuted = lock(&self.refuted);
        if refuted.open.is_empty() || !whole || !(report.genuine || super::rules_finished(&report.results)) {
            return;
        }
        let key = format!("{:?}", DedupKey::scan(&item.path, &report.sha256));
        if refuted.open.remove(&key) {
            refuted.keys.push(key);
            if !closed {
                refuted.names.push(item.path.display().to_string());
            }
        }
    }

    /// Учитывает то, что проверить не удалось.
    fn miss(&self, m: Missed) {
        self.update(false, |j| {
            j.skipped += 1;
            if !m.closed && j.skipped_files.len() < MAX_SKIPPED_FILES {
                j.skipped_files.push((m.path, m.why));
            }
        });
    }

    /// Проверяет файл и его скрытые потоки; возвращает число прочитанных байт.
    fn check(&self, ctx: &ScanContext, scanners: &mut yara::Scanners<'_>, with: (&Marks, &Pool), item: &Item, share: &mut Share<'_>) -> u64 {
        let mut read = self.check_one(ctx, scanners, with, item, share);
        if item.streams {
            let list = || streams::list(&item.path);
            let hidden = match &item.token {
                Some(t) => t.run_as(list).unwrap_or_default(),
                None => list(),
            };
            for path in hidden {
                self.update(false, |j| {
                    j.listed += 1;
                    j.total = j.total.map(|t| t + 1);
                });
                let stream = Item { size: 0, path, contents: item.contents, image: false, streams: false, token: item.token.clone(), closed: item.closed };
                read += self.check_one(ctx, scanners, with, &stream, share);
            }
        }
        read
    }

    fn check_one(&self, ctx: &ScanContext, scanners: &mut yara::Scanners<'_>, (marks, pool): (&Marks, &Pool), item: &Item, share: &mut Share<'_>) -> u64 {
        let path = &item.path;
        self.update(false, |j| j.current = (!item.closed).then(|| path.clone()));
        if let Some(known) = self.unchanged(ctx, marks, item) {
            self.count(ctx, item, item.closed, known);
            return 0;
        }
        let started = Instant::now();
        let open = || open_limited(path, u64::MAX);
        // Имя пользователь видит, а читать не может: читаем правами службы, а рассказываем
        // об этом файле столько же, сколько о файлах из закрытых папок.
        let mut closed = item.closed;
        let opened = match &item.token {
            Some(t) => t.run_as(open).unwrap_or_else(Err).or_else(|e| {
                if e.kind() != std::io::ErrorKind::PermissionDenied || !is_local(path, &self.local) {
                    return Err(e);
                }
                let opened = open()?;
                closed = true;
                Ok(opened)
            }),
            None => open(),
        };
        // Отметка снимается до чтения: изменится файл во время него — изменится и она.
        let mark = opened.as_ref().ok().and_then(|(file, _)| marks.of(path, file));
        if let Ok((_, size)) = &opened
            && let Some(mark) = &mark
            && let Some(known) = self.engine.recheck(ctx, path, mark, *size, item.contents)
        {
            self.count(ctx, item, closed, known);
            return 0;
        }
        let opening = started.elapsed();
        let mut reading = Duration::ZERO;
        let scanned = opened.and_then(|(mut file, size)| {
            if size > MAP_FROM && size <= ctx.max_file_size
                && let Some(s) = self.engine.scan_mapped(ctx, scanners, Some(pool), path, &mut file, size, item.contents, mark.clone())?
            {
                return Ok((s, size));
            }
            if size > ctx.max_file_size {
                return self.engine.scan_huge(ctx, scanners, Some(pool), path, &mut file, mark, &mut || share.grow(HUGE_PART as u64)).map(|s| (s, size));
            }
            share.grow(size);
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
            // Или стал ссылкой на самого себя (ERROR_CANT_RESOLVE_FILENAME): файла за ней нет.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound || (cfg!(windows) && e.raw_os_error() == Some(1921)) => {
                self.update(false, |j| {
                    j.listed = j.listed.saturating_sub(1);
                    j.total = j.total.map(|t| t.saturating_sub(1));
                });
                return 0;
            }
            Err(_) if ctx.cancelled() => return 0,
            Err(e) => {
                tracing::debug!(path = %path.display(), error = %e, "файл не проверен");
                self.miss(Missed { path: path.clone(), closed: item.closed, why: why(&e) });
                return 0;
            }
        };
        if started.elapsed() > SLOW_FILE {
            tracing::debug!(path = %path.display(), ?opening, ?reading, took = ?started.elapsed(), mib = read >> 20, "долгий файл");
        }
        self.count(ctx, item, closed, scanned);
        read
    }

    /// Чистый файл, который не менялся с прошлой проверки. Спрашивается только отметка
    /// журнала: стоит открыть файл на чтение — и его начнёт проверять Defender, а это в
    /// десять раз дольше. О находках здесь речи нет, поэтому неважно, чей это файл; но
    /// выбранное вручную по-прежнему открывается только с правами пользователя.
    #[cfg(windows)]
    fn unchanged(&self, ctx: &ScanContext, marks: &Marks, item: &Item) -> Option<Scanned> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES};
        if ctx.memory.as_ref()?.is_empty() || !is_local(&item.path, &self.local) {
            return None;
        }
        let file = std::fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(&item.path).ok()?;
        let meta = file.metadata().ok().filter(|m| m.is_file())?;
        let mark = marks.of(&item.path, &file)?;
        let known = self.engine.recheck(ctx, &item.path, &mark, meta.len(), item.contents)?;
        let report = &known.report;
        (!report.results.iter().any(|r| r.matched()) && report.archive.as_ref().is_none_or(|a| a.complete())).then_some(known)
    }

    #[cfg(not(windows))]
    fn unchanged(&self, _: &ScanContext, _: &Marks, _: &Item) -> Option<Scanned> {
        None
    }

    /// Учитывает проверенный файл: счётчики, находки, тревоги.
    fn count(&self, ctx: &ScanContext, item: &Item, closed: bool, Scanned { report, unchanged, .. }: Scanned) {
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
        } else if counted || !detected {
            self.refute(ctx, item, closed, &report);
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
                if !closed && j.unchecked_archives.len() < MAX_UNCHECKED_ARCHIVES {
                    j.unchecked_archives.push((path.clone(), why));
                }
            }
            if let Some(why) = note {
                j.notes_total += 1;
                if !closed && j.notes.len() < MAX_SCAN_NOTES {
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
fn drive_roots<'a>(drives: &[PathBuf], token: Option<&Arc<ClientToken>>, own: &[PathBuf]) -> Vec<Root<'a>> {
    let root = |path, depth| Root { path, depth, extensions: None, contents: true, token: token.cloned(), except: own.to_vec(), closed: false };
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
            // Закрытую папку обход целиком дочитает правами службы.
            out.push(root(dir, if inner.is_ok() { 0 } else { usize::MAX }));
            next.extend(inner.unwrap_or_default().into_iter().filter(|p| !one_of(p, own)));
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
    own: &[PathBuf],
) -> Vec<Root<'a>> {
    let inbox = |path: PathBuf, token: Option<Arc<ClientToken>>| Root {
        path,
        depth: QUICK_DEPTH,
        extensions: Some(all),
        contents: true,
        token,
        except: Vec::new(),
        closed: false,
    };
    let home = |path: PathBuf, depth, token: Option<Arc<ClientToken>>, except| Root {
        path,
        depth,
        extensions: Some(runnable),
        contents: false,
        token,
        except,
        closed: false,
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
        out.push(inbox(windows.join("Temp"), shared()));
    }
    out.extend(var("ProgramData").map(|p| home(p, QUICK_DEPTH, shared(), own.to_vec())));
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
            use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN, THREAD_PRIORITY_BELOW_NORMAL, MEMORY_PRIORITY_INFORMATION, MEMORY_PRIORITY_LOW, SetThreadInformation, ThreadMemoryPriority};
            // Когда памяти мало, система первыми заберёт страницы проверяемых файлов.
            let low = MEMORY_PRIORITY_INFORMATION { MemoryPriority: MEMORY_PRIORITY_LOW };
            SetThreadInformation(GetCurrentThread(), ThreadMemoryPriority, (&raw const low).cast(), size_of_val(&low) as u32);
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
        let item = |size, contents| Item { path: PathBuf::from(format!("{size}")), size, contents, image: false, streams: false, token: None, closed: false };
        let mb = 1024 * 1024;
        let queue = Queue::new();
        queue.push(vec![item(1, true), item(20 * mb, true), item(50 * mb, false)]);
        queue.push(vec![item(90 * mb, true), item(2, true)]);
        let budget = Budget::new(SMALL_SHARE + 120 * mb);
        let size = |n: &Next<'_>| if let Next::File(i, _) = n { i.size } else { 0 };
        let first = queue.pop(0, &budget, u64::MAX);
        assert_eq!(size(&first), 1, "обычные файлы — в исходном порядке");
        let big = queue.pop(1, &budget, u64::MAX);
        assert_eq!(size(&big), 90 * mb);
        assert_eq!(size(&queue.pop(1, &budget, u64::MAX)), 50 * mb, "большому не хватило памяти — идёт обычный");
        assert_eq!(size(&queue.pop(1, &budget, u64::MAX)), 2);
        assert!(matches!(queue.pop(0, &budget, u64::MAX), Next::Later));
        drop((first, big));
        queue.push(vec![item(30 * mb, true)]);
        assert_eq!(size(&queue.pop(0, &budget, u64::MAX)), 20 * mb, "остальные потоки берут меньшие из больших");
        assert_eq!(size(&queue.pop(1, &budget, u64::MAX)), 30 * mb);
        assert!(matches!(queue.pop(1, &budget, u64::MAX), Next::Later), "список ещё собирается");
        drop(Filling(&queue));
        assert!(matches!(queue.pop(1, &budget, u64::MAX), Next::Nothing));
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

    fn collected(plan: &Plan, local: &[PathBuf]) -> (Vec<Item>, Vec<Missed>) {
        let all = Mutex::new((Vec::new(), Vec::new()));
        Runner::collect(plan, &AtomicBool::new(false), local, &|items, missed| {
            let mut all = lock(&all);
            all.0.extend(items);
            all.1.extend(missed);
        });
        all.into_inner().unwrap()
    }

    /// Папку закрывает не от всех, а от «пользователя»: правами службы здесь служит
    /// обычный токен теста, а пользователем — он же, но с низким уровнем целостности.
    #[test]
    #[cfg(windows)]
    fn folders_closed_to_the_user_are_read_by_the_service_without_naming_files() {
        let dir = std::env::temp_dir().join(format!("heimdall-closed-{}", uuid::Uuid::new_v4()));
        let closed = dir.join("closed");
        std::fs::create_dir_all(closed.join("inner")).unwrap();
        std::fs::write(dir.join("open.txt"), b"x").unwrap();
        std::fs::write(closed.join(r"inner\secret.txt"), b"x").unwrap();
        // Запрет чтения с более низкого уровня целостности (NR), наследуемый.
        crate::win::security::label_for_tests(&closed, "S:(ML;OICI;NRNWNX;;;ME)").unwrap();
        let token = Arc::new(ClientToken::low_for_tests().unwrap());
        let denied = token.run_as(|| std::fs::read_dir(&closed).map(drop)).unwrap().unwrap_err();
        assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
        let plan = Plan::Path { root: dir.clone(), token };
        let name = |i: &Item| (i.path.file_name().unwrap().to_string_lossy().into_owned(), i.closed);

        let (items, missed) = collected(&plan, &[]);
        assert_eq!(items.iter().map(name).collect::<Vec<_>>(), [("open.txt".to_owned(), false)]);
        assert_eq!(missed.len(), 1, "без права службы папка — в пропущенных");
        assert!(missed[0].path == closed && !missed[0].closed);

        let (items, missed) = collected(&plan, std::slice::from_ref(&dir));
        let mut names: Vec<_> = items.iter().map(name).collect();
        names.sort();
        assert_eq!(names, [("open.txt".to_owned(), false), ("secret.txt".to_owned(), true)]);
        assert!(missed.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn share_grows_only_after_giving_its_own_back() {
        let budget = Budget::new(100);
        let (mut a, mut b) = (budget.take(40), budget.take(40));
        a.grow(10);
        assert_eq!(*lock(&budget.used), 80, "меньше не бывает");
        std::thread::scope(|scope| {
            let both = [scope.spawn(move || a.grow(90)), scope.spawn(move || b.grow(90))];
            both.into_iter().for_each(|t| t.join().unwrap());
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
        std::fs::create_dir_all(dir.join("own")).unwrap();
        std::fs::write(dir.join(r"own\rules.yar"), b"x").unwrap();
        let plan = Plan::Quick {
            images: vec![dir.join("top.txt")],
            profiles: vec![],
            extensions: HashSet::new(),
            shared_as: None,
            drives: vec![dir.clone()],
            own: vec![dir.join("own")],
        };
        let (items, missed) = collected(&plan, &[]);
        let mut names: Vec<_> =
            items.iter().filter_map(|i| i.path.strip_prefix(&dir).ok()).map(|p| p.to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, [r"a:hidden", r"a\b\c\d\deep.dat", r"a\b\two.bin", r"a\one", "top.txt"]);
        let top = items.iter().find(|i| i.path.ends_with("top.txt")).unwrap();
        assert!(top.image && top.streams && top.contents, "программа из процессов остаётся программой");
        assert!(missed.is_empty());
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
        let root = |path: PathBuf, depth, extensions, except| Root { path, depth, extensions, contents: false, token: None, except, closed: false };
        let files = |root: &Root<'_>| {
            let mut out = Vec::new();
            walk(root, &cancel, &mut |f| out.extend(f.files));
            out
        };
        let out = files(&root(dir.clone(), 1, Some(&exe), vec![]));
        let mut names: Vec<_> = out.iter().map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, ["one.exe", "top.exe"]);

        let out = files(&root(dir.clone(), 3, Some(&exe), vec![dir.join("A")]));
        assert_eq!(out.len(), 1, "исключённая папка: {out:?}");

        let out = files(&root(dir.join("top.exe"), 0, None, vec![]));
        assert_eq!(out.len(), 1, "одиночный файл");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
