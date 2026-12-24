//! Содержимое архивов (ZIP, 7z, RAR, CAB), образов дисков (ISO, UDF), установщиков
//! (MSI, NSIS) и архивов, вложенных в программы, для мульти-скана.
//!
//! Архив — недоверенные данные, а разбирает их служба с правами SYSTEM, поэтому:
//! * все распаковщики — на Rust без `unsafe` в разборе форматов;
//! * распаковка только в память, на диск ничего не пишется, пути из архива нигде
//!   не открываются — они нужны лишь для показа;
//! * ограничены объём распакованного, размер одного файла, число файлов, глубина
//!   вложенности, память словарей и время: «zip-бомба» остановит проверку архива,
//!   а не службу;
//! * паника распаковщика перехватывается вызывающим ([`super::ScanEngine`]).
//!
//! Чего не проверили (пароль, лимит, повреждение), попадает в отчёт: молча
//! считать такой архив чистым нельзя.

use std::borrow::Cow;
use std::io::{Cursor, Read};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use heimdall_core::scan::{ArchiveScan, ArchiveStop};
use memchr::memmem;

mod bytes;
mod bzip2;
mod cab;
mod chunks;
mod embedded;
mod image;
mod inflate;
mod msi;
mod nsis;

/// Записей в оглавлении, которое ещё разбираем: само оглавление тоже занимает память.
const MAX_DIRECTORY: usize = 1_000_000;
/// Обычная вложенность установщика в архиве: ZIP → программа → CAB → MSI → CAB.
const MAX_DEPTH: usize = 5;
/// Сколько библиотеки берут сверх самого словаря.
const DICTIONARY_SPARE: u64 = 16 * 1024 * 1024;
/// Столько памяти оставляем другим программам, раскрывая архив с огромным словарём.
const LEFT_FREE: u64 = 512 * 1024 * 1024;
/// Сколько ждём, пока память освободится.
const MEMORY_WAIT: Duration = Duration::from_secs(60);
/// Такие архивы раскрываются по одному на всю службу.
static HUGE_DICTIONARY: Mutex<()> = Mutex::new(());
/// Длина имени файла в отчёте.
const MAX_NAME: usize = 260;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Zip,
    SevenZip,
    Rar,
    Cab,
    /// Образ диска: ISO 9660, Joliet, UDF.
    Image,
    /// Пакет Windows Installer.
    Msi,
    /// Установщик NSIS.
    Nsis,
}

/// Что внутри файла можно распаковать и где оно лежит.
///
/// Программа (`MZ`) может нести несколько архивов. Образ диска узнаётся отдельно: его
/// первые 32 КиБ свободны, и там бывает заголовок другого формата.
pub fn containers(data: &[u8]) -> Vec<(Kind, Range<usize>)> {
    let mut out = match detect(data) {
        Some(kind) => vec![(kind, 0..data.len())],
        None if data.starts_with(b"MZ") => embedded::find(data),
        None => Vec::new(),
    };
    if image::detect(data) {
        out.push((Kind::Image, 0..data.len()));
    }
    out
}

/// Диск или его образ: тысячи файлов подряд. Слова из разных файлов складываются в нём в
/// любое правило, поэтому совпадение по сырым данным ничего не значит.
pub fn is_disk(data: &[u8]) -> bool {
    const VIRTUAL: [&[u8]; 5] = [b"vhdxfile", b"conectix", b"KDMV", b"QFI\xFB", b"<<< "];
    (binary(data) && VIRTUAL.iter().any(|m| data.starts_with(m))) || image::detect(data)
}

/// Нулевые байты в начале есть у любого двоичного формата, а в сценарии им не место:
/// иначе он прикрылся бы чужой сигнатурой в первой строке.
pub fn binary(data: &[u8]) -> bool {
    data[..data.len().min(512)].contains(&0)
}

/// Сжатый архив: его сырые байты случайны, а файлы внутри проверяются отдельно.
pub fn is_packed(data: &[u8]) -> bool {
    binary(data) && matches!(detect(data), Some(Kind::Zip | Kind::SevenZip | Kind::Rar | Kind::Cab))
}

/// Хранилище Git: каждый кусок в нём сжат отдельно, поэтому сырые байты так же случайны.
/// Сами файлы лежат рядом, в рабочей папке, и проверяются там.
pub fn is_git_pack(data: &[u8]) -> bool {
    // Дальше номер версии: бывает только вторая и третья.
    [b"PACK\0\0\0\x02", b"PACK\0\0\0\x03"].iter().any(|m| data.starts_with(*m))
}

/// База SQLite или журнал её изменений (WAL).
pub fn is_database(data: &[u8]) -> bool {
    [&b"SQLite format 3\0"[..], b"\x37\x7F\x06\x82\0", b"\x37\x7F\x06\x83\0"].iter().any(|m| data.starts_with(m))
}

/// Снимок памяти Windows — всей системы или одной программы. В нём обрывки всего, что
/// было в памяти, в том числе баз антивирусов, а запустить его нельзя.
pub fn is_memory_dump(data: &[u8]) -> bool {
    // За именем формата идут его версия и у снимка программы — число разделов.
    let system = [b"PAGEDU64", b"PAGEDUMP"].iter().any(|m| data.starts_with(*m)) && data.get(8..12) == Some(&[0x0F, 0, 0, 0]);
    system || (data.starts_with(b"MDMP\x93\xA7") && data.get(10..12) == Some(&[0, 0]))
}

/// Архив по сигнатуре в начале: расширению верить нельзя.
fn detect(data: &[u8]) -> Option<Kind> {
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        Some(Kind::Zip)
    } else if data.starts_with(b"7z\xBC\xAF\x27\x1C") {
        Some(Kind::SevenZip)
    } else if data.starts_with(b"Rar!\x1A\x07") {
        Some(Kind::Rar)
    } else if data.starts_with(b"MSCF\0\0\0\0") {
        Some(Kind::Cab)
    } else if msi::probe(data) {
        Some(Kind::Msi)
    } else {
        None
    }
}

pub struct Limits {
    /// Файл внутри архива крупнее не проверяется — как и обычный файл.
    pub max_member: u64,
    pub max_total: u64,
    /// Файлов в одном архиве вместе с вложенными.
    pub max_members: u64,
    /// Сколько распакованных данных держим одновременно (архив в архиве держит оба).
    pub max_held: u64,
    /// Память словаря распаковщика. Архив со словарём больше не читается.
    pub max_dictionary: u64,
    /// Сколько памяти свободно. Если известно, 7z с большим словарём всё же раскрывается —
    /// когда она есть.
    pub free_memory: Option<fn() -> u64>,
    pub deadline: Instant,
    pub cancel: Arc<AtomicBool>,
}

/// Данные файла из архива. Распакованное можно передать другому потоку без копирования.
pub enum Bytes<'d> {
    Shared(Arc<Vec<u8>>),
    /// Лежит несжатым внутри самого архива.
    Borrowed(&'d [u8]),
}

impl std::ops::Deref for Bytes<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Shared(d) => d,
            Self::Borrowed(d) => d,
        }
    }
}

impl Bytes<'_> {
    pub fn to_shared(&self) -> Arc<Vec<u8>> {
        match self {
            Self::Shared(d) => Arc::clone(d),
            Self::Borrowed(d) => Arc::new(d.to_vec()),
        }
    }
}

/// Что делать с содержимым архива.
pub trait Visitor {
    /// Проверить файл. `name` — путь внутри архива.
    fn file(&mut self, name: &str, data: &Bytes<'_>);

    /// Проверить файл, который в память не помещается: дочитать до конца. `true` — внутри
    /// тоже архив, но зайти в него по потоку нельзя.
    fn huge(&mut self, name: &str, data: &mut dyn Read) -> std::io::Result<bool>;

    /// Файлу можно верить целиком: внутрь него заходить незачем.
    fn trusted(&self, _data: &[u8]) -> bool {
        false
    }
}

/// Обход архива с общим на все уровни вложенности бюджетом.
pub struct Walker<'a> {
    limits: Limits,
    /// Сколько ещё можно распаковать.
    left: u64,
    held: u64,
    pub scan: ArchiveScan,
    visitor: &'a mut dyn Visitor,
    /// Сам файл архива, если он отображён в память: библиотека RAR иначе скопирует его.
    pub source: Option<std::fs::File>,
    /// Не хватило памяти: в другой раз результат может быть иным.
    pub starved: bool,
    /// Архив с огромным словарём уже раскрывает этот обход: он может лежать в таком же.
    alone: bool,
}

/// Чем кончилось чтение одного файла.
enum Member<'d> {
    Data(Cow<'d, [u8]>),
    /// Больше лимита на один файл.
    TooBig,
    /// Не распаковался.
    Broken,
    /// Проверку архива пора прекращать (причина уже записана).
    Stop,
}

/// Прерывает чтение по времени и отмене: одна запись может распаковываться долго.
struct Guarded<'r, R: Read + ?Sized> {
    inner: &'r mut R,
    deadline: Instant,
    cancel: &'r AtomicBool,
}

impl<R: Read + ?Sized> Read for Guarded<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) || Instant::now() >= self.deadline {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        self.inner.read(buf)
    }
}

/// Наибольший словарь архива 7z: заявленный и сколько памяти он займёт на деле. Память
/// растёт вместе с распакованным, поэтому больше самих данных она не бывает.
fn huge_dictionary(archive: &sevenz_rust2::Archive) -> (u64, u64) {
    use sevenz_rust2::EncoderMethod;
    let of = |c: &sevenz_rust2::Coder| match (c.encoder_method_id(), c.properties()) {
        (EncoderMethod::ID_LZMA2, [40, ..]) => u64::from(u32::MAX),
        (EncoderMethod::ID_LZMA2, [bits @ 0..40, ..]) => u64::from(2 | (bits & 1)) << (bits / 2 + 11),
        (EncoderMethod::ID_LZMA, [_, a, b, c, d, ..]) => u64::from(u32::from_le_bytes([*a, *b, *c, *d])),
        _ => 0,
    };
    archive.blocks.iter().fold((0, 0), |(declared, need), b| {
        let dictionary = b.coders.iter().map(of).max().unwrap_or(0);
        (declared.max(dictionary), need.max(dictionary.min(b.get_unpack_size())))
    })
}

impl<'a> Walker<'a> {
    pub fn new(limits: Limits, visitor: &'a mut dyn Visitor) -> Self {
        Self { left: limits.max_total, limits, held: 0, scan: ArchiveScan::default(), visitor, source: None, starved: false, alone: false }
    }

    pub fn run(&mut self, containers: &[(Kind, Range<usize>)], data: &[u8]) {
        self.walk_all(containers, data, "", 1);
    }

    fn walk_all(&mut self, containers: &[(Kind, Range<usize>)], data: &[u8], prefix: &str, depth: usize) {
        for (kind, range) in containers {
            if self.expired() {
                return;
            }
            self.walk(*kind, &data[range.clone()], prefix, depth);
        }
    }

    fn stop(&mut self, why: ArchiveStop) {
        // Первая причина точнее последующих.
        self.scan.stopped.get_or_insert(why);
    }

    fn expired(&mut self) -> bool {
        if self.limits.cancel.load(Ordering::Relaxed) || Instant::now() >= self.limits.deadline {
            self.stop(ArchiveStop::Time);
        }
        self.halted()
    }

    /// Дальше идти нельзя ни на одном уровне. Повреждённый или слишком глубокий
    /// вложенный архив остальным файлам не мешает.
    fn halted(&self) -> bool {
        matches!(self.scan.stopped, Some(ArchiveStop::TotalSize | ArchiveStop::MemberCount | ArchiveStop::Time))
    }

    fn walk(&mut self, kind: Kind, data: &[u8], prefix: &str, depth: usize) {
        if depth > MAX_DEPTH {
            return self.stop(ArchiveStop::Depth);
        }
        match kind {
            Kind::Zip => self.zip(data, prefix, depth),
            Kind::SevenZip => self.seven_zip(data, prefix, depth),
            Kind::Rar => self.rar(data, prefix, depth),
            Kind::Cab => self.cab(data, prefix, depth),
            Kind::Image => self.image(data, prefix, depth),
            Kind::Msi => self.msi(data, prefix, depth),
            Kind::Nsis => self.nsis(data, prefix, depth),
        }
    }

    /// Сколько байт можно прочитать из очередного файла.
    fn allowance(&self) -> u64 {
        self.limits.max_member.min(self.left).min(self.limits.max_held.saturating_sub(self.held))
    }

    /// Читает файл, не веря заявленному размеру.
    fn read(&mut self, r: &mut (impl Read + ?Sized), size: u64) -> Member<'static> {
        let cap = self.allowance();
        let mut out = Vec::new();
        // Иначе буфер растёт удвоением и большой файл занимает втрое больше своего размера.
        _ = out.try_reserve_exact(size.min(cap) as usize + 1);
        let mut guarded = Guarded { inner: r, deadline: self.limits.deadline, cancel: &self.limits.cancel };
        let res = (&mut guarded).take(cap + 1).read_to_end(&mut out);
        let n = out.len() as u64;
        self.left = self.left.saturating_sub(n);
        match res {
            Err(_) if self.expired() => Member::Stop,
            Err(_) => Member::Broken,
            Ok(_) if n > cap => {
                if self.left == 0 {
                    self.stop(ArchiveStop::TotalSize);
                    Member::Stop
                } else {
                    Member::TooBig
                }
            }
            Ok(_) => Member::Data(Cow::Owned(out)),
        }
    }

    /// Файл больше лимита: проверяется потоком, по частям. Первое — идти ли дальше, второе —
    /// прочитан ли он.
    fn huge(&mut self, r: &mut dyn Read, size: u64, name: &str, prefix: &str) -> (bool, bool) {
        let cap = self.left;
        if size > cap {
            self.stop(ArchiveStop::TotalSize);
            return (false, false);
        }
        let mut guarded = Guarded { inner: r, deadline: self.limits.deadline, cancel: &self.limits.cancel };
        let mut data = (&mut guarded).take(cap.saturating_add(1));
        let result = self.visitor.huge(&format!("{prefix}{}", clean_name(name)), &mut data);
        let read = cap.saturating_add(1) - data.limit();
        self.left = cap.saturating_sub(read);
        if read > cap {
            self.stop(ArchiveStop::TotalSize);
        }
        if self.expired() {
            return (false, false);
        }
        match result {
            Ok(nested) => {
                self.scan.checked += 1;
                self.scan.skipped += u64::from(nested);
            }
            Err(_) => self.scan.skipped += 1,
        }
        (true, result.is_ok())
    }

    /// То же, но файл лежит внутри архива несжатым: в него можно и зайти.
    fn huge_slice(&mut self, data: &[u8], name: &str, prefix: &str, depth: usize) -> bool {
        let skipped = self.scan.skipped;
        let (go_on, read) = self.huge(&mut &*data, data.len() as u64, name, prefix);
        if go_on && read {
            let inner = containers(data);
            self.scan.skipped = skipped;
            if !inner.is_empty() && !self.visitor.trusted(data) {
                self.walk_all(&inner, data, &format!("{prefix}{} › ", clean_name(name)), depth + 1);
            }
        }
        go_on && !self.expired()
    }

    /// Передаёт файл сканеру и заходит внутрь, если это тоже архив. `false` — хватит.
    fn member(&mut self, member: Member<'_>, name: &str, prefix: &str, depth: usize) -> bool {
        let data = match member {
            // Данные из образа не копируются и памяти не добавляют.
            Member::Data(Cow::Borrowed(d)) => Bytes::Borrowed(d),
            Member::Data(Cow::Owned(d)) => Bytes::Shared(Arc::new(d)),
            Member::TooBig | Member::Broken => {
                self.scan.skipped += 1;
                return !self.halted();
            }
            Member::Stop => return false,
        };
        let full = format!("{prefix}{}", clean_name(name));
        self.scan.checked += 1;
        self.visitor.file(&full, &data);
        let inner = containers(&data);
        if !inner.is_empty() && !self.visitor.trusted(&data) && !self.expired() {
            let held = if matches!(data, Bytes::Shared(_)) { data.len() as u64 } else { 0 };
            self.held += held;
            self.walk_all(&inner, &data, &format!("{full} › "), depth + 1);
            self.held -= held;
        }
        !self.expired()
    }

    /// Учитывает очередную запись; `false` — файлов слишком много или вышло время.
    fn admit(&mut self) -> bool {
        if self.scan.checked + self.scan.encrypted + self.scan.skipped >= self.limits.max_members {
            self.stop(ArchiveStop::MemberCount);
        }
        !self.expired()
    }

    fn zip(&mut self, data: &[u8], prefix: &str, depth: usize) {
        if memmem::find_iter(data, b"PK\x01\x02").take(MAX_DIRECTORY + 1).count() > MAX_DIRECTORY {
            return self.stop(ArchiveStop::MemberCount);
        }
        let Ok(mut zip) = zip::ZipArchive::new(Cursor::new(data)) else { return self.stop(ArchiveStop::Damaged) };
        for i in 0..zip.len() {
            // Без распаковки: только имя и признаки.
            let (name, encrypted) = match zip.by_index_raw(i) {
                Ok(f) if f.is_dir() => continue,
                Ok(f) => (f.name().map(|n| n.into_owned()).unwrap_or_default(), f.encrypted()),
                Err(_) => {
                    self.scan.skipped += 1;
                    continue;
                }
            };
            if !self.admit() {
                return;
            }
            if encrypted {
                self.scan.encrypted += 1;
                continue;
            }
            let member = match zip.by_index(i) {
                Ok(mut f) => {
                    let size = f.size();
                    if size > self.allowance() {
                        let stored = f.compression() == zip::CompressionMethod::Stored && f.compressed_size() == size;
                        let place = f.data_start().filter(|_| stored).and_then(|s| usize::try_from(s).ok());
                        let go_on = match place.and_then(|s| data.get(s..s.checked_add(size as usize)?)) {
                            Some(d) => self.huge_slice(d, &name, prefix, depth),
                            None => self.huge(&mut f, size, &name, prefix).0,
                        };
                        if !go_on {
                            return;
                        }
                        continue;
                    }
                    self.read(&mut f, size)
                }
                Err(_) => Member::Broken,
            };
            if !self.member(member, &name, prefix, depth) {
                return;
            }
        }
    }

    /// Ждёт очереди и `need` байт свободной памяти.
    fn reserve(&mut self, need: u64) -> Option<Option<MutexGuard<'static, ()>>> {
        let free = self.limits.free_memory?;
        let until = self.limits.deadline.min(Instant::now() + MEMORY_WAIT);
        let mut turn = None;
        loop {
            if turn.is_none() && !self.alone {
                turn = match HUGE_DICTIONARY.try_lock() {
                    Ok(g) => Some(g),
                    Err(TryLockError::Poisoned(p)) => Some(p.into_inner()),
                    Err(TryLockError::WouldBlock) => None,
                };
            }
            let ours = self.alone || turn.is_some();
            if ours && free() >= need.saturating_add(LEFT_FREE) {
                return Some(turn);
            }
            // Пока очередь занята, ждём столько, сколько дано на архив.
            let until = if ours { until } else { self.limits.deadline };
            if self.limits.cancel.load(Ordering::Relaxed) || Instant::now() >= until {
                self.starved = true;
                return None;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn seven_zip(&mut self, data: &[u8], prefix: &str, depth: usize) {
        use sevenz_rust2::{ArchiveReader, Password};
        let open = |dictionary: u64| {
            ArchiveReader::new_with_memory_limit(Cursor::new(data), Password::empty(), ((dictionary + DICTIONARY_SPARE) / 1024) as usize)
        };
        let mut reader = open(self.limits.max_dictionary);
        let huge = reader.as_ref().ok().map(|r| huge_dictionary(r.archive())).filter(|(declared, _)| *declared > self.limits.max_dictionary);
        if let Some((declared, need)) = huge
            && let Some(turn) = self.reserve(need)
        {
            reader = open(declared);
            let before = std::mem::replace(&mut self.alone, true);
            self.seven_zip_entries(reader, prefix, depth);
            self.alone = before;
            drop(turn);
            return;
        }
        self.seven_zip_entries(reader, prefix, depth);
    }

    fn seven_zip_entries(&mut self, reader: Result<sevenz_rust2::ArchiveReader<Cursor<&[u8]>>, sevenz_rust2::Error>, prefix: &str, depth: usize) {
        use sevenz_rust2::{EntryDecision, Error};
        let mut reader = match reader {
            Ok(r) => r,
            // Зашифровано само оглавление: не видно даже имён.
            Err(Error::PasswordRequired | Error::MaybeBadPassword(_)) => {
                self.scan.encrypted += 1;
                return;
            }
            Err(_) => return self.stop(ArchiveStop::Damaged),
        };
        reader.set_thread_count(1);
        let files = &reader.archive().files;
        if files.len() > MAX_DIRECTORY {
            return self.stop(ArchiveStop::MemberCount);
        }
        let encrypted = (0..files.len()).filter(|&i| reader.archive().is_file_encrypted(i)).count() as u64;
        let total = files.iter().filter(|f| f.has_stream && !f.is_directory).count() as u64;
        let (before, mut seen) = (self.scan.skipped, 0u64);
        let result = reader.for_each_entries_with_decision(|entry, r| {
            if entry.is_directory || !entry.has_stream {
                return Ok(EntryDecision::Continue);
            }
            seen += 1;
            if !self.admit() {
                return Ok(EntryDecision::Stop);
            }
            let (go_on, broken) = if entry.size > self.allowance() {
                let (go_on, read) = self.huge(r, entry.size, &entry.name, prefix);
                (go_on, !read)
            } else {
                let member = self.read(r, entry.size);
                let broken = matches!(member, Member::Broken);
                (self.member(member, &entry.name, prefix, depth), broken)
            };
            Ok(match (go_on, broken) {
                (false, _) => EntryDecision::Stop,
                // Следующие файлы блока зависят от этого.
                (true, true) => EntryDecision::SkipBlock,
                (true, false) => EntryDecision::Continue,
            })
        });
        if self.halted() {
            return;
        }
        self.scan.encrypted += encrypted;
        let unread = total.saturating_sub(seen + encrypted);
        if unread > 0 {
            self.scan.skipped += unread;
        }
        if result.is_err() && encrypted == 0 && self.scan.skipped == before {
            self.stop(ArchiveStop::Damaged);
        }
    }

    fn rar(&mut self, data: &[u8], prefix: &str, depth: usize) {
        use rars::{ArchiveReadOptions, ArchiveReader, Error};
        let options = ArchiveReadOptions::new()
            .with_max_header_count(MAX_DIRECTORY as u64)
            .with_max_reader_workspace_bytes(self.limits.max_dictionary * 2)
            .with_max_rar50_dictionary_bytes(self.limits.max_dictionary)
            .with_threads(1);
        let source = self.source.take_if(|_| depth == 1);
        let parsed = match source {
            Some(file) => ArchiveReader::read_reader_with_options(file, options),
            None => ArchiveReader::read_with_options(data, options),
        };
        let archive = match parsed {
            Ok(a) => a,
            Err(Error::NeedPassword) => {
                self.scan.encrypted += 1;
                return;
            }
            Err(_) => return self.stop(ArchiveStop::Damaged),
        };
        let (mut wanted, mut big) = (Vec::new(), Vec::new());
        let mut names = Vec::new();
        for (i, m) in archive.members().enumerate() {
            names.push(m.meta.name_lossy());
            if !m.meta.has_payload() {
                continue;
            }
            if m.meta.is_encrypted {
                self.scan.encrypted += 1;
            } else if m.meta.is_split_before || m.meta.is_split_after {
                // Продолжение в другом томе.
                self.scan.skipped += 1;
            } else if m.meta.unpacked_size > self.allowance() {
                big.push((i, m.meta.unpacked_size));
            } else {
                wanted.push(i);
            }
        }
        for (index, size) in big {
            if !self.admit() {
                return;
            }
            let options = options.with_max_member_output_bytes(self.left).with_max_total_output_bytes(self.left).with_solid_skip_budget(self.left);
            let (mut writer, mut reader) = chunks::pipe();
            let failed = Arc::clone(&writer.failed);
            let archive = &archive;
            let go_on = std::thread::scope(|s| {
                s.spawn(move || {
                    let mut at = 0;
                    let mut out = Some(writer.take());
                    let result = archive.extract_with_control(options, |_| {
                        at += 1;
                        Ok(match (at - 1).cmp(&index) {
                            std::cmp::Ordering::Less => rars::ExtractionDecision::Skip,
                            std::cmp::Ordering::Equal => out.take().map_or(rars::ExtractionDecision::Stop, |w| rars::ExtractionDecision::Extract(Box::new(w))),
                            std::cmp::Ordering::Greater => rars::ExtractionDecision::Stop,
                        })
                    });
                    if result.is_err() {
                        failed.store(true, Ordering::Release);
                    }
                });
                let go_on = self.huge(&mut reader, size, &names[index], prefix).0;
                // Распаковка, которую больше некому читать, прекращается сама.
                drop(reader);
                go_on
            });
            if !go_on {
                return;
            }
        }
        if wanted.is_empty() {
            return;
        }
        let options = options.with_max_member_output_bytes(self.allowance()).with_max_total_output_bytes(self.left);
        let Ok(mut items) = archive.read_members_iter(&wanted, options) else { return self.stop(ArchiveStop::Damaged) };
        let mut done = 0u64;
        // Распаковка идёт в потоке библиотеки; выход из цикла её отменяет.
        loop {
            if !self.admit() {
                return;
            }
            let Some(item) = items.next() else { break };
            let (index, data) = match item {
                Ok(v) => v,
                Err(e) => {
                    if e.kind() == rars::ErrorKind::ResourceLimit && self.left < self.limits.max_member {
                        self.stop(ArchiveStop::TotalSize);
                    }
                    continue;
                }
            };
            done += 1;
            self.left = self.left.saturating_sub(data.len() as u64);
            let name = names.get(index).cloned().unwrap_or_default();
            if !self.member(Member::Data(Cow::Owned(data)), &name, prefix, depth) {
                return;
            }
        }
        self.scan.skipped += (wanted.len() as u64).saturating_sub(done);
    }

    /// Списывает байты с бюджета; `false` — бюджет кончился.
    fn spend(&mut self, bytes: u64) -> bool {
        if bytes > self.left {
            self.stop(ArchiveStop::TotalSize);
        }
        self.left = self.left.saturating_sub(bytes);
        !self.expired()
    }

    /// Папка CAB — один сжатый поток, в котором файлы лежат друг за другом. В памяти
    /// держится только текущий файл.
    fn cab(&mut self, data: &[u8], prefix: &str, depth: usize) {
        let Some(cabinet) = cab::parse(data) else { return self.stop(ArchiveStop::Damaged) };
        self.scan.skipped += cabinet.split;
        for folder in &cabinet.folders {
            let Some(mut blocks) = cab::Blocks::new(data, &cabinet, folder) else {
                self.scan.skipped += folder.files.len() as u64;
                continue;
            };
            let mut window = Vec::new();
            // Место начала `window` в распакованных данных папки.
            let mut base = 0u64;
            // Докуда данные уже списаны с бюджета вместе с файлами.
            let mut paid = 0u64;
            let mut ended = false;
            for file in &folder.files {
                if !self.admit() {
                    return;
                }
                if file.size > self.allowance() {
                    if file.size > self.left {
                        return self.stop(ArchiveStop::TotalSize);
                    }
                    self.scan.skipped += 1;
                    continue;
                }
                // Пропуск до начала файла, затем сам файл.
                while base < file.offset && !ended {
                    let drop = (file.offset - base).min(window.len() as u64);
                    window.drain(..drop as usize);
                    base += drop;
                    if !self.spend(base.saturating_sub(paid).min(drop)) {
                        return;
                    }
                    if base < file.offset {
                        ended = blocks.next_into(&mut window).is_none();
                    }
                }
                while (window.len() as u64) < file.size && !ended {
                    ended = blocks.next_into(&mut window).is_none();
                    if self.expired() {
                        return;
                    }
                }
                let member = match window.get(..file.size as usize) {
                    Some(d) if base == file.offset => Member::Data(Cow::Borrowed(d)),
                    _ => Member::Broken,
                };
                // Записи могут ссылаться на одни и те же данные: каждая проверка — расход.
                if matches!(member, Member::Data(_)) && !self.spend(file.size) {
                    return;
                }
                paid = paid.max(file.offset + file.size);
                self.held += window.len() as u64;
                let go_on = self.member(member, &file.name, prefix, depth);
                self.held -= window.len() as u64;
                if !go_on {
                    return;
                }
            }
        }
    }

    fn image(&mut self, data: &[u8], prefix: &str, depth: usize) {
        let image = image::parse(data, MAX_DIRECTORY);
        if !self.files(&image.files, data, &[], prefix, depth) {
            return;
        }
        if image.overflow {
            self.stop(ArchiveStop::MemberCount);
        } else if image.damaged {
            self.stop(ArchiveStop::Damaged);
        }
    }

    fn msi(&mut self, data: &[u8], prefix: &str, depth: usize) {
        let Some((files, small)) = msi::parse(data) else { return self.stop(ArchiveStop::Damaged) };
        self.files(&files, data, &small, prefix, depth);
    }

    /// Несжатые файлы внутри `data` или общего буфера `small`. `false` — хватит.
    fn files(&mut self, files: &[image::File], data: &[u8], small: &[u8], prefix: &str, depth: usize) -> bool {
        for file in files {
            if !self.admit() {
                return false;
            }
            let member = if file.size > self.left {
                self.stop(ArchiveStop::TotalSize);
                return false;
            } else if file.size > self.allowance() {
                let data = if file.separate { small } else { data };
                let go_on = match file.whole(data) {
                    Some(d) => self.huge_slice(d, &file.name, prefix, depth),
                    None => self.huge(&mut file.reader(data), file.size, &file.name, prefix).0,
                };
                if !go_on {
                    return false;
                }
                continue;
            } else {
                file.read(if file.separate { small } else { data }).map_or(Member::Broken, Member::Data)
            };
            if matches!(member, Member::Data(_)) && !self.spend(file.size) {
                return false;
            }
            if !self.member(member, &file.name, prefix, depth) {
                return false;
            }
        }
        true
    }

    /// Сценарий установщика: в нём видны команды, которые тот выполнит.
    fn script(&mut self, script: Vec<u8>, prefix: &str, depth: usize) -> bool {
        self.admit() && self.spend(script.len() as u64) && self.member(Member::Data(Cow::Owned(script)), "[NSIS]", prefix, depth)
    }

    fn nsis(&mut self, data: &[u8], prefix: &str, depth: usize) {
        let Some(installer) = nsis::Installer::open(data) else { return self.stop(ArchiveStop::Damaged) };
        // Место, до которого файлы дочитаны: по нему видно, все ли названные найдены.
        let (names, end) = if installer.solid {
            let Some((script, mut stream)) = installer.open_solid(self.limits.max_dictionary) else { return self.stop(ArchiveStop::Damaged) };
            let names = nsis::names(&script);
            if !self.script(script, prefix, depth) {
                return;
            }
            let mut at = 0u64;
            loop {
                let size = match nsis::read_len(&mut stream) {
                    Some(Some(size)) => u64::from(size),
                    Some(None) => break,
                    None => return self.stop(ArchiveStop::Damaged),
                };
                if !self.admit() {
                    return;
                }
                let member = if size > self.left {
                    return self.stop(ArchiveStop::TotalSize);
                } else if size > self.allowance() {
                    let (go_on, read) = self.huge(&mut (&mut stream).take(size), size, &nsis_name(&names, at), prefix);
                    if !go_on {
                        return;
                    }
                    if !read {
                        return self.stop(ArchiveStop::Damaged);
                    }
                    at += 4 + size;
                    continue;
                } else {
                    match self.read(&mut (&mut stream).take(size), size) {
                        Member::Data(d) if d.len() as u64 != size => return self.stop(ArchiveStop::Damaged),
                        Member::Broken => return self.stop(ArchiveStop::Damaged),
                        m => m,
                    }
                };
                if !self.member(member, &nsis_name(&names, at), prefix, depth) {
                    return;
                }
                at += 4 + size;
            }
            (names, at)
        } else {
            let Some((script, first)) = installer.open_separate(self.limits.max_dictionary) else { return self.stop(ArchiveStop::Damaged) };
            let names = nsis::names(&script);
            if !self.script(script, prefix, depth) {
                return;
            }
            let mut at = first;
            while installer.has_block(at) {
                let Some((packed, block, next)) = installer.block(at) else { return self.stop(ArchiveStop::Damaged) };
                if !self.admit() {
                    return;
                }
                let member = if packed {
                    let member = installer.unpack(block, self.limits.max_dictionary).map_or(Member::Broken, |mut r| self.read(&mut r, 0));
                    // Размер заранее не известен: крупный файл распаковывается ещё раз, потоком.
                    if matches!(member, Member::TooBig)
                        && let Some(mut r) = installer.unpack(block, self.limits.max_dictionary)
                    {
                        if !self.huge(&mut r, 0, &nsis_name(&names, (at - first) as u64), prefix).0 {
                            return;
                        }
                        at = next;
                        continue;
                    }
                    member
                } else if block.len() as u64 > self.allowance() {
                    if !self.huge_slice(block, &nsis_name(&names, (at - first) as u64), prefix, depth) {
                        return;
                    }
                    at = next;
                    continue;
                } else if self.spend(block.len() as u64) {
                    Member::Data(Cow::Borrowed(block))
                } else {
                    return;
                };
                if !self.member(member, &nsis_name(&names, (at - first) as u64), prefix, depth) {
                    return;
                }
                at = next;
            }
            (names, (at - first) as u64)
        };
        if installer.truncated || names.keys().any(|&place| u64::from(place) >= end) {
            self.stop(ArchiveStop::Damaged);
        }
    }
}

/// Имя файла установщика; у данных, на которые сценарий не ссылается, — место.
fn nsis_name(names: &std::collections::HashMap<u32, String>, at: u64) -> String {
    u32::try_from(at).ok().and_then(|at| names.get(&at).cloned()).unwrap_or_else(|| format!("#{at}"))
}

/// Имя из архива — чужой текст: без управляющих символов и смены направления
/// письма (иначе `отчёт‹RLO›fdp.exe` выглядит как `отчётexe.pdf`), разумной длины.
fn clean_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .take(MAX_NAME)
        .map(|c| match c {
            '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => '�',
            c if c.is_control() => '�',
            c => c,
        })
        .collect();
    if out.is_empty() {
        out.push('?');
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;
    use std::time::Duration;

    pub(crate) fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in files {
            w.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn zip_locked(name: &str, data: &[u8]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default().with_aes_encryption(zip::AesMode::Aes256, "infected");
        w.start_file(name, options).unwrap();
        w.write_all(data).unwrap();
        w.finish().unwrap().into_inner()
    }

    fn seven_zip_of(files: &[(&str, &[u8])], password: Option<(&str, bool)>) -> Vec<u8> {
        use sevenz_rust2::{encoder_options::AesEncoderOptions, ArchiveEntry, ArchiveWriter, EncoderMethod, Password};
        let mut w = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        if let Some((password, hide_names)) = password {
            w.set_content_methods(vec![AesEncoderOptions::new(Password::from(password)).into(), EncoderMethod::LZMA2.into()]);
            w.set_encrypt_header(hide_names);
        }
        for (name, data) in files {
            w.push_archive_entry(ArchiveEntry::new_file(name), Some(*data)).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn rar_of(files: &[(&str, &[u8])], password: Option<&str>) -> Vec<u8> {
        let mut b = rars::Builder::new(rars::ArchiveVersion::Rar50).password(password.map(|p| p.as_bytes().to_vec()));
        for (name, data) in files {
            b.add_bytes(name.as_bytes().to_vec(), data.to_vec(), None, None).unwrap();
        }
        b.to_bytes().unwrap()
    }

    fn limits() -> Limits {
        Limits {
            max_member: 1 << 20,
            max_total: 8 << 20,
            max_members: 20_000,
            max_held: 512 << 20,
            max_dictionary: 256 << 20,
            free_memory: None,
            deadline: Instant::now() + Duration::from_secs(60),
            cancel: Arc::default(),
        }
    }

    #[derive(Default)]
    struct Seen(Vec<(String, Vec<u8>)>);

    impl Visitor for Seen {
        fn file(&mut self, name: &str, data: &Bytes<'_>) {
            self.0.push((name.to_owned(), data.to_vec()));
        }

        fn huge(&mut self, name: &str, data: &mut dyn Read) -> std::io::Result<bool> {
            let mut all = Vec::new();
            data.read_to_end(&mut all)?;
            let nested = !containers(&all).is_empty();
            self.0.push((name.to_owned(), all));
            Ok(nested)
        }
    }

    #[test]
    fn huge_dictionary_needs_free_memory_but_no_more_than_the_data() {
        use sevenz_rust2::{encoder_options::Lzma2Options, ArchiveEntry, ArchiveWriter};
        let mut w = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        let mut options = Lzma2Options::from_level(1);
        options.set_dictionary_size(64 << 20);
        w.set_content_methods(vec![options.into()]);
        w.push_archive_entry(ArchiveEntry::new_file("a.txt"), Some(&b"hello"[..])).unwrap();
        let data = w.finish().unwrap().into_inner();
        let small = |free_memory| Limits { max_dictionary: 1 << 20, free_memory, ..limits() };

        let reader = sevenz_rust2::ArchiveReader::new(Cursor::new(&data[..]), sevenz_rust2::Password::empty()).unwrap();
        assert_eq!(huge_dictionary(reader.archive()), (64 << 20, 5));
        let (scan, seen) = walk(&data, small(None));
        assert_eq!((scan.skipped, seen.len()), (1, 0), "в защите на лету предел прежний");
        let (scan, seen) = walk(&data, small(Some(|| LEFT_FREE + 5)));
        assert_eq!((scan.skipped, seen.len()), (0, 1));

        let mut seen = Seen::default();
        let mut w = Walker::new(Limits { deadline: Instant::now() + Duration::from_millis(300), ..small(Some(|| LEFT_FREE)) }, &mut seen);
        w.run(&containers(&data), &data);
        assert!(w.starved && !w.scan.complete(), "памяти нет — в отчёте пропуск, а не «чисто»");
    }

    fn walk(data: &[u8], limits: Limits) -> (ArchiveScan, Vec<(String, Vec<u8>)>) {
        let mut seen = Seen::default();
        let mut w = Walker::new(limits, &mut seen);
        let found = containers(data);
        assert!(!found.is_empty(), "формат не распознан");
        w.run(&found, data);
        let scan = std::mem::take(&mut w.scan);
        drop(w);
        (scan, seen.0)
    }

    #[test]
    fn all_formats_are_unpacked() {
        let files: &[(&str, &[u8])] = &[("папка/a.txt", b"first"), ("b.exe", b"MZ second")];
        for (kind, data) in [
            (Kind::Zip, zip_of(files)),
            (Kind::SevenZip, seven_zip_of(files, None)),
            (Kind::Rar, rar_of(files, None)),
        ] {
            assert_eq!(containers(&data), [(kind, 0..data.len())]);
            let (scan, seen) = walk(&data, limits());
            assert_eq!(seen, files.iter().map(|(n, d)| (n.to_string(), d.to_vec())).collect::<Vec<_>>(), "{kind:?}");
            assert!(scan.complete() && scan.checked == 2, "{kind:?}: {scan:?}");
        }
    }

    /// Образцы созданы самой Windows (IMAPI, makecab) и хранятся сжатыми.
    fn fixture(name: &str) -> Vec<u8> {
        let installer = name.ends_with(".nsis") || name.ends_with(".msi");
        let packed: &[u8] =
            if installer { include_bytes!("../../testdata/installers.zip") } else { include_bytes!("../../testdata/images.zip") };
        let mut zip = zip::ZipArchive::new(Cursor::new(packed)).unwrap();
        let mut out = Vec::new();
        zip.by_name(name).unwrap().read_to_end(&mut out).unwrap();
        out
    }

    fn big_bin() -> Vec<u8> {
        (0..90_000u64).map(|i| ((i * i) >> 7) as u8).collect()
    }

    #[test]
    fn disk_images_made_by_windows_are_read() {
        let long = "папка/long name of a file.txt";
        for (image, names) in [
            ("all.iso", ["a.txt", "big.bin", long]),
            ("udf201.iso", ["a.txt", "big.bin", long]),
            // UDF 2.50 держит оглавление в отдельном файле метаданных.
            ("udf250.iso", ["a.txt", "big.bin", long]),
        ] {
            let (scan, mut seen) = walk(&fixture(image), limits());
            seen.sort();
            assert_eq!(seen.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), names, "{image}: {scan:?}");
            assert_eq!(seen[0].1, b"first file\n", "{image}");
            assert!(seen[1].1 == big_bin(), "{image}");
            assert_eq!(seen[2].1, b"second file\n", "{image}");
            assert!(scan.complete(), "{image}: {scan:?}");
        }
        let (scan, seen) = walk(&fixture("plain.iso"), limits());
        assert!(scan.complete() && seen.len() == 3, "{scan:?} {:?}", seen.iter().map(|(n, _)| n).collect::<Vec<_>>());
    }

    #[test]
    fn cabinets_are_unpacked() {
        for name in ["LZX.cab", "MSZIP.cab"] {
            let data = fixture(name);
            let (scan, seen) = walk(&data, limits());
            assert!(scan.complete() && seen.len() == 2, "{name}: {scan:?}");
            assert!(seen[0] == ("a.txt".into(), b"first file\n".to_vec()) && seen[1] == ("big.bin".into(), big_bin()), "{name}");
            // Файл крупнее лимита не мешает остальным.
            let (scan, seen) = walk(&data, Limits { max_member: 1000, ..limits() });
            assert_eq!((scan.skipped, seen.len(), scan.stopped), (1, 1, None), "{name}");
            let (scan, _) = walk(&data, Limits { max_total: 1000, ..limits() });
            assert_eq!(scan.stopped, Some(ArchiveStop::TotalSize), "{name}");
        }
    }

    /// Установщики собраны настоящим makensis 3.13 со всеми видами сжатия; программа-заготовка
    /// перед данными отрезана и заменена на `MZ`.
    #[test]
    fn nsis_installers_are_unpacked() {
        for name in ["zlib", "bzip2", "lzma", "zlib-solid", "bzip2-solid", "lzma-solid"] {
            let program = [b"MZ".as_slice(), &[0x90; 1022], &fixture(&format!("{name}.nsis"))].concat();
            let (scan, seen) = walk(&program, limits());
            let names: Vec<_> = seen.iter().map(|(n, _)| n.as_str()).collect();
            assert_eq!(names, ["[NSIS]", "a.txt", "big.bin", "sub.dat"], "{name}: {scan:?}");
            assert!(scan.complete(), "{name}: {scan:?}");
            let script: Vec<u8> = seen[0].1.iter().copied().filter(|&b| b != 0).collect();
            assert!(memmem::find(&script, b"marker-in-script").is_some(), "{name}");
            assert_eq!(seen[1].1, b"first file\n");
            assert!(seen[2].1 == big_bin() && seen[3].1.ends_with(&big_bin()) && seen[3].1.len() == 93_000, "{name}");
            // Файл крупнее лимита читается потоком, следующие за ним — как обычно.
            let (scan, seen) = walk(&program, Limits { max_member: 91_000, ..limits() });
            assert_eq!((scan.skipped, seen.len(), scan.stopped), (0, 4, None), "{name}");
            // Обрезанный установщик проверенным не считается.
            let (scan, _) = walk(&program[..program.len() - 900], limits());
            assert!(!scan.complete(), "{name}");
        }
    }

    #[test]
    fn msi_packages_are_unpacked() {
        let data = fixture("test.msi");
        for package in [data.clone(), [b"MZ".as_slice(), &[0x90; 1022], &data].concat()] {
            let (scan, mut seen) = walk(&package, limits());
            seen.sort();
            let names: Vec<_> = seen.iter().map(|(n, _)| n.as_str()).collect();
            let wanted = ["Binary.Small", "Binary.Tool", "_StringData", "t.cab", "t.cab › a.txt", "t.cab › big.bin"];
            assert_eq!(names, wanted, "{scan:?}");
            assert!(scan.complete());
            assert_eq!(seen[0].1, b"' small script marker\r\n");
            assert!(seen[1].1 == big_bin() && seen[5].1 == big_bin());
            assert!(memmem::find(&seen[2].1, b"marker-in-table").is_some());
        }
        // Документ Office — тоже составной файл, но не пакет.
        let mut other = data;
        let root = (u32::from_le_bytes(other[48..52].try_into().unwrap()) as usize + 1) << other[30];
        other[root + 80] = 0;
        assert!(containers(&other).is_empty());
    }

    #[test]
    fn archives_inside_programs_are_found() {
        let files: &[(&str, &[u8])] = &[("a.txt", b"first"), ("b.exe", b"MZ second")];
        let stub = [b"MZ".as_slice(), &[0x90; 3000]].concat();
        for (kind, archive) in [
            (Kind::Zip, zip_of(files)),
            (Kind::SevenZip, seven_zip_of(files, None)),
            (Kind::Rar, rar_of(files, None)),
            (Kind::Cab, fixture("LZX.cab")),
        ] {
            let program = [stub.as_slice(), &archive].concat();
            assert_eq!(containers(&program).iter().map(|(k, _)| *k).collect::<Vec<_>>(), [kind]);
            let (scan, seen) = walk(&program, limits());
            assert!(scan.complete() && seen.len() == 2, "{kind:?}: {scan:?}");
            // Сигнатура без настоящего заголовка — не архив.
            let mut fake = [stub.as_slice(), &archive[..8], &[0x41; 500]].concat();
            assert!(containers(&fake).is_empty(), "{kind:?}");
            fake.truncate(stub.len() + 7);
            assert!(containers(&fake).is_empty(), "{kind:?}");
            // Программа с архивом внутри другого архива.
            let (_, seen) = walk(&zip_of(&[("setup.exe", &program)]), limits());
            assert!(seen[1].0.starts_with("setup.exe › "), "{kind:?}");
        }
        assert!(containers(&stub).is_empty());
    }

    /// Ручная проверка на настоящих файлах:
    /// `HEIMDALL_ARCHIVES=C:\папка cargo test -p heimdall-daemon real_files -- --ignored --nocapture`.
    /// Вместо папки можно дать `.txt` со списком файлов. `HEIMDALL_HASHES=файл` сохраняет
    /// SHA-256 содержимого первого уровня — для сверки с другим распаковщиком.
    #[test]
    #[ignore]
    fn real_files() {
        use sha2::Digest;
        let source = std::path::PathBuf::from(std::env::var_os("HEIMDALL_ARCHIVES").expect("HEIMDALL_ARCHIVES"));
        let files: Vec<std::path::PathBuf> = if source.is_dir() {
            std::fs::read_dir(source).unwrap().flatten().map(|e| e.path()).filter(|p| p.is_file()).collect()
        } else {
            std::fs::read_to_string(source).unwrap().lines().map(Into::into).collect()
        };
        let mut hashes = std::env::var_os("HEIMDALL_HASHES").map(|p| std::fs::File::create(p).unwrap());
        for path in files {
            let Ok(data) = std::fs::read(&path) else { continue };
            let found = containers(&data);
            if found.is_empty() {
                continue;
            }
            let start = Instant::now();
            let big = Limits { max_member: 256 << 20, max_total: 1 << 30, ..limits() };
            let (scan, seen) = walk(&data, big);
            if let Some(out) = &mut hashes {
                for (name, d) in seen.iter().filter(|(n, _)| !n.contains(" › ")) {
                    let hash = heimdall_core::Sha256(sha2::Sha256::digest(d).into());
                    writeln!(out, "{hash}\t{}\t{name}\t{}", d.len(), path.display()).unwrap();
                }
            }
            let names: Vec<_> = seen.iter().filter(|(n, _)| !n.contains(" › ")).take(4).map(|(n, d)| format!("{n} ({})", d.len())).collect();
            println!("{:?}: {found:?} {:?} {} {names:?}", path.file_name().unwrap(), start.elapsed(), scan.summary());
        }
    }

    /// Испорченный байт в служебных данных: без паники и зависания.
    #[test]
    fn damaged_images_and_cabinets_do_not_hang() {
        let names = [
            "all.iso", "udf250.iso", "LZX.cab", "MSZIP.cab", "test.msi", "zlib.nsis", "zlib-solid.nsis", "bzip2.nsis",
            "bzip2-solid.nsis", "lzma.nsis", "lzma-solid.nsis",
        ];
        std::thread::scope(|scope| {
            for name in names {
                scope.spawn(move || damage(name));
            }
        });
    }

    fn damage(name: &str) {
        let mut good = fixture(name);
        if name.ends_with(".nsis") {
            good.splice(0..0, *b"MZ");
        }
        let half = &good[..good.len() / 2];
        if !containers(half).is_empty() {
            assert!(!walk(half, limits()).0.complete(), "{name}: обрезанный файл выдан за проверенный");
        }
        // Нули не несут смысла: портим только значащие байты, выборочно.
        let used: Vec<usize> = (0..good.len()).filter(|&i| good[i] != 0).collect();
        let step = (used.len() / 200).max(1);
        let mut bad = good.clone();
        for &i in used.iter().step_by(step) {
            for flip in [0x01, 0xFF] {
                bad[i] ^= flip;
                if !containers(&bad).is_empty() {
                    walk(&bad, Limits { max_member: 1 << 18, max_total: 1 << 19, ..limits() });
                }
                bad[i] = good[i];
            }
        }
    }

    #[test]
    fn password_is_reported_not_treated_as_clean() {
        let files: &[(&str, &[u8])] = &[("a.exe", b"MZ")];
        for (what, data) in [
            ("zip", zip_locked("a.exe", b"MZ")),
            ("7z", seven_zip_of(files, Some(("infected", false)))),
            ("7z, имена скрыты", seven_zip_of(files, Some(("infected", true)))),
            ("rar", rar_of(files, Some("infected"))),
        ] {
            let (scan, seen) = walk(&data, limits());
            assert!(seen.is_empty(), "{what}");
            assert_eq!((scan.encrypted, scan.checked, scan.skipped, scan.stopped), (1, 0, 0, None), "{what}");
            assert!(!scan.complete());
        }
    }

    #[test]
    fn nested_archives_up_to_the_depth_limit() {
        let mut data = zip_of(&[("evil.exe", b"MZ")]);
        for level in ["5", "4", "3", "2", "1"] {
            data = zip_of(&[(&format!("{level}.zip"), &data)]);
        }
        let (scan, seen) = walk(&data, limits());
        let names: Vec<_> = seen.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names.len(), 5);
        assert_eq!(names[2], "1.zip › 2.zip › 3.zip");
        assert_eq!(scan.stopped, Some(ArchiveStop::Depth));

        let inner = seven_zip_of(&[("evil.exe", b"MZ")], None);
        let (scan, seen) = walk(&rar_of(&[("in.7z", &inner)], None), limits());
        assert_eq!(seen[1].0, "in.7z › evil.exe");
        assert!(scan.complete());
    }

    /// Гигабайт нулей сжимается в мегабайт: проверка обязана остановиться по бюджету.
    #[test]
    fn bombs_stop_at_the_budget() {
        let zeros = vec![0u8; 1 << 20];
        let names: Vec<String> = (0..12).map(|i| format!("{i}.bin")).collect();
        let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), zeros.as_slice())).collect();
        for (what, data) in [("zip", zip_of(&files)), ("7z", seven_zip_of(&files, None)), ("rar", rar_of(&files, None))] {
            assert!(data.len() < 200_000, "{what}: {}", data.len());
            let (scan, seen) = walk(&data, limits());
            assert_eq!(scan.stopped, Some(ArchiveStop::TotalSize), "{what}: {scan:?}");
            assert!(seen.len() <= 8, "{what}: {}", seen.len());
        }
    }

    /// Файл сверх лимита проверяется потоком, а несжатый архив — вместе с содержимым.
    #[test]
    fn oversized_member_is_checked_as_a_stream() {
        let big: Vec<u8> = (0..(1u32 << 20) / 4 + 1).flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes()).collect();
        let files: &[(&str, &[u8])] = &[("a.txt", b"a"), ("big.bin", &big), ("z.txt", b"z")];
        for (what, data) in [("zip", zip_of(files)), ("7z", seven_zip_of(files, None)), ("rar", rar_of(files, None))] {
            let (scan, mut seen) = walk(&data, limits());
            seen.sort();
            assert_eq!((scan.checked, scan.skipped, scan.stopped), (3, 0, None), "{what}");
            assert!(seen.iter().map(|(n, d)| (n.as_str(), d.as_slice())).eq(files.iter().copied()), "{what}");
        }

        let inner = zip_of(&[("big.bin", &big), ("small.txt", b"s")]);
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, method) in [("stored.zip", zip::CompressionMethod::Stored), ("packed.zip", zip::CompressionMethod::Deflated)] {
            w.start_file(name, zip::write::SimpleFileOptions::default().compression_method(method)).unwrap();
            w.write_all(&inner).unwrap();
        }
        let (scan, seen) = walk(&w.finish().unwrap().into_inner(), limits());
        let names: Vec<_> = seen.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["stored.zip", "stored.zip › big.bin", "stored.zip › small.txt", "packed.zip"]);
        // В сжатый архив такого размера не зайти: это видно в счёте.
        assert_eq!((scan.checked, scan.skipped, scan.stopped), (4, 1, None));
    }

    #[test]
    fn time_and_cancellation_stop_the_walk() {
        let data = zip_of(&[("a", b"a")]);
        let late = Limits { deadline: Instant::now(), ..limits() };
        let (scan, seen) = walk(&data, late);
        assert!(seen.is_empty() && scan.stopped == Some(ArchiveStop::Time));
        let cancelled = Limits { cancel: Arc::new(AtomicBool::new(true)), ..limits() };
        assert!(walk(&data, cancelled).1.is_empty());
    }

    /// Обрезанные и испорченные архивы: без паники, зависания и вида «всё чисто».
    #[test]
    fn damaged_archives_are_reported() {
        let files: &[(&str, &[u8])] = &[("a.txt", &[b'a'; 300]), ("b.txt", b"hello hello hello")];
        for (what, good) in [("zip", zip_of(files)), ("7z", seven_zip_of(files, None)), ("rar", rar_of(files, None))] {
            let (scan, _) = walk(&good[..good.len() / 2], limits());
            assert!(!scan.complete(), "{what}: обрезанный архив выдан за проверенный");
            for i in 8..good.len() {
                for flip in [0x01, 0xFF] {
                    let mut bad = good.clone();
                    bad[i] ^= flip;
                    walk(&bad, limits());
                }
            }
        }
    }

    #[test]
    fn names_cannot_disguise_themselves() {
        assert_eq!(clean_name("отчёт\u{202E}fdp.exe\r\n"), "отчёт�fdp.exe��");
        assert_eq!(clean_name(""), "?");
        assert_eq!(clean_name(&"x".repeat(5000)).len(), MAX_NAME);
    }
}
