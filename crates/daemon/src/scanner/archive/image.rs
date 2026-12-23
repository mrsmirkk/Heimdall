//! Образы дисков: ISO 9660 с Joliet и UDF.
//!
//! Один образ может нести сразу три оглавления одних и тех же (или разных) файлов.
//! Windows показывает UDF, если он есть, затем Joliet, но проверяются все: файл,
//! видимый только в одном из них, — способ его спрятать. Повторы отсеиваются по
//! месту данных в образе.

use std::borrow::Cow;
use std::collections::HashSet;
use std::ops::Range;

use super::bytes::{slice, u16_at, u32_at, u64_at, u8_at, utf16_be};

const SECTOR: usize = 2048;
/// Начало описателей тома.
const DESCRIPTORS: usize = 16 * SECTOR;
/// Оглавление одной папки.
const MAX_FOLDER_BYTES: u64 = 64 * 1024 * 1024;
/// Цепочка описаний одного файла.
const MAX_EXTENTS: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Piece {
    Data(Range<usize>),
    /// Выделено, но не записано: читается нулями.
    Zero(u64),
}

#[derive(Debug)]
pub struct File {
    pub name: String,
    pub size: u64,
    pieces: Vec<Piece>,
    /// Место указано в отдельном буфере, а не в самом файле (маленькие потоки MSI).
    pub separate: bool,
}

impl File {
    pub fn new(name: String, size: u64, pieces: Vec<Piece>, separate: bool) -> Self {
        Self { name, size, pieces, separate }
    }

    /// Содержимое; `None` — часть данных за пределами образа. Размер проверяет вызывающий.
    pub fn read<'d>(&self, data: &'d [u8]) -> Option<Cow<'d, [u8]>> {
        read(data, &self.pieces, self.size)
    }

    /// Файл лежит одним куском.
    pub fn whole<'d>(&self, data: &'d [u8]) -> Option<&'d [u8]> {
        let [Piece::Data(r)] = self.pieces.as_slice() else { return None };
        let size = usize::try_from(self.size).ok()?;
        slice(data, r.start, size.min(r.len())).filter(|d| d.len() == size)
    }

    /// То же, что [`Self::read`], но без сборки в памяти.
    pub fn reader<'d>(&'d self, data: &'d [u8]) -> impl std::io::Read + 'd {
        Pieces { data, pieces: self.pieces.iter(), now: &[], zeros: 0, left: self.size }
    }
}

struct Pieces<'d> {
    data: &'d [u8],
    pieces: std::slice::Iter<'d, Piece>,
    now: &'d [u8],
    zeros: u64,
    left: u64,
}

impl std::io::Read for Pieces<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let broken = || std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
        while self.now.is_empty() && self.zeros == 0 && self.left > 0 {
            match self.pieces.next().ok_or_else(broken)? {
                Piece::Data(r) => self.now = slice(self.data, r.start, r.len()).ok_or_else(broken)?,
                Piece::Zero(n) => self.zeros = *n,
            }
        }
        let room = buf.len().min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = if self.now.is_empty() {
            let n = room.min(usize::try_from(self.zeros).unwrap_or(usize::MAX));
            buf[..n].fill(0);
            self.zeros -= n as u64;
            n
        } else {
            let n = room.min(self.now.len());
            buf[..n].copy_from_slice(&self.now[..n]);
            self.now = &self.now[n..];
            n
        };
        self.left -= n as u64;
        Ok(n)
    }
}

pub fn read<'d>(data: &'d [u8], pieces: &[Piece], size: u64) -> Option<Cow<'d, [u8]>> {
    let size = usize::try_from(size).ok()?;
    if let [Piece::Data(r)] = pieces {
        return slice(data, r.start, size.min(r.len())).filter(|d| d.len() == size).map(Cow::Borrowed);
    }
    let mut out = Vec::new();
    for p in pieces {
        let room = size - out.len();
        match p {
            Piece::Data(r) => out.extend_from_slice(slice(data, r.start, r.len().min(room))?),
            Piece::Zero(n) => out.resize(out.len() + (*n).min(room as u64) as usize, 0),
        }
        if out.len() == size {
            break;
        }
    }
    (out.len() == size).then_some(Cow::Owned(out))
}

#[derive(Debug, Default)]
pub struct Image {
    pub files: Vec<File>,
    /// Файлов больше предела.
    pub overflow: bool,
    /// Часть оглавления не читается.
    pub damaged: bool,
    seen: HashSet<(Vec<Piece>, u64)>,
    limit: usize,
}

impl Image {
    fn add(&mut self, name: String, size: u64, pieces: Vec<Piece>) {
        if size == 0 || !self.seen.insert((pieces.clone(), size)) {
            return;
        }
        if self.files.len() >= self.limit {
            self.overflow = true;
        } else {
            self.files.push(File::new(name, size, pieces, false));
        }
    }
}

/// Похоже ли на образ диска.
pub fn detect(data: &[u8]) -> bool {
    matches!(slice(data, DESCRIPTORS + 1, 5), Some(b"CD001" | b"BEA01" | b"NSR02" | b"NSR03"))
}

pub fn parse(data: &[u8], limit: usize) -> Image {
    let mut image = Image { limit, ..Image::default() };
    let udf = [SECTOR, 512].into_iter().any(|block| Udf::open(data, block).is_some_and(|u| u.walk(&mut image)));
    let iso = iso9660(data, &mut image);
    if !udf && !iso {
        image.damaged = true;
    }
    image
}

// ───────────── ISO 9660 и Joliet ─────────────

fn iso9660(data: &[u8], image: &mut Image) -> bool {
    let mut volumes = Vec::new();
    for sector in (DESCRIPTORS..data.len()).step_by(SECTOR).take(64) {
        let Some(d) = slice(data, sector, SECTOR) else { break };
        if &d[1..6] != b"CD001" {
            // Между описателями ISO и UDF чужих нет.
            break;
        }
        let joliet = matches!(&d[88..91], b"%/@" | b"%/C" | b"%/E");
        match d[0] {
            1 => volumes.push((d, false)),
            2 => volumes.push((d, joliet)),
            255 => break,
            _ => {}
        }
    }
    // Сначала Joliet: там настоящие имена, а не усечённые «ДЛИННО~1.EXE».
    volumes.sort_by_key(|(_, joliet)| !joliet);
    let mut any = false;
    for (d, joliet) in volumes {
        let block = u16_at(d, 128).unwrap_or(0) as usize;
        if !matches!(block, 512 | 1024 | 2048) {
            image.damaged = true;
            continue;
        }
        any = true;
        iso_tree(data, &d[156..190], block, joliet, image);
    }
    any
}

fn iso_extent(record: &[u8], block: usize) -> Option<Range<usize>> {
    let start = (u32_at(record, 2)? as usize + u8_at(record, 1)? as usize).checked_mul(block)?;
    Some(start..start.checked_add(u32_at(record, 10)? as usize)?)
}

fn iso_tree(data: &[u8], root: &[u8], block: usize, joliet: bool, image: &mut Image) {
    let Some(root) = iso_extent(root, block) else { return image.damaged = true };
    let mut visited = HashSet::new();
    let mut stack = vec![(root, String::new())];
    while let Some((extent, prefix)) = stack.pop() {
        if !visited.insert(extent.start) {
            continue;
        }
        if visited.len() > image.limit || image.overflow {
            return image.overflow = true;
        }
        let Some(folder) = data.get(extent) else {
            image.damaged = true;
            continue;
        };
        // Файл крупнее 4 ГиБ записан несколькими записями подряд.
        let mut parts: Vec<Piece> = Vec::new();
        let mut size = 0u64;
        let mut at = 0;
        while let Some(len) = u8_at(folder, at).map(usize::from) {
            if len == 0 {
                // Записи не пересекают границу сектора.
                at = (at / SECTOR + 1) * SECTOR;
                continue;
            }
            let Some(r) = slice(folder, at, len).filter(|r| r.len() >= 34) else {
                image.damaged = true;
                break;
            };
            at += len;
            let (flags, name_len) = (r[25], r[32] as usize);
            let Some(raw) = slice(r, 33, name_len) else {
                image.damaged = true;
                continue;
            };
            if matches!(raw, [0] | [1]) {
                continue;
            }
            let Some(extent) = iso_extent(r, block) else {
                image.damaged = true;
                continue;
            };
            let name = if joliet { utf16_be(raw) } else { String::from_utf8_lossy(raw).into_owned() };
            let name = name.split(';').next().unwrap_or_default();
            let full = format!("{prefix}{name}");
            if flags & 2 != 0 {
                stack.push((extent, full + "/"));
                continue;
            }
            size += extent.len() as u64;
            parts.push(Piece::Data(extent));
            if flags & 0x80 == 0 {
                image.add(full, std::mem::take(&mut size), std::mem::take(&mut parts));
            }
        }
    }
}

// ───────────── UDF ─────────────

const TAG_ANCHOR: u16 = 2;
const TAG_PARTITION: u16 = 5;
const TAG_LOGICAL_VOLUME: u16 = 6;
const TAG_TERMINATOR: u16 = 8;
const TAG_FILE_SET: u16 = 256;
const TAG_FILE_NAME: u16 = 257;
const TAG_EXTENT: u16 = 258;
const TAG_FILE: u16 = 261;
const TAG_FILE_EXTENDED: u16 = 266;

/// Как номер раздела в ссылках превращается в место на диске.
enum Map {
    /// Раздел начинается с этого блока.
    Physical(usize),
    /// UDF 2.50: служебные записи лежат в отдельном файле `(блок на диске, блоков)`.
    Metadata(Vec<(usize, usize)>),
    Unsupported,
}

struct Udf<'d> {
    data: &'d [u8],
    block: usize,
    maps: Vec<Map>,
    root: (u16, u32),
}

struct Node {
    folder: bool,
    size: u64,
    pieces: Vec<Piece>,
}

impl<'d> Udf<'d> {
    fn open(data: &'d [u8], block: usize) -> Option<Self> {
        let sector = |n: usize| slice(data, n.checked_mul(block)?, block);
        let tag = |d: &[u8]| u16_at(d, 0);
        let last = (data.len() / block).checked_sub(1)?;
        let anchor = [256, last, last.saturating_sub(256)]
            .into_iter()
            .filter_map(&sector)
            // Номер блока в метке отсекает случайные совпадения.
            .find(|d| tag(d) == Some(TAG_ANCHOR) && u32_at(d, 20).is_some_and(|at| at != 0))?;

        let (mut partitions, mut volume) = (Vec::new(), None);
        // Основная последовательность описателей и её копия.
        for at in [16, 24] {
            let (len, start) = (u32_at(anchor, at)? as usize, u32_at(anchor, at + 4)? as usize);
            for i in 0..(len / block).min(256) {
                let Some(d) = sector(start.checked_add(i)?) else { break };
                match tag(d) {
                    Some(TAG_PARTITION) => partitions.push((u16_at(d, 22)?, u32_at(d, 188)? as usize)),
                    Some(TAG_LOGICAL_VOLUME) => volume = Some(d),
                    Some(TAG_TERMINATOR) | None => break,
                    _ => {}
                }
            }
            if volume.is_some() && !partitions.is_empty() {
                break;
            }
        }
        let volume = volume?;
        if u32_at(volume, 212)? as usize != block {
            return None;
        }
        let start_of = |number: u16| partitions.iter().find(|(n, _)| *n == number).map(|(_, s)| *s);
        let mut udf = Self { data, block, maps: Vec::new(), root: (0, 0) };
        let mut metadata = Vec::new();
        let mut at = 440;
        for i in 0..u32_at(volume, 268)?.min(16) as usize {
            let (kind, len) = (u8_at(volume, at)?, u8_at(volume, at + 1)? as usize);
            let map = slice(volume, at, len.max(2))?;
            udf.maps.push(match kind {
                1 => u16_at(map, 4).and_then(start_of).map_or(Map::Unsupported, Map::Physical),
                2 if slice(map, 5, 23) == Some(b"*UDF Metadata Partition") => {
                    metadata.push((i, start_of(u16_at(map, 38)?)?, u32_at(map, 40)?));
                    Map::Unsupported
                }
                _ => Map::Unsupported,
            });
            at += map.len();
        }
        for (i, start, file) in metadata {
            // Файл метаданных описан в обычном разделе, на который ссылается карта.
            let physical = udf.maps.iter().position(|m| matches!(m, Map::Physical(s) if *s == start))?;
            let node = udf.node(physical as u16, file)?;
            let blocks = node.pieces.iter().filter_map(|p| match p {
                Piece::Data(r) => Some((r.start / block, r.len() / block)),
                Piece::Zero(_) => None,
            });
            let blocks = blocks.collect();
            udf.maps[i] = Map::Metadata(blocks);
        }
        let (lbn, part) = (u32_at(volume, 252)?, u16_at(volume, 256)?);
        let set = slice(data, udf.offset(part, lbn)?, block)?;
        if tag(set) != Some(TAG_FILE_SET) {
            return None;
        }
        udf.root = (u16_at(set, 408)?, u32_at(set, 404)?);
        Some(udf)
    }

    /// Место блока в образе.
    fn offset(&self, part: u16, lbn: u32) -> Option<usize> {
        let mut lbn = lbn as usize;
        match self.maps.get(part as usize)? {
            Map::Physical(start) => start.checked_add(lbn)?.checked_mul(self.block),
            Map::Metadata(extents) => {
                for &(start, count) in extents {
                    if lbn < count {
                        return start.checked_add(lbn)?.checked_mul(self.block);
                    }
                    lbn -= count;
                }
                None
            }
            Map::Unsupported => None,
        }
    }

    /// Описание файла или папки.
    fn node(&self, part: u16, lbn: u32) -> Option<Node> {
        let base = self.offset(part, lbn)?;
        let d = slice(self.data, base, self.block)?;
        let (attributes, lengths) = match u16_at(d, 0)? {
            TAG_FILE => (176, 168),
            TAG_FILE_EXTENDED => (216, 208),
            _ => return None,
        };
        let size = u64_at(d, 56)?;
        let start = attributes + u32_at(d, lengths)? as usize;
        let len = u32_at(d, lengths + 4)? as usize;
        let mut pieces = Vec::new();
        let kind = u16_at(d, 34)? & 7;
        if kind == 3 {
            // Маленький файл хранится прямо в описании.
            slice(d, start, len)?;
            pieces.push(Piece::Data(base + start..base + start + len));
        } else {
            let entry = match kind {
                0 => 8,
                1 => 16,
                _ => return None,
            };
            let mut list = slice(d, start, len)?;
            while let Some(e) = list.get(..entry) {
                list = &list[entry..];
                let (raw, lbn) = (u32_at(e, 0)?, u32_at(e, 4)?);
                let len = (raw & 0x3FFF_FFFF) as usize;
                if len == 0 {
                    break;
                }
                if pieces.len() >= MAX_EXTENTS {
                    return None;
                }
                let target = if kind == 1 { u16_at(e, 8)? } else { part };
                match raw >> 30 {
                    0 => {
                        let at = self.offset(target, lbn)?;
                        pieces.push(Piece::Data(at..at.checked_add(len)?));
                    }
                    3 => {
                        // Продолжение списка в другом блоке; каждое учитывается, чтобы
                        // закольцованный список не был бесконечным.
                        pieces.push(Piece::Zero(0));
                        let more = slice(self.data, self.offset(target, lbn)?, self.block)?;
                        if u16_at(more, 0)? != TAG_EXTENT {
                            return None;
                        }
                        list = slice(more, 24, u32_at(more, 20)? as usize)?;
                    }
                    _ => pieces.push(Piece::Zero(len as u64)),
                }
            }
        }
        Some(Node { folder: d[27] == 4, size, pieces })
    }

    fn walk(&self, image: &mut Image) -> bool {
        let mut visited = HashSet::new();
        let mut stack = vec![(self.root, String::new())];
        let mut any = false;
        while let Some((icb, prefix)) = stack.pop() {
            if !visited.insert(icb) {
                continue;
            }
            if visited.len() > image.limit || image.overflow {
                image.overflow = true;
                break;
            }
            let folder = self.node(icb.0, icb.1).filter(|n| n.folder && n.size <= MAX_FOLDER_BYTES);
            let Some(list) = folder.and_then(|n| read(self.data, &n.pieces, n.size)) else {
                image.damaged = true;
                continue;
            };
            any = true;
            if self.names(&list, &prefix, image, &mut stack).is_none() {
                image.damaged = true;
            }
        }
        any
    }

    fn names(&self, list: &[u8], prefix: &str, image: &mut Image, stack: &mut Vec<((u16, u32), String)>) -> Option<()> {
        let mut at = 0;
        while at < list.len() {
            if u16_at(list, at)? != TAG_FILE_NAME {
                return None;
            }
            let (flags, name_len) = (u8_at(list, at + 18)?, u8_at(list, at + 19)? as usize);
            let icb = (u16_at(list, at + 28)?, u32_at(list, at + 24)?);
            let start = at + 38 + u16_at(list, at + 36)? as usize;
            let raw = slice(list, start, name_len)?;
            at = (start + name_len).next_multiple_of(4);
            // Удалённый файл или ссылка на родительскую папку.
            if flags & (4 | 8) != 0 {
                continue;
            }
            let name = match raw.split_first() {
                Some((16, rest)) => utf16_be(rest),
                Some((_, rest)) => rest.iter().map(|&b| b as char).collect(),
                None => String::new(),
            };
            let full = format!("{prefix}{name}");
            if flags & 2 != 0 {
                stack.push((icb, full + "/"));
                continue;
            }
            match self.node(icb.0, icb.1) {
                Some(n) => image.add(full, n.size, n.pieces),
                None => image.damaged = true,
            }
            if image.overflow {
                break;
            }
        }
        Some(())
    }
}
