//! Пакеты Windows Installer (`.msi`, `.msp`): составной файл OLE с потоками.
//!
//! Интересны встроенные кабинеты с файлами программы и таблица Binary: из неё
//! установщик запускает свои DLL и скрипты. Потоки берутся подряд из каталога, а не
//! обходом дерева: спрятанный от дерева поток тоже найдётся.

use super::bytes::{slice, u16_at, u32_at, u64_at, u8_at};
use super::image::{read, File, Piece};

pub const SIGNATURE: &[u8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";
/// Номера секторов больше этого — служебные (конец цепочки, свободно).
const MAX_SECTOR: u32 = 0xFFFF_FFFA;
/// `{000C108x-0000-0000-C000-000000000046}`: пакет, исправление, преобразование.
const CLASS_TAIL: &[u8] = &[0x10, 0x0C, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
const MAX_STREAMS: usize = 65_536;

struct Compound<'d> {
    data: &'d [u8],
    shift: u32,
    fat: Vec<u32>,
}

impl<'d> Compound<'d> {
    fn open(data: &'d [u8]) -> Option<Self> {
        if !data.starts_with(SIGNATURE) {
            return None;
        }
        let shift = u32::from(u16_at(data, 30)?);
        if !matches!(shift, 9 | 12) {
            return None;
        }
        let mut file = Self { data, shift, fat: Vec::new() };
        let per_sector = 1usize << (shift - 2);
        // Список секторов FAT: 109 в заголовке, остальные цепочкой.
        let mut tables: Vec<u32> = (0..109).filter_map(|i| u32_at(data, 76 + i * 4)).collect();
        let mut next = u32_at(data, 68)?;
        for _ in 0..data.len() >> shift {
            let Some(sector) = file.sector(next) else { break };
            tables.extend((0..per_sector - 1).filter_map(|i| u32_at(sector, i * 4)));
            next = u32_at(sector, (per_sector - 1) * 4)?;
        }
        // Таблица не бывает длиннее самого файла: повторы не должны съесть память.
        tables.retain(|&t| t < MAX_SECTOR);
        tables.truncate((data.len() >> shift) / per_sector + 1);
        for t in tables {
            match file.sector(t) {
                Some(s) => file.fat.extend((0..per_sector).filter_map(|i| u32_at(s, i * 4))),
                // Место в таблице сохраняем: номера дальше не должны съехать.
                None => file.fat.extend(std::iter::repeat_n(u32::MAX, per_sector)),
            }
        }
        Some(file)
    }

    fn offset(&self, sector: u32) -> Option<usize> {
        (sector < MAX_SECTOR).then_some(())?;
        (sector as usize + 1).checked_mul(1 << self.shift)
    }

    fn sector(&self, sector: u32) -> Option<&'d [u8]> {
        slice(self.data, self.offset(sector)?, 1 << self.shift)
    }

    /// Куски потока; соседние сектора слиты. Последний сектор файла бывает неполным.
    fn chain(&self, start: u32, size: u64) -> Vec<Piece> {
        let mut out: Vec<Piece> = Vec::new();
        let (mut sector, mut left) = (start, size);
        while left > 0 {
            let Some(at) = self.offset(sector) else { break };
            let len = left.min(1 << self.shift) as usize;
            match out.last_mut() {
                Some(Piece::Data(r)) if r.end == at => r.end += len,
                _ => out.push(Piece::Data(at..at + len)),
            }
            // `left` убывает на каждом шаге — закольцованная цепочка конечна.
            left -= len as u64;
            sector = self.fat.get(sector as usize).copied().unwrap_or(u32::MAX);
        }
        out
    }

    fn chain_len(&self, start: u32) -> u64 {
        let mut sector = start;
        let mut count = 0;
        while sector < MAX_SECTOR && count < self.fat.len() as u64 {
            count += 1;
            sector = self.fat.get(sector as usize).copied().unwrap_or(u32::MAX);
        }
        count << self.shift
    }
}

/// Имена потоков сжаты: по два символа в одном. `true` — это таблица базы пакета.
fn decode_name(raw: &[u8]) -> (String, bool) {
    const ALPHABET: &[u8; 64] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
    let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
    let mut plain = Vec::with_capacity(units.len() * 2);
    let mut table = false;
    for (i, &u) in units.iter().enumerate() {
        let letter = |v: u16| u16::from(ALPHABET[usize::from(v & 0x3F)]);
        match u {
            0x3800..0x4800 => plain.extend([letter(u - 0x3800), letter((u - 0x3800) >> 6)]),
            0x4800..0x4840 => plain.push(letter(u - 0x4800)),
            0x4840 if i == 0 => table = true,
            _ => plain.push(u),
        }
    }
    (String::from_utf16_lossy(&plain), table)
}

struct Entry<'d> {
    raw: &'d [u8],
}

impl Entry<'_> {
    fn kind(&self) -> u8 {
        self.raw[66]
    }
    fn start(&self) -> u32 {
        u32_at(self.raw, 116).unwrap_or(u32::MAX)
    }
}

fn is_package(root: &[u8]) -> bool {
    // CLSID: 000C108x, младшие байты первыми.
    slice(root, 80, 16).is_some_and(|c| matches!(c[0], 0x82 | 0x84 | 0x86) && &c[1..] == CLASS_TAIL)
}

/// Пакет ли это — без чтения всего каталога.
pub fn probe(data: &[u8]) -> bool {
    let root = || {
        let shift = u32::from(u16_at(data, 30)?);
        let at = (u32_at(data, 48)? as usize).checked_add(1)?.checked_mul(1usize.checked_shl(shift)?)?;
        slice(data, at, 128)
    };
    data.starts_with(SIGNATURE) && root().is_some_and(is_package)
}

/// Потоки пакета, кроме таблиц базы. `None` — повреждён.
pub fn parse(data: &[u8]) -> Option<(Vec<File>, Vec<u8>)> {
    let file = Compound::open(data)?;
    let start = u32_at(data, 48)?;
    let size = file.chain_len(start).min(MAX_STREAMS as u64 * 128);
    let directory = read(data, &file.chain(start, size), size)?.into_owned();
    let entries = || directory.as_chunks::<128>().0.iter().map(|raw| Entry { raw });
    let root = entries().next().filter(|e| e.kind() == 5)?;
    let wide = file.shift == 12;
    let size_of = |e: &Entry| if wide { u64_at(e.raw, 120) } else { u32_at(e.raw, 120).map(u64::from) }.unwrap_or(0);

    // Маленькие потоки лежат внутри одного общего.
    let mini_size = size_of(&root).min(data.len() as u64);
    let mini = read(data, &file.chain(root.start(), mini_size), mini_size).map(|m| m.into_owned()).unwrap_or_default();
    let mini_table = u32_at(data, 60)?;
    let table_size = file.chain_len(mini_table);
    let mini_fat = read(data, &file.chain(mini_table, table_size), table_size).unwrap_or_default();
    let cutoff = u64::from(u32_at(data, 56)?);

    let mut out = Vec::new();
    for e in entries().filter(|e| e.kind() == 2) {
        let name_len = usize::from(u16_at(e.raw, 64)?).clamp(2, 64) - 2;
        let (name, table) = decode_name(&e.raw[..name_len]);
        // В общем списке строк лежат и команды, которые выполняет установщик.
        if (table && name != "_StringData") || name.starts_with('\u{5}') {
            continue;
        }
        let size = size_of(&e);
        let pieces = if size >= cutoff {
            file.chain(e.start(), size)
        } else {
            small(&mini, &mini_fat, e.start(), size)
        };
        if size > 0 {
            out.push(File::new(name, size, pieces, size < cutoff));
        }
    }
    Some((out, mini))
}

/// Куски маленького потока внутри общего: секторы по 64 байта.
fn small(mini: &[u8], fat: &[u8], start: u32, size: u64) -> Vec<Piece> {
    let mut out = Vec::new();
    let (mut sector, mut left) = (start, size);
    while left > 0 && sector < MAX_SECTOR {
        let at = sector as usize * 64;
        let len = left.min(64) as usize;
        if at + len > mini.len() || u8_at(mini, at).is_none() {
            break;
        }
        out.push(Piece::Data(at..at + len));
        left -= len as u64;
        sector = u32_at(fat, sector as usize * 4).unwrap_or(u32::MAX);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_names_are_decoded() {
        let raw: Vec<u8> = [0x4840u16, 0x3800 + (37 << 6) + 10, 0x4800 + 63].iter().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(decode_name(&raw), ("Ab_".into(), true));
        assert_eq!(decode_name(&raw[2..]), ("Ab_".into(), false));
    }
}
