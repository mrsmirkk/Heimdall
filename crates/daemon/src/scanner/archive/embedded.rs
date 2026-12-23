//! Архивы внутри исполняемых файлов: самораспаковывающиеся 7-Zip и WinRAR, ZIP в
//! конце файла, кабинеты IExpress и установщиков, NSIS и вложенные пакеты MSI.
//!
//! Одной сигнатуры мало: она есть и в самих архиваторах. Поэтому у каждого формата
//! проверяется заголовок целиком — контрольная сумма или связность полей.

use std::ops::Range;

use memchr::memmem;

use super::bytes::{slice, u16_at, u32_at, u64_at, u8_at};
use super::{cab, msi, nsis, Kind};

/// Больше контейнеров в одной программе не разбираем.
pub const MAX_CONTAINERS: usize = 16;
/// Комментарий ZIP может быть такой длины.
const ZIP_TAIL: usize = 22 + 0xFFFF;

fn crc32(data: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(data);
    crc.sum()
}

/// Длина архива 7z, если заголовок верен.
fn seven_zip(data: &[u8]) -> Option<usize> {
    let start = slice(data, 12, 20)?;
    if u8_at(data, 6)? != 0 || u32_at(data, 8)? != crc32(start) {
        return None;
    }
    let end = 32u64.checked_add(u64_at(start, 0)?)?.checked_add(u64_at(start, 8)?)?;
    // Обрезанный архив тоже интересен: распаковщик скажет, что он повреждён.
    Some(usize::try_from(end).unwrap_or(usize::MAX).min(data.len()))
}

fn is_rar(data: &[u8]) -> bool {
    let rar4 = || {
        let size = u16_at(data, 12)? as usize;
        let head = slice(data, 9, size.checked_sub(2)?)?;
        Some(data[6] == 0 && head[0] == 0x73 && u16_at(data, 7)? == crc32(head) as u16)
    };
    let rar5 = || {
        if data.get(6..8)? != [1, 0] {
            return None;
        }
        // Размер заголовка записан группами по 7 бит.
        let (mut size, mut used) = (0usize, 0);
        loop {
            let b = u8_at(data, 12 + used)?;
            size |= usize::from(b & 0x7F) << (7 * used);
            used += 1;
            if b & 0x80 == 0 {
                break;
            }
            if used == 3 {
                return None;
            }
        }
        Some(u32_at(data, 8)? == crc32(slice(data, 12, used + size)?))
    };
    rar4().unwrap_or(false) || rar5().unwrap_or(false)
}

/// Конец файла без подписи Authenticode: её дописывают после архива.
fn unsigned_len(data: &[u8]) -> usize {
    let at = || {
        let pe = u32_at(data, 0x3C)? as usize;
        let optional = pe.checked_add(24)?;
        let directories = optional + if u16_at(data, optional)? == 0x20B { 112 } else { 96 };
        let at = u32_at(data, directories + 4 * 8)? as usize;
        (at > 0 && at < data.len()).then_some(at)
    };
    at().unwrap_or(data.len())
}

/// ZIP в конце программы: ищется от конца, как это делают распаковщики.
fn zip(data: &[u8]) -> Option<Range<usize>> {
    let end = unsigned_len(data);
    let tail = end.saturating_sub(ZIP_TAIL);
    let at = tail + memmem::rfind(&data[tail..end], b"PK\x05\x06")?;
    let directory = at.checked_sub(u32_at(data, at + 12)? as usize)?;
    if u16_at(data, at + 10)? == 0 || slice(data, directory, 4)? != b"PK\x01\x02" {
        return None;
    }
    // Смещения внутри считаются либо от начала программы, либо от начала архива —
    // распаковщик разберётся сам, если дать ему файл с начала.
    Some(0..(at + 22 + u16_at(data, at + 20)? as usize).min(data.len()))
}

/// Контейнеры внутри программы по порядку.
pub fn find(data: &[u8]) -> Vec<(Kind, Range<usize>)> {
    let mut out: Vec<(Kind, Range<usize>)> = Vec::new();
    let mut starts: Vec<(usize, Kind)> = Vec::new();
    for (signature, kind) in [
        (b"7z\xBC\xAF\x27\x1C".as_slice(), Kind::SevenZip),
        (b"Rar!\x1A\x07", Kind::Rar),
        (b"MSCF\0\0\0\0", Kind::Cab),
        (msi::SIGNATURE, Kind::Msi),
    ] {
        starts.extend(memmem::find_iter(data, signature).map(|at| (at, kind)));
    }
    // Перед меткой NSIS стоят флаги.
    starts.extend(memmem::find_iter(data, nsis::SIGNATURE).filter_map(|at| Some((at.checked_sub(4)?, Kind::Nsis))));
    starts.sort_by_key(|(at, _)| *at);
    let mut end = 0;
    for (at, kind) in starts {
        // Несжатый архив внутри другого найдётся при разборе внешнего.
        if at < end || out.len() >= MAX_CONTAINERS {
            continue;
        }
        let rest = &data[at..];
        let len = match kind {
            Kind::SevenZip => seven_zip(rest),
            // Длина RAR в заголовке не записана: архив тянется до конца файла.
            Kind::Rar => is_rar(rest).then_some(rest.len()),
            Kind::Nsis => nsis::probe(rest),
            // Длина пакета в заголовке не записана.
            Kind::Msi => msi::probe(rest).then_some(rest.len()),
            _ => cab::probe(rest),
        };
        if let Some(len) = len {
            end = at + len;
            out.push((kind, at..end));
        }
    }
    if out.len() < MAX_CONTAINERS
        && let Some(range) = zip(data)
        // Хвост внутри уже найденного архива — это его собственный файл.
        && !out.iter().any(|(_, r)| r.contains(&(range.end - 1)))
    {
        out.push((Kind::Zip, range));
    }
    out
}
