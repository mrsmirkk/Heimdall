//! Установщики NSIS (Nullsoft): программа-заготовка, за ней сжатый сценарий и файлы.
//!
//! Файлы лежат подряд, каждый с длиной впереди, поэтому перечислить их можно без
//! выполнения сценария: не пропадут и те, которые сценарий распаковывает по условию.
//! Из самого сценария берутся только имена.

use std::collections::HashMap;
use std::io::Read;

use lzma_rust2::filter::bcj::BcjReader;
use lzma_rust2::LzmaReader;

use super::bytes::{slice, u16_at, u32_at, u8_at};
use super::{bzip2::Bunzip, inflate::Inflate};

/// Метка в начале данных; перед ней четыре байта флагов.
pub const SIGNATURE: &[u8] = b"\xEF\xBE\xAD\xDENullsoftInst";
const FIRST_HEADER: usize = 28;
const FLAG_NO_CHECKSUM: u32 = 4;
/// Сценарий установщика крупнее не бывает.
const MAX_SCRIPT: usize = 64 * 1024 * 1024;
/// Команда «распаковать файл».
const EXTRACT_FILE: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Method {
    Stored,
    Deflate,
    BZip2,
    /// `true` — перед данными байт фильтра x86.
    Lzma(bool),
}

pub struct Installer<'d> {
    /// Всё после первого заголовка.
    area: &'d [u8],
    method: Method,
    /// Сценарий и все файлы — один сжатый поток.
    pub solid: bool,
    script_len: usize,
    /// Данные обрываются раньше заявленного.
    pub truncated: bool,
}

/// Длина данных установщика, если заголовок похож на настоящий. `data` — с флагов.
pub fn probe(data: &[u8]) -> Option<usize> {
    let (flags, script, all) = (u32_at(data, 0)?, u32_at(data, 20)? as usize, u32_at(data, 24)? as usize);
    let sane = slice(data, 4, 16)? == SIGNATURE && flags < 64 && (1..=MAX_SCRIPT).contains(&script) && all > FIRST_HEADER;
    sane.then(|| all.min(data.len()))
}

fn lzma(data: &[u8]) -> Option<bool> {
    let props = |p: &[u8]| p[0] == 0x5D && p[1] == 0 && p[2] == 0 && p[5] == 0 && p[6] & 0x80 == 0;
    if props(data.get(..7)?) {
        Some(false)
    } else if data[0] <= 1 && props(data.get(1..8)?) {
        Some(true)
    } else {
        None
    }
}

fn is_bzip2(data: &[u8]) -> bool {
    u8_at(data, 0) == Some(0x31) && u8_at(data, 1).is_some_and(|b| b < 14)
}

impl<'d> Installer<'d> {
    pub fn open(data: &'d [u8]) -> Option<Self> {
        let len = probe(data)?;
        let (flags, script_len, all) = (u32_at(data, 0)?, u32_at(data, 20)? as usize, u32_at(data, 24)? as usize);
        let truncated = all > data.len();
        let checksum = if flags & FLAG_NO_CHECKSUM == 0 && !truncated { 4 } else { 0 };
        let area = data.get(FIRST_HEADER..len.checked_sub(checksum)?)?;
        let first = u32_at(area, 0)?;
        let method = |d: &[u8]| match lzma(d) {
            Some(filter) => Method::Lzma(filter),
            None if is_bzip2(d) => Method::BZip2,
            None => Method::Deflate,
        };
        let (solid, method) = if first as usize == script_len {
            (false, Method::Stored)
        } else if let Some(filter) = lzma(area) {
            (true, Method::Lzma(filter))
        } else if first >> 24 == 0x80 {
            (false, method(&area[4..]))
        } else {
            (true, method(area))
        };
        Some(Self { area, method, solid, script_len, truncated })
    }

    /// Распаковщик данных; `None` — словарь больше `max_dictionary` или данные повреждены.
    fn decoder<'a>(&self, data: &'a [u8], max_dictionary: u64) -> Option<Box<dyn Read + 'a>> {
        Some(match self.method {
            Method::Stored => Box::new(data),
            Method::Deflate => Box::new(Inflate::new(data)),
            Method::BZip2 => Box::new(Bunzip::new(data)),
            Method::Lzma(filter) => {
                let (on, data) = if filter { (u8_at(data, 0)? == 1, &data[1..]) } else { (false, data) };
                let dictionary = u32_at(data, 1)?;
                if u64::from(dictionary) > max_dictionary {
                    return None;
                }
                let r = LzmaReader::new_with_props(data.get(5..)?, u64::MAX, u8_at(data, 0)?, dictionary, None).ok()?;
                if on { Box::new(BcjReader::new_x86(r, 0)) } else { Box::new(r) }
            }
        })
    }

    /// Сценарий и общий поток, стоящий сразу за ним.
    pub fn open_solid(&self, max_dictionary: u64) -> Option<(Vec<u8>, Box<dyn Read + 'd>)> {
        let mut r = self.decoder(self.area, max_dictionary)?;
        let len = read_len(&mut r)??;
        if len as usize != self.script_len {
            return None;
        }
        Some((read_script(&mut r, self.script_len)?, r))
    }

    /// Сценарий и место, с которого начинаются файлы, сжатые по отдельности.
    pub fn open_separate(&self, max_dictionary: u64) -> Option<(Vec<u8>, usize)> {
        let (packed, block, next) = self.block(0)?;
        let script = if packed {
            read_script(&mut self.decoder(block, max_dictionary)?, self.script_len)?
        } else {
            block.to_vec()
        };
        Some((script, next))
    }

    /// Отдельно сжатый блок: `(сжат ли, данные, место следующего)`.
    pub fn block(&self, at: usize) -> Option<(bool, &'d [u8], usize)> {
        let head = u32_at(self.area, at)?;
        let block = slice(self.area, at + 4, (head & 0x7FFF_FFFF) as usize)?;
        Some((head >> 31 == 1, block, at + 4 + block.len()))
    }

    pub fn has_block(&self, at: usize) -> bool {
        at < self.area.len()
    }

    pub fn unpack<'a>(&self, block: &'a [u8], max_dictionary: u64) -> Option<Box<dyn Read + 'a>> {
        self.decoder(block, max_dictionary)
    }
}

/// Длина следующего блока. `Some(None)` — поток кончился ровно на границе.
pub fn read_len(r: &mut dyn Read) -> Option<Option<u32>> {
    let mut head = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match r.read(&mut head[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            // Метки конца у потока LZMA может не быть: тогда конец — это ошибка чтения.
            Err(_) if got == 0 => break,
            Err(_) => return None,
        }
    }
    match got {
        0 => Some(None),
        4 => Some(Some(u32::from_le_bytes(head) & 0x7FFF_FFFF)),
        _ => None,
    }
}

fn read_script(r: &mut dyn Read, len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    r.take(len as u64).read_to_end(&mut out).ok()?;
    (out.len() == len).then_some(out)
}

/// Имена файлов по месту их данных. Разбор сценария — по возможности: без имени файл
/// всё равно проверяется.
pub fn names(script: &[u8]) -> HashMap<u32, String> {
    let mut out = HashMap::new();
    // У 64-разрядного установщика смещения в таблице блоков вдвое шире.
    for entry in [8, 12] {
        let block = |i: usize| Some((u32_at(script, 4 + i * entry)? as usize, u32_at(script, 4 + i * entry + entry - 4)? as usize));
        let (Some((commands, count)), Some((strings, _)), Some((languages, _))) = (block(2), block(3), block(4)) else { continue };
        let fits = commands >= 4 + 8 * entry && count.checked_mul(28).is_some_and(|n| commands.checked_add(n) == Some(strings));
        let Some(strings) = script.get(strings..languages).filter(|_| fits) else { continue };
        let unicode = strings.starts_with(&[0, 0]);
        for i in 0..count {
            let at = commands + i * 28;
            if u32_at(script, at) == Some(EXTRACT_FILE)
                && let (Some(name), Some(place)) = (u32_at(script, at + 8), u32_at(script, at + 12))
                && let Some(name) = string(strings, name as usize, unicode)
            {
                out.entry(place).or_insert(name);
            }
        }
        break;
    }
    out
}

/// Строка сценария без подстановок (`$INSTDIR` и подобных): они записаны кодами.
fn string(strings: &[u8], index: usize, unicode: bool) -> Option<String> {
    let mut out = String::new();
    if unicode {
        let mut units = Vec::new();
        let mut at = index.checked_mul(2)?;
        loop {
            match u16_at(strings, at)? {
                0 => break,
                1..=4 | 0xE000..=0xE003 => at += 2,
                u => units.push(u),
            }
            at += 2;
        }
        out.push_str(&String::from_utf16_lossy(&units));
    } else {
        let mut at = index;
        loop {
            match u8_at(strings, at)? {
                0 => break,
                1..=4 | 0xFC..=0xFF => at += 2,
                b => out.push(b as char),
            }
            at += 1;
        }
    }
    let name = out.trim_start_matches('\\');
    (!name.is_empty()).then(|| name.to_owned())
}
