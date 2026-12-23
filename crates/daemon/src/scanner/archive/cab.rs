//! Microsoft Cabinet (`.cab`): разбор оглавления и последовательная распаковка папок.
//!
//! Свой разбор, а не готовая библиотека: та распаковывает папку заново ради каждого
//! файла, и на архиве из тысяч мелких файлов это квадратичная работа.

use flate2::{Decompress, FlushDecompress, Status};

use super::bytes::{slice, u16_at, u32_at, u8_at};

const HEADER: usize = 36;
/// Блок распаковывается не больше чем в столько байт.
const BLOCK: usize = 0x8000;

#[derive(Debug)]
pub struct File {
    pub name: String,
    pub size: u64,
    /// Место в распакованных данных папки.
    pub offset: u64,
}

#[derive(Debug)]
pub struct Folder {
    first_block: usize,
    blocks: u16,
    compression: u16,
    /// По возрастанию `offset`.
    pub files: Vec<File>,
}

#[derive(Debug)]
pub struct Cabinet {
    pub folders: Vec<Folder>,
    /// Файлы, которые начинаются или продолжаются в другом томе.
    pub split: u64,
    /// Дополнительные байты в заголовке каждого блока.
    reserve: usize,
}

/// Размер кабинета, если с начала `data` действительно идёт его заголовок.
pub fn probe(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"MSCF") || u32_at(data, 4)? != 0 || u32_at(data, 12)? != 0 || u8_at(data, 25)? != 1 {
        return None;
    }
    let size = u32_at(data, 8)? as usize;
    let files = u32_at(data, 16)? as usize;
    let (folders, count) = (u16_at(data, 26)?, u16_at(data, 28)?);
    (size <= data.len() && (HEADER..size).contains(&files) && folders > 0 && count > 0).then_some(size)
}

fn skip_string(data: &[u8], at: usize) -> Option<usize> {
    let len = data.get(at..)?.iter().take(256).position(|&b| b == 0)?;
    Some(at + len + 1)
}

/// Оглавление. `None` — повреждено.
pub fn parse(data: &[u8]) -> Option<Cabinet> {
    if !data.starts_with(b"MSCF") {
        return None;
    }
    let (folder_count, file_count, flags) = (u16_at(data, 26)?, u16_at(data, 28)?, u16_at(data, 30)?);
    let mut at = HEADER;
    let (mut folder_reserve, mut reserve) = (0, 0);
    if flags & 4 != 0 {
        let header_reserve = u16_at(data, at)? as usize;
        folder_reserve = u8_at(data, at + 2)? as usize;
        reserve = u8_at(data, at + 3)? as usize;
        at += 4 + header_reserve;
    }
    // Имена предыдущего и следующего тома.
    for flag in [1, 2] {
        if flags & flag != 0 {
            at = skip_string(data, skip_string(data, at)?)?;
        }
    }
    let mut folders = Vec::with_capacity(folder_count as usize);
    for _ in 0..folder_count {
        folders.push(Folder {
            first_block: u32_at(data, at)? as usize,
            blocks: u16_at(data, at + 4)?,
            compression: u16_at(data, at + 6)?,
            files: Vec::new(),
        });
        at += 8 + folder_reserve;
    }
    let mut at = u32_at(data, 16)? as usize;
    let mut split = 0;
    for _ in 0..file_count {
        let (size, offset, folder) = (u32_at(data, at)?, u32_at(data, at + 4)?, u16_at(data, at + 8)?);
        let utf8 = u16_at(data, at + 14)? & 0x80 != 0;
        let start = at + 16;
        at = skip_string(data, start)?;
        let raw = &data[start..at - 1];
        // Без признака UTF-8 кодировка неизвестна: для показа хватит и приближения.
        let name = if utf8 { String::from_utf8_lossy(raw).into_owned() } else { raw.iter().map(|&b| b as char).collect() };
        match folders.get_mut(folder as usize) {
            Some(f) => f.files.push(File { name, size: size.into(), offset: offset.into() }),
            None if folder >= 0xFFFD => split += 1,
            None => return None,
        }
    }
    for f in &mut folders {
        f.files.sort_by_key(|f| f.offset);
    }
    Some(Cabinet { folders, split, reserve })
}

enum Method {
    Stored,
    MsZip { inflate: Box<Decompress>, dictionary: Vec<u8> },
    Lzx(Box<lzxd::Lzxd>),
}

/// Последовательное чтение распакованных данных папки, блок за блоком.
pub struct Blocks<'d> {
    data: &'d [u8],
    at: usize,
    left: u16,
    reserve: usize,
    method: Method,
}

impl<'d> Blocks<'d> {
    /// `None` — способ сжатия не поддерживается (Quantum, не встречается с 1990-х).
    pub fn new(data: &'d [u8], cabinet: &Cabinet, folder: &Folder) -> Option<Self> {
        use lzxd::WindowSize as W;
        let method = match folder.compression & 0xF {
            0 => Method::Stored,
            1 => Method::MsZip { inflate: Box::new(Decompress::new(false)), dictionary: Vec::new() },
            3 => Method::Lzx(Box::new(lzxd::Lzxd::new(match folder.compression >> 8 & 0x1F {
                15 => W::KB32,
                16 => W::KB64,
                17 => W::KB128,
                18 => W::KB256,
                19 => W::KB512,
                20 => W::MB1,
                21 => W::MB2,
                _ => return None,
            }))),
            _ => return None,
        };
        Some(Self { data, at: folder.first_block, left: folder.blocks, reserve: cabinet.reserve, method })
    }

    /// Дописывает в `out` следующий блок. `None` — данные кончились или повреждены.
    /// Контрольная сумма не сверяется: испорченный файл всё равно стоит проверить.
    pub fn next_into(&mut self, out: &mut Vec<u8>) -> Option<()> {
        self.left = self.left.checked_sub(1)?;
        let (packed, size) = (u16_at(self.data, self.at + 4)? as usize, u16_at(self.data, self.at + 6)? as usize);
        let start = self.at + 8 + self.reserve;
        let block = slice(self.data, start, packed)?;
        self.at = start + packed;
        // Нулевой размер — блок продолжается в следующем томе.
        if size == 0 || size > BLOCK {
            return None;
        }
        match &mut self.method {
            Method::Stored => out.extend_from_slice(block.get(..size)?),
            Method::MsZip { inflate, dictionary } => {
                let plain = mszip_block(inflate, dictionary, block, size)?;
                out.extend_from_slice(&plain);
                dictionary.extend_from_slice(&plain);
                dictionary.drain(..dictionary.len().saturating_sub(BLOCK));
            }
            Method::Lzx(lzx) => out.extend_from_slice(lzx.decompress_next(block, size).ok()?),
        }
        Some(())
    }
}

/// Блок MSZIP — самостоятельный поток Deflate, которому виден предыдущий блок. Словарь
/// подаётся несжатым блоком Deflate: так он работает с любой реализацией zlib.
fn mszip_block(inflate: &mut Decompress, dictionary: &[u8], block: &[u8], size: usize) -> Option<Vec<u8>> {
    let body = block.strip_prefix(b"CK")?;
    inflate.reset(false);
    if !dictionary.is_empty() {
        let len = dictionary.len() as u16;
        let mut stored = Vec::with_capacity(dictionary.len() + 5);
        stored.push(0);
        stored.extend_from_slice(&len.to_le_bytes());
        stored.extend_from_slice(&(!len).to_le_bytes());
        stored.extend_from_slice(dictionary);
        let mut sink = Vec::with_capacity(dictionary.len() + 1);
        if !matches!(inflate.decompress_vec(&stored, &mut sink, FlushDecompress::Sync), Ok(Status::Ok | Status::BufError)) {
            return None;
        }
    }
    let mut plain = Vec::with_capacity(size);
    inflate.decompress_vec(body, &mut plain, FlushDecompress::Finish).ok()?;
    (plain.len() == size).then_some(plain)
}
