//! Полезная нагрузка установщика.
//!
//! `heimdall-setup.exe` — это обычный `heimdall.exe`, к которому сборочный скрипт
//! дописал zip со службой и хвост:
//!
//! ```text
//! [heimdall.exe][payload.zip][MAGIC: 16 байт][длина zip: u64 LE]
//! ```
//!
//! Так в дистрибутиве один файл, а установленный `heimdall.exe` — это первые байты
//! установщика без нагрузки. Если файл позже подпишут Authenticode, подпись ляжет
//! в конец, после хвоста: её начало берётся из каталога безопасности PE.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::Path;

use heimdall_core::i18n::t;
pub const MAGIC: &[u8; 16] = b"HEIMDALL.PAYLOAD";
const TRAILER: usize = MAGIC.len() + 8;
/// Больше заголовков PE не бывает; читаем столько, чтобы найти каталог безопасности.
const HEADER_PROBE: usize = 4096;

/// Где в файле лежат части установщика.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// Байты самого `heimdall.exe`.
    pub ui: Range<u64>,
    pub zip: Range<u64>,
}

/// Конец данных: начало подписи Authenticode, если она есть, иначе конец файла.
fn data_end(header: &[u8], file_len: u64) -> u64 {
    let read_u32 = |o: usize| header.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let read_u16 = |o: usize| header.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let Some(pe) = read_u32(0x3C).map(|v| v as usize) else { return file_len };
    if header.get(pe..pe + 4) != Some(b"PE\0\0") {
        return file_len;
    }
    let opt = pe + 24;
    // Каталоги данных: у PE32+ с 112-го байта опционального заголовка, у PE32 — с 96-го.
    let dirs = match read_u16(opt) {
        Some(0x20B) => opt + 112,
        Some(0x10B) => opt + 96,
        _ => return file_len,
    };
    // Каталог 4 (безопасность): адрес в нём — смещение в файле, а не RVA.
    match (read_u32(dirs + 4 * 8), read_u32(dirs + 4 * 8 + 4)) {
        (Some(off), Some(size)) if off != 0 && u64::from(off) + u64::from(size) == file_len => u64::from(off),
        _ => file_len,
    }
}

fn parse(tail: &[u8; TRAILER], end: u64) -> Option<Layout> {
    if &tail[..MAGIC.len()] != MAGIC {
        return None;
    }
    let len = u64::from_le_bytes(tail[MAGIC.len()..].try_into().ok()?);
    let zip_end = end.checked_sub(TRAILER as u64)?;
    let zip_start = zip_end.checked_sub(len)?;
    // Перед нагрузкой должен остаться хотя бы DOS-заголовок самого exe.
    (zip_start >= 64).then_some(Layout { ui: 0..zip_start, zip: zip_start..zip_end })
}

/// Читает только заголовок и хвост: проверка при каждом запуске интерфейса почти бесплатна.
pub fn locate(path: &Path) -> io::Result<Option<Layout>> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let mut header = vec![0u8; HEADER_PROBE.min(len as usize)];
    f.read_exact(&mut header)?;
    let end = data_end(&header, len);
    if end < TRAILER as u64 {
        return Ok(None);
    }
    let mut tail = [0u8; TRAILER];
    f.seek(SeekFrom::Start(end - TRAILER as u64))?;
    f.read_exact(&mut tail)?;
    Ok(parse(&tail, end))
}

/// Установщик, прочитанный в память целиком (десятки мегабайт — это нормально).
pub struct Bundle {
    bytes: Vec<u8>,
    layout: Layout,
}

impl Bundle {
    #[cfg(test)]
    pub fn load(path: &Path) -> io::Result<Self> {
        Self::from_file(File::open(path)?)
    }

    pub fn from_file(mut file: File) -> io::Result<Self> {
        let mut bytes = Vec::with_capacity(file.metadata().map(|m| m.len() as usize).unwrap_or(0));
        file.read_to_end(&mut bytes)?;
        let end = data_end(&bytes[..bytes.len().min(HEADER_PROBE)], bytes.len() as u64);
        let tail: &[u8; TRAILER] = bytes
            .get((end as usize).saturating_sub(TRAILER)..end as usize)
            .and_then(|t| t.try_into().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, t("установщик повреждён: нет хвоста", "the installer is corrupted: no trailer")))?;
        let layout = parse(tail, end)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, t("в файле нет нагрузки установщика", "the file has no installer payload")))?;
        Ok(Self { bytes, layout })
    }

    /// `heimdall.exe` без нагрузки.
    pub fn ui_exe(&self) -> &[u8] {
        &self.bytes[self.layout.ui.start as usize..self.layout.ui.end as usize]
    }

    /// Файл из zip по имени.
    pub fn file(&self, name: &str) -> io::Result<Vec<u8>> {
        let zip = &self.bytes[self.layout.zip.start as usize..self.layout.zip.end as usize];
        let mut archive = zip::ZipArchive::new(io::Cursor::new(zip)).map_err(io::Error::other)?;
        let mut entry = archive.by_name(name).map_err(|e| io::Error::new(io::ErrorKind::NotFound, format!("{name}: {e}")))?;
        let mut out = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut out)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Минимальный «PE»: MZ, e_lfanew, сигнатура и опциональный заголовок PE32+.
    fn fake_pe(security: Option<(u32, u32)>) -> Vec<u8> {
        let mut v = vec![0u8; 1024];
        v[0..2].copy_from_slice(b"MZ");
        v[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        v[0x80..0x84].copy_from_slice(b"PE\0\0");
        let opt = 0x80 + 24;
        v[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        if let Some((off, size)) = security {
            let d = opt + 112 + 32;
            v[d..d + 4].copy_from_slice(&off.to_le_bytes());
            v[d + 4..d + 8].copy_from_slice(&size.to_le_bytes());
        }
        v
    }

    fn zip_with(name: &str, data: &[u8]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        w.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
        w.write_all(data).unwrap();
        w.finish().unwrap().into_inner()
    }

    fn bundle(ui: &[u8], zip: &[u8]) -> Vec<u8> {
        let mut v = ui.to_vec();
        v.extend_from_slice(zip);
        v.extend_from_slice(MAGIC);
        v.extend_from_slice(&(zip.len() as u64).to_le_bytes());
        v
    }

    fn write_tmp(name: &str, data: &[u8]) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("heimdall-payload-{}-{name}", std::process::id()));
        std::fs::write(&p, data).unwrap();
        p
    }

    #[test]
    fn plain_exe_has_no_payload() {
        let p = write_tmp("plain.exe", &fake_pe(None));
        assert_eq!(locate(&p).unwrap(), None);
        assert!(Bundle::load(&p).is_err());
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn payload_roundtrip() {
        let ui = fake_pe(None);
        let zip = zip_with("heimdalld.exe", b"daemon bytes");
        let p = write_tmp("setup.exe", &bundle(&ui, &zip));
        let layout = locate(&p).unwrap().unwrap();
        assert_eq!(layout.ui, 0..ui.len() as u64);
        let b = Bundle::load(&p).unwrap();
        assert_eq!(b.ui_exe(), ui.as_slice());
        assert_eq!(b.file("heimdalld.exe").unwrap(), b"daemon bytes");
        assert!(b.file("missing.exe").is_err());
        std::fs::remove_file(p).unwrap();
    }

    /// Настоящий дистрибутив из `scripts/build-setup.ps1`:
    /// `HEIMDALL_SETUP=target\dist\heimdall-setup-….exe HEIMDALL_DAEMON=target\…\heimdalld.exe
    /// cargo test -p heimdall-ui -- --ignored dist_bundle`.
    #[test]
    #[ignore]
    fn dist_bundle_extracts() {
        let setup = std::env::var_os("HEIMDALL_SETUP").expect("HEIMDALL_SETUP");
        let daemon = std::fs::read(std::env::var_os("HEIMDALL_DAEMON").expect("HEIMDALL_DAEMON")).unwrap();
        let b = Bundle::load(Path::new(&setup)).unwrap();
        assert_eq!(b.file("heimdalld.exe").unwrap(), daemon);
        assert_eq!(&b.ui_exe()[..2], b"MZ");
        assert!(b.file(super::super::LICENSES[0]).unwrap().starts_with(b"                    GNU GENERAL PUBLIC LICENSE"));
        assert!(b.file(super::super::LICENSES[1]).unwrap().starts_with(b"Heimdall is free software"));
        assert!(locate(Path::new(&setup)).unwrap().is_some());
    }

    #[test]
    fn signature_after_payload_is_skipped() {
        let zip = zip_with("heimdalld.exe", b"x");
        let unsigned_len = (1024 + zip.len() + TRAILER) as u32;
        let cert = [0xAAu8; 64];
        let ui = fake_pe(Some((unsigned_len, cert.len() as u32)));
        let mut file = bundle(&ui, &zip);
        file.extend_from_slice(&cert);
        let p = write_tmp("signed.exe", &file);
        assert_eq!(locate(&p).unwrap().unwrap().ui, 0..1024);
        assert_eq!(Bundle::load(&p).unwrap().file("heimdalld.exe").unwrap(), b"x");
        std::fs::remove_file(p).unwrap();
    }
}
