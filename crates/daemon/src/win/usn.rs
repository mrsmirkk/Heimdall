//! Отметка файла в журнале изменений NTFS.
//!
//! Ядро присваивает файлу новый номер (USN) при любом изменении данных, и вернуть его
//! назад программа не может: журнал удаляет только администратор, и тогда меняется его
//! идентификатор.
//!
//! Одна тонкость: запись через отображение в память отмечается, лишь когда Windows
//! сбрасывает страницы на диск, — без просьбы это случается примерно через минуту.
//! Поэтому [`Journals`] перед первой отметкой сбрасывает весь том.

use std::collections::HashMap;
use std::fs::File;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, Prefix};
use std::sync::Mutex;

use windows_sys::Win32::Storage::FileSystem::{FileIdInfo, GetFileInformationByHandleEx, FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_INFO, FILE_TRAVERSE};
use windows_sys::Win32::System::Ioctl::{FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_FILE_USN_DATA};
use windows_sys::Win32::System::IO::DeviceIoControl;

/// Том, номер файла, журнал и номер последнего изменения.
pub const MARK_BYTES: usize = 40;
pub type Mark = [u8; MARK_BYTES];

/// Журналы томов: идентификатор меняется, только если журнал создали заново. На каждую
/// проверку — свой экземпляр: том сбрасывается при первом обращении к нему.
pub struct Journals {
    known: Mutex<HashMap<u8, Option<Journal>>>,
    flush: bool,
}

#[derive(Clone, Copy)]
struct Journal {
    volume: u64,
    id: [u8; 8],
}

fn control(file: &File, code: u32, out: &mut [u64]) -> Option<usize> {
    let mut len = 0u32;
    // SAFETY: дескриптор открыт, буфер вывода и его длина переданы явно, ввода нет.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            code,
            std::ptr::null(),
            0,
            out.as_mut_ptr().cast(),
            size_of_val(out) as u32,
            &mut len,
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(len as usize)
}

fn identity(file: &File) -> Option<FILE_ID_INFO> {
    // SAFETY: структура из чисел; размер соответствует запрошенному классу.
    unsafe {
        let mut id: FILE_ID_INFO = std::mem::zeroed();
        let ok = GetFileInformationByHandleEx(file.as_raw_handle(), FileIdInfo, (&raw mut id).cast(), size_of::<FILE_ID_INFO>() as u32);
        (ok != 0).then_some(id)
    }
}

fn journal(letter: u8) -> Option<Journal> {
    let letter = letter as char;
    let root = std::fs::OpenOptions::new().access_mode(0).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(format!(r"{letter}:\")).ok()?;
    let volume = std::fs::OpenOptions::new().access_mode(FILE_TRAVERSE).open(format!(r"\\.\{letter}:")).ok()?;
    let mut out = [0u64; 16];
    control(&volume, FSCTL_QUERY_USN_JOURNAL, &mut out).filter(|&n| n >= 8)?;
    Some(Journal { volume: identity(&root)?.VolumeSerialNumber, id: out[0].to_le_bytes() })
}

/// Записывает на диск всё, что накопилось в памяти для этого тома. Нужны права
/// администратора; без них остаётся ждать, пока Windows сделает это сама.
fn flush(letter: u8) {
    let started = std::time::Instant::now();
    let volume = std::fs::OpenOptions::new().write(true).open(format!(r"\\.\{}:", letter as char));
    match volume.and_then(|v| v.sync_all()) {
        Ok(()) => tracing::debug!(letter = %(letter as char), took = ?started.elapsed(), "том сброшен на диск"),
        Err(error) => tracing::debug!(letter = %(letter as char), %error, "том не сброшен на диск"),
    }
}

impl Journals {
    /// `flush` — сбросить каждый том перед первой отметкой на нём.
    pub fn new(flush: bool) -> Self {
        Self { known: Mutex::default(), flush }
    }

    /// `None` — не NTFS, журнала нет или файл лежит на томе без буквы: тогда об
    /// изменениях судим только по содержимому.
    pub fn mark(&self, path: &Path, file: &File) -> Option<Mark> {
        let Some(Component::Prefix(prefix)) = path.components().next() else { return None };
        let (Prefix::Disk(letter) | Prefix::VerbatimDisk(letter)) = prefix.kind() else { return None };
        let known = {
            let mut all = self.known.lock().unwrap_or_else(|p| p.into_inner());
            (*all.entry(letter.to_ascii_uppercase()).or_insert_with(|| {
                if self.flush {
                    flush(letter);
                }
                journal(letter)
            }))?
        };
        let id = identity(file)?;
        // Папка бывает точкой подключения другого тома — у того свой журнал.
        if id.VolumeSerialNumber != known.volume {
            return None;
        }
        // USN_RECORD: версия в байтах 4–5, USN — по смещению 24 (v2) или 40 (v3).
        let mut out = [0u64; 128];
        let len = control(file, FSCTL_READ_FILE_USN_DATA, &mut out)?;
        let usn = match (out[0] >> 32) as u16 {
            2 if len >= 32 => out[3],
            3 if len >= 48 => out[5],
            _ => return None,
        };
        let mut mark = [0; MARK_BYTES];
        mark[..8].copy_from_slice(&known.volume.to_le_bytes());
        mark[8..24].copy_from_slice(&id.FileId.Identifier);
        mark[24..32].copy_from_slice(&known.id);
        mark[32..].copy_from_slice(&usn.to_le_bytes());
        Some(mark)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, Write};

    #[test]
    fn mark_follows_every_change_but_not_reading_or_dates() {
        let path = std::env::temp_dir().join(format!("heimdall-usn-{}.bin", uuid::Uuid::new_v4()));
        std::fs::write(&path, vec![1u8; 8192]).unwrap();
        let journals = Journals::new(false);
        let mark = || journals.mark(&path, &File::open(&path).unwrap());
        if mark().is_none() {
            eprintln!("на этом томе нет журнала NTFS — проверка пропущена");
            return;
        }
        // Антивирус может пометить только что созданный файл сам — тогда пробуем ещё раз.
        let first = (0..20).find_map(|_| {
            let before = mark();
            std::fs::read(&path).unwrap();
            before.filter(|_| mark() == before)
        });
        let first = first.expect("чтение ничего не меняет");

        // Запись на месте с возвратом прежней даты.
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.write_all(&[2]).unwrap();
        f.set_modified(modified).unwrap();
        drop(f);
        let second = mark();
        assert_ne!(second, Some(first), "подделка даты не помогает");

        // Файл, открытый на запись до проверки: новые записи видны после закрытия.
        let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.write_all(&[3]).unwrap();
        let during = mark();
        f.rewind().unwrap();
        f.write_all(&[4]).unwrap();
        drop(f);
        assert_ne!(mark(), during);

        // Запись через отображение в память отмечается при сбросе на диск. Сначала сбрасываем
        // прежнее, чтобы не принять его отметку за новую.
        let flush = || std::fs::OpenOptions::new().write(true).open(&path).unwrap().sync_all().unwrap();
        flush();
        let before = mark();
        write_mapped(&path);
        assert_eq!(std::fs::read(&path).unwrap()[0], 9);
        flush();
        assert_ne!(mark(), before, "отображение в память");

        // Другой файл под тем же именем.
        let before = mark();
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"other").unwrap();
        assert_ne!(mark(), before);
        std::fs::remove_file(&path).unwrap();
    }

    fn write_mapped(path: &Path) {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Memory::{CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, FILE_MAP_WRITE, PAGE_READWRITE};
        let f = std::fs::OpenOptions::new().read(true).write(true).open(path).unwrap();
        // SAFETY: отображение живо до UnmapViewOfFile, пишем в пределах файла.
        unsafe {
            let map = CreateFileMappingW(f.as_raw_handle(), std::ptr::null(), PAGE_READWRITE, 0, 0, std::ptr::null());
            assert!(!map.is_null());
            let view = MapViewOfFile(map, FILE_MAP_WRITE, 0, 0, 0);
            assert!(!view.Value.is_null());
            view.Value.cast::<u8>().write(9);
            UnmapViewOfFile(view);
            CloseHandle(map);
        }
    }
}
