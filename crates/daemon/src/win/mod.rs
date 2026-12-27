//! Реализация платформенного слоя на Win32 (`windows-sys`).
//!
//! Весь `unsafe` демона живёт здесь. Правила:
//! * каждый хэндл сразу оборачивается в `OwnedHandle` / RAII-гард;
//! * буферы переменной длины — `Vec<u64>` (выравнивание для структур Win32);
//! * ошибки — `std::io::Error` с кодом Win32, без паник.

pub mod autorun;
pub mod desktop;
pub mod dirwatch;
pub mod etw;
pub mod firewall_watch;
pub mod health;
pub mod net;
pub mod process;
pub mod security;
pub mod selfprotect;
pub mod shortcut;
pub mod signature;
pub mod traffic;
pub mod trust;
pub mod usn;
pub mod wfp;

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::Path;

use heimdall_core::Timestamp;
use windows_sys::Win32::Foundation::{FILETIME, HANDLE, INVALID_HANDLE_VALUE};

/// NUL-терминированная UTF-16 строка.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

pub fn wide_os(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

pub fn wide_path(p: &Path) -> Vec<u16> {
    wide_os(p.as_os_str())
}

/// UTF-16 → String до первого NUL.
pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

pub fn last_error() -> io::Error {
    io::Error::last_os_error()
}

/// Ошибка из кода, который функция вернула явно (Win32 / FWP / HRESULT).
pub fn code_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

/// Оборачивает «сырой» хэндл; `None` для NULL и `INVALID_HANDLE_VALUE`.
///
/// # Safety
/// `h` должен быть валидным хэндлом, которым больше никто не владеет.
pub unsafe fn owned(h: HANDLE) -> Option<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        None
    } else {
        // SAFETY: гарантирует вызывающий.
        Some(unsafe { OwnedHandle::from_raw_handle(h) })
    }
}

/// FILETIME (100 нс с 1601-01-01) → миллисекунды Unix.
pub fn filetime_to_timestamp(ft: FILETIME) -> Timestamp {
    let v = ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64;
    Timestamp((v / 10_000) as i64 - 11_644_473_600_000)
}

pub fn filetime_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
}

/// Корни постоянных дисков: `C:\\`, `D:\\`. Сеть, флешки и дисководы сюда не входят.
pub(crate) fn fixed_drives() -> Vec<std::path::PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    const DRIVE_FIXED: u32 = 3;
    // SAFETY: аргументов нет.
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|n| mask & (1 << n) != 0)
        .map(|n| format!("{}:\\", char::from(b'A' + n)))
        // SAFETY: строка NUL-терминирована и живёт до конца вызова.
        .filter(|root| unsafe { GetDriveTypeW(wide(root).as_ptr()) } == DRIVE_FIXED)
        .map(Into::into)
        .collect()
}

/// Отображает файл в память, чтобы разбирать его, не читая целиком.
///
/// Только для постоянных дисков: у флешки или сети чтение может оборваться, а ошибка
/// чтения отображённой страницы завершает процесс. Пока отображение живо, менять файл
/// никому нельзя; если он уже открыт на запись — `None`.
pub(crate) fn map_file(file: &std::fs::File) -> Option<(Mapped, std::fs::File)> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Win32::Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ, GetFinalPathNameByHandleW, ReOpenFile};
    let mut buf = vec![0u16; 32_768];
    // SAFETY: описатель открыт, длина буфера передана верно.
    let n = unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
    let real = String::from_utf16_lossy(buf.get(..n)?);
    // Настоящий путь, а не тот, по которому открыли: ссылка могла увести в сеть.
    let real = real.strip_prefix(r"\\?\")?.to_ascii_uppercase();
    if !fixed_drives().iter().any(|d| real.starts_with(&*d.to_string_lossy())) {
        return None;
    }
    // SAFETY: описатель открыт; новый проверяется и сразу передаётся во владение File.
    let locked = unsafe {
        let h = ReOpenFile(file.as_raw_handle(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, 0);
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        std::fs::File::from_raw_handle(h)
    };
    // SAFETY: отображение хранит копию описателя `locked`, поэтому запись в файл закрыта
    // для всех, пока оно живо.
    let map = unsafe { memmap2::Mmap::map(&locked) }.ok()?;
    MAPPED.lock().unwrap_or_else(|p| p.into_inner()).push((map.as_ptr() as usize, map.len()));
    Some((Mapped(map), locked))
}

/// Все живые отображения: начало и длина.
static MAPPED: std::sync::Mutex<Vec<(usize, usize)>> = std::sync::Mutex::new(Vec::new());

/// Файл, отображённый в память.
pub(crate) struct Mapped(memmap2::Mmap);

impl std::ops::Deref for Mapped {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        // Из списка — раньше, чем отображение закроется.
        let mut all = MAPPED.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = all.iter().position(|m| m.0 == self.0.as_ptr() as usize) {
            all.swap_remove(n);
        }
    }
}

/// Отдаёт системе страницы отображённых файлов. Они остаются в кэше диска, но считаются
/// свободной памятью; понадобятся снова — вернутся сами.
pub(crate) fn release_mapped() {
    use windows_sys::Win32::System::Memory::VirtualUnlock;
    for &(start, len) in MAPPED.lock().unwrap_or_else(|p| p.into_inner()).iter() {
        // SAFETY: пока список занят, отображение не закроется. Для незакреплённых страниц
        // вызов лишь убирает их из рабочего набора и возвращает ошибку ERROR_NOT_LOCKED.
        unsafe { VirtualUnlock(start as *const _, len) };
    }
}

/// Свободная и вся память.
pub(crate) fn memory() -> (u64, u64) {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    // SAFETY: структура своя, размер указан, как требует функция.
    unsafe {
        let mut m: MEMORYSTATUSEX = std::mem::zeroed();
        m.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut m) != 0 { (m.ullAvailPhys, m.ullTotalPhys) } else { (0, 0) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapped_file_cannot_be_changed() {
        let path = std::env::temp_dir().join(format!("heimdall-map-{}.bin", std::process::id()));
        std::fs::write(&path, b"12345").unwrap();
        let writer = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        assert!(map_file(&file).is_none(), "файл открыт на запись");
        drop(writer);
        let (map, locked) = map_file(&file).unwrap();
        drop(locked);
        drop(file);
        assert!(std::fs::OpenOptions::new().append(true).open(&path).is_err());
        release_mapped();
        assert_eq!(&map[..], b"12345", "отданное системе читается снова");
        drop(map);
        assert!(std::fs::OpenOptions::new().append(true).open(&path).is_ok());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn filetime_epoch() {
        // 1970-01-01 = 116444736000000000 * 100 нс от 1601-01-01.
        let v: u64 = 116_444_736_000_000_000;
        let ft = FILETIME { dwLowDateTime: v as u32, dwHighDateTime: (v >> 32) as u32 };
        assert_eq!(filetime_to_timestamp(ft), Timestamp(0));
        assert_eq!(from_wide(&wide("тест")), "тест");
    }
}
