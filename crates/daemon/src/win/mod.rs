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
pub mod health;
pub mod net;
pub mod process;
pub mod security;
pub mod selfprotect;
pub mod signature;
pub mod traffic;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_epoch() {
        // 1970-01-01 = 116444736000000000 * 100 нс от 1601-01-01.
        let v: u64 = 116_444_736_000_000_000;
        let ft = FILETIME { dwLowDateTime: v as u32, dwHighDateTime: (v >> 32) as u32 };
        assert_eq!(filetime_to_timestamp(ft), Timestamp(0));
        assert_eq!(from_wide(&wide("тест")), "тест");
    }
}
