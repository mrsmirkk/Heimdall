//! Видимые окна — признак «интерактивного» процесса для эвристики майнеров.
//!
//! `EnumWindows` видит только рабочий стол своей сессии. Служба живёт в
//! Session 0, поэтому для процессов других сессий ответ — «не проверено»
//! (`None`), а не «окна нет».

use std::collections::HashSet;

use windows_sys::Win32::Foundation::{HWND, LPARAM};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowThreadProcessId, IsWindowVisible};

pub fn session_of(pid: u32) -> Option<u32> {
    let mut sid = 0u32;
    // SAFETY: выходной параметр — локальная переменная.
    (unsafe { ProcessIdToSessionId(pid, &mut sid) } != 0).then_some(sid)
}

pub fn current_session() -> Option<u32> {
    session_of(std::process::id())
}

unsafe extern "system" fn collect(hwnd: HWND, lparam: LPARAM) -> i32 {
    // SAFETY: lparam — указатель на HashSet из visible_window_pids, живой во время EnumWindows.
    unsafe {
        if IsWindowVisible(hwnd) != 0 {
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut pid);
            (*(lparam as *mut HashSet<u32>)).insert(pid);
        }
    }
    1 // продолжить перечисление
}

/// PID процессов с видимыми окнами верхнего уровня в сессии демона.
pub fn visible_window_pids() -> HashSet<u32> {
    let mut set = HashSet::new();
    // SAFETY: callback получает указатель на `set`, который переживает вызов.
    unsafe { EnumWindows(Some(collect), &mut set as *mut _ as LPARAM) };
    set
}
