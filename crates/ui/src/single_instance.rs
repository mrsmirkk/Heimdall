//! Один экземпляр UI на сеанс пользователя.
//!
//! Первый экземпляр создаёт именованное событие в пространстве `Local\` (только
//! текущий сеанс) и ждёт его в фоновом потоке. Повторный запуск лишь взводит
//! событие — первый экземпляр показывает окно — и завершается.

use std::os::windows::io::{FromRawHandle, OwnedHandle};

use futures::StreamExt;
use gpui::{App, WeakEntity};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject, INFINITE};

use crate::app::AppState;

// Отладочная сборка — отдельный экземпляр: не мешает установленной версии.
#[cfg(not(debug_assertions))]
const EVENT_NAME: &str = r"Local\Heimdall.UI.Show";
#[cfg(debug_assertions)]
const EVENT_NAME: &str = r"Local\Heimdall.UI.Show.Debug";

/// `None` внутри — событие создать не удалось: работаем без защиты от второго экземпляра.
pub struct Instance(Option<OwnedHandle>);

/// `None` — уже запущен другой экземпляр (ему отправлен сигнал показать окно).
pub fn acquire() -> Option<Instance> {
    let name: Vec<u16> = EVENT_NAME.encode_utf16().chain(Some(0)).collect();
    // SAFETY: имя — корректная C-строка; дескриптор сразу переходит во владение OwnedHandle.
    unsafe {
        // Автосброс: одно срабатывание — один показ окна.
        let h: HANDLE = CreateEventW(std::ptr::null(), 0, 0, name.as_ptr());
        if h.is_null() {
            return Some(Instance(None));
        }
        let existed = GetLastError() == ERROR_ALREADY_EXISTS;
        let handle = OwnedHandle::from_raw_handle(h);
        if existed {
            SetEvent(h);
            return None;
        }
        Some(Instance(Some(handle)))
    }
}

static INSTANCE: std::sync::OnceLock<Instance> = std::sync::OnceLock::new();

pub fn keep(instance: Instance) {
    let _ = INSTANCE.set(instance);
}

/// Показывает окно, когда пользователь запускает Heimdall повторно.
pub fn listen(state: WeakEntity<AppState>, cx: &mut App) {
    use std::os::windows::io::AsRawHandle;
    let Some(Instance(Some(handle))) = INSTANCE.get() else { return };
    let raw = handle.as_raw_handle() as usize;
    let (tx, mut rx) = futures::channel::mpsc::unbounded::<()>();
    let spawned = std::thread::Builder::new().name("single-instance".into()).spawn(move || loop {
        // SAFETY: дескриптор живёт в статике до конца процесса.
        let r = unsafe { WaitForSingleObject(raw as HANDLE, INFINITE) };
        if r != WAIT_OBJECT_0 || tx.unbounded_send(()).is_err() {
            return;
        }
    });
    if spawned.is_err() {
        return;
    }
    cx.spawn(async move |cx| {
        while rx.next().await.is_some() {
            if state.update(cx, |s, cx| s.show_window(cx)).is_err() {
                break;
            }
        }
    })
    .detach();
}
