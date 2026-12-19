//! Один экземпляр UI на сеанс пользователя.
//!
//! Первый экземпляр создаёт именованное событие в пространстве `Local\` (только
//! текущий сеанс) и ждёт его в фоновом потоке. Повторный запуск лишь взводит
//! событие — первый экземпляр показывает окно — и завершается.
//!
//! Второе событие ([`QUIT_EVENT`]) просит интерфейс выйти: его взводит установщик
//! перед обновлением или удалением, чтобы значок трея убрался аккуратно.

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
#[cfg(not(debug_assertions))]
pub const QUIT_EVENT: &str = r"Local\Heimdall.UI.Quit";
#[cfg(debug_assertions)]
pub const QUIT_EVENT: &str = r"Local\Heimdall.UI.Quit.Debug";

/// `None` внутри — событие создать не удалось: работаем без этой возможности.
pub struct Instance {
    show: Option<OwnedHandle>,
    quit: Option<OwnedHandle>,
}

fn create_event(name: &str, manual_reset: bool) -> (Option<OwnedHandle>, bool) {
    let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    // SAFETY: имя — корректная C-строка; дескриптор сразу переходит во владение OwnedHandle.
    unsafe {
        let h: HANDLE = CreateEventW(std::ptr::null(), i32::from(manual_reset), 0, name.as_ptr());
        if h.is_null() {
            return (None, false);
        }
        let existed = GetLastError() == ERROR_ALREADY_EXISTS;
        (Some(OwnedHandle::from_raw_handle(h)), existed)
    }
}

/// `None` — уже запущен другой экземпляр (ему отправлен сигнал показать окно).
pub fn acquire() -> Option<Instance> {
    use std::os::windows::io::AsRawHandle;
    // Автосброс: одно срабатывание — один показ окна.
    let (show, existed) = create_event(EVENT_NAME, false);
    if existed {
        if let Some(h) = &show {
            // SAFETY: дескриптор открыт выше.
            unsafe { SetEvent(h.as_raw_handle()) };
        }
        return None;
    }
    // Ручной сброс: просьба выйти остаётся в силе, пока её не увидят.
    let (quit, _) = create_event(QUIT_EVENT, true);
    Some(Instance { show, quit })
}

static INSTANCE: std::sync::OnceLock<Instance> = std::sync::OnceLock::new();

pub fn keep(instance: Instance) {
    let _ = INSTANCE.set(instance);
}

/// Поток, который ждёт событие и передаёт срабатывания в UI.
fn watch(handle: &OwnedHandle, once: bool) -> Option<futures::channel::mpsc::UnboundedReceiver<()>> {
    use std::os::windows::io::AsRawHandle;
    let raw = handle.as_raw_handle() as usize;
    let (tx, rx) = futures::channel::mpsc::unbounded::<()>();
    std::thread::Builder::new()
        .name("single-instance".into())
        .spawn(move || loop {
            // SAFETY: дескриптор живёт в статике до конца процесса.
            let r = unsafe { WaitForSingleObject(raw as HANDLE, INFINITE) };
            if r != WAIT_OBJECT_0 || tx.unbounded_send(()).is_err() || once {
                return;
            }
        })
        .ok()?;
    Some(rx)
}

/// Показывает окно, когда пользователь запускает Heimdall повторно; выходит по
/// просьбе установщика.
pub fn listen(state: WeakEntity<AppState>, cx: &mut App) {
    let Some(instance) = INSTANCE.get() else { return };
    if let Some(mut rx) = instance.show.as_ref().and_then(|h| watch(h, false)) {
        let state = state.clone();
        cx.spawn(async move |cx| {
            while rx.next().await.is_some() {
                if state.update(cx, |s, cx| s.show_window(cx)).is_err() {
                    break;
                }
            }
        })
        .detach();
    }
    if let Some(mut rx) = instance.quit.as_ref().and_then(|h| watch(h, true)) {
        cx.spawn(async move |cx| {
            if rx.next().await.is_some() {
                let _ = state.update(cx, |s, cx| s.quit(cx));
            }
        })
        .detach();
    }
}
