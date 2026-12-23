//! Значок в области уведомлений (Shell_NotifyIconW) — без сторонних крейтов.
//!
//! Свой поток с невидимым окном и циклом сообщений. События уходят в UI через
//! канал; подсказку можно менять из UI ([`Tray::set_tooltip`]). После перезапуска
//! Проводника значок восстанавливается по сообщению `TaskbarCreated`.

use std::sync::{Arc, Mutex};

use futures::channel::mpsc;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW,
    GetCursorPos, GetMessageW, GetSystemMetrics, GetWindowLongPtrW, LoadIconW, LoadImageW, PostMessageW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SendMessageW, SetForegroundWindow, SetWindowLongPtrW, TrackPopupMenu, TranslateMessage, CW_USEDEFAULT,
    GWLP_USERDATA, HICON, IDI_SHIELD, IMAGE_ICON, LR_SHARED, MF_SEPARATOR, MF_STRING, MSG, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON,
    SM_CXSMICON, SM_CYSMICON, WM_CLOSE, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDCLASSW,
    WS_OVERLAPPED,
};

use heimdall_core::i18n::t;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    Open,
    Quit,
}

const WM_TRAY: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 1;
const WM_UPDATE_TIP: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 2;
const CMD_OPEN: usize = 1;
const CMD_QUIT: usize = 2;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

struct State {
    events: mpsc::UnboundedSender<TrayEvent>,
    tooltip: Arc<Mutex<String>>,
    taskbar_created: u32,
}

pub struct Tray {
    hwnd: isize,
    tooltip: Arc<Mutex<String>>,
}

impl Tray {
    pub fn start(tooltip: &str) -> Option<(Tray, mpsc::UnboundedReceiver<TrayEvent>)> {
        let (tx, rx) = mpsc::unbounded();
        let tip = Arc::new(Mutex::new(tooltip.to_string()));
        let (hwnd_tx, hwnd_rx) = std::sync::mpsc::channel();
        let state_tip = Arc::clone(&tip);
        std::thread::Builder::new()
            .name("tray".into())
            .spawn(move || run(tx, state_tip, hwnd_tx))
            .ok()?;
        let hwnd = hwnd_rx.recv().ok().flatten()?;
        Some((Tray { hwnd, tooltip: tip }, rx))
    }

    pub fn set_tooltip(&self, text: &str) {
        if let Ok(mut t) = self.tooltip.lock() {
            if *t == text {
                return;
            }
            *t = text.to_string();
        }
        // SAFETY: окно живёт до Drop; сообщение без указателей.
        unsafe { PostMessageW(self.hwnd as HWND, WM_UPDATE_TIP, 0, 0) };
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        // Синхронно: иначе процесс может завершиться раньше, чем поток трея
        // удалит значок, и в области уведомлений останется «призрак».
        // SAFETY: WM_CLOSE удаляет значок и окно; поток трея не ждёт главный
        // поток, поэтому взаимной блокировки нет.
        unsafe { SendMessageW(self.hwnd as HWND, WM_CLOSE, 0, 0) };
    }
}

fn icon_data(hwnd: HWND, tooltip: &str) -> NOTIFYICONDATAW {
    // SAFETY: POD-структура, нули допустимы.
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    nid.uCallbackMessage = WM_TRAY;
    nid.hIcon = app_icon();
    let tip: Vec<u16> = tooltip.encode_utf16().take(nid.szTip.len() - 1).collect();
    nid.szTip[..tip.len()].copy_from_slice(&tip);
    nid
}

/// Иконка приложения (ресурс 1 в exe) в размере малого значка для текущего DPI:
/// в .ico есть кадры 16/20/24/32, Windows берёт подходящий, а не масштабирует.
/// Если ресурса нет (сборка без build.rs), — системный щит.
fn app_icon() -> HICON {
    // SAFETY: модуль текущего процесса; LR_SHARED — освобождать не нужно.
    unsafe {
        let (w, h) = (GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON));
        let icon = LoadImageW(GetModuleHandleW(std::ptr::null()), 1 as _, IMAGE_ICON, w, h, LR_SHARED);
        if icon.is_null() { LoadIconW(std::ptr::null_mut(), IDI_SHIELD) } else { icon as HICON }
    }
}

fn add_icon(hwnd: HWND, state: &State) {
    let tip = state.tooltip.lock().map(|t| t.clone()).unwrap_or_default();
    // SAFETY: структура заполнена, окно живо.
    unsafe { Shell_NotifyIconW(NIM_ADD, &icon_data(hwnd, &tip)) };
}

fn show_menu(hwnd: HWND) -> usize {
    let (open, quit) = (wide(t("Открыть Heimdall", "Open Heimdall")), wide(t("Выход", "Exit")));
    // SAFETY: меню создаётся и уничтожается здесь же; строки живы во время TrackPopupMenu.
    unsafe {
        let menu = CreatePopupMenu();
        AppendMenuW(menu, MF_STRING, CMD_OPEN, open.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        AppendMenuW(menu, MF_STRING, CMD_QUIT, quit.as_ptr());
        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        // Без SetForegroundWindow меню не закрывается кликом мимо (известная особенность Windows).
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, std::ptr::null());
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);
        cmd as usize
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // SAFETY: указатель на State записан в GWLP_USERDATA после создания окна и
    // освобождается в WM_DESTROY; все вызовы — из потока трея.
    unsafe {
        let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut State;
        let Some(st) = state.as_ref() else { return DefWindowProcW(hwnd, msg, wparam, lparam) };
        match msg {
            WM_TRAY => {
                match lparam as u32 {
                    WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                        let _ = st.events.unbounded_send(TrayEvent::Open);
                    }
                    WM_RBUTTONUP => match show_menu(hwnd) {
                        CMD_OPEN => {
                            let _ = st.events.unbounded_send(TrayEvent::Open);
                        }
                        CMD_QUIT => {
                            let _ = st.events.unbounded_send(TrayEvent::Quit);
                        }
                        _ => {}
                    },
                    _ => {}
                }
                0
            }
            WM_UPDATE_TIP => {
                let tip = st.tooltip.lock().map(|t| t.clone()).unwrap_or_default();
                Shell_NotifyIconW(NIM_MODIFY, &icon_data(hwnd, &tip));
                0
            }
            WM_CLOSE => {
                Shell_NotifyIconW(NIM_DELETE, &icon_data(hwnd, ""));
                DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                drop(Box::from_raw(state));
                PostQuitMessage(0);
                0
            }
            m if m == st.taskbar_created => {
                add_icon(hwnd, st);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

fn run(events: mpsc::UnboundedSender<TrayEvent>, tooltip: Arc<Mutex<String>>, hwnd_tx: std::sync::mpsc::Sender<Option<isize>>) {
    let class = wide("HeimdallTrayWindow");
    let taskbar = wide("TaskbarCreated");
    // SAFETY: стандартная последовательность создания окна; State живёт в куче до WM_DESTROY.
    unsafe {
        let hinstance = GetModuleHandleW(std::ptr::null());
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class.as_ptr(),
        };
        RegisterClassW(&wc);
        // Обычное (невидимое) окно, не message-only: иначе не придёт широковещательное TaskbarCreated.
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            WS_OVERLAPPED,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinstance,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            let _ = hwnd_tx.send(None);
            return;
        }
        let state = Box::new(State { events, tooltip, taskbar_created: RegisterWindowMessageW(taskbar.as_ptr()) });
        add_icon(hwnd, &state);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(state) as isize);
        let _ = hwnd_tx.send(Some(hwnd as isize));

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
