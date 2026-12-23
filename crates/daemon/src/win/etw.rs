//! Запуск процессов через ETW: провайдер `Microsoft-Windows-Kernel-Process`,
//! событие `ProcessStart`. Событие приходит сразу при создании процесса — в том
//! числе для тех, что живут доли секунды и между опросами списка не видны.
//!
//! Нужны права администратора (служба работает от SYSTEM). Без них [`ProcessTrace::start`]
//! вернёт ошибку, и защита на лету перейдёт на опрос списка процессов.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::thread::JoinHandle;

use tokio::sync::mpsc::UnboundedSender;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER;
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace as EtwProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROPERTY_DATA_DESCRIPTOR, TRACE_LEVEL_INFORMATION,
    TdhGetProperty, TdhGetPropertySize, WNODE_FLAG_TRACED_GUID,
};

use super::{code_error, last_error, wide};

/// Microsoft-Windows-Kernel-Process.
const PROVIDER: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
/// `WINEVENT_KEYWORD_PROCESS`: только события процессов, без потоков и образов.
const KEYWORD_PROCESS: u64 = 0x10;
const EVENT_PROCESS_START: u16 = 1;
#[cfg(not(test))]
const SESSION: &str = "Heimdall-ProcessStart";
/// Тесты не должны останавливать сессию работающей службы.
#[cfg(test)]
const SESSION: &str = "Heimdall-ProcessStart-Test";
/// Место под имя сессии, которое ETW дописывает за структурой свойств.
const NAME_SPACE: usize = 1024;
/// `EVENT_TRACE_USE_MS_FLUSH_TIMER` (evntrace.h): `FlushTimer` в миллисекундах.
const USE_MS_FLUSH_TIMER: u32 = 0x10;
/// Как быстро событие о запуске доходит до службы. Программа может прожить десятки
/// миллисекунд и удалить свой файл: чем раньше он открыт, тем вернее его проверить.
const PROCESS_FLUSH_MS: u32 = 50;

/// Новый процесс: PID и путь к образу в виде `\Device\HarddiskVolumeN\…`, если он есть в событии.
#[derive(Debug)]
pub struct ProcessStart {
    pub pid: u32,
    pub image: Option<PathBuf>,
    /// Файл программы, открытый сразу: он читается, даже если его уже удалили.
    pub file: Option<File>,
    #[cfg(test)]
    pub device_path: Option<String>,
    /// Сырая нагрузка события — для диагностики в тестах.
    #[cfg(test)]
    pub raw: Vec<u8>,
}

struct Context {
    tx: UnboundedSender<ProcessStart>,
}

/// Сессия ETW реального времени с одним провайдером. `context` передаётся колбэку
/// в `EVENT_RECORD::UserContext` и живёт, пока работает поток чтения; при удалении
/// сессия останавливается, поток завершается, контекст освобождается.
pub(super) struct Session<C> {
    control: CONTROLTRACE_HANDLE,
    trace: PROCESSTRACE_HANDLE,
    thread: Option<JoinHandle<()>>,
    context: *mut C,
}

// SAFETY: `context` читается только потоком ETW и освобождается после его завершения.
unsafe impl<C: Send> Send for Session<C> {}

/// Провайдер для [`Session::start`].
pub(super) struct Provider {
    pub guid: GUID,
    pub keywords: u64,
    /// Доставлять события раз в столько миллисекунд; `None` — раз в секунду.
    pub flush_ms: Option<u32>,
}

/// Буфер свойств сессии (выровнен под структуру).
fn properties(flush_ms: Option<u32>) -> Vec<u64> {
    let base = size_of::<EVENT_TRACE_PROPERTIES>();
    let mut buf = vec![0u64; (base + NAME_SPACE).div_ceil(8)];
    let p = buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    // SAFETY: буфер больше структуры и выровнен по 8.
    unsafe {
        (*p).Wnode.BufferSize = (buf.len() * 8) as u32;
        (*p).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*p).Wnode.ClientContext = 1; // QPC
        (*p).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        // Событие не ждёт заполнения буфера.
        (*p).FlushTimer = flush_ms.unwrap_or(1);
        if flush_ms.is_some() {
            (*p).LogFileMode |= USE_MS_FLUSH_TIMER;
        }
        (*p).LoggerNameOffset = base as u32;
    }
    buf
}

fn stop_session(control: CONTROLTRACE_HANDLE, name: Option<&[u16]>) {
    let mut props = properties(None);
    // SAFETY: буфер свойств корректного размера; имя — NUL-терминированное, если передано.
    unsafe {
        ControlTraceW(
            control,
            name.map_or(std::ptr::null(), <[u16]>::as_ptr),
            props.as_mut_ptr().cast(),
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

impl<C: Send + 'static> Session<C> {
    pub(super) fn start(
        session: &str,
        thread_name: &str,
        provider: Provider,
        context: C,
        callback: unsafe extern "system" fn(*mut EVENT_RECORD),
    ) -> io::Result<Self> {
        let name = wide(session);
        // Сессия могла остаться после аварийного завершения службы.
        stop_session(CONTROLTRACE_HANDLE { Value: 0 }, Some(&name));

        let mut control = CONTROLTRACE_HANDLE { Value: 0 };
        let mut begin = |flush_ms| {
            let mut props = properties(flush_ms);
            // SAFETY: выходной хэндл, имя и буфер свойств валидны на время вызова.
            unsafe { StartTraceW(&mut control, name.as_ptr(), props.as_mut_ptr().cast()) }
        };
        let mut rc = begin(provider.flush_ms);
        if rc == ERROR_INVALID_PARAMETER && provider.flush_ms.is_some() {
            // Старая Windows не знает миллисекунд.
            rc = begin(None);
        }
        if rc != 0 {
            return Err(code_error(rc));
        }
        // SAFETY: хэндл сессии только что получен; GUID живёт до возврата.
        let rc = unsafe {
            EnableTraceEx2(
                control,
                &provider.guid,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION as u8,
                provider.keywords,
                0,
                0,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            stop_session(control, None);
            return Err(code_error(rc));
        }

        let context = Box::into_raw(Box::new(context));
        let mut logfile = EVENT_TRACE_LOGFILEW {
            LoggerName: name.as_ptr().cast_mut(),
            Context: context.cast::<c_void>(),
            ..Default::default()
        };
        logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(callback);
        // SAFETY: структура заполнена; имя живёт до возврата из OpenTraceW (ETW его копирует).
        let trace = unsafe { OpenTraceW(&mut logfile) };
        if trace.Value == u64::MAX || trace.Value == u32::MAX as u64 {
            let e = last_error();
            stop_session(control, None);
            // SAFETY: поток ETW не запускался — контекст больше никто не держит.
            drop(unsafe { Box::from_raw(context) });
            return Err(e);
        }

        let raw = trace.Value;
        let thread = std::thread::Builder::new().name(thread_name.into()).spawn(move || {
            let h = PROCESSTRACE_HANDLE { Value: raw };
            // SAFETY: блокирует до остановки сессии или CloseTrace.
            let rc = unsafe { EtwProcessTrace(&h, 1, std::ptr::null(), std::ptr::null()) };
            if rc != 0 {
                tracing::debug!(code = rc, "ProcessTrace завершился");
            }
        });
        let thread = match thread {
            Ok(t) => t,
            Err(e) => {
                // SAFETY: хэндл открыт выше; поток не запустился.
                unsafe { CloseTrace(trace) };
                stop_session(control, None);
                // SAFETY: см. выше.
                drop(unsafe { Box::from_raw(context) });
                return Err(e);
            }
        };
        Ok(Self { control, trace, thread: Some(thread), context })
    }
}

impl<C> Drop for Session<C> {
    fn drop(&mut self) {
        stop_session(self.control, None);
        // SAFETY: хэндл открыт в `start` и закрывается один раз.
        unsafe { CloseTrace(self.trace) };
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        // SAFETY: поток ETW завершён — колбэк больше не вызывается.
        drop(unsafe { Box::from_raw(self.context) });
    }
}

/// Работающая сессия запуска процессов.
pub struct ProcessTrace {
    _session: Session<Context>,
}

impl ProcessTrace {
    pub fn start(tx: UnboundedSender<ProcessStart>) -> io::Result<Self> {
        let provider = Provider { guid: PROVIDER, keywords: KEYWORD_PROCESS, flush_ms: Some(PROCESS_FLUSH_MS) };
        Ok(Self { _session: Session::start(SESSION, "etw-process", provider, Context { tx }, on_event)? })
    }
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    // SAFETY: ETW передаёт валидную запись на время вызова.
    let rec = unsafe { &*record };
    let h = &rec.EventHeader;
    let provider = h.ProviderId;
    if !same_guid(&provider, &PROVIDER) || h.EventDescriptor.Id != EVENT_PROCESS_START {
        return;
    }
    if rec.UserContext.is_null() || rec.UserData.is_null() || rec.UserDataLength < 4 {
        return;
    }
    // SAFETY: UserData длиной UserDataLength принадлежит записи.
    let data = unsafe { std::slice::from_raw_parts(rec.UserData.cast::<u8>(), rec.UserDataLength as usize) };
    let pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    // SAFETY: контекст — `Context`, живущий дольше потока ETW.
    let ctx = unsafe { &*rec.UserContext.cast::<Context>() };
    let device_path = image_name_tdh(rec).or_else(|| image_name(data));
    let image = device_path.as_deref().and_then(dos_path);
    let _ = ctx.tx.send(ProcessStart {
        pid,
        // std открывает файл, не мешая другим писать в него и удалять.
        file: image.as_ref().and_then(|p| File::open(p).ok()),
        image,
        #[cfg(test)]
        device_path,
        #[cfg(test)]
        raw: data.to_vec(),
    });
}

pub(super) fn same_guid(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// `ImageName` по имени поля — через TDH, который читает схему события. Набор полей
/// перед ним меняется между версиями Windows: в новых сборках там номера
/// последовательности процессов и SID уровня целостности переменной длины.
fn image_name_tdh(rec: &EVENT_RECORD) -> Option<String> {
    let name = wide("ImageName");
    let desc = PROPERTY_DATA_DESCRIPTOR { PropertyName: name.as_ptr() as u64, ArrayIndex: u32::MAX, Reserved: 0 };
    let mut size = 0u32;
    // SAFETY: запись валидна на время колбэка; имя живёт до конца функции; буфер нужного размера.
    unsafe {
        if TdhGetPropertySize(rec, 0, std::ptr::null(), 1, &desc, &mut size) != 0 || !(2..=64 * 1024).contains(&size) {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        if TdhGetProperty(rec, 0, std::ptr::null(), 1, &desc, size, buf.as_mut_ptr()) != 0 {
            return None;
        }
        let units: Vec<u16> = buf.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).take_while(|&c| c != 0).collect();
        Some(String::from_utf16_lossy(&units)).filter(|s| !s.is_empty())
    }
}

/// Запасной путь, если TDH не знает схему: первая строка UTF-16 в нагрузке, похожая
/// на путь устройства (поля перед ней — числа и SID, такой подстроки в них нет).
fn image_name(data: &[u8]) -> Option<String> {
    let needle: Vec<u16> = r"\Device\".encode_utf16().collect();
    // Строка UTF-16 может начинаться и с нечётного байта: проверяем оба выравнивания.
    (0..2).find_map(|shift| {
        let units: Vec<u16> = data.get(shift..)?.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
        let start = units.windows(needle.len()).position(|w| w == needle.as_slice())?;
        let s: Vec<u16> = units[start..].iter().copied().take_while(|&c| c != 0).collect();
        Some(String::from_utf16_lossy(&s))
    })
}

/// `\Device\HarddiskVolume3\Windows\x.exe` → `C:\Windows\x.exe`.
pub fn dos_path(device_path: &str) -> Option<PathBuf> {
    if let Some(rest) = device_path.strip_prefix(r"\??\") {
        return Some(PathBuf::from(rest));
    }
    if device_path.get(1..3) == Some(r":\") {
        return Some(PathBuf::from(device_path));
    }
    use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};
    // SAFETY: без аргументов.
    let mask = unsafe { GetLogicalDrives() };
    let mut target = vec![0u16; 1024];
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let drive = wide(&format!("{letter}:"));
        // SAFETY: буфер и его длина передаются явно.
        let n = unsafe { QueryDosDeviceW(drive.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
        if n == 0 {
            continue;
        }
        let device = super::from_wide(&target);
        if let Some(rest) = device_path.strip_prefix(device.as_str())
            && rest.starts_with('\\')
        {
            return Some(PathBuf::from(format!("{letter}:{rest}")));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(with_flags: bool, image: &str) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&1234u32.to_le_bytes());
        v.extend_from_slice(&0u64.to_le_bytes());
        v.extend_from_slice(&4u32.to_le_bytes());
        v.extend_from_slice(&1u32.to_le_bytes());
        if with_flags {
            v.extend_from_slice(&0u32.to_le_bytes());
        }
        push_utf16(&mut v, image);
        v
    }

    fn push_utf16(v: &mut Vec<u8>, s: &str) {
        for u in s.encode_utf16().chain(Some(0)) {
            v.extend_from_slice(&u.to_le_bytes());
        }
        v.extend_from_slice(&[0; 8]);
    }

    /// Нагрузка из Windows 11 26300 (снята живым тестом ниже): номера последовательности
    /// и SID уровня целостности перед ImageName.
    fn payload_26300(image: &str) -> Vec<u8> {
        let mut v: Vec<u8> = [
            0x34, 0x61, 0, 0, 0x5a, 0x50, 0, 0, 0, 0, 0, 0, 0xcf, 0x03, 0xfa, 0xf2, 0xe5, 0x8f, 0xdd, 0x01, 0x98, 0x46, 0, 0,
            0x59, 0x50, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0x10, 0, 0x30, 0, 0,
        ]
        .to_vec();
        push_utf16(&mut v, image);
        v
    }

    #[test]
    fn image_name_is_found_in_both_event_layouts() {
        let img = r"\Device\HarddiskVolume3\Windows\notepad.exe";
        assert_eq!(image_name(&payload(true, img)).as_deref(), Some(img));
        assert_eq!(image_name(&payload(false, img)).as_deref(), Some(img));
        assert_eq!(image_name(&payload_26300(img)).as_deref(), Some(img));
        assert_eq!(image_name(&[1, 2, 3, 4]), None);
    }

    /// Живая сессия ETW: нужны права администратора.
    /// `cargo test -p heimdall-daemon live_process_start -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_process_start_has_image() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let trace = ProcessTrace::start(tx).expect("сессия ETW (нужны права администратора)");
        std::thread::sleep(std::time::Duration::from_millis(500));
        let mut child = std::process::Command::new(r"C:\Windows\System32\cmd.exe").args(["/c", "exit"]).spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let ev = loop {
            match rx.try_recv() {
                Ok(ev) if ev.pid == pid => break ev,
                Ok(_) => {}
                Err(_) if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(50)),
                Err(_) => panic!("событие запуска PID {pid} не пришло"),
            }
        };
        drop(trace);
        let hex: Vec<String> = ev.raw.iter().take(96).map(|b| format!("{b:02x}")).collect();
        println!("pid={pid} len={} device_path={:?}\nraw={}", ev.raw.len(), ev.device_path, hex.join(" "));
        let path = dos_path(ev.device_path.as_deref().expect("ImageName не найден")).expect("путь устройства не переведён");
        assert_eq!(path.to_string_lossy().to_lowercase(), r"c:\windows\system32\cmd.exe");
    }

    #[test]
    fn real_device_path_maps_back() {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, VOLUME_NAME_NT};
        let exe = std::env::current_exe().unwrap();
        let f = std::fs::File::open(&exe).unwrap();
        let mut buf = vec![0u16; 1024];
        // SAFETY: дескриптор открыт, буфер с длиной.
        let n = unsafe { GetFinalPathNameByHandleW(f.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_NT) };
        let device = String::from_utf16_lossy(&buf[..n as usize]);
        assert!(device.starts_with(r"\Device\"), "{device}");
        let back = dos_path(&device).unwrap();
        assert_eq!(back.to_string_lossy().to_lowercase(), exe.to_string_lossy().to_lowercase());
    }

    #[test]
    fn dos_paths_pass_through() {
        assert_eq!(dos_path(r"\??\C:\x.exe"), Some(PathBuf::from(r"C:\x.exe")));
        assert_eq!(dos_path(r"C:\x.exe"), Some(PathBuf::from(r"C:\x.exe")));
    }
}
