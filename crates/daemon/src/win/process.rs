//! Процессы: Toolhelp-снимок + детали через `PROCESS_QUERY_LIMITED_INFORMATION`.
//!
//! Статические поля (путь, командная строка, владелец) кешируются по
//! `(PID, время старта)` — так PID, переиспользованный новым процессом,
//! не получит чужие данные.

use std::collections::HashMap;
use std::io;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::time::Instant;

use heimdall_core::platform::ProcessSource;
use heimdall_core::{ProcessInfo, SignatureStatus, Timestamp};
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation};
use windows_sys::Win32::Foundation::{FILETIME, HANDLE, UNICODE_STRING};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW, MODULEENTRY32W, PROCESSENTRY32W,
    TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, IsProcessCritical, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, TerminateProcess,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
};
use windows_sys::Win32::Security::{GetTokenInformation, TokenPrivileges, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_PRIVILEGES, TOKEN_QUERY};

use super::{filetime_to_timestamp, filetime_u64, from_wide, last_error, owned};

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtSuspendProcess(process: HANDLE) -> i32;
    fn NtResumeProcess(process: HANDLE) -> i32;
}

const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;

#[derive(Clone)]
struct StaticInfo {
    exe_path: Option<PathBuf>,
    cmdline: Option<String>,
    user: Option<String>,
}

pub struct WinProcessSource {
    statics: HashMap<(u32, i64), StaticInfo>,
    /// Предыдущее суммарное время CPU (100 нс) и момент замера — для процентов.
    prev_cpu: HashMap<(u32, i64), (u64, Instant)>,
    logical_cpus: f64,
}

impl WinProcessSource {
    pub fn new() -> Self {
        Self {
            statics: HashMap::new(),
            prev_cpu: HashMap::new(),
            logical_cpus: std::thread::available_parallelism().map_or(1, |n| n.get()) as f64,
        }
    }
}

struct Entry {
    pid: u32,
    ppid: u32,
    threads: u32,
    name: String,
}

fn toolhelp() -> io::Result<Vec<Entry>> {
    // SAFETY: снимок сразу оборачивается в OwnedHandle; структура инициализирована dwSize.
    unsafe {
        let snap = owned(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)).ok_or_else(last_error)?;
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut out = Vec::with_capacity(512);
        if Process32FirstW(snap.as_raw_handle(), &mut pe) == 0 {
            return Err(last_error());
        }
        loop {
            out.push(Entry {
                pid: pe.th32ProcessID,
                ppid: pe.th32ParentProcessID,
                threads: pe.cntThreads,
                name: from_wide(&pe.szExeFile),
            });
            if Process32NextW(snap.as_raw_handle(), &mut pe) == 0 {
                break;
            }
        }
        Ok(out)
    }
}

/// Библиотеки, загруженные в запущенные программы, без повторов. Процессы, к которым
/// нет доступа (защищённые), пропускаются.
pub fn loaded_modules() -> Vec<PathBuf> {
    let mut seen = std::collections::HashSet::new();
    for e in toolhelp().unwrap_or_default().iter().filter(|e| e.pid > 4) {
        // SAFETY: снимок сразу оборачивается в OwnedHandle; структура инициализирована dwSize.
        unsafe {
            let Some(snap) = owned(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, e.pid)) else { continue };
            let mut me: MODULEENTRY32W = std::mem::zeroed();
            me.dwSize = size_of::<MODULEENTRY32W>() as u32;
            let mut more = Module32FirstW(snap.as_raw_handle(), &mut me);
            while more != 0 {
                seen.insert(from_wide(&me.szExePath));
                more = Module32NextW(snap.as_raw_handle(), &mut me);
            }
        }
    }
    seen.into_iter().map(PathBuf::from).filter(|p| p.is_absolute()).collect()
}

fn image_path(h: HANDLE) -> Option<PathBuf> {
    let mut buf = vec![0u16; 32_768];
    let mut len = buf.len() as u32;
    // SAFETY: буфер и его длина передаются явно.
    let ok = unsafe { QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    (ok != 0).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
}

/// Командная строка через `ProcessCommandLineInformation` (Win 8.1+) —
/// без чтения чужого PEB через ReadProcessMemory.
fn command_line(h: HANDLE) -> Option<String> {
    let mut buf = vec![0u64; 64];
    for _ in 0..3 {
        let mut ret = 0u32;
        // SAFETY: буфер выровнен под UNICODE_STRING, длина передаётся.
        let status = unsafe {
            NtQueryInformationProcess(h, ProcessCommandLineInformation, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut ret)
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            buf.resize((ret as usize).div_ceil(8) + 1, 0);
            continue;
        }
        if status < 0 {
            return None;
        }
        // SAFETY: при успехе в начале буфера лежит UNICODE_STRING, Buffer указывает внутрь `buf`.
        return unsafe {
            let us = &*(buf.as_ptr() as *const UNICODE_STRING);
            if us.Buffer.is_null() || us.Length == 0 {
                return Some(String::new());
            }
            let s = std::slice::from_raw_parts(us.Buffer, us.Length as usize / 2);
            Some(String::from_utf16_lossy(s))
        };
    }
    None
}

/// `DOMAIN\user` владельца процесса.
fn owner(h: HANDLE) -> Option<String> {
    let mut token = std::ptr::null_mut();
    // SAFETY: токен сразу оборачивается.
    unsafe {
        if OpenProcessToken(h, TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let token = owned(token)?;
        super::security::token_user(token.as_raw_handle()).ok().and_then(|(_, name)| name)
    }
}

/// `SE_LOCK_MEMORY_PRIVILEGE` (winnt.h): младшая часть LUID привилегии фиксирована.
const SE_LOCK_MEMORY_PRIVILEGE: u32 = 4;

/// Включена ли у процесса привилегия блокировки страниц в памяти (Large Pages).
pub fn large_pages_enabled(pid: u32) -> bool {
    let Ok(process) = open(pid, PROCESS_QUERY_LIMITED_INFORMATION) else { return false };
    let mut token = std::ptr::null_mut();
    // SAFETY: токен сразу оборачивается; буфер выровнен под TOKEN_PRIVILEGES (u64).
    unsafe {
        if OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let Some(token) = owned(token) else { return false };
        let mut len = 0u32;
        GetTokenInformation(token.as_raw_handle(), TokenPrivileges, std::ptr::null_mut(), 0, &mut len);
        if len == 0 || len > 64 * 1024 {
            return false;
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        if GetTokenInformation(token.as_raw_handle(), TokenPrivileges, buf.as_mut_ptr().cast(), len, &mut len) == 0 {
            return false;
        }
        let tp = buf.as_ptr().cast::<TOKEN_PRIVILEGES>();
        let count = (*tp).PrivilegeCount as usize;
        let first = std::ptr::addr_of!((*tp).Privileges).cast::<LUID_AND_ATTRIBUTES>();
        let max = (len as usize - std::mem::size_of::<u32>()) / std::mem::size_of::<LUID_AND_ATTRIBUTES>();
        (0..count.min(max)).any(|i| {
            let p = &*first.add(i);
            p.Luid.HighPart == 0 && p.Luid.LowPart == SE_LOCK_MEMORY_PRIVILEGE && p.Attributes & SE_PRIVILEGE_ENABLED != 0
        })
    }
}

fn open(pid: u32, access: u32) -> io::Result<OwnedHandle> {
    // SAFETY: хэндл сразу оборачивается.
    unsafe { owned(OpenProcess(access, 0, pid)) }.ok_or_else(last_error)
}

impl Default for WinProcessSource {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessSource for WinProcessSource {
    fn large_pages(&mut self, pid: u32) -> bool {
        large_pages_enabled(pid)
    }

    fn snapshot(&mut self) -> io::Result<Vec<ProcessInfo>> {
        let entries = toolhelp()?;
        let now = Instant::now();
        let mut seen = Vec::with_capacity(entries.len());
        let mut out = Vec::with_capacity(entries.len());

        for e in entries {
            let mut info = ProcessInfo::new(e.pid, e.name);
            info.parent_pid = (e.ppid != 0).then_some(e.ppid);
            info.thread_count = e.threads;
            info.signature = SignatureStatus::Unknown;

            // PID 0 (Idle) и 4 (System) не открываются и пути не имеют.
            if e.pid > 4
                && let Ok(h) = open(e.pid, PROCESS_QUERY_LIMITED_INFORMATION)
            {
                let raw = h.as_raw_handle();
                let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
                let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
                // SAFETY: хэндл открыт с QUERY_LIMITED_INFORMATION.
                if unsafe { GetProcessTimes(raw, &mut created, &mut exited, &mut kernel, &mut user) } != 0 {
                    let started = filetime_to_timestamp(created);
                    info.started_at = Some(started);
                    let key = (e.pid, started.0);
                    seen.push(key);

                    let st = self.statics.entry(key).or_insert_with(|| {
                        StaticInfo { exe_path: image_path(raw), cmdline: command_line(raw), user: owner(raw) }
                    });
                    info.exe_path = st.exe_path.clone();
                    info.cmdline = st.cmdline.clone();
                    info.user = st.user.clone();

                    let total = filetime_u64(kernel) + filetime_u64(user);
                    if let Some((prev, at)) = self.prev_cpu.insert(key, (total, now)) {
                        let wall = now.duration_since(at).as_secs_f64();
                        if wall > 0.0 {
                            let cpu = (total.saturating_sub(prev)) as f64 / 1e7;
                            info.cpu_percent = ((cpu / wall / self.logical_cpus) * 100.0).clamp(0.0, 100.0) as f32;
                        }
                    }
                }
                // SAFETY: структура инициализирована cb.
                unsafe {
                    let mut mc: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
                    mc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
                    if K32GetProcessMemoryInfo(raw, &mut mc, mc.cb) != 0 {
                        info.memory_bytes = mc.WorkingSetSize as u64;
                    }
                }
            }
            out.push(info);
        }

        let seen: std::collections::HashSet<_> = seen.into_iter().collect();
        self.statics.retain(|k, _| seen.contains(k));
        self.prev_cpu.retain(|k, _| seen.contains(k));
        Ok(out)
    }
}

// ───────────── Для защиты на лету ─────────────

/// PID всех процессов (лёгкий снимок без деталей).
pub fn pids() -> io::Result<Vec<u32>> {
    Ok(toolhelp()?.into_iter().map(|e| e.pid).collect())
}

/// Путь к образу процесса; `None`, если процесс уже завершился или недоступен.
pub fn image_of(pid: u32) -> Option<PathBuf> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
    image_path(h.as_raw_handle())
}

/// Критический процесс системы: его заморозка или завершение роняет Windows.
/// Ошибка проверки считается «критическим» — такой процесс не трогаем.
pub fn is_critical(pid: u32) -> bool {
    if pid <= 4 || pid == std::process::id() {
        return true;
    }
    let Ok(h) = open(pid, PROCESS_QUERY_LIMITED_INFORMATION) else { return true };
    let mut critical = 0;
    // SAFETY: хэндл с правом QUERY_LIMITED_INFORMATION, выходной BOOL.
    let ok = unsafe { IsProcessCritical(h.as_raw_handle(), &mut critical) };
    ok == 0 || critical != 0
}

// ───────────── Действия ─────────────

pub fn suspend(pid: u32) -> io::Result<()> {
    let h = open(pid, PROCESS_SUSPEND_RESUME)?;
    // SAFETY: хэндл с правом SUSPEND_RESUME.
    let st = unsafe { NtSuspendProcess(h.as_raw_handle()) };
    if st < 0 { Err(io::Error::other(format!("NtSuspendProcess: 0x{st:08x}"))) } else { Ok(()) }
}

pub fn resume(pid: u32) -> io::Result<()> {
    let h = open(pid, PROCESS_SUSPEND_RESUME)?;
    // SAFETY: хэндл с правом SUSPEND_RESUME.
    let st = unsafe { NtResumeProcess(h.as_raw_handle()) };
    if st < 0 { Err(io::Error::other(format!("NtResumeProcess: 0x{st:08x}"))) } else { Ok(()) }
}

pub fn terminate(pid: u32) -> io::Result<()> {
    let h = open(pid, PROCESS_TERMINATE)?;
    // SAFETY: хэндл с правом TERMINATE.
    if unsafe { TerminateProcess(h.as_raw_handle(), 1) } == 0 { Err(last_error()) } else { Ok(()) }
}

/// Рабочий набор и суммарное время CPU самого демона (для блока «ресурсы демона»).
pub fn self_usage() -> (u64, u64) {
    // SAFETY: псевдохэндл текущего процесса не требует закрытия.
    unsafe {
        let h = GetCurrentProcess();
        let mut mc: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        mc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let mem = if K32GetProcessMemoryInfo(h, &mut mc, mc.cb) != 0 { mc.WorkingSetSize as u64 } else { 0 };
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut c, mut e, mut k, mut u) = (zero, zero, zero, zero);
        let cpu = if GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) != 0 { filetime_u64(k) + filetime_u64(u) } else { 0 };
        (mem, cpu)
    }
}

/// Время старта процесса (для защиты от переиспользования PID между снимком и действием).
pub fn start_time(pid: u32) -> Option<Timestamp> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
    let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut c, mut e, mut k, mut u) = (zero, zero, zero, zero);
    // SAFETY: хэндл с QUERY_LIMITED_INFORMATION.
    (unsafe { GetProcessTimes(h.as_raw_handle(), &mut c, &mut e, &mut k, &mut u) } != 0).then(|| filetime_to_timestamp(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_pages_off_for_ordinary_and_missing_processes() {
        // Обычному процессу SeLockMemoryPrivilege не выдаётся и не включается.
        assert!(!large_pages_enabled(std::process::id()));
        assert!(!large_pages_enabled(u32::MAX - 3));
    }

    #[test]
    fn loaded_modules_include_system_libraries() {
        let modules = loaded_modules();
        assert!(modules.iter().any(|m| m.to_string_lossy().to_lowercase().ends_with("ntdll.dll")), "{}", modules.len());
    }

    #[test]
    fn snapshot_contains_current_process_with_details() {
        let mut src = WinProcessSource::new();
        let procs = src.snapshot().unwrap();
        let me = procs.iter().find(|p| p.pid == std::process::id()).expect("текущий процесс в снимке");
        assert!(me.exe_path.is_some());
        assert!(me.cmdline.as_deref().is_some_and(|c| !c.is_empty()));
        assert!(me.started_at.is_some());
        assert!(me.memory_bytes > 0);
        assert!(me.user.is_some());
    }
}
