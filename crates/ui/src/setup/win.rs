//! Системные вызовы установщика: права, известные папки, реестр, процессы, ярлык.
//!
//! Пути берутся из известных папок (реестр HKLM), а не из переменных окружения:
//! переменную `ProgramFiles` пользователь может переопределить у себя в HKCU,
//! и повышенный установщик положил бы службу SYSTEM в папку, куда пишет кто угодно.

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    GetLastError, LocalFree, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation, TokenElevation, ACL,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFinalPathNameByHandleW, MoveFileExW, FILE_NAME_NORMALIZED, FILE_SHARE_READ, MOVEFILE_DELAY_UNTIL_REBOOT,
    MOVEFILE_REPLACE_EXISTING, VOLUME_NAME_NT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::ProcessStatus::GetMappedFileNameW;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyValueW, RegDeleteTreeW, RegGetValueW, RegSetValueExW, HKEY,
    HKEY_LOCAL_MACHINE, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetExitCodeProcess, OpenEventW, OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW, SetEvent, TerminateProcess, WaitForSingleObject, EVENT_MODIFY_STATE, INFINITE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_CommonPrograms, FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_Windows, SHGetKnownFolderPath, ShellExecuteExW,
    SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

use heimdall_core::i18n::t;
use heimdall_core::tr;
pub fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

fn last_error() -> io::Error {
    io::Error::last_os_error()
}

fn check(code: u32) -> io::Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}

/// Процесс запущен с полными правами администратора (после UAC).
pub fn is_elevated() -> bool {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: псевдодескриптор процесса; токен закрывается OwnedHandle.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let token = OwnedHandle::from_raw_handle(token);
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        ) != 0
            && elevation.TokenIsElevated != 0
    }
}

fn known_folder(id: &GUID) -> io::Result<PathBuf> {
    let mut raw: *mut u16 = std::ptr::null_mut();
    // SAFETY: строку выделяет оболочка, освобождаем CoTaskMemFree в любом случае.
    unsafe {
        let hr = SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut raw);
        let result = if hr >= 0 && !raw.is_null() {
            let len = (0..).take_while(|&i| *raw.add(i) != 0).count();
            Ok(PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(raw, len))))
        } else {
            Err(io::Error::from_raw_os_error(hr))
        };
        CoTaskMemFree(raw.cast());
        result
    }
}

/// `C:\Program Files`.
pub fn program_files() -> io::Result<PathBuf> {
    known_folder(&FOLDERID_ProgramFiles)
}

/// `C:\ProgramData`.
pub fn program_data() -> io::Result<PathBuf> {
    known_folder(&FOLDERID_ProgramData)
}

/// `C:\Windows\Temp` — туда переносится занятый `heimdall.exe` при удалении.
pub fn windows_temp() -> io::Result<PathBuf> {
    Ok(known_folder(&FOLDERID_Windows)?.join("Temp"))
}

/// Общее меню «Пуск» → «Программы».
pub fn common_programs() -> io::Result<PathBuf> {
    known_folder(&FOLDERID_CommonPrograms)
}

// ───────────── Права на папку ─────────────

/// Владелец и защищённый (без наследования сверху) DACL из SDDL; дочерние объекты
/// получают наследуемые записи.
pub fn secure_directory(path: &Path, sddl: &str) -> io::Result<()> {
    let w = wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: дескриптор выделяет система, освобождаем LocalFree; указатели на владельца
    // и DACL живут внутри него до освобождения.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
            return Err(last_error());
        }
        let mut owner = std::ptr::null_mut();
        let mut owner_defaulted = 0;
        let mut present = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut dacl_defaulted = 0;
        let ok = GetSecurityDescriptorOwner(sd, &mut owner, &mut owner_defaulted) != 0
            && GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut dacl_defaulted) != 0
            && present != 0;
        let result = if ok {
            let p = wide(path);
            check(SetNamedSecurityInfoW(
                p.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                owner,
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            ))
        } else {
            Err(io::Error::other(t("SDDL без владельца или DACL", "SDDL without an owner or DACL")))
        };
        LocalFree(sd);
        result
    }
}

// ───────────── Реестр (HKLM, 64-битное представление) ─────────────

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: ключ открыт нами.
        unsafe { RegCloseKey(self.0) };
    }
}

fn create_key(subkey: &str) -> io::Result<Key> {
    let w = wide(subkey);
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: строки NUL-терминированы, ключ закрывается в Drop.
    check(unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        )
    })?;
    Ok(Key(key))
}

pub fn set_string(subkey: &str, name: &str, value: &str) -> io::Result<()> {
    let key = create_key(subkey)?;
    let (n, v) = (wide(name), wide(value));
    // SAFETY: данные — UTF-16 с завершающим нулём, длина в байтах.
    check(unsafe { RegSetValueExW(key.0, n.as_ptr(), 0, REG_SZ, v.as_ptr().cast(), (v.len() * 2) as u32) })
}

pub fn set_dword(subkey: &str, name: &str, value: u32) -> io::Result<()> {
    let key = create_key(subkey)?;
    let n = wide(name);
    // SAFETY: 4 байта значения.
    check(unsafe { RegSetValueExW(key.0, n.as_ptr(), 0, REG_DWORD, (&raw const value).cast(), 4) })
}

pub fn get_string(subkey: &str, name: &str) -> Option<String> {
    let (k, n) = (wide(subkey), wide(name));
    let mut buf = vec![0u16; 1024];
    let mut len = (buf.len() * 2) as u32;
    // SAFETY: буфер и его длина в байтах; RRF_RT_REG_SZ гарантирует завершающий ноль.
    let rc = unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, k.as_ptr(), n.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut len)
    };
    if rc != 0 {
        return None;
    }
    buf.truncate((len as usize / 2).saturating_sub(1));
    Some(String::from_utf16_lossy(&buf))
}

/// Нет значения — не ошибка.
pub fn delete_value(subkey: &str, name: &str) -> io::Result<()> {
    let (k, n) = (wide(subkey), wide(name));
    // SAFETY: строки NUL-терминированы.
    match unsafe { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, k.as_ptr(), n.as_ptr()) } {
        0 | ERROR_FILE_NOT_FOUND => Ok(()),
        e => check(e),
    }
}

/// Нет ключа — не ошибка.
pub fn delete_tree(subkey: &str) -> io::Result<()> {
    let k = wide(subkey);
    // SAFETY: с непустым подключом RegDeleteTree удаляет и сам ключ.
    match unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, k.as_ptr()) } {
        0 | ERROR_FILE_NOT_FOUND => Ok(()),
        e => check(e),
    }
}

// ───────────── Процессы ─────────────

pub fn current_pid() -> u32 {
    // SAFETY: без аргументов.
    unsafe { GetCurrentProcessId() }
}

fn image_path(pid: u32) -> Option<(OwnedHandle, PathBuf)> {
    // SAFETY: дескриптор закрывается OwnedHandle; буфер с длиной.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
        if h.is_null() {
            return None;
        }
        let h = OwnedHandle::from_raw_handle(h);
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        if QueryFullProcessImageNameW(h.as_raw_handle(), 0, buf.as_mut_ptr(), &mut len) == 0 {
            return None;
        }
        Some((h, PathBuf::from(OsString::from_wide(&buf[..len as usize]))))
    }
}

/// Процессы, запущенные из папки `dir` (кроме перечисленных PID).
fn processes_in(dir: &Path, except: &[u32]) -> Vec<(u32, OwnedHandle)> {
    let prefix = dir.to_string_lossy().to_lowercase();
    let prefix = if prefix.ends_with('\\') { prefix } else { format!("{prefix}\\") };
    let mut out = Vec::new();
    // SAFETY: снимок закрывается OwnedHandle; структура с cbSize.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let snap = OwnedHandle::from_raw_handle(snap);
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap.as_raw_handle(), &mut e) != 0;
        while ok {
            let pid = e.th32ProcessID;
            if pid > 4
                && !except.contains(&pid)
                && let Some((h, path)) = image_path(pid)
                && path.to_string_lossy().to_lowercase().starts_with(&prefix)
            {
                out.push((pid, h));
            }
            ok = Process32NextW(snap.as_raw_handle(), &mut e) != 0;
        }
    }
    out
}

/// Закрывает интерфейс Heimdall, запущенный из `dir`: сначала просит выйти сам
/// (событие в текущем сеансе — значок трея убирается аккуратно), затем, если
/// он не вышел (другие сеансы пользователей), завершает процесс.
pub fn close_running(dir: &Path, except: &[u32], quit_event: &str, log: &mut Vec<String>) {
    let name = wide(quit_event);
    // SAFETY: только взводим чужое событие; дескриптор закрывается OwnedHandle.
    unsafe {
        let h = OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr());
        if !h.is_null() {
            let h = OwnedHandle::from_raw_handle(h);
            SetEvent(h.as_raw_handle());
            log.push(t("интерфейсу отправлена просьба выйти", "the interface was asked to exit").into());
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let left = processes_in(dir, except);
        if left.is_empty() {
            return;
        }
        if Instant::now() >= deadline {
            for (pid, h) in left {
                // SAFETY: дескриптор открыт с PROCESS_TERMINATE.
                let ok = unsafe { TerminateProcess(h.as_raw_handle(), 1) } != 0;
                log.push(tr!("процесс {pid} из папки программы завершён принудительно: {ok}", "process {pid} from the program folder was terminated: {ok}"));
                // SAFETY: ждём завершения, чтобы файлы освободились.
                unsafe { WaitForSingleObject(h.as_raw_handle(), 3000) };
            }
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

// ───────────── Файлы ─────────────

/// NT-путь файла, из которого отображён образ этого процесса. Отображение следит за
/// самим файлом, поэтому после переименования здесь будет уже новое имя.
fn image_nt_path() -> io::Result<Vec<u16>> {
    let mut buf = vec![0u16; 1024];
    // SAFETY: база модуля exe и буфер с длиной в символах.
    let n = unsafe {
        let base = GetModuleHandleW(std::ptr::null());
        GetMappedFileNameW(GetCurrentProcess(), base.cast_const().cast(), buf.as_mut_ptr(), buf.len() as u32)
    };
    if n == 0 {
        return Err(last_error());
    }
    buf.truncate(n as usize);
    Ok(buf)
}

fn same_path(a: &[u16], b: &[u16]) -> bool {
    String::from_utf16_lossy(a).to_lowercase() == String::from_utf16_lossy(b).to_lowercase()
}

/// Открывает файл, из которого запущен этот процесс, — именно его, а не то, что
/// сейчас лежит по тому же имени.
///
/// Повышенный установщик обычно запускают из «Загрузок», куда пишет любая программа
/// пользователя. Она могла бы переименовать запущенный установщик и положить на его
/// место свой файл, а рабочий процесс прочитал бы нагрузку уже из него и поставил
/// чужую «службу» с правами SYSTEM. Поэтому файл открывается без разрешения на
/// запись и переименование (`FILE_SHARE_READ`), и после этого проверяется, что
/// открытый файл и отображённый образ — один и тот же.
pub fn open_own_image() -> io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    let mapped = image_nt_path()?;
    let mut path = OsString::from(r"\\?\GLOBALROOT");
    path.push(OsString::from_wide(&mapped));
    let file = std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(path)?;
    let mut buf = vec![0u16; 1024];
    // SAFETY: дескриптор открыт выше, буфер с длиной в символах.
    let n = unsafe {
        GetFinalPathNameByHandleW(file.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_NT | FILE_NAME_NORMALIZED)
    } as usize;
    if n == 0 || n > buf.len() {
        return Err(last_error());
    }
    // Имя образа ещё раз — уже когда переименовать файл нельзя.
    if !same_path(&buf[..n], &mapped) || !same_path(&image_nt_path()?, &mapped) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, t("файл установщика подменён во время работы", "the installer file was replaced while running")));
    }
    Ok(file)
}

/// Удалить файл при следующей перезагрузке (если он сейчас занят).
pub fn delete_on_reboot(path: &Path) -> io::Result<()> {
    let p = wide(path);
    // SAFETY: NULL как цель — удаление.
    if unsafe { MoveFileExW(p.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) } == 0 {
        return Err(last_error());
    }
    Ok(())
}

pub fn move_replace(from: &Path, to: &Path) -> io::Result<()> {
    let (f, t) = (wide(from), wide(to));
    // SAFETY: строки NUL-терминированы.
    if unsafe { MoveFileExW(f.as_ptr(), t.as_ptr(), MOVEFILE_REPLACE_EXISTING) } == 0 {
        return Err(last_error());
    }
    Ok(())
}

// ───────────── Запуск с правами администратора ─────────────

pub enum Elevated {
    Exited(u32),
    /// Пользователь отклонил запрос UAC.
    Cancelled,
}

/// Запускает `exe` с запросом UAC и ждёт завершения.
pub fn run_elevated(exe: &Path, args: &str) -> io::Result<Elevated> {
    let (verb, file, params) = (wide("runas"), wide(exe), wide(args));
    // SAFETY: строки живут до возврата ShellExecuteExW; дескриптор процесса закрывается OwnedHandle.
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = SW_HIDE;
        if ShellExecuteExW(&mut info) == 0 {
            return if GetLastError() == ERROR_CANCELLED { Ok(Elevated::Cancelled) } else { Err(last_error()) };
        }
        if info.hProcess.is_null() {
            return Err(io::Error::other(t("процесс установки не запущен", "the setup process did not start")));
        }
        let process = OwnedHandle::from_raw_handle(info.hProcess);
        if WaitForSingleObject(process.as_raw_handle(), INFINITE) != WAIT_OBJECT_0 {
            return Err(last_error());
        }
        let mut code = 0u32;
        if GetExitCodeProcess(process.as_raw_handle(), &mut code) == 0 {
            return Err(last_error());
        }
        Ok(Elevated::Exited(code))
    }
}

// ───────────── Ярлык в меню «Пуск» ─────────────

/// `.lnk` с идентификатором приложения (группировка на панели задач и уведомления).
pub fn create_shortcut(lnk: &Path, target: &Path, description: &str, app_id: &str) -> io::Result<()> {
    use windows::core::{Interface, HSTRING};
    use windows::Win32::Storage::EnhancedStorage::PKEY_AppUserModel_ID;
    use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};

    // SAFETY: COM инициализируется и освобождается в этом же потоке; интерфейсы
    // освобождаются раньше CoUninitialize (выход из блока).
    unsafe {
        let init = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let result = (|| -> windows::core::Result<()> {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            link.SetPath(&HSTRING::from(target.as_os_str()))?;
            if let Some(dir) = target.parent() {
                link.SetWorkingDirectory(&HSTRING::from(dir.as_os_str()))?;
            }
            link.SetDescription(&HSTRING::from(description))?;
            link.SetIconLocation(&HSTRING::from(target.as_os_str()), 0)?;
            let store: IPropertyStore = link.cast()?;
            store.SetValue(&PKEY_AppUserModel_ID, &PROPVARIANT::from(app_id))?;
            store.Commit()?;
            let file: IPersistFile = link.cast()?;
            file.Save(&HSTRING::from(lnk.as_os_str()), true)?;
            Ok(())
        })();
        if init.is_ok() {
            CoUninitialize();
        }
        result.map_err(|e| io::Error::other(e.message()))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn own_image_is_opened_and_verified() {
        let f = super::open_own_image().unwrap();
        let on_disk = std::fs::metadata(std::env::current_exe().unwrap()).unwrap().len();
        assert_eq!(f.metadata().unwrap().len(), on_disk);
    }

    #[test]
    fn known_folders_resolve() {
        assert!(super::program_files().unwrap().is_absolute());
        assert!(super::common_programs().unwrap().ends_with("Programs"));
    }
}
