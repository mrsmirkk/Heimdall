//! Самозащита на Windows: дескрипторы безопасности службы и её процесса,
//! регистрация службы в реестре и права на каталоги программы.
//!
//! Без драйвера и подписи Microsoft (PPL/ELAM) защитить процесс от администратора
//! с отладочными привилегиями нельзя. Здесь закрыто то, чем пользуются типичные
//! скрипты вредоносов: `sc stop`/`net stop`, `sc config … start= disabled`,
//! `sc delete`, завершение процесса без SeDebugPrivilege, правка `ImagePath`/`Start`
//! в реестре и подмена файлов программы.

use std::io;
use std::path::{Path, PathBuf};

use heimdall_core::Timestamp;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, HANDLE, LUID,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, GetSecurityInfo, SetNamedSecurityInfoW,
    SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetAce, GetSecurityDescriptorOwner, LookupPrivilegeValueW, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Registry::{
    RegGetValueW, RegSetKeyValueW, HKEY_LOCAL_MACHINE, REG_DWORD, REG_EXPAND_SZ, RRF_NOEXPAND, RRF_RT_REG_DWORD,
    RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceObjectSecurity, SetServiceObjectSecurity, SC_HANDLE,
    SC_MANAGER_CONNECT,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::security::{account_name, sid_to_string, SecurityDescriptor};
use super::{code_error, from_wide, last_error, wide, wide_path};

use heimdall_core::i18n::t;
use heimdall_core::tr;
pub const SERVICE_NAME: &str = "HeimdallDaemon";
const SERVICE_KEY: &str = r"SYSTEM\CurrentControlSet\Services\HeimdallDaemon";

/// Служба под защитой: администраторы могут смотреть состояние и запускать её,
/// но не останавливать, менять, удалять или переписывать её дескриптор.
/// Владелец — SYSTEM, иначе администраторы получили бы WRITE_DAC как владельцы.
pub const SERVICE_PROTECTED_SDDL: &str =
    "O:SYD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
/// Обычный дескриптор службы Windows — на время обновления и после выключения защиты.
pub const SERVICE_DEFAULT_SDDL: &str =
    "O:SYD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

/// Процесс службы: администраторам — только сведения и ожидание завершения
/// (QUERY_INFORMATION, QUERY_LIMITED_INFORMATION, READ_CONTROL, SYNCHRONIZE).
/// Ни завершения, ни приостановки, ни чтения и записи памяти, ни потоков.
/// Ячейка OWNER RIGHTS отнимает у владельца неявное право переписать DACL.
const PROCESS_PROTECTED_SDDL: &str = "O:SYD:(A;;0x1fffff;;;SY)(A;;0x121400;;;BA)(A;;0x121400;;;OW)";

/// Папка программы: как её создаёт установщик.
pub const INSTALL_DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
/// Папка данных: как её создаёт служба.
pub const DATA_DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const SECURITY_INFO: u32 = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

// ───────────── Дескрипторы в виде строки ─────────────

fn sd_to_string(sd: PSECURITY_DESCRIPTOR, info: u32) -> io::Result<String> {
    let mut out: *mut u16 = std::ptr::null_mut();
    let mut len = 0u32;
    // SAFETY: дескриптор валиден; строка выделяется LocalAlloc и освобождается ниже.
    let ok = unsafe { ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, info, &mut out, &mut len) };
    if ok == 0 {
        return Err(last_error());
    }
    // SAFETY: `out` указывает на `len` символов (с завершающим нулём).
    let s = from_wide(unsafe { std::slice::from_raw_parts(out, len as usize) });
    // SAFETY: выделено ConvertSecurityDescriptorToStringSecurityDescriptorW.
    unsafe { LocalFree(out as _) };
    Ok(s)
}

/// SDDL в том виде, в каком Windows его возвращает: так строки можно сравнивать.
pub fn normalize(sddl: &str) -> io::Result<String> {
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    sd_to_string(sd.as_ptr(), SECURITY_INFO)
}

// ───────────── Привилегии ─────────────

/// Включает привилегию в токене процесса (у SYSTEM они есть, но выключены).
pub fn enable_privilege(name: &str) -> io::Result<()> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: псевдо-дескриптор текущего процесса, токен закрывается ниже.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error());
    }
    let w = wide(name);
    let mut luid = LUID { LowPart: 0, HighPart: 0 };
    let result = (|| {
        // SAFETY: имя NUL-терминировано, luid — локальная переменная.
        if unsafe { LookupPrivilegeValueW(std::ptr::null(), w.as_ptr(), &mut luid) } == 0 {
            return Err(last_error());
        }
        let mut tp = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [Default::default()] };
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        // SAFETY: структура на стеке; предыдущее состояние не запрашивается.
        if unsafe { AdjustTokenPrivileges(token, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut()) } == 0 {
            return Err(last_error());
        }
        // AdjustTokenPrivileges «успешна», даже если привилегии в токене нет.
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(1300) { Err(err) } else { Ok(()) }
    })();
    // SAFETY: токен открыт выше.
    unsafe { CloseHandle(token) };
    result
}

// ───────────── Служба ─────────────

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: дескриптор получен от OpenSCManagerW/OpenServiceW.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn open_service(access: u32) -> io::Result<ScHandle> {
    // SAFETY: локальный компьютер, база по умолчанию.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err(last_error());
    }
    let scm = ScHandle(scm);
    let name = wide(SERVICE_NAME);
    // SAFETY: имя NUL-терминировано, scm открыт.
    let svc = unsafe { OpenServiceW(scm.0, name.as_ptr(), access) };
    if svc.is_null() { Err(last_error()) } else { Ok(ScHandle(svc)) }
}

/// Владелец и DACL службы в виде SDDL.
pub fn service_sddl() -> io::Result<String> {
    let svc = open_service(READ_CONTROL)?;
    let mut needed = 0u32;
    // SAFETY: первый вызов узнаёт размер буфера.
    unsafe { QueryServiceObjectSecurity(svc.0, SECURITY_INFO, std::ptr::null_mut(), 0, &mut needed) };
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
        return Err(err);
    }
    let mut buf = vec![0u8; needed as usize];
    // SAFETY: буфер нужного размера.
    if unsafe { QueryServiceObjectSecurity(svc.0, SECURITY_INFO, buf.as_mut_ptr() as _, needed, &mut needed) } == 0 {
        return Err(last_error());
    }
    sd_to_string(buf.as_mut_ptr() as _, SECURITY_INFO)
}

fn set_service_security(svc: &ScHandle, info: u32, sd: &SecurityDescriptor) -> io::Result<()> {
    // SAFETY: дескриптор службы открыт с нужными правами, sd валиден.
    if unsafe { SetServiceObjectSecurity(svc.0, info, sd.as_ptr()) } == 0 { Err(last_error()) } else { Ok(()) }
}

/// Записывает владельца и DACL службы. Если дескриптор уже переписан так, что
/// у SYSTEM нет WRITE_DAC, сначала возвращает себе владение (SeTakeOwnership).
pub fn set_service_sddl(sddl: &str) -> io::Result<()> {
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    match open_service(WRITE_DAC | WRITE_OWNER) {
        Ok(svc) => set_service_security(&svc, SECURITY_INFO, &sd),
        Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
            enable_privilege("SeTakeOwnershipPrivilege")?;
            set_service_security(&open_service(WRITE_OWNER)?, OWNER_SECURITY_INFORMATION, &sd)?;
            set_service_security(&open_service(WRITE_DAC)?, DACL_SECURITY_INFORMATION, &sd)
        }
        Err(e) => Err(e),
    }
}

fn reg_string(name: &str) -> io::Result<String> {
    let (key, value) = (wide(SERVICE_KEY), wide(name));
    let mut buf = vec![0u16; 1024];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: буфер и размер согласованы; значение без раскрытия переменных.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as _,
            &mut size,
        )
    };
    if rc != 0 {
        return Err(code_error(rc));
    }
    buf.truncate(size as usize / 2);
    Ok(from_wide(&buf))
}

fn reg_dword(name: &str) -> io::Result<u32> {
    let (key, value) = (wide(SERVICE_KEY), wide(name));
    let mut data = 0u32;
    let mut size = 4u32;
    // SAFETY: DWORD на стеке.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast(),
            &mut size,
        )
    };
    if rc != 0 { Err(code_error(rc)) } else { Ok(data) }
}

fn reg_set(name: &str, kind: u32, data: &[u8]) -> io::Result<()> {
    let (key, value) = (wide(SERVICE_KEY), wide(name));
    // SAFETY: данные и размер согласованы.
    let rc = unsafe {
        RegSetKeyValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), value.as_ptr(), kind, data.as_ptr().cast(), data.len() as u32)
    };
    if rc != 0 { Err(code_error(rc)) } else { Ok(()) }
}

const AUTO_START: u32 = 2;

fn same_exe(image_path: &str, exe: &Path) -> bool {
    let p = image_path.trim();
    let p = p.strip_prefix('"').and_then(|s| s.split_once('"')).map(|(path, _)| path).unwrap_or(p);
    p.eq_ignore_ascii_case(&exe.to_string_lossy())
}

/// Расхождения записи службы в реестре с установленной. Правка реестра действует
/// после перезагрузки — служба успевает вернуть значения раньше.
pub fn service_registry_drift(exe: &Path) -> io::Result<Vec<String>> {
    let mut drift = Vec::new();
    match reg_dword("Start") {
        Ok(AUTO_START) => {}
        Ok(v) => drift.push(tr!("тип запуска изменён (Start = {v})", "start type changed (Start = {v})")),
        Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => {
            drift.push(t("раздел службы в реестре удалён", "the service registry key was deleted").into());
            return Ok(drift);
        }
        Err(e) => return Err(e),
    }
    match reg_string("ImagePath") {
        Ok(p) if same_exe(&p, exe) => {}
        Ok(p) => drift.push(tr!("путь к программе службы изменён на {p}", "the service program path was changed to {p}")),
        Err(e) => drift.push(tr!("путь к программе службы не читается: {e}", "the service program path cannot be read: {e}")),
    }
    match reg_string("ObjectName") {
        Ok(a) if a.eq_ignore_ascii_case("LocalSystem") => {}
        Ok(a) => drift.push(tr!("учётная запись службы изменена на {a}", "the service account was changed to {a}")),
        Err(_) => {}
    }
    Ok(drift)
}

pub fn restore_service_registry(exe: &Path) -> io::Result<()> {
    reg_set("Start", REG_DWORD, &AUTO_START.to_le_bytes())?;
    let image: Vec<u8> = wide(&format!("\"{}\"", exe.display())).iter().flat_map(|c| c.to_le_bytes()).collect();
    reg_set("ImagePath", REG_EXPAND_SZ, &image)?;
    let account: Vec<u8> = wide("LocalSystem").iter().flat_map(|c| c.to_le_bytes()).collect();
    reg_set("ObjectName", windows_sys::Win32::System::Registry::REG_SZ, &account)
}

// ───────────── Процесс ─────────────

/// Владелец и DACL процесса службы.
pub fn process_sddl() -> io::Result<String> {
    let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: псевдо-дескриптор своего процесса; psd освобождается ниже.
    let rc = unsafe {
        GetSecurityInfo(
            GetCurrentProcess(),
            SE_KERNEL_OBJECT,
            SECURITY_INFO,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut psd,
        )
    };
    if rc != 0 {
        return Err(code_error(rc));
    }
    let s = sd_to_string(psd, SECURITY_INFO);
    // SAFETY: выделен GetSecurityInfo.
    unsafe { LocalFree(psd as _) };
    s
}

pub fn set_process_sddl(sddl: &str) -> io::Result<()> {
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let dacl = sd.dacl()?;
    let mut owner: PSID = std::ptr::null_mut();
    let mut defaulted = 0;
    // SAFETY: owner указывает внутрь sd, который жив до конца функции.
    if unsafe { GetSecurityDescriptorOwner(sd.as_ptr(), &mut owner, &mut defaulted) } == 0 {
        return Err(last_error());
    }
    let info = if owner.is_null() { DACL_SECURITY_INFORMATION } else { SECURITY_INFO };
    // SAFETY: псевдо-дескриптор своего процесса даёт все права; SID и DACL валидны.
    let rc = unsafe { SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, info, owner, std::ptr::null_mut(), dacl, std::ptr::null()) };
    if rc != 0 { Err(code_error(rc)) } else { Ok(()) }
}

// ───────────── Каталоги ─────────────

const TRUSTED_SIDS: [&str; 4] = [
    "S-1-5-18",     // SYSTEM
    "S-1-5-32-544", // Administrators
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // TrustedInstaller
    "S-1-3-0",      // CREATOR OWNER: важен только вместе с правом создавать файлы
];
/// Запись, удаление, смена прав и владельца, GENERIC_WRITE/ALL.
const WRITE_MASK: u32 = 0x2 | 0x4 | 0x40 | 0x1_0000 | WRITE_DAC | WRITE_OWNER | 0x1000_0000 | 0x4000_0000;

fn display(sid: PSID) -> String {
    account_name(sid).or_else(|| sid_to_string(sid).ok()).unwrap_or_else(|| "?".into())
}

/// Кто, кроме SYSTEM, администраторов и TrustedInstaller, может писать в каталог
/// (или владеет им). Пусто — права в порядке.
pub fn weak_dir_access(path: &Path) -> io::Result<Vec<String>> {
    let wpath = wide_path(path);
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: owner и dacl указывают внутрь psd, который освобождается ниже.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wpath.as_ptr(),
            SE_FILE_OBJECT,
            SECURITY_INFO,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut psd,
        )
    };
    if rc != 0 {
        return Err(code_error(rc));
    }
    let mut weak = Vec::new();
    let trusted = |sid: PSID| sid_to_string(sid).map(|s| TRUSTED_SIDS.contains(&s.as_str())).unwrap_or(false);
    if !owner.is_null() && !trusted(owner) {
        weak.push(tr!("владелец {}", "owner {}", display(owner)));
    }
    if dacl.is_null() {
        weak.push(t("все (нет списка доступа)", "everyone (no access list)").into());
    } else {
        // SAFETY: dacl валиден; индексы в пределах AceCount.
        let count = unsafe { (*dacl).AceCount };
        for i in 0..count as u32 {
            let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
            // SAFETY: см. выше.
            if unsafe { GetAce(dacl, i, &mut ace) } == 0 {
                continue;
            }
            // SAFETY: каждая запись начинается с ACE_HEADER.
            let header = unsafe { &*(ace as *const ACE_HEADER) };
            if header.AceType != 0 {
                continue; // только разрешающие записи (ACCESS_ALLOWED_ACE_TYPE)
            }
            // SAFETY: тип записи проверен.
            let allowed = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
            let sid = (&allowed.SidStart as *const u32) as PSID;
            if allowed.Mask & WRITE_MASK != 0 && !trusted(sid) {
                weak.push(tr!("запись для {}", "write access for {}", display(sid)));
            }
        }
    }
    // SAFETY: выделен GetNamedSecurityInfoW.
    unsafe { LocalFree(psd as _) };
    Ok(weak)
}

/// Возвращает каталогу владельца и защищённый DACL.
pub fn reset_dir_security(path: &Path, sddl: &str) -> io::Result<()> {
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let dacl = sd.dacl()?;
    let mut owner: PSID = std::ptr::null_mut();
    let mut defaulted = 0;
    // SAFETY: owner указывает внутрь sd.
    if unsafe { GetSecurityDescriptorOwner(sd.as_ptr(), &mut owner, &mut defaulted) } == 0 {
        return Err(last_error());
    }
    // Владельцем можно назначить не себя только с SeRestorePrivilege.
    let _ = enable_privilege("SeRestorePrivilege");
    let _ = enable_privilege("SeTakeOwnershipPrivilege");
    let wpath = wide_path(path);
    // SAFETY: путь NUL-терминирован, SID и DACL принадлежат sd.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            wpath.as_ptr(),
            SE_FILE_OBJECT,
            SECURITY_INFO | PROTECTED_DACL_SECURITY_INFORMATION,
            owner,
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        )
    };
    if rc != 0 { Err(code_error(rc)) } else { Ok(()) }
}

/// Момент загрузки Windows.
pub fn boot_time() -> Timestamp {
    // SAFETY: без аргументов.
    let up = unsafe { GetTickCount64() } as i64;
    Timestamp::from_millis(Timestamp::now().as_millis() - up)
}

/// Реализация для службы.
pub struct WinGuard {
    exe: PathBuf,
    dirs: Vec<(PathBuf, &'static str)>,
    service_protected: String,
    process_protected: String,
    /// Дескриптор процесса до защиты — чтобы вернуть его при выключении.
    process_original: Option<String>,
}

impl WinGuard {
    pub fn new(exe: PathBuf, data_dir: PathBuf) -> io::Result<Self> {
        let mut dirs = vec![(data_dir, DATA_DIR_SDDL)];
        if let Some(dir) = exe.parent() {
            dirs.push((dir.to_path_buf(), INSTALL_DIR_SDDL));
        }
        Ok(Self {
            exe,
            dirs,
            service_protected: normalize(SERVICE_PROTECTED_SDDL)?,
            process_protected: normalize(PROCESS_PROTECTED_SDDL)?,
            process_original: process_sddl().ok(),
        })
    }
}

impl crate::selfprotect::Guard for WinGuard {
    fn set_service_locked(&mut self, locked: bool) -> io::Result<()> {
        set_service_sddl(if locked { SERVICE_PROTECTED_SDDL } else { SERVICE_DEFAULT_SDDL })
    }

    fn service_locked(&mut self) -> io::Result<bool> {
        Ok(service_sddl()? == self.service_protected)
    }

    fn set_process_locked(&mut self, locked: bool) -> io::Result<()> {
        if locked {
            return set_process_sddl(PROCESS_PROTECTED_SDDL);
        }
        match &self.process_original {
            Some(sddl) => set_process_sddl(sddl),
            None => Ok(()),
        }
    }

    fn process_locked(&mut self) -> io::Result<bool> {
        Ok(process_sddl()? == self.process_protected)
    }

    fn service_drift(&mut self) -> io::Result<Vec<String>> {
        service_registry_drift(&self.exe)
    }

    fn restore_service(&mut self) -> io::Result<()> {
        restore_service_registry(&self.exe)
    }

    fn weak_dirs(&mut self) -> Vec<(PathBuf, Vec<String>)> {
        self.dirs
            .iter()
            .filter_map(|(d, _)| match weak_dir_access(d) {
                Ok(w) if !w.is_empty() => Some((d.clone(), w)),
                _ => None,
            })
            .collect()
    }

    fn resecure_dir(&mut self, dir: &Path) -> io::Result<()> {
        let sddl = self.dirs.iter().find(|(d, _)| d == dir).map(|(_, s)| *s).unwrap_or(DATA_DIR_SDDL);
        reset_dir_security(dir, sddl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptors_parse_and_normalize() {
        for s in [SERVICE_PROTECTED_SDDL, SERVICE_DEFAULT_SDDL, PROCESS_PROTECTED_SDDL, INSTALL_DIR_SDDL, DATA_DIR_SDDL] {
            let n = normalize(s).unwrap();
            assert_eq!(normalize(&n).unwrap(), n, "{s}");
        }
        // Под защитой у администраторов нет остановки (WP), изменения (DC),
        // удаления (SD) и записи дескриптора (WD/WO).
        let ba = SERVICE_PROTECTED_SDDL.split(")(").find(|a| a.ends_with(";;;BA")).unwrap();
        for right in ["WP", "DC", "SD", "WD", "WO"] {
            assert!(!ba.contains(right), "{right} в {ba}");
        }
    }

    #[test]
    fn image_path_comparison() {
        let exe = Path::new(r"C:\Program Files\Heimdall\heimdalld.exe");
        assert!(same_exe(r#""C:\Program Files\Heimdall\heimdalld.exe""#, exe));
        assert!(same_exe(r#""c:\program files\heimdall\HEIMDALLD.exe" --x"#, exe));
        assert!(same_exe(r"C:\Program Files\Heimdall\heimdalld.exe", exe));
        assert!(!same_exe(r#""C:\Users\Public\evil.exe""#, exe));
    }

    #[test]
    fn own_process_descriptor_reads_and_temp_dir_is_checked() {
        let sddl = process_sddl().unwrap();
        assert!(sddl.contains("D:"), "{sddl}");
        // Каталог в профиле пользователя: владелец — сам пользователь.
        let dir = std::env::temp_dir().join(format!("heimdall-weak-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let weak = weak_dir_access(&dir).unwrap();
        assert!(!weak.is_empty(), "{weak:?}");
        let _ = std::fs::remove_dir(&dir);
        assert!(boot_time() < Timestamp::now());
    }
}
