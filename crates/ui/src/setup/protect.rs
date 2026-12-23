//! Установщик и самозащита службы.
//!
//! Под защитой администраторы не могут остановить, изменить или удалить службу.
//! Перед обновлением и удалением установщик:
//! 1. просит службу о паузе (`BeginMaintenance` по IPC) — она снимает защиту
//!    и пишет об этом в журнал;
//! 2. если служба не отвечает (не запущена, зависла), снимает защиту сам:
//!    забирает владение дескриптором службы (SeTakeOwnershipPrivilege)
//!    и возвращает обычный DACL.
//!
//! После установки файлов пишет манифест — хеши файлов программы, с которыми
//! служба сверяется.

use std::io::{self, Read, Write};
use std::path::Path;
use std::time::Duration;

use heimdall_core::ipc::{self, ClientRequest, DaemonMessage, InstallManifest, RequestEnvelope, ResponseBody, PROTOCOL_VERSION};
use sha2::Digest;
use windows_service::service::ServiceAccess;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, LUID};
use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, SetServiceObjectSecurity, SC_HANDLE, SC_MANAGER_CONNECT,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::{win, SERVICE_NAME};

use heimdall_core::i18n::t;
use heimdall_core::tr;
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
/// Обычный DACL службы Windows (как без самозащиты).
const DEFAULT_SERVICE_DACL: &str =
    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
/// Папка данных службы: только SYSTEM и администраторы.
const DATA_DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

fn last_error() -> io::Error {
    io::Error::last_os_error()
}

/// Под защитой ли служба: администратору не дают остановить, изменить или удалить её.
fn service_locked(name: &str) -> io::Result<bool> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(io::Error::other)?;
    match manager.open_service(name, ServiceAccess::STOP | ServiceAccess::CHANGE_CONFIG | ServiceAccess::DELETE) {
        Ok(_) => Ok(false),
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) => Ok(true),
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) => Ok(false),
        Err(e) => Err(io::Error::other(e)),
    }
}

/// Снимает самозащиту службы перед остановкой. Ничего не делает, если службы нет
/// или защита уже снята.
pub fn unlock_service(log: &mut Vec<String>) -> io::Result<()> {
    if !service_locked(SERVICE_NAME)? {
        return Ok(());
    }
    match ask_daemon_for_maintenance() {
        Ok(()) if !service_locked(SERVICE_NAME)? => {
            log.push(t("самозащита приостановлена службой на время установки", "self-protection paused by the service for the installation").into());
            return Ok(());
        }
        Ok(()) => log.push(t("служба ответила, но защита осталась", "the service responded, but protection is still on").into()),
        Err(e) => log.push(tr!("служба не ответила на просьбу о паузе: {e}", "the service did not respond to the pause request: {e}")),
    }
    force_unlock(SERVICE_NAME)?;
    log.push(t("самозащита службы снята установщиком (служба не отвечала)", "service self-protection removed by the installer (the service did not respond)").into());
    Ok(())
}

/// `BeginMaintenance` по именованному каналу; ждём не больше 5 секунд.
fn ask_daemon_for_maintenance() -> io::Result<()> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(maintenance_call());
    });
    rx.recv_timeout(Duration::from_secs(5)).unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, t("нет ответа за 5 с", "no response within 5 s"))))
}

fn maintenance_call() -> io::Result<()> {
    let mut pipe = std::fs::OpenOptions::new().read(true).write(true).open(ipc::PIPE_NAME)?;
    let mut call = |id: u64, request: ClientRequest| -> io::Result<Result<ResponseBody, String>> {
        let frame = ipc::encode_frame(&RequestEnvelope { id, request }).map_err(io::Error::other)?;
        pipe.write_all(&frame)?;
        let mut header = [0u8; ipc::FRAME_HEADER_LEN];
        pipe.read_exact(&mut header)?;
        let mut body = vec![0u8; ipc::decode_frame_len(header).map_err(io::Error::other)?];
        pipe.read_exact(&mut body)?;
        Ok(match ipc::decode_body(&body).map_err(io::Error::other)? {
            DaemonMessage::Response { result: Ok(b), .. } => Ok(b),
            DaemonMessage::Response { result: Err(e), .. } => Err(e.to_string()),
            other => Err(format!("{other:?}")),
        })
    };
    call(1, ClientRequest::Hello { protocol_version: PROTOCOL_VERSION, client_version: "setup".into(), language: None })?.map_err(io::Error::other)?;
    call(2, ClientRequest::BeginMaintenance)?.map_err(io::Error::other)?;
    Ok(())
}

fn enable_privilege(name: &str) -> io::Result<()> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: псевдо-дескриптор своего процесса; токен закрывается ниже.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error());
    }
    let w = win::wide(name);
    let mut luid = LUID { LowPart: 0, HighPart: 0 };
    let result = (|| {
        // SAFETY: имя NUL-терминировано.
        if unsafe { LookupPrivilegeValueW(std::ptr::null(), w.as_ptr(), &mut luid) } == 0 {
            return Err(last_error());
        }
        let mut tp = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [Default::default()] };
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        // SAFETY: структура на стеке.
        if unsafe { AdjustTokenPrivileges(token, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut()) } == 0 {
            return Err(last_error());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(1300) { Err(err) } else { Ok(()) }
    })();
    // SAFETY: токен открыт выше.
    unsafe { CloseHandle(token) };
    result
}

struct Sd(PSECURITY_DESCRIPTOR);

impl Sd {
    fn new(sddl: &str) -> io::Result<Self> {
        let w = win::wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: строка NUL-терминирована; освобождается в Drop.
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) } == 0 {
            return Err(last_error());
        }
        Ok(Self(sd))
    }
}

impl Drop for Sd {
    fn drop(&mut self) {
        // SAFETY: выделено ConvertString…W.
        unsafe { LocalFree(self.0) };
    }
}

struct Sc(SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        // SAFETY: открыт OpenSCManagerW/OpenServiceW.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn set_service_security(service: &str, access: u32, info: u32, sd: &Sd) -> io::Result<()> {
    // SAFETY: локальный SCM.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err(last_error());
    }
    let scm = Sc(scm);
    let name = win::wide(service);
    // SAFETY: имя NUL-терминировано.
    let svc = unsafe { OpenServiceW(scm.0, name.as_ptr(), access) };
    if svc.is_null() {
        return Err(last_error());
    }
    let svc = Sc(svc);
    // SAFETY: дескриптор открыт с нужным правом, sd валиден.
    if unsafe { SetServiceObjectSecurity(svc.0, info, sd.0) } == 0 { Err(last_error()) } else { Ok(()) }
}

/// Владение дескриптором службы переходит администраторам, затем DACL — обычный.
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;

fn force_unlock(service: &str) -> io::Result<()> {
    enable_privilege("SeTakeOwnershipPrivilege")?;
    set_service_security(service, WRITE_OWNER, OWNER_SECURITY_INFORMATION, &Sd::new("O:BA")?)?;
    set_service_security(service, WRITE_DAC, DACL_SECURITY_INFORMATION, &Sd::new(DEFAULT_SERVICE_DACL)?)
}

/// Хеши установленных файлов для службы: `%ProgramData%\Heimdall\install-manifest.json`.
pub fn write_manifest(install_dir: &Path, files: &[(&str, &[u8])]) -> io::Result<()> {
    let data = win::program_data()?.join("Heimdall");
    if !data.exists() {
        std::fs::create_dir_all(&data)?;
        win::secure_directory(&data, DATA_DIR_SDDL)?;
    }
    let mut manifest = InstallManifest {
        version: env!("CARGO_PKG_VERSION").into(),
        install_dir: install_dir.to_path_buf(),
        ..Default::default()
    };
    for (name, bytes) in files {
        let digest = sha2::Sha256::digest(bytes);
        manifest.files.insert((*name).into(), heimdall_core::Sha256::from_slice(&digest).expect("32 байта"));
    }
    let json = serde_json::to_vec_pretty(&manifest).map_err(io::Error::other)?;
    let path = data.join(InstallManifest::FILE_NAME);
    let tmp = path.with_extension("json.new");
    std::fs::write(&tmp, json)?;
    win::move_replace(&tmp, &path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_service::service::{ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceType};

    /// Как у службы под самозащитой (`crates/daemon/src/win/selfprotect.rs`).
    const PROTECTED: &str =
        "O:SYD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

    #[test]
    #[ignore = "нужны права администратора: создаёт и удаляет временную службу"]
    fn force_unlock_returns_control_to_administrators() {
        let name = "HeimdallSelfProtectTest";
        let manager =
            ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE).unwrap();
        let info = ServiceInfo {
            name: name.into(),
            display_name: "Heimdall self-protection test".into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::OnDemand,
            error_control: ServiceErrorControl::Normal,
            executable_path: r"C:\Windows\System32\svchost.exe".into(),
            launch_arguments: Vec::new(),
            dependencies: Vec::new(),
            account_name: None,
            account_password: None,
        };
        drop(manager.create_service(&info, ServiceAccess::QUERY_STATUS).unwrap());
        let result = std::panic::catch_unwind(|| {
            assert!(!service_locked(name).unwrap(), "новая служба не защищена");
            // Владельцем-SYSTEM администратор может назначить только с SeRestorePrivilege.
            enable_privilege("SeRestorePrivilege").unwrap();
            set_service_security(name, WRITE_DAC | WRITE_OWNER, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &Sd::new(PROTECTED).unwrap())
                .unwrap();
            assert!(service_locked(name).unwrap(), "под защитой администратору не дают остановить и удалить");
            force_unlock(name).unwrap();
            assert!(!service_locked(name).unwrap(), "после снятия защиты управление вернулось");
        });
        let svc = manager.open_service(name, ServiceAccess::DELETE);
        if let Ok(svc) = svc {
            let _ = svc.delete();
        }
        result.unwrap();
    }
}
