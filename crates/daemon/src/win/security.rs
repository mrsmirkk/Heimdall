//! Безопасность демона: дескрипторы, личность клиента IPC, защищённые каталоги, DPAPI.

use std::io;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::Path;

use windows_sys::Win32::Foundation::{LocalFree, ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, EqualSid, GetSecurityDescriptorDacl, GetTokenInformation,
    LookupAccountSidW, RevertToSelf, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACL,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE, SID_NAME_USE, TOKEN_IMPERSONATE, TOKEN_QUERY,
    TOKEN_USER, WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, ImpersonateNamedPipeClient};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken, SetThreadToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

use super::{from_wide, last_error, owned, wide, wide_path};

use heimdall_core::i18n::t;
use heimdall_core::tr;
/// Каталог данных: только SYSTEM и Administrators, наследуется на всё содержимое
/// (БД, фиды, карантин, логи). Обычным пользователям доступ не нужен — всё через IPC.
pub const DATA_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

// ───────────── Дескриптор безопасности из SDDL ─────────────

pub struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    pub fn from_sddl(sddl: &str) -> io::Result<Self> {
        let w = wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `w` — NUL-терминированная строка; буфер освобождается в Drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut())
        };
        if ok == 0 { Err(last_error()) } else { Ok(Self(sd)) }
    }

    pub fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }

    /// Атрибуты безопасности; живут не дольше дескриптора.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }

    pub(crate) fn dacl(&self) -> io::Result<*mut ACL> {
        let (mut present, mut defaulted) = (0, 0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        // SAFETY: дескриптор валиден, указатели на локальные переменные.
        let ok = unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted) };
        if ok == 0 || present == 0 {
            return Err(io::Error::other(t("SDDL не содержит DACL", "SDDL has no DACL")));
        }
        Ok(dacl)
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: буфер выделен LocalAlloc внутри ConvertString…W.
        unsafe { LocalFree(self.0 as _) };
    }
}

// ───────────── SID и токены ─────────────

struct WellKnownSid([u8; SECURITY_MAX_SID_SIZE as usize]);

impl WellKnownSid {
    fn new(kind: WELL_KNOWN_SID_TYPE) -> io::Result<Self> {
        let mut buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut size = buf.len() as u32;
        // SAFETY: буфер максимального размера SID.
        let ok = unsafe { CreateWellKnownSid(kind, std::ptr::null_mut(), buf.as_mut_ptr() as PSID, &mut size) };
        if ok == 0 { Err(last_error()) } else { Ok(Self(buf)) }
    }

    fn psid(&mut self) -> PSID {
        self.0.as_mut_ptr() as PSID
    }
}

pub(crate) fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut s: *mut u16 = std::ptr::null_mut();
    // SAFETY: sid валиден; строка освобождается LocalFree.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut s) == 0 {
            return Err(last_error());
        }
        let len = (0..).take_while(|&i| *s.add(i) != 0).count();
        let out = String::from_utf16_lossy(std::slice::from_raw_parts(s, len));
        LocalFree(s as _);
        Ok(out)
    }
}

pub(crate) fn account_name(sid: PSID) -> Option<String> {
    let mut name = [0u16; 256];
    let mut domain = [0u16; 256];
    let (mut nlen, mut dlen) = (name.len() as u32, domain.len() as u32);
    let mut use_: SID_NAME_USE = 0;
    // SAFETY: буферы фиксированного размера, длины передаются.
    let ok = unsafe {
        LookupAccountSidW(std::ptr::null(), sid, name.as_mut_ptr(), &mut nlen, domain.as_mut_ptr(), &mut dlen, &mut use_)
    };
    if ok == 0 {
        return None;
    }
    let (n, d) = (from_wide(&name), from_wide(&domain));
    Some(if d.is_empty() { n } else { format!("{d}\\{n}") })
}

/// Пользователь токена: `(строковый SID, DOMAIN\user)`.
pub fn token_user(token: HANDLE) -> io::Result<(String, Option<String>)> {
    let mut buf = vec![0u64; 16];
    loop {
        let mut needed = 0u32;
        // SAFETY: буфер `buf` достаточного размера (проверяется по ERROR_INSUFFICIENT_BUFFER).
        let ok = unsafe {
            GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut needed)
        };
        if ok != 0 {
            break;
        }
        let err = last_error();
        if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(err);
        }
        buf.resize((needed as usize).div_ceil(8), 0);
    }
    // SAFETY: GetTokenInformation(TokenUser) заполнил TOKEN_USER в начале буфера.
    let sid = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    Ok((sid_to_string(sid)?, account_name(sid)))
}

fn is_admin_token(token: HANDLE) -> io::Result<bool> {
    let mut admins = WellKnownSid::new(WinBuiltinAdministratorsSid)?;
    let mut member = 0;
    // SAFETY: token — токен имперсонации (как требует CheckTokenMembership).
    // У неповышенного (UAC-фильтрованного) токена группа Administrators deny-only → false.
    let ok = unsafe { CheckTokenMembership(token, admins.psid(), &mut member) };
    if ok == 0 { Err(last_error()) } else { Ok(member != 0) }
}

/// Владелец процесса (строковый SID и имя).
pub fn process_owner(pid: u32) -> io::Result<(String, Option<String>)> {
    // SAFETY: хэндлы сразу оборачиваются в OwnedHandle.
    unsafe {
        let process = owned(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)).ok_or_else(last_error)?;
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) == 0 {
            return Err(last_error());
        }
        let token = owned(token).ok_or_else(last_error)?;
        token_user(token.as_raw_handle())
    }
}

// ───────────── Клиент Named Pipe ─────────────

#[derive(Debug)]
pub struct PipeClient {
    pub pid: Option<u32>,
    pub sid: String,
    pub account: Option<String>,
    /// Повышенный токен администратора (UAC elevated).
    pub is_admin: bool,
    /// Токен имперсонации клиента: пути из запросов открываются от его имени.
    pub token: ClientToken,
}

/// Токен имперсонации клиента канала.
///
/// Демон работает как SYSTEM; если открывать пути из запросов от своего имени,
/// пользователь смог бы через него прочитать чужие файлы (confused deputy).
#[derive(Debug)]
pub struct ClientToken(OwnedHandle);

impl ClientToken {
    /// Выполняет `f` в текущем потоке от имени клиента и возвращает поток к
    /// токену демона (при неудаче возврата процесс аварийно завершается).
    /// Внутри `f` нельзя `.await`: имперсонация привязана к потоку.
    pub fn run_as<R>(&self, f: impl FnOnce() -> R) -> io::Result<R> {
        // SAFETY: null — текущий поток; токен живёт, пока жив `self`.
        if unsafe { SetThreadToken(std::ptr::null(), self.0.as_raw_handle()) } == 0 {
            return Err(last_error());
        }
        let _revert = RevertGuard;
        Ok(f())
    }
    /// То же, но с низким уровнем целостности: «пользователь», которому закрыто больше, чем нам.
    #[cfg(test)]
    pub fn low_for_tests() -> io::Result<Self> {
        use windows_sys::Win32::Security::{
            CreateWellKnownSid, SetTokenInformation, TokenIntegrityLevel, WinLowLabelSid, SID_AND_ATTRIBUTES, TOKEN_ADJUST_DEFAULT,
            TOKEN_IMPERSONATE, TOKEN_MANDATORY_LABEL, DuplicateTokenEx, SecurityImpersonation, TokenImpersonation,
        };
        let mut base = std::ptr::null_mut();
        // SAFETY: псевдодескриптор текущего процесса; результат сразу оборачивается в OwnedHandle.
        if unsafe { OpenProcessToken(windows_sys::Win32::System::Threading::GetCurrentProcess(), windows_sys::Win32::Security::TOKEN_DUPLICATE, &mut base) } == 0 {
            return Err(last_error());
        }
        let base = unsafe { owned(base) }.ok_or_else(last_error)?;
        let mut token = std::ptr::null_mut();
        let access = TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_ADJUST_DEFAULT;
        // SAFETY: base — живой токен с TOKEN_DUPLICATE.
        if unsafe { DuplicateTokenEx(base.as_raw_handle(), access, std::ptr::null(), SecurityImpersonation, TokenImpersonation, &mut token) } == 0 {
            return Err(last_error());
        }
        let token = unsafe { owned(token) }.ok_or_else(last_error)?;
        let mut sid = [0u32; 17];
        let mut len = size_of_val(&sid) as u32;
        // SAFETY: буфер на 68 байт — наибольший размер SID, выровнен по u32.
        if unsafe { CreateWellKnownSid(WinLowLabelSid, std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut len) } == 0 {
            return Err(last_error());
        }
        // 0x20 — SE_GROUP_INTEGRITY.
        let label = TOKEN_MANDATORY_LABEL { Label: SID_AND_ATTRIBUTES { Sid: sid.as_mut_ptr().cast(), Attributes: 0x20 } };
        // SAFETY: метка и SID живут до конца вызова, размер — вместе с SID.
        let done = unsafe {
            SetTokenInformation(token.as_raw_handle(), TokenIntegrityLevel, (&raw const label).cast(), size_of_val(&label) as u32 + len)
        };
        if done == 0 { Err(last_error()) } else { Ok(Self(token)) }
    }

    /// Токен имперсонации текущего процесса — для тестов кода, работающего «от имени клиента».
    #[cfg(test)]
    pub fn current_for_tests() -> io::Result<Self> {
        use windows_sys::Win32::Security::{DuplicateToken, SecurityImpersonation, TOKEN_DUPLICATE};
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let mut primary = std::ptr::null_mut();
        // SAFETY: псевдодескриптор текущего процесса; результат сразу оборачивается в OwnedHandle.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut primary) } == 0 {
            return Err(last_error());
        }
        let primary = unsafe { owned(primary) }.ok_or_else(last_error)?;
        let mut imp = std::ptr::null_mut();
        // SAFETY: primary — живой токен с TOKEN_DUPLICATE.
        if unsafe { DuplicateToken(primary.as_raw_handle(), SecurityImpersonation, &mut imp) } == 0 {
            return Err(last_error());
        }
        Ok(Self(unsafe { owned(imp) }.ok_or_else(last_error)?))
    }
}

/// Ставит папке обязательную метку целостности из SDDL.
#[cfg(test)]
pub fn label_for_tests(path: &std::path::Path, sddl: &str) -> io::Result<()> {
    use windows_sys::Win32::Security::{SetFileSecurityW, LABEL_SECURITY_INFORMATION};
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let wide = crate::win::wide_path(path);
    // SAFETY: путь NUL-терминирован, дескриптор жив до конца вызова.
    if unsafe { SetFileSecurityW(wide.as_ptr(), LABEL_SECURITY_INFORMATION, sd.as_ptr()) } == 0 { Err(last_error()) } else { Ok(()) }
}

/// Возврат к собственному токену демона. Если он не удался, поток остался бы
/// с правами клиента — продолжать работу нельзя.
struct RevertGuard;

impl Drop for RevertGuard {
    fn drop(&mut self) {
        // SAFETY: без аргументов.
        if unsafe { RevertToSelf() } == 0 {
            eprintln!("RevertToSelf failed: аварийное завершение");
            std::process::abort();
        }
    }
}

/// Определяет клиента канала через имперсонацию. Вызывать **после** того, как
/// из канала прочитаны данные (иначе ERROR_CANNOT_IMPERSONATE), и синхронно —
/// без `.await` между имперсонацией и возвратом.
pub fn identify_pipe_client(pipe: HANDLE) -> io::Result<PipeClient> {
    let mut pid = 0u32;
    // SAFETY: pipe — серверный конец канала, живой на время вызова.
    let pid = (unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } != 0).then_some(pid);

    let token: OwnedHandle = {
        // SAFETY: см. выше; RevertGuard гарантирует возврат токена потока.
        if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
            return Err(last_error());
        }
        let _revert = RevertGuard;
        let mut token = std::ptr::null_mut();
        // OpenAsSelf = TRUE: проверка доступа к токену потока — от имени демона.
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_IMPERSONATE, 1, &mut token) } == 0 {
            return Err(last_error());
        }
        unsafe { owned(token) }.ok_or_else(last_error)?
    };
    let (sid, account) = token_user(token.as_raw_handle())?;
    let is_admin = is_admin_token(token.as_raw_handle())?;
    Ok(PipeClient { pid, sid, account, is_admin, token: ClientToken(token) })
}

// ───────────── Защищённые каталоги ─────────────

/// Создаёт каталог с DACL из `sddl` или, если он уже есть, проверяет владельца
/// (только SYSTEM / Administrators) и принудительно выставляет защищённый DACL.
/// Иначе пользователь мог бы заранее создать `%ProgramData%\Heimdall` и владеть им.
pub fn secure_directory(path: &Path, sddl: &str) -> io::Result<()> {
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let wpath = wide_path(path);
    let sa = sd.attributes();
    // SAFETY: путь NUL-терминирован, атрибуты живут до конца вызова.
    if unsafe { CreateDirectoryW(wpath.as_ptr(), &sa) } != 0 {
        return Ok(());
    }
    let err = last_error();
    if err.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
        return Err(err);
    }

    // Каталог существовал: проверяем владельца.
    let mut owner: PSID = std::ptr::null_mut();
    let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: owner указывает внутрь psd, который освобождается LocalFree ниже.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wpath.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut psd,
        )
    };
    if rc != 0 {
        return Err(super::code_error(rc));
    }
    let trusted = (|| -> io::Result<bool> {
        let mut system = WellKnownSid::new(WinLocalSystemSid)?;
        let mut admins = WellKnownSid::new(WinBuiltinAdministratorsSid)?;
        // SAFETY: все SID валидны.
        Ok(unsafe { EqualSid(owner, system.psid()) != 0 || EqualSid(owner, admins.psid()) != 0 })
    })();
    let owner_str = sid_to_string(owner).unwrap_or_default();
    // SAFETY: psd выделен GetNamedSecurityInfoW.
    unsafe { LocalFree(psd as _) };
    if !trusted? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            tr!("владелец {} ({owner_str}) не SYSTEM/Administrators — каталог мог быть подменён", "the owner of {} ({owner_str}) is not SYSTEM/Administrators: the folder may have been replaced", path.display()),
        ));
    }

    let dacl = sd.dacl()?;
    // SAFETY: DACL принадлежит `sd`, который жив до конца функции.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            wpath.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        )
    };
    if rc != 0 { Err(super::code_error(rc)) } else { Ok(()) }
}

// ───────────── DPAPI ─────────────

/// Дополнительная энтропия: блоб нельзя расшифровать «чужим» вызовом
/// CryptUnprotectData от того же пользователя без знания этой константы.
const DPAPI_ENTROPY: &[u8] = b"heimdall.secrets.v1";

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 }
}

/// Шифрует ключом текущей учётной записи (у службы — SYSTEM). Без
/// `CRYPTPROTECT_LOCAL_MACHINE`: машинный контекст расшифровал бы любой процесс.
pub fn dpapi_protect(data: &[u8]) -> io::Result<Vec<u8>> {
    let (input, entropy) = (blob(data), blob(DPAPI_ENTROPY));
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    // SAFETY: входные блобы указывают на живые срезы; out освобождается LocalFree.
    unsafe {
        if CryptProtectData(&input, std::ptr::null(), &entropy, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out) == 0 {
            return Err(last_error());
        }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData as _);
        Ok(v)
    }
}

pub fn dpapi_unprotect(data: &[u8]) -> io::Result<Vec<u8>> {
    let (input, entropy) = (blob(data), blob(DPAPI_ENTROPY));
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    // SAFETY: как в dpapi_protect.
    unsafe {
        if CryptUnprotectData(&input, std::ptr::null_mut(), &entropy, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out) == 0 {
            return Err(last_error());
        }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        // Затираем расшифрованный буфер перед освобождением.
        std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
        LocalFree(out.pbData as _);
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip() {
        let enc = dpapi_protect(b"vt-key-123").unwrap();
        assert_ne!(enc, b"vt-key-123");
        assert_eq!(dpapi_unprotect(&enc).unwrap(), b"vt-key-123");
    }

    #[test]
    fn current_process_owner_is_resolved() {
        let (sid, _name) = process_owner(std::process::id()).unwrap();
        assert!(sid.starts_with("S-1-5-"), "{sid}");
    }

    #[test]
    fn sddl_parses() {
        SecurityDescriptor::from_sddl(DATA_DIR_SDDL).unwrap().dacl().unwrap();
    }
}
