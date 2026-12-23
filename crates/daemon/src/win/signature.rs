//! Проверка Authenticode: встроенная подпись, затем каталожная.
//!
//! У большинства системных файлов Windows подписи внутри файла нет — она лежит
//! в каталоге `%SystemRoot%\System32\CatRoot`. Без проверки каталога любой
//! `svchost.exe` выглядел бы «неподписанным». Отзыв сертификатов не проверяется
//! (`WTD_REVOKE_NONE` + только кеш URL): демон не ходит в сеть ради подписи.

use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use heimdall_core::SignatureStatus;
use windows_sys::Win32::Foundation::{HANDLE, TRUST_E_NOSIGNATURE};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{CertGetNameStringW, CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2,
    WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
    WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

use super::{from_wide, wide, wide_path};

use heimdall_core::i18n::t;
/// TRUST_E_SUBJECT_FORM_UNKNOWN / TRUST_E_PROVIDER_UNKNOWN: формат без встроенной подписи.
const NO_EMBEDDED: [i32; 3] = [TRUST_E_NOSIGNATURE, 0x800B_0003_u32 as i32, 0x800B_0001_u32 as i32];

pub fn verify(path: &Path) -> SignatureStatus {
    match verify_embedded(path) {
        Verdict::Valid(signer) => SignatureStatus::Valid { signer },
        Verdict::Invalid(code) => SignatureStatus::Invalid { reason: describe(code) },
        Verdict::NoSignature => match verify_catalog(path) {
            Some(Verdict::Valid(signer)) => SignatureStatus::Valid { signer },
            Some(Verdict::Invalid(code)) => SignatureStatus::Invalid { reason: describe(code) },
            _ => SignatureStatus::Unsigned,
        },
    }
}

enum Verdict {
    Valid(String),
    Invalid(i32),
    NoSignature,
}

fn describe(code: i32) -> String {
    let what = match code as u32 {
        0x800B_0101 => t("сертификат просрочен", "certificate expired"),
        0x800B_010C => t("сертификат отозван", "certificate revoked"),
        0x800B_0109 => t("недоверенный корневой сертификат", "untrusted root certificate"),
        0x8009_6010 => t("хеш файла не совпадает с подписью (файл изменён)", "the file hash does not match the signature (the file was modified)"),
        0x800B_0111 => t("подпись явно запрещена политикой", "the signature is explicitly forbidden by policy"),
        _ => t("ошибка проверки", "scan error"),
    };
    format!("{what} (0x{:08X})", code as u32)
}

/// Выполняет WinVerifyTrust с заданным объединением и всегда закрывает состояние.
fn run_trust(data: &mut WINTRUST_DATA) -> Verdict {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `data` полностью инициализирован вызывающим, указатели внутри живы.
    let status = unsafe { WinVerifyTrust(std::ptr::null_mut(), &mut action, (data as *mut WINTRUST_DATA).cast()) };
    let verdict = if status == 0 {
        Verdict::Valid(signer_name(data.hWVTStateData).unwrap_or_else(|| t("неизвестный издатель", "unknown publisher").into()))
    } else if NO_EMBEDDED.contains(&status) {
        Verdict::NoSignature
    } else {
        Verdict::Invalid(status)
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: закрытие состояния, открытого предыдущим вызовом.
    unsafe { WinVerifyTrust(std::ptr::null_mut(), &mut action, (data as *mut WINTRUST_DATA).cast()) };
    verdict
}

fn base_data() -> WINTRUST_DATA {
    // SAFETY: WINTRUST_DATA — POD, нули допустимы для всех полей.
    let mut d: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    d.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    d.dwUIChoice = WTD_UI_NONE;
    d.fdwRevocationChecks = WTD_REVOKE_NONE;
    d.dwStateAction = WTD_STATEACTION_VERIFY;
    d.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    d
}

fn verify_embedded(path: &Path) -> Verdict {
    let wpath = wide_path(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wpath.as_ptr(),
        hFile: std::ptr::null_mut(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = base_data();
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous.pFile = &mut file;
    run_trust(&mut data)
}

fn verify_catalog(path: &Path) -> Option<Verdict> {
    let f = File::open(path).ok()?;
    // Каталоги Windows 10+ — SHA-256; старые и сторонние драйверы — SHA-1.
    for algo in ["SHA256", "SHA1"] {
        if let Some(v) = verify_catalog_with(path, &f, algo) {
            return Some(v);
        }
    }
    None
}

fn verify_catalog_with(path: &Path, file: &File, algo: &str) -> Option<Verdict> {
    let walgo = wide(algo);
    let mut admin: isize = 0;
    // SAFETY: все хэндлы каталога освобождаются в конце функции.
    unsafe {
        if CryptCATAdminAcquireContext2(&mut admin, std::ptr::null(), walgo.as_ptr(), std::ptr::null(), 0) == 0 {
            return None;
        }
        let result = (|| {
            let hfile = file.as_raw_handle() as HANDLE;
            let mut size = 0u32;
            CryptCATAdminCalcHashFromFileHandle2(admin, hfile, &mut size, std::ptr::null_mut(), 0);
            if size == 0 || size > 128 {
                return None;
            }
            let mut hash = vec![0u8; size as usize];
            if CryptCATAdminCalcHashFromFileHandle2(admin, hfile, &mut size, hash.as_mut_ptr(), 0) == 0 {
                return None;
            }
            let cat = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), size, 0, std::ptr::null_mut());
            if cat == 0 {
                return None;
            }
            let mut info: CATALOG_INFO = std::mem::zeroed();
            info.cbStruct = size_of::<CATALOG_INFO>() as u32;
            let verdict = if CryptCATCatalogInfoFromContext(cat, &mut info, 0) != 0 {
                let tag: String = hash.iter().map(|b| format!("{b:02X}")).collect();
                let wtag = wide(&tag);
                let wpath = wide_path(path);
                let mut ci = WINTRUST_CATALOG_INFO {
                    cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                    dwCatalogVersion: 0,
                    pcwszCatalogFilePath: info.wszCatalogFile.as_ptr(),
                    pcwszMemberTag: wtag.as_ptr(),
                    pcwszMemberFilePath: wpath.as_ptr(),
                    hMemberFile: hfile,
                    pbCalculatedFileHash: hash.as_mut_ptr(),
                    cbCalculatedFileHash: size,
                    pcCatalogContext: std::ptr::null_mut(),
                    hCatAdmin: admin,
                };
                let mut data = base_data();
                data.dwUnionChoice = WTD_CHOICE_CATALOG;
                data.Anonymous.pCatalog = &mut ci;
                Some(run_trust(&mut data))
            } else {
                None
            };
            CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            verdict
        })();
        CryptCATAdminReleaseContext(admin, 0);
        result
    }
}

fn signer_name(state: HANDLE) -> Option<String> {
    // SAFETY: state — открытое состояние WinVerifyTrust; указатели принадлежат ему.
    unsafe {
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return None;
        }
        let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
        if sgnr.is_null() || (*sgnr).csCertChain == 0 || (*sgnr).pasCertChain.is_null() {
            return None;
        }
        let cert = (*(*sgnr).pasCertChain).pCert;
        if cert.is_null() {
            return None;
        }
        common_name(cert)
    }
}

/// Имя владельца сертификата.
///
/// # Safety
/// `cert` — живой сертификат.
pub(super) unsafe fn common_name(cert: *const CERT_CONTEXT) -> Option<String> {
    let mut buf = [0u16; 256];
    // SAFETY: сертификат жив, длина буфера передана.
    let n = unsafe { CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, std::ptr::null(), buf.as_mut_ptr(), buf.len() as u32) };
    (n > 1).then(|| from_wide(&buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_binary_is_signed_by_microsoft() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        // notepad.exe подписан через каталог, cmd.exe — тоже; оба должны быть Valid.
        for f in ["System32\\cmd.exe", "System32\\notepad.exe"] {
            let p = Path::new(&root).join(f);
            match verify(&p) {
                SignatureStatus::Valid { signer } => assert!(signer.contains("Microsoft"), "{f}: {signer}"),
                other => panic!("{f}: {other:?}"),
            }
        }
    }

    #[test]
    fn plain_file_is_unsigned() {
        let dir = std::env::temp_dir().join(format!("heimdall-sig-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("not-signed.exe");
        std::fs::write(&p, b"MZ not really a PE").unwrap();
        assert_eq!(verify(&p), SignatureStatus::Unsigned);
        let _ = std::fs::remove_dir_all(dir);
    }
}
