//! Строгая проверка: файл выпущен самой Microsoft и с тех пор не менялся.
//!
//! Такой файл не нужно прогонять по правилам: любое изменение ломает подпись, а правила
//! на нём дают только ложные срабатывания. Поэтому условия жёстче обычной проверки:
//! * издатель — из короткого списка, а цепочка ведёт к корню Microsoft. Имени мало:
//!   администратор может добавить в доверенные любой корневой сертификат;
//! * подпись и хеш считаются по тем же данным в памяти, которые проверяет сканер, —
//!   файл нельзя подменить между двумя чтениями;
//! * в файле нет ничего, что подпись не покрывает: дописанного в конец и спрятанного в
//!   поле самой подписи (CVE-2013-3900).

//!
//! Системный `WinVerifyTrust` не годится: данных в памяти он не принимает, а каталог
//! Windows разбирает заново для каждого файла (около 4 мс). Здесь каталоги читаются и
//! проверяются один раз, а сертификаты издателя запоминаются.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use memchr::memmem;
use sha2::Digest;
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{
    CertCloseStore, CertFreeCertificateChain, CertFreeCertificateContext, CertGetCertificateChain,
    CertVerifyCertificateChainPolicy, CryptGetMessageCertificates, CryptVerifyMessageSignature, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
    CERT_CHAIN_CONTEXT, CERT_CHAIN_PARA, CERT_CHAIN_POLICY_MICROSOFT_ROOT, CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_STATUS,
    CERT_CONTEXT, CERT_TRUST_IS_NOT_TIME_NESTED, CERT_TRUST_IS_NOT_TIME_VALID, CRYPT_VERIFY_MESSAGE_PARA,
    MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG, PKCS_7_ASN_ENCODING, USAGE_MATCH_TYPE_AND, X509_ASN_ENCODING,
};

use super::signature::common_name;
use super::{from_wide, wide};

/// Подписи самой Microsoft. «Hardware Compatibility Publisher» и издатель магазина
/// сюда намеренно не входят: ими подписаны чужие драйверы и программы.
const SIGNERS: [&str; 5] = ["Microsoft Windows", "Microsoft Corporation", "Microsoft Windows Publisher", "Microsoft Dynamic Code Publisher", ".NET"];
const CODE_SIGNING: &[u8] = b"1.3.6.1.5.5.7.3.3\0";
const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
/// `DigestInfo` с SHA-256: дальше идут 32 байта хеша.
const DIGEST: &[u8] = &[
    0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
];
/// Каталоги компонентов Windows и драйверов.
const CATALOGS: &str = r"System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}";
const MAX_CATALOG: u64 = 64 * 1024 * 1024;

/// Что в PE не входит в подпись.
struct Layout {
    checksum: Range<usize>,
    directory: Range<usize>,
    /// Начало таблицы подписей; у неподписанного — конец файла.
    end: usize,
    signed: bool,
}

fn u16_at(d: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?).into())
}

fn u32_at(d: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?) as usize)
}

/// `None` — не PE или в нём есть данные, которых подпись не покрывает.
fn layout(d: &[u8]) -> Option<Layout> {
    if !d.starts_with(b"MZ") {
        return None;
    }
    let pe = u32_at(d, 0x3C)?;
    if d.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let optional = pe + 24;
    let directories = optional + match u16_at(d, optional)? {
        0x10B => 96,
        0x20B => 112,
        _ => return None,
    };
    let checksum = optional + 64..optional + 68;
    if u32_at(d, directories - 4)? < 5 {
        return None;
    }
    let directory = directories + 32..directories + 40;
    let (at, len) = (u32_at(d, directory.start)?, u32_at(d, directory.start + 4)?);
    if at == 0 && len == 0 {
        return Some(Layout { checksum, directory, end: d.len(), signed: false });
    }
    let whole = at >= directory.end && at.checked_add(len)? == d.len() && certificates_are_tight(&d[at..]);
    whole.then_some(Layout { checksum, directory, end: at, signed: true })
}

/// В таблице подписей нет ничего, кроме самих подписей: лишние байты за концом DER
/// подпись не портят, и в них прячут код.
fn certificates_are_tight(mut table: &[u8]) -> bool {
    while !table.is_empty() {
        let Some(len) = u32_at(table, 0).filter(|&l| l > 8 && l <= table.len()) else { return false };
        let body = &table[8..len];
        let Some(der) = der_len(body) else { return false };
        let step = len.next_multiple_of(8).min(table.len());
        if der > body.len() || body.len() - der > 8 || table[8 + der..step].iter().any(|&b| b != 0) {
            return false;
        }
        table = &table[step..];
    }
    true
}

/// Полная длина первого элемента DER.
fn der_len(d: &[u8]) -> Option<usize> {
    if *d.first()? != 0x30 {
        return None;
    }
    match *d.get(1)? {
        n @ 0..=0x7F => Some(2 + usize::from(n)),
        n @ 0x81..=0x84 => {
            let bytes = d.get(2..2 + usize::from(n & 0x7F))?;
            Some(2 + bytes.len() + bytes.iter().fold(0usize, |acc, &b| acc << 8 | usize::from(b)))
        }
        _ => None,
    }
}

/// Хеш, который хранится в подписи и в каталогах Windows.
fn authenticode(d: &[u8], l: &Layout) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    h.update(&d[..l.checksum.start]);
    h.update(&d[l.checksum.end..l.directory.start]);
    h.update(&d[l.directory.end..l.end]);
    h.finalize().into()
}

/// Проверенные за время жизни этого объекта сертификаты и каталоги.
#[derive(Default)]
pub struct Microsoft {
    certificates: Mutex<HashMap<[u8; 32], bool>>,
    /// Хеши из всех каталогов — для проверок, где файлов много.
    listed: OnceLock<HashSet<[u8; 32]>>,
}

impl Microsoft {
    /// Читает сразу все каталоги: сотни мегабайт файлов так проверяются быстрее, чем
    /// десяток поисков по одному.
    pub fn with_catalogs(threads: usize) -> Self {
        let this = Self::default();
        let started = std::time::Instant::now();
        let dir = std::env::var_os("SystemRoot").map(|r| PathBuf::from(r).join(CATALOGS));
        let files: Vec<PathBuf> = dir.and_then(|d| std::fs::read_dir(d).ok()).into_iter().flatten().flatten().map(|e| e.path()).collect();
        let part = files.len().div_ceil(threads.max(1)).max(1);
        let all: HashSet<[u8; 32]> = std::thread::scope(|scope| {
            let running: Vec<_> = files.chunks(part).map(|c| scope.spawn(|| c.iter().flat_map(|f| this.catalog(f)).collect::<Vec<_>>())).collect();
            running.into_iter().flat_map(|r| r.join().unwrap_or_default()).collect()
        });
        tracing::debug!(catalogs = files.len(), hashes = all.len(), took = ?started.elapsed(), "каталоги Windows прочитаны");
        let _ = this.listed.set(all);
        this
    }

    /// Файл выпущен Microsoft и не менялся. `sha256` — хеш этих же данных.
    pub fn made(&self, data: &[u8], sha256: &[u8; 32]) -> bool {
        match layout(data) {
            Some(l) => {
                let hash = authenticode(data, &l);
                (l.signed && self.signed(&data[l.end..], &hash)) || self.in_catalog(&hash)
            }
            // Дописанное к программе подпись не покрывает.
            None if data.starts_with(b"MZ") => false,
            // Сценарии, шрифты, ресурсы: в каталоге лежит обычный хеш.
            None => self.in_catalog(sha256),
        }
    }

    /// Одна из подписей в таблице относится к этому хешу и сделана Microsoft.
    fn signed(&self, mut table: &[u8], hash: &[u8; 32]) -> bool {
        while let Some(len) = u32_at(table, 0).filter(|&l| l > 8 && l <= table.len()) {
            let ours = |content: &[u8]| content.strip_suffix(hash).is_some_and(|c| c.ends_with(DIGEST));
            if self.content(&table[8..len]).is_some_and(|c| ours(&c)) {
                return true;
            }
            table = &table[len.next_multiple_of(8).min(table.len())..];
        }
        false
    }

    fn in_catalog(&self, hash: &[u8; 32]) -> bool {
        match self.listed.get() {
            Some(all) => all.contains(hash),
            None => find_catalog(hash).is_some_and(|path| self.catalog(&path).contains(hash)),
        }
    }

    /// Хеши из каталога; пусто, если он подписан не Microsoft.
    fn catalog(&self, path: &Path) -> Vec<[u8; 32]> {
        let small = std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= MAX_CATALOG);
        let Some(content) = small.then(|| std::fs::read(path).ok()).flatten().and_then(|d| self.content(&d)) else { return Vec::new() };
        memmem::find_iter(&content, DIGEST).filter_map(|at| content.get(at + DIGEST.len()..)?.first_chunk().copied()).collect()
    }

    /// Подписанное содержимое сообщения PKCS#7, если подпись верна и сделана Microsoft.
    fn content(&self, message: &[u8]) -> Option<Vec<u8>> {
        let len = u32::try_from(message.len()).ok()?;
        // SAFETY: буферы живут до конца вызовов, сертификат и хранилище освобождаются ниже.
        unsafe {
            let mut para: CRYPT_VERIFY_MESSAGE_PARA = std::mem::zeroed();
            para.cbSize = size_of::<CRYPT_VERIFY_MESSAGE_PARA>() as u32;
            para.dwMsgAndCertEncodingType = ENCODING;
            // Содержимое всегда короче сообщения.
            let mut out = vec![0u8; message.len()];
            let mut size = len;
            let mut signer: *mut CERT_CONTEXT = std::ptr::null_mut();
            let ok = CryptVerifyMessageSignature(&para, 0, message.as_ptr(), len, out.as_mut_ptr(), &mut size, &mut signer);
            if signer.is_null() {
                return None;
            }
            let good = ok != 0 && self.issued_to_microsoft(signer, message);
            CertFreeCertificateContext(signer);
            out.truncate(size as usize);
            good.then_some(out)
        }
    }

    /// # Safety
    /// `cert` — живой сертификат.
    unsafe fn issued_to_microsoft(&self, cert: *const CERT_CONTEXT, message: &[u8]) -> bool {
        // SAFETY: указатель и длина принадлежат живому сертификату.
        let encoded = unsafe { std::slice::from_raw_parts((*cert).pbCertEncoded, (*cert).cbCertEncoded as usize) };
        let id: [u8; 32] = sha2::Sha256::digest(encoded).into();
        let lock = || self.certificates.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(&known) = lock().get(&id) {
            return known;
        }
        // SAFETY: тот же живой сертификат.
        let good = unsafe { common_name(cert).is_some_and(|n| SIGNERS.contains(&n.as_str())) && leads_to_microsoft(cert, message) };
        lock().insert(id, good);
        good
    }
}

/// Цепочка верна, сертификат выдан для подписи программ, корень — Microsoft.
///
/// Срок не проверяется: сертификаты Microsoft живут около года, а подписанные ими файлы —
/// десятилетиями.
///
/// # Safety
/// `cert` — живой сертификат.
unsafe fn leads_to_microsoft(cert: *const CERT_CONTEXT, message: &[u8]) -> bool {
    // SAFETY: всё полученное освобождается в конце, структуры заполнены по документации.
    unsafe {
        let store = CryptGetMessageCertificates(ENCODING, 0, 0, message.as_ptr(), message.len() as u32);
        let mut usage = [CODE_SIGNING.as_ptr().cast_mut()];
        let mut para: CERT_CHAIN_PARA = std::mem::zeroed();
        para.cbSize = size_of::<CERT_CHAIN_PARA>() as u32;
        para.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
        para.RequestedUsage.Usage.cUsageIdentifier = 1;
        para.RequestedUsage.Usage.rgpszUsageIdentifier = usage.as_mut_ptr();
        let mut chain: *mut CERT_CHAIN_CONTEXT = std::ptr::null_mut();
        // Промежуточные сертификаты берутся из самого сообщения, в сеть служба не ходит.
        let built = CertGetCertificateChain(
            std::ptr::null_mut(), cert, std::ptr::null(), store, &para, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, std::ptr::null(), &mut chain,
        );
        let mut good = false;
        if built != 0 && !chain.is_null() {
            let excused = CERT_TRUST_IS_NOT_TIME_VALID | CERT_TRUST_IS_NOT_TIME_NESTED;
            good = (*chain).TrustStatus.dwErrorStatus & !excused == 0
                // Часть подписей (.NET, Visual Studio) ведёт к корню 2011 года — он «для программ».
                && [0, MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG].into_iter().any(|flags| {
                    let mut para: CERT_CHAIN_POLICY_PARA = std::mem::zeroed();
                    para.cbSize = size_of::<CERT_CHAIN_POLICY_PARA>() as u32;
                    para.dwFlags = flags;
                    let mut status: CERT_CHAIN_POLICY_STATUS = std::mem::zeroed();
                    status.cbSize = size_of::<CERT_CHAIN_POLICY_STATUS>() as u32;
                    CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, chain, &para, &mut status) != 0 && status.dwError == 0
                });
            CertFreeCertificateChain(chain);
        }
        if !store.is_null() {
            CertCloseStore(store, 0);
        }
        good
    }
}

/// Каталог, в котором Windows числит этот хеш.
fn find_catalog(hash: &[u8; 32]) -> Option<PathBuf> {
    // SAFETY: контексты освобождаются здесь же, буферы живут до конца вызовов.
    unsafe {
        let mut admin = 0isize;
        if CryptCATAdminAcquireContext2(&mut admin, std::ptr::null(), wide("SHA256").as_ptr(), std::ptr::null(), 0) == 0 {
            return None;
        }
        let found = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), 32, 0, std::ptr::null_mut());
        let mut path = None;
        if found != 0 {
            let mut info: CATALOG_INFO = std::mem::zeroed();
            info.cbStruct = size_of::<CATALOG_INFO>() as u32;
            if CryptCATCatalogInfoFromContext(found, &mut info, 0) != 0 {
                path = Some(PathBuf::from(from_wide(&info.wszCatalogFile)));
            }
            CryptCATAdminReleaseCatalogContext(admin, found, 0);
        }
        CryptCATAdminReleaseContext(admin, 0);
        path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Оба способа поиска по каталогам обязаны отвечать одинаково.
    fn check(data: &[u8]) -> bool {
        static ALL: OnceLock<Microsoft> = OnceLock::new();
        let sha256 = sha2::Sha256::digest(data).into();
        let one = Microsoft::default().made(data, &sha256);
        assert_eq!(one, ALL.get_or_init(|| Microsoft::with_catalogs(4)).made(data, &sha256));
        one
    }

    fn windows(file: &str) -> Vec<u8> {
        std::fs::read(format!(r"{}\{file}", std::env::var("SystemRoot").unwrap())).unwrap()
    }

    #[test]
    fn windows_programs_are_recognised_and_any_change_is_noticed() {
        // cmd.exe подписан каталогом, explorer.exe — подписью внутри.
        for name in [r"System32\cmd.exe", "explorer.exe"] {
            let good = windows(name);
            assert!(check(&good), "{name}");
            let mut bad = good.clone();
            let middle = bad.len() / 2;
            bad[middle] ^= 1;
            assert!(!check(&bad), "{name}: изменён байт");
            let mut bad = good.clone();
            bad.extend_from_slice(b"PK\x03\x04 payload");
            assert!(!check(&bad), "{name}: дописано в конец");
        }
    }

    #[test]
    fn data_hidden_inside_the_signature_is_noticed() {
        let mut d = windows("explorer.exe");
        let l = layout(&d).unwrap();
        assert!(l.signed);
        // Увеличиваем таблицу и последнюю запись в ней: сама подпись остаётся верной.
        let extra = 64usize;
        let size = u32_at(&d, l.directory.start + 4).unwrap() + extra;
        d[l.directory.start + 4..l.directory.end].copy_from_slice(&(size as u32).to_le_bytes());
        let first = u32_at(&d, l.end).unwrap();
        if first.next_multiple_of(8) == size - extra {
            d[l.end..l.end + 4].copy_from_slice(&((first.next_multiple_of(8) + extra) as u32).to_le_bytes());
        }
        d.extend_from_slice(&vec![0xCC; extra]);
        assert!(!check(&d));
    }

    #[test]
    fn other_files_are_not_microsoft() {
        assert!(!check(b"MZ not a program"));
        assert!(!check(b"echo hello"));
        assert!(!check(&std::fs::read(std::env::current_exe().unwrap()).unwrap()));
    }
}
