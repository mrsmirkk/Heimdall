//! Инспектор файла: структура PE для ручного разбора и отчёта.
//!
//! Всё здесь — данные из заголовков как есть. Строки (имена секций, путь PDB,
//! экспорт) приходят из недоверенного файла: при показе их нельзя
//! интерпретировать как разметку.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::hash::Sha256;
use crate::process::SignatureStatus;
use crate::time::Timestamp;

use crate::i18n::t;
/// Сколько имён экспорта и функций импорта одной DLL хранить в отчёте.
pub const MAX_NAMES: usize = 300;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileInspection {
    pub path: PathBuf,
    pub sha256: Sha256,
    pub size: u64,
    pub entropy: f64,
    pub signature: SignatureStatus,
    /// `None` — не PE (причина в `not_pe`).
    pub pe: Option<PeReport>,
    pub not_pe: Option<String>,
    pub inspected_at: Timestamp,
    /// Строки из содержимого: сначала заметные (адреса, реестр, команды).
    #[serde(default)]
    pub strings: Vec<FoundString>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeKind {
    Exe,
    Dll,
    Driver,
}

/// Защиты, которые программа запрашивает у Windows (флаги DllCharacteristics).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mitigations {
    pub aslr: bool,
    pub high_entropy_va: bool,
    pub dep: bool,
    pub cfg: bool,
    pub force_integrity: bool,
    pub no_seh: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeSection {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub entropy: f64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeImportDll {
    pub dll: String,
    /// Имена функций (по ординалу — `#N`), не больше [`MAX_NAMES`].
    pub functions: Vec<String>,
    pub function_count: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeReport {
    pub kind: PeKind,
    pub machine: String,
    pub is_64: bool,
    pub subsystem: String,
    /// Метка времени сборки; у воспроизводимых сборок это хеш, а не дата.
    pub timestamp: Option<Timestamp>,
    pub image_base: u64,
    pub entry_point: u32,
    pub entry_section: Option<String>,
    pub mitigations: Mitigations,
    pub sections: Vec<PeSection>,
    pub imports: Vec<PeImportDll>,
    /// Функции импорта, характерные для внедрения кода, кейлоггеров и т. п.
    pub notable_imports: Vec<String>,
    pub exports: Vec<String>,
    pub export_count: u32,
    pub dotnet: bool,
    pub tls_callbacks: bool,
    /// Данные после конца последней секции (инсталляторы, вложенные архивы).
    pub overlay_size: u64,
    pub pdb_path: Option<String>,
    /// Признаки эвристики PE (те же, что в сканере).
    pub indicators: Vec<String>,
}

impl Mitigations {
    /// Отсутствующие защиты по-русски (для краткой сводки).
    pub fn missing(&self, kind: PeKind) -> Vec<&'static str> {
        let mut out = Vec::new();
        if !self.aslr {
            out.push("ASLR");
        }
        if !self.dep {
            out.push("DEP");
        }
        // CFG у драйверов и старых компиляторов — редкость, но для EXE/DLL показателен.
        if !self.cfg && kind != PeKind::Driver {
            out.push("CFG");
        }
        out
    }
}

// ───────────────────────────── Строки ─────────────────────────────

/// Что за строка — для группировки в инспекторе.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StringKind {
    Url,
    Ip,
    Registry,
    Command,
    Path,
    Other,
}

impl StringKind {
    pub fn title(self) -> &'static str {
        match self {
            Self::Url => t("Адреса (URL)", "Addresses (URL)"),
            Self::Ip => t("IP-адреса", "IP addresses"),
            Self::Registry => t("Ключи реестра", "Registry keys"),
            Self::Command => t("Команды", "Commands"),
            Self::Path => t("Пути к файлам", "File paths"),
            Self::Other => t("Прочие строки", "Other strings"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundString {
    pub kind: StringKind,
    pub text: String,
    /// `true` — строка в UTF-16 (так хранит текст большинство программ Windows).
    pub wide: bool,
}

/// Минимальная длина строки (как у `strings` по умолчанию — 4, но 6 отсекает шум).
const MIN_STRING: usize = 6;
/// Длиннее — обрезается: это уже не строка, а данные.
const MAX_STRING: usize = 200;
/// Сколько байт файла просматривать.
const STRINGS_SCAN_LIMIT: usize = 32 * 1024 * 1024;
const MAX_NOTABLE: usize = 300;
const MAX_OTHER: usize = 200;

/// ASCII- и UTF-16LE-строки файла. Заметные (URL, IP, реестр, команды, пути)
/// идут первыми и в большем количестве; прочие — до `MAX_OTHER`, без повторов.
pub fn extract_strings(data: &[u8]) -> Vec<FoundString> {
    let data = &data[..data.len().min(STRINGS_SCAN_LIMIT)];
    let mut seen = std::collections::HashSet::new();
    let mut notable = Vec::new();
    let mut other = Vec::new();
    let mut push = |text: String, wide: bool| {
        let kind = classify(&text);
        // Адрес — с начала схемы: к нему часто прилипает байт длины из ASN.1/ресурсов.
        let text = if kind == StringKind::Url { url_part(&text) } else { text };
        if kind == StringKind::Url && is_pki_url(&text) {
            return;
        }
        if !seen.insert(text.clone()) {
            return;
        }
        if kind == StringKind::Other {
            if other.len() < MAX_OTHER && looks_like_text(&text) {
                other.push(FoundString { kind, text, wide });
            }
        } else if notable.len() < MAX_NOTABLE {
            notable.push(FoundString { kind, text, wide });
        }
    };

    // ASCII.
    let mut start = None;
    for (i, &b) in data.iter().chain(std::iter::once(&0)).enumerate() {
        if (0x20..0x7f).contains(&b) || b == b'\t' {
            start.get_or_insert(i);
        } else if let Some(s) = start.take()
            && i - s >= MIN_STRING
        {
            push(clip(&String::from_utf8_lossy(&data[s..i])), false);
        }
    }
    // UTF-16LE: печатный символ BMP, за которым у латиницы идёт нулевой байт;
    // кириллица (0x0400–0x04FF) тоже считается.
    for parity in 0..2 {
        let mut buf: Vec<u16> = Vec::new();
        let mut i = parity;
        while i + 1 < data.len() + 2 {
            let unit = if i + 1 < data.len() { Some(u16::from_le_bytes([data[i], data[i + 1]])) } else { None };
            match unit {
                Some(u) if (0x20..0x7f).contains(&u) || (0x0400..0x0500).contains(&u) => buf.push(u),
                _ => {
                    if buf.len() >= MIN_STRING {
                        push(clip(&String::from_utf16_lossy(&buf)), true);
                    }
                    buf.clear();
                }
            }
            i += 2;
        }
    }

    notable.sort_by_key(|s| s.kind);
    notable.extend(other);
    notable
}

fn clip(s: &str) -> String {
    let t = s.trim();
    if t.chars().count() > MAX_STRING { t.chars().take(MAX_STRING).collect::<String>() + "…" } else { t.to_owned() }
}

/// Отсекает мусор: байты машинного кода (`UATAUAVAWH`, `D$PH9A`), выравнивание
/// (`AAAAAA`), наборы символов. Нужны буквы, разнообразие и хотя бы одно «слово»:
/// три строчные буквы подряд или несколько слов через пробел.
fn looks_like_text(s: &str) -> bool {
    let len = s.chars().count();
    let letters = s.chars().filter(|c| c.is_alphabetic()).count();
    let distinct = s.chars().collect::<std::collections::HashSet<_>>().len();
    let junk = s.chars().filter(|c| "@$`!|^~{}<>*".contains(*c)).count();
    let mut run = 0;
    let mut word = false;
    for c in s.chars() {
        run = if c.is_lowercase() { run + 1 } else { 0 };
        word |= run >= 3;
    }
    let words = s.split_whitespace().filter(|w| w.chars().filter(|c| c.is_alphabetic()).count() >= 2).count() >= 2;
    letters * 2 >= len && distinct >= 4 && junk * 8 <= len && (word || words)
}

/// `5http://x` → `http://x`.
fn url_part(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let start = ["http://", "https://", "ftp://", "wss://", "ws://", "stratum+tcp://", "stratum+ssl://"]
        .iter()
        .filter_map(|p| lower.find(p))
        .min()
        .unwrap_or(0);
    s[start..].to_owned()
}

/// Адреса из подписи Authenticode (списки отзыва, OCSP, сертификаты УЦ) есть
/// почти в каждой подписанной программе и ничего не говорят о ней самой.
fn is_pki_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let host = lower.split("://").nth(1).unwrap_or("").split(['/', ':']).next().unwrap_or("");
    host.starts_with("ocsp") || host.starts_with("crl") || host.starts_with("cacerts")
        || [".crl", ".crt", "/cps", "/repository", "/pki/"].iter().any(|m| lower.contains(m))
}

fn classify(s: &str) -> StringKind {
    let lower = s.to_ascii_lowercase();
    if ["http://", "https://", "ftp://", "ws://", "wss://", "stratum+tcp://", "stratum+ssl://"].iter().any(|p| lower.contains(p)) {
        return StringKind::Url;
    }
    if lower.contains("hkey_") || lower.starts_with("software\\") || lower.contains("\\currentversion\\") || lower.starts_with("system\\currentcontrolset") {
        return StringKind::Registry;
    }
    if ["powershell", "cmd.exe /c", "cmd /c", "schtasks", "rundll32", "regsvr32", "mshta", "certutil", "bitsadmin", "wmic ", "vssadmin", "bcdedit", "-encodedcommand", "invoke-expression", "iex("]
        .iter()
        .any(|p| lower.contains(p))
    {
        return StringKind::Command;
    }
    if has_ipv4(s) {
        return StringKind::Ip;
    }
    let bytes = lower.as_bytes();
    let drive = bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    if drive || lower.starts_with("\\\\") || lower.contains("%appdata%") || lower.contains("%temp%") || lower.contains("%programdata%") || lower.contains("\\system32\\") {
        return StringKind::Path;
    }
    StringKind::Other
}

/// Есть ли в строке IPv4-адрес: четыре октета 0–255, не часть версии `1.2.3.4.5`,
/// не номер версии (`version='6.0.0.0'`, `1.0.0.0`).
fn has_ipv4(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let mut pos = 0;
    lower.split(|c: char| !(c.is_ascii_digit() || c == '.')).any(|tok| {
        let at = lower[pos..].find(tok).map_or(pos, |i| pos + i);
        pos = at + tok.len();
        let Ok(ip) = tok.parse::<std::net::Ipv4Addr>() else { return false };
        let o = ip.octets();
        let before = &lower[at.saturating_sub(12)..at];
        !ip.is_unspecified()
            && tok.split('.').all(|o| o.len() <= 3 && !(o.len() > 1 && o.starts_with('0')))
            && !(o[1] == 0 && o[2] == 0 && o[3] == 0)
            && !before.contains("version")
            && !before.contains("ver ")
    })
}

#[cfg(test)]
mod strings_tests {
    use super::*;

    #[test]
    fn noise_from_real_executables_is_dropped() {
        let mut data = Vec::new();
        for s in [
            "UATAUAVAWH",
            "t$ UWATAVAWH",
            "D$PH9A",
            "@.data",
            "Ihttp://crl3.digicert.com/DigiCertTrustedRootG4.crl0",
            "http://ocsp.digicert.com0X",
            "<assemblyIdentity type='win32' version='6.0.0.0' publicKeyToken='6595b64144ccf1df'/>",
            "5https://update.example.org/check?id=1",
            "GetProcAddress",
            "!This program cannot be run in DOS mode.",
        ] {
            data.extend_from_slice(s.as_bytes());
            data.push(0);
        }
        let found = extract_strings(&data);
        let texts: Vec<&str> = found.iter().map(|f| f.text.as_str()).collect();
        assert!(texts.contains(&"https://update.example.org/check?id=1"), "{texts:?}");
        assert!(!texts.iter().any(|t| t.contains("digicert")), "адреса подписи не нужны");
        assert!(!found.iter().any(|f| f.kind == StringKind::Ip), "версия — не IP");
        assert!(texts.contains(&"GetProcAddress"));
        assert!(texts.contains(&"!This program cannot be run in DOS mode."));
        for junk in ["UATAUAVAWH", "t$ UWATAVAWH", "D$PH9A", "@.data"] {
            assert!(!texts.contains(&junk), "{junk}");
        }
    }

    #[test]
    fn finds_and_classifies_ascii_and_utf16_strings() {
        let mut data = b"\x00\x01MZ\x90junk\x00http://evil.example/payload.bin\x00\x02".to_vec();
        data.extend_from_slice(b"\x00SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\x00");
        data.extend_from_slice(b"\x00connect to 203.0.113.9:3333 now\x00version 1.2.3.4.5\x00AAAAAAAAAA\x00");
        for u in "powershell -EncodedCommand ZQBjAGgAbwA=".encode_utf16() {
            data.extend_from_slice(&u.to_le_bytes());
        }
        data.extend_from_slice(&[0, 0]);
        for u in "Привет, мир и всем".encode_utf16() {
            data.extend_from_slice(&u.to_le_bytes());
        }
        data.extend_from_slice(&[0, 0, 0xff]);
        data.extend_from_slice(b"Hello readable text\x00http://evil.example/payload.bin\x00");

        let found = extract_strings(&data);
        let kind_of = |t: &str| found.iter().find(|f| f.text.contains(t)).map(|f| f.kind);
        assert_eq!(kind_of("evil.example"), Some(StringKind::Url));
        assert_eq!(found.iter().filter(|f| f.text.contains("evil.example")).count(), 1, "без повторов");
        assert_eq!(kind_of("CurrentVersion"), Some(StringKind::Registry));
        assert_eq!(kind_of("203.0.113.9"), Some(StringKind::Ip));
        assert_ne!(kind_of("1.2.3.4.5"), Some(StringKind::Ip), "номер версии — не IP");
        let ps = found.iter().find(|f| f.text.contains("powershell -EncodedCommand")).unwrap();
        assert_eq!(ps.kind, StringKind::Command);
        assert!(ps.wide);
        assert!(found.iter().any(|f| f.text == "Привет, мир и всем" && f.wide));
        assert!(found.iter().any(|f| f.text == "Hello readable text"));
        assert!(!found.iter().any(|f| f.text.starts_with("AAAA")), "мусор отсечён");
        // Заметные — раньше прочих.
        let first_other = found.iter().position(|f| f.kind == StringKind::Other).unwrap();
        assert!(found[..first_other].iter().all(|f| f.kind != StringKind::Other));
        assert!(found[first_other..].iter().all(|f| f.kind == StringKind::Other));
    }
}
