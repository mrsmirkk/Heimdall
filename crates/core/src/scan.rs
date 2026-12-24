//! Локальный мульти-скан: сводка «N / M модулей сработали» в стиле VirusTotal.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::hash::Sha256;
use crate::time::Timestamp;

use crate::i18n::t;
use crate::tr;
/// Сколько находок держит одна задача проверки (дальше — только счётчик).
pub const MAX_FINDINGS: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScanModule {
    /// Совпадение SHA-256 (или MD5) с фидами.
    HashDatabase,
    /// Наборы правил YARA.
    Yara,
    /// Статический анализ PE (энтропия, импорты, аномалии заголовков).
    StaticPe,
    /// `libclamav` / `clamscan`, если установлен.
    ClamAv,
    /// Нечёткие хеши (`imphash`, `tlsh`) — на перспективу.
    FuzzyHash,
}

impl ScanModule {
    pub fn title(self) -> &'static str {
        match self {
            Self::HashDatabase => t("Хеш-база", "Hash database"),
            Self::Yara => "YARA",
            Self::StaticPe => t("Эвристика PE", "PE heuristics"),
            Self::ClamAv => "ClamAV",
            Self::FuzzyHash => t("Нечёткие хеши", "Fuzzy hashes"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ModuleVerdict {
    Clean,
    Detected { name: String, details: Vec<String> },
    /// Необычное, но так выглядят и безопасные файлы: в отчёте видно, угрозой не считается.
    Unusual { name: String, details: Vec<String> },
    /// Модуль недоступен (не установлен ClamAV, база не загружена…) — не входит в знаменатель.
    Unavailable { reason: String },
    Error { message: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModuleResult {
    pub module: ScanModule,
    pub verdict: ModuleVerdict,
    /// Версия базы, на которой получен результат (дата/ETag фида, хеш набора YARA).
    pub db_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MultiScanReport {
    pub sha256: Sha256,
    pub size: u64,
    pub scanned_at: Timestamp,
    pub results: Vec<ModuleResult>,
    /// Энтропия Шеннона всего файла (0.0–8.0).
    pub entropy: Option<f64>,
    /// Что нашлось внутри, если файл — архив. Вердикты в `results` при этом
    /// относятся к худшему из объектов: самому архиву или файлу внутри него.
    #[serde(default)]
    pub archive: Option<ArchiveScan>,
    /// Файл выпустила Microsoft, и он не изменён (проверено по подписи): правилам и
    /// эвристике такой файл не показывают.
    #[serde(default)]
    pub genuine: bool,
}

/// Сколько файлов со срабатываниями перечисляет отчёт об архиве.
pub const MAX_ARCHIVE_HITS: usize = 50;

/// Итог проверки содержимого архива.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveScan {
    pub checked: u64,
    /// Зашифрованы паролем — содержимое не прочитать.
    pub encrypted: u64,
    /// Не распакованы: слишком большие, повреждены или сжаты неизвестным методом.
    pub skipped: u64,
    /// Почему проверка остановлена раньше конца архива.
    pub stopped: Option<ArchiveStop>,
    /// Не более [`MAX_ARCHIVE_HITS`]; всего — `hits_total`.
    pub hits: Vec<ArchiveHit>,
    pub hits_total: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArchiveStop {
    /// Распаковано слишком много данных (возможна «zip-бомба»).
    TotalSize,
    MemberCount,
    /// Архивы вложены слишком глубоко.
    Depth,
    Time,
    Damaged,
}

/// Файл внутри архива, на который сработал хотя бы один модуль.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveHit {
    /// Путь внутри архива; вложенные архивы — через « › ».
    pub name: String,
    pub sha256: Sha256,
    /// Модуль и имя срабатывания.
    pub detections: Vec<(ScanModule, String)>,
}

impl ArchiveStop {
    pub fn title(self) -> &'static str {
        match self {
            Self::TotalSize => t("распаковано слишком много данных", "too much data unpacked"),
            Self::MemberCount => t("слишком много файлов", "too many files"),
            Self::Depth => t("слишком глубокая вложенность", "nested too deeply"),
            Self::Time => t("вышло время", "time limit reached"),
            Self::Damaged => t("архив повреждён или не поддерживается", "the archive is damaged or unsupported"),
        }
    }
}

impl ArchiveScan {
    /// Проверено всё содержимое.
    pub fn complete(&self) -> bool {
        self.encrypted == 0 && self.skipped == 0 && self.stopped.is_none()
    }

    /// Одна строка для отчётов: сколько проверено и что осталось непроверенным.
    pub fn summary(&self) -> String {
        let mut s = tr!("проверено файлов внутри: {}", "files checked inside: {}", self.checked);
        if self.hits_total > 0 {
            s.push_str(&tr!(" · со срабатываниями: {}", " · with detections: {}", self.hits_total));
        }
        if self.encrypted > 0 {
            s.push_str(&tr!(" · под паролем, не проверены: {}", " · password-protected, not checked: {}", self.encrypted));
        }
        if self.skipped > 0 {
            s.push_str(&tr!(" · пропущено: {}", " · skipped: {}", self.skipped));
        }
        if let Some(stop) = self.stopped {
            s.push_str(&tr!(" · проверка неполная: {}", " · incomplete: {}", stop.title()));
        }
        s
    }
}

impl MultiScanReport {
    /// Файл — архив, и часть его содержимого не проверена.
    pub fn archive_incomplete(&self) -> bool {
        self.archive.as_ref().is_some_and(|a| !a.complete())
    }

    /// `(сработало, участвовало)` — недоступные модули не считаются.
    pub fn detection_ratio(&self) -> (usize, usize) {
        let participated = self
            .results
            .iter()
            .filter(|r| !matches!(r.verdict, ModuleVerdict::Unavailable { .. }))
            .count();
        let detected = self
            .results
            .iter()
            .filter(|r| matches!(r.verdict, ModuleVerdict::Detected { .. }))
            .count();
        (detected, participated)
    }
}

impl ModuleResult {
    /// Модуль что-то нашёл — угрозу или необычное.
    pub fn matched(&self) -> bool {
        self.detected() || self.unusual()
    }

    pub fn unusual(&self) -> bool {
        matches!(self.verdict, ModuleVerdict::Unusual { .. })
    }

    pub fn detected(&self) -> bool {
        matches!(self.verdict, ModuleVerdict::Detected { .. })
    }
}

/// Что проверять.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanTarget {
    /// Запущенные программы и их библиотеки, автозагрузка, папки Windows, профиль и
    /// общие папки. Обычному пользователю — только его профиль, администратору — все.
    Quick,
    /// То же и все файлы на всех дисках компьютера. Обычному пользователю — то, что ему
    /// и так видно.
    Full,
    /// Файл или папка (рекурсивно). Открывается от имени клиента, а не службы.
    Path(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanJobState {
    /// Собирается список файлов.
    Collecting,
    Running,
    Completed,
    Cancelled,
    Failed { message: String },
}

impl ScanJobState {
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Collecting | Self::Running)
    }
}

/// Файл, на который сработал хотя бы один модуль.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanFinding {
    pub path: PathBuf,
    pub report: MultiScanReport,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanJobStatus {
    pub id: Uuid,
    pub target: ScanTarget,
    pub state: ScanJobState,
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    pub scanned: u64,
    /// Известно, когда список файлов собран; проверка идёт и до этого.
    pub total: Option<u64>,
    /// Сколько файлов найдено к этому времени.
    #[serde(default)]
    pub listed: u64,
    /// Не проверены: нет доступа, заняты, ошибка чтения.
    pub skipped: u64,
    /// Они же с причиной. Не более [`MAX_SKIPPED_FILES`]; имён из папок, закрытых от того,
    /// кто запустил проверку, здесь нет, как и в остальных списках, кроме `findings`.
    #[serde(default)]
    pub skipped_files: Vec<(PathBuf, String)>,
    pub current: Option<PathBuf>,
    /// Угрозы. Не более [`MAX_FINDINGS`]; всего — `findings_total`.
    pub findings: Vec<ScanFinding>,
    pub findings_total: u64,
    /// Архивы, содержимое которых проверено не полностью (пароль, лимит, повреждение),
    /// с пояснением. Не более [`MAX_UNCHECKED_ARCHIVES`]; всего — `unchecked_total`.
    #[serde(default)]
    pub unchecked_archives: Vec<(PathBuf, String)>,
    #[serde(default)]
    pub unchecked_total: u64,
    /// Срабатывания, не дотянувшие до угрозы (упаковщик, правило на файле Windows), с
    /// пояснением. Не более [`MAX_SCAN_NOTES`]; всего — `notes_total`.
    #[serde(default)]
    pub notes: Vec<(PathBuf, String)>,
    #[serde(default)]
    pub notes_total: u64,
    /// Проверено файлов внутри архивов и установщиков (в `scanned` не входят).
    #[serde(default)]
    pub inside: u64,
    /// Из `scanned`: не изменились с прошлой проверки на тех же правилах.
    #[serde(default)]
    pub unchanged: u64,
    /// Из `scanned`: нетронутые файлы с подписью Microsoft.
    #[serde(default)]
    pub genuine: u64,
}

pub const MAX_UNCHECKED_ARCHIVES: usize = 20;
pub const MAX_SCAN_NOTES: usize = 20;
pub const MAX_SKIPPED_FILES: usize = 50;

/// Готовность модуля сканера (экран «Сканер»).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModuleState {
    /// `detail` — например, «12 431 правило из 2 наборов».
    Ready { detail: String },
    Unavailable { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannerModuleInfo {
    pub module: ScanModule,
    pub state: ModuleState,
}

/// Энтропия Шеннона в битах на байт.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum::<f64>()
        // У файла из одинаковых байт получается «минус ноль».
        .abs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_summary_names_what_was_not_checked() {
        let mut a = ArchiveScan { checked: 3, ..Default::default() };
        assert!(a.complete());
        assert_eq!(a.summary(), "проверено файлов внутри: 3");
        a.encrypted = 2;
        a.stopped = Some(ArchiveStop::Time);
        assert!(!a.complete());
        assert_eq!(a.summary(), "проверено файлов внутри: 3 · под паролем, не проверены: 2 · проверка неполная: вышло время");
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0x41; 1024]), 0.0);
        let all: Vec<u8> = (0..=255u8).cycle().take(256 * 16).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-9);
    }
}
