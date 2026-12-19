//! Локальный мульти-скан: сводка «N / M модулей сработали» в стиле VirusTotal.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::hash::Sha256;
use crate::time::Timestamp;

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
            Self::HashDatabase => "Хеш-база",
            Self::Yara => "YARA",
            Self::StaticPe => "Эвристика PE",
            Self::ClamAv => "ClamAV",
            Self::FuzzyHash => "Нечёткие хеши",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ModuleVerdict {
    Clean,
    Detected { name: String, details: Vec<String> },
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
}

impl MultiScanReport {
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
    pub fn detected(&self) -> bool {
        matches!(self.verdict, ModuleVerdict::Detected { .. })
    }
}

/// Что проверять.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanTarget {
    /// Образы запущенных процессов и автозагрузки, «Загрузки», «Рабочий стол», Temp.
    /// Обычному пользователю — только его профиль, администратору — все профили.
    Quick,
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
    /// Известно после сбора списка файлов.
    pub total: Option<u64>,
    /// Не проверены: нет доступа, слишком большие, ошибка чтения.
    pub skipped: u64,
    pub current: Option<PathBuf>,
    /// Не более [`MAX_FINDINGS`]; всего находок — `findings_total`.
    pub findings: Vec<ScanFinding>,
    pub findings_total: u64,
}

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
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0x41; 1024]), 0.0);
        let all: Vec<u8> = (0..=255u8).cycle().take(256 * 16).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-9);
    }
}
