//! Локальный мульти-скан: сводка «N / M модулей сработали» в стиле VirusTotal.

use serde::{Deserialize, Serialize};

use crate::hash::Sha256;
use crate::time::Timestamp;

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
