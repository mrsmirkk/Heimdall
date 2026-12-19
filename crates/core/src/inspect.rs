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
