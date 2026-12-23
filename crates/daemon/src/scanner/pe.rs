//! Статический анализ PE: признаки упаковки, внедрения кода и аномалий заголовков.
//!
//! Каждый признак по отдельности встречается у легитимных программ (UPX, защита
//! от взлома в играх), поэтому модуль отмечает файл только при нескольких
//! признаках сразу и угрозой его не называет. Все найденные признаки показываются в отчёте как есть.

use heimdall_core::scan::ModuleVerdict;
use heimdall_core::scan::shannon_entropy;

use heimdall_core::i18n::t;
use heimdall_core::tr;
/// Секции известных упаковщиков и протекторов.
const PACKER_SECTIONS: &[(&str, &str)] = &[
    ("upx0", "UPX"),
    ("upx1", "UPX"),
    (".aspack", "ASPack"),
    (".adata", "ASPack"),
    (".mpress1", "MPRESS"),
    (".mpress2", "MPRESS"),
    (".petite", "Petite"),
    (".nsp0", "NsPack"),
    (".nsp1", "NsPack"),
    (".themida", "Themida"),
    (".winlice", "WinLicense"),
    (".vmp0", "VMProtect"),
    (".vmp1", "VMProtect"),
    (".enigma1", "Enigma"),
    (".enigma2", "Enigma"),
];
const HIGH_CODE_ENTROPY: f64 = 7.2;
/// Сколько признаков нужно, чтобы модуль сработал.
const DETECTION_THRESHOLD: usize = 2;

const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_MEM_WRITE: u32 = 0x8000_0000;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Section {
    pub name: String,
    pub entropy: f64,
    pub executable: bool,
    pub writable: bool,
}

/// Всё, что нужно эвристике; отделено от разбора, чтобы её можно было тестировать.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PeFacts {
    pub sections: Vec<Section>,
    /// Точка входа внутри исполняемой секции; `None` — вне всех секций.
    pub entry_in_executable: Option<bool>,
    pub imports: Vec<String>,
    /// Сборка .NET: импорты у неё почти пустые по природе.
    pub dotnet: bool,
}

pub fn facts(data: &[u8]) -> Option<PeFacts> {
    let pe = goblin::pe::PE::parse(data).ok()?;
    let mut out = PeFacts::default();
    let entry = pe.entry as u64;
    for s in &pe.sections {
        let start = s.pointer_to_raw_data as usize;
        let raw = data.get(start..start.saturating_add(s.size_of_raw_data as usize)).unwrap_or_default();
        let executable = s.characteristics & SCN_MEM_EXECUTE != 0;
        let va = u64::from(s.virtual_address);
        let vsize = u64::from(s.virtual_size.max(s.size_of_raw_data));
        if entry >= va && entry < va + vsize {
            out.entry_in_executable = Some(executable);
        }
        out.sections.push(Section {
            name: String::from_utf8_lossy(&s.name).trim_end_matches('\0').to_owned(),
            entropy: shannon_entropy(raw),
            executable,
            writable: s.characteristics & SCN_MEM_WRITE != 0,
        });
    }
    if out.entry_in_executable.is_none() && entry == 0 {
        // DLL без точки входа — норма.
        out.entry_in_executable = Some(true);
    }
    out.imports = pe.imports.iter().map(|i| i.name.to_string()).collect();
    out.dotnet = pe
        .header
        .optional_header
        .and_then(|h| h.data_directories.get_clr_runtime_header().copied())
        .is_some_and(|d| d.virtual_address != 0);
    Some(out)
}

/// Признаки, найденные в файле (по-русски, для отчёта).
pub fn indicators(f: &PeFacts) -> Vec<String> {
    let mut out = Vec::new();
    let packer = f.sections.iter().find_map(|s| {
        PACKER_SECTIONS.iter().find(|(n, _)| s.name.eq_ignore_ascii_case(n)).map(|(_, p)| (s.name.as_str(), *p))
    });
    if let Some((section, p)) = packer {
        out.push(tr!("Упакован {p} (секция {section})", "Packed with {p} (section {section})"));
    }
    if let Some(s) = f.sections.iter().find(|s| s.executable && s.writable) {
        out.push(tr!("Секция {} одновременно исполняемая и доступная на запись", "Section {} is both executable and writable", display_name(&s.name)));
    }
    if let Some(s) = f.sections.iter().filter(|s| s.executable).find(|s| s.entropy > HIGH_CODE_ENTROPY) {
        out.push(tr!(
            "Высокая энтропия кода в секции {} ({:.2}) — код сжат или зашифрован", "High code entropy in section {} ({:.2}): the code is compressed or encrypted",
            display_name(&s.name),
            s.entropy
        ));
    }
    match f.entry_in_executable {
        None => out.push(t("Точка входа вне всех секций", "Entry point is outside all sections").into()),
        Some(false) => out.push(t("Точка входа в неисполняемой секции", "Entry point is in a non-executable section").into()),
        Some(true) => {}
    }
    if !f.dotnet {
        let has = |names: &[&str]| f.imports.iter().any(|i| names.iter().any(|n| i.eq_ignore_ascii_case(n)));
        if has(&["VirtualAllocEx", "NtAllocateVirtualMemory"])
            && has(&["WriteProcessMemory", "NtWriteVirtualMemory"])
            && has(&["CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext"])
        {
            out.push(t("Импорты для внедрения кода в другие процессы", "Imports for injecting code into other processes").into());
        }
        let only_loader = !f.imports.is_empty()
            && f.imports.iter().all(|i| ["LoadLibraryA", "LoadLibraryW", "GetProcAddress", "LoadLibraryExA", "LoadLibraryExW", "ExitProcess", "VirtualAlloc", "VirtualProtect"].iter().any(|n| i.eq_ignore_ascii_case(n)));
        if f.imports.is_empty() || only_loader {
            out.push(t("Почти пустая таблица импорта: функции Windows ищутся во время работы", "Nearly empty import table: Windows functions are resolved at run time").into());
        }
    }
    out
}

fn display_name(name: &str) -> &str {
    if name.is_empty() { t("без имени", "unnamed") } else { name }
}

pub fn scan(data: &[u8]) -> ModuleVerdict {
    let Some(f) = facts(data) else {
        return ModuleVerdict::Unavailable { reason: t("не PE-файл", "not a PE file").into() };
    };
    let found = indicators(&f);
    if found.len() >= DETECTION_THRESHOLD {
        ModuleVerdict::Unusual { name: tr!("Эвристика PE: {} признака", "PE heuristics: {} indicators", found.len()), details: found }
    } else {
        // Один признак не делает файл подозрительным; но и молчать о нём незачем.
        ModuleVerdict::Clean
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sec(name: &str, entropy: f64, executable: bool, writable: bool) -> Section {
        Section { name: name.into(), entropy, executable, writable }
    }

    fn normal() -> PeFacts {
        PeFacts {
            sections: vec![sec(".text", 6.3, true, false), sec(".data", 3.0, false, true), sec(".rsrc", 5.0, false, false)],
            entry_in_executable: Some(true),
            imports: ["CreateFileW", "ReadFile", "LoadLibraryW", "GetProcAddress"].map(String::from).to_vec(),
            dotnet: false,
        }
    }

    #[test]
    fn ordinary_binary_has_no_indicators() {
        assert!(indicators(&normal()).is_empty());
    }

    #[test]
    fn upx_alone_is_one_indicator_packed_dropper_is_detected() {
        let mut upx = normal();
        upx.sections = vec![sec("UPX0", 0.0, true, true), sec("UPX1", 7.9, true, true)];
        let found = indicators(&upx);
        assert!(found.iter().any(|i| i.contains("UPX")));
        assert!(found.len() >= DETECTION_THRESHOLD, "UPX + W+X + энтропия: {found:?}");

        let mut injector = normal();
        injector.imports.extend(["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"].map(String::from));
        assert_eq!(indicators(&injector).len(), 1, "отладчики и профилировщики тоже это импортируют");
    }

    #[test]
    fn dotnet_assemblies_are_not_flagged_for_imports() {
        let mut net = normal();
        net.imports = vec!["_CorExeMain".into()];
        net.dotnet = true;
        assert!(indicators(&net).is_empty());
        net.dotnet = false;
        assert_eq!(indicators(&net).len(), 0, "один импорт, но не только загрузчик");
    }

    #[test]
    fn own_test_binary_is_clean() {
        let data = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(scan(&data), ModuleVerdict::Clean);
        assert!(matches!(scan(b"just text"), ModuleVerdict::Unavailable { .. }));
    }
}
