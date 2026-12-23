//! Инспектор PE: подробная структура файла для ручного разбора и отчёта.
//! Разбор — goblin (безопасный Rust, без исполнения содержимого).

use std::collections::BTreeMap;

use heimdall_core::inspect::{Mitigations, PeImportDll, PeKind, PeReport, PeSection, MAX_NAMES};
use heimdall_core::scan::shannon_entropy;
use heimdall_core::Timestamp;

use super::pe;

use heimdall_core::i18n::t;
use heimdall_core::tr;
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_MEM_READ: u32 = 0x4000_0000;
const SCN_MEM_WRITE: u32 = 0x8000_0000;
const FILE_DLL: u16 = 0x2000;
const SUBSYSTEM_NATIVE: u16 = 1;

/// Импорты, ради которых стоит взглянуть на файл внимательнее. Сами по себе они
/// встречаются и у честных программ (отладчики, средства удалённой помощи).
const NOTABLE_IMPORTS: &[&str] = &[
    // внедрение кода
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "NtCreateThreadEx",
    "RtlCreateUserThread",
    "QueueUserAPC",
    "NtQueueApcThread",
    "SetThreadContext",
    "NtUnmapViewOfSection",
    "ZwUnmapViewOfSection",
    // перехват ввода
    "SetWindowsHookExA",
    "SetWindowsHookExW",
    "GetAsyncKeyState",
    "RegisterRawInputDevices",
    // кража учётных данных
    "MiniDumpWriteDump",
    "LsaRetrievePrivateData",
    "CryptUnprotectData",
    "CredEnumerateA",
    "CredEnumerateW",
    // загрузка и запуск
    "URLDownloadToFileA",
    "URLDownloadToFileW",
    "WinExec",
    // противодействие анализу
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
    // привилегии
    "AdjustTokenPrivileges",
];

pub fn inspect(data: &[u8]) -> Result<PeReport, String> {
    let parsed = goblin::pe::PE::parse(data).map_err(|e| tr!("не PE-файл: {e}", "not a PE file: {e}"))?;
    let coff = &parsed.header.coff_header;
    let opt = parsed.header.optional_header.ok_or(t("нет optional header (объектный файл?)", "no optional header (object file?)"))?;
    let wf = &opt.windows_fields;

    let kind = if wf.subsystem == SUBSYSTEM_NATIVE {
        PeKind::Driver
    } else if coff.characteristics & FILE_DLL != 0 {
        PeKind::Dll
    } else {
        PeKind::Exe
    };
    let dc = wf.dll_characteristics;
    let mitigations = Mitigations {
        high_entropy_va: dc & 0x0020 != 0,
        aslr: dc & 0x0040 != 0,
        force_integrity: dc & 0x0080 != 0,
        dep: dc & 0x0100 != 0,
        no_seh: dc & 0x0400 != 0,
        cfg: dc & 0x4000 != 0,
    };

    let entry = parsed.entry as u64;
    let mut entry_section = None;
    let mut end_of_sections = 0u64;
    let sections = parsed
        .sections
        .iter()
        .map(|s| {
            let name = String::from_utf8_lossy(&s.name).trim_end_matches('\0').to_owned();
            let start = s.pointer_to_raw_data as usize;
            let raw = data.get(start..start.saturating_add(s.size_of_raw_data as usize)).unwrap_or_default();
            end_of_sections = end_of_sections.max(u64::from(s.pointer_to_raw_data) + u64::from(s.size_of_raw_data));
            let va = u64::from(s.virtual_address);
            if entry >= va && entry < va + u64::from(s.virtual_size.max(s.size_of_raw_data)) {
                entry_section = Some(name.clone());
            }
            PeSection {
                name,
                virtual_address: s.virtual_address,
                virtual_size: s.virtual_size,
                raw_size: s.size_of_raw_data,
                entropy: shannon_entropy(raw),
                readable: s.characteristics & SCN_MEM_READ != 0,
                writable: s.characteristics & SCN_MEM_WRITE != 0,
                executable: s.characteristics & SCN_MEM_EXECUTE != 0,
            }
        })
        .collect();

    // Подпись Authenticode лежит в конце файла и оверлеем не считается.
    let cert = opt.data_directories.get_certificate_table().copied();
    let mut overlay_end = data.len() as u64;
    if let Some(c) = cert
        && c.size != 0
        && u64::from(c.virtual_address) >= end_of_sections
        && u64::from(c.virtual_address) + u64::from(c.size) >= overlay_end
    {
        overlay_end = u64::from(c.virtual_address);
    }
    let overlay_size = overlay_end.saturating_sub(end_of_sections);

    let mut by_dll: BTreeMap<String, PeImportDll> = BTreeMap::new();
    let mut notable = Vec::new();
    for imp in &parsed.imports {
        let entry = by_dll.entry(imp.dll.to_ascii_lowercase()).or_insert_with(|| PeImportDll {
            dll: imp.dll.to_owned(),
            functions: Vec::new(),
            function_count: 0,
        });
        entry.function_count += 1;
        let name = if imp.name.is_empty() || imp.name.starts_with("ORDINAL") {
            format!("#{}", imp.ordinal)
        } else {
            imp.name.to_string()
        };
        if NOTABLE_IMPORTS.iter().any(|n| n.eq_ignore_ascii_case(&name)) && !notable.contains(&name) {
            notable.push(name.clone());
        }
        if entry.functions.len() < MAX_NAMES {
            entry.functions.push(name);
        }
    }

    let exports: Vec<String> = parsed
        .exports
        .iter()
        .take(MAX_NAMES)
        .map(|e| e.name.map(str::to_owned).unwrap_or_else(|| format!("@{:X}", e.rva)))
        .collect();

    let pdb_path = parsed
        .debug_data
        .as_ref()
        .and_then(|d| d.codeview_pdb70_debug_info.as_ref())
        .map(|cv| String::from_utf8_lossy(cv.filename).trim_end_matches('\0').to_owned())
        .filter(|p| !p.is_empty());

    let indicators = pe::facts(data).map(|f| pe::indicators(&f)).unwrap_or_default();

    Ok(PeReport {
        kind,
        machine: machine_name(coff.machine),
        is_64: parsed.is_64,
        subsystem: subsystem_name(wf.subsystem),
        timestamp: (coff.time_date_stamp != 0).then(|| Timestamp(i64::from(coff.time_date_stamp) * 1000)),
        image_base: parsed.image_base,
        entry_point: entry as u32,
        entry_section,
        mitigations,
        sections,
        imports: by_dll.into_values().collect(),
        notable_imports: notable,
        exports,
        export_count: parsed.exports.len() as u32,
        dotnet: opt.data_directories.get_clr_runtime_header().is_some_and(|d| d.virtual_address != 0),
        tls_callbacks: parsed.tls_data.as_ref().is_some_and(|t| !t.callbacks.is_empty()),
        overlay_size,
        pdb_path,
        indicators,
    })
}

fn machine_name(m: u16) -> String {
    match m {
        0x014c => "x86".into(),
        0x8664 => "x64".into(),
        0xaa64 => "ARM64".into(),
        0x01c4 => "ARM".into(),
        0x0200 => "IA-64".into(),
        other => format!("0x{other:04X}"),
    }
}

fn subsystem_name(s: u16) -> String {
    match s {
        1 => t("Native (драйвер / ядро)", "Native (driver / kernel)").into(),
        2 => "Windows GUI".into(),
        3 => t("Windows консоль", "Windows console").into(),
        9 => "Windows CE".into(),
        10 => t("EFI-приложение", "EFI application").into(),
        11 => t("EFI boot-драйвер", "EFI boot driver").into(),
        12 => t("EFI runtime-драйвер", "EFI runtime driver").into(),
        14 => "Xbox".into(),
        16 => "Windows Boot".into(),
        other => format!("{other}"),
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn system_binaries_are_described() {
        let root = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
        let notepad = std::fs::read(root.join(r"System32\notepad.exe")).unwrap();
        let r = inspect(&notepad).unwrap();
        assert_eq!((r.kind, r.is_64), (PeKind::Exe, cfg!(target_pointer_width = "64")));
        assert!(r.mitigations.aslr && r.mitigations.dep, "системные файлы собраны с ASLR и DEP");
        assert!(r.sections.iter().any(|s| s.name == ".text" && s.executable && !s.writable));
        // Современные системные файлы импортируют через наборы api-ms-win-*.
        assert!(r.imports.iter().any(|d| d.function_count > 0 && !d.functions.is_empty()));
        assert!(r.entry_section.is_some());

        let kernel32 = std::fs::read(root.join(r"System32\kernel32.dll")).unwrap();
        let k = inspect(&kernel32).unwrap();
        assert_eq!(k.kind, PeKind::Dll);
        assert!(k.export_count > 1000 && k.exports.len() == MAX_NAMES);
        assert!(k.pdb_path.as_deref().is_some_and(|p| p.to_ascii_lowercase().ends_with("kernel32.pdb")));

        assert!(inspect(b"MZ not really").is_err());
    }
}
