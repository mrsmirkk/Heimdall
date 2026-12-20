// Общий код build.rs для heimdall.exe и heimdalld.exe: иконка и сведения о версии
// (свойства файла, «Диспетчер задач», «Программы и компоненты»).
// Подключается через `include!`, поэтому здесь нет `use` на уровне модуля.

/// Компилирует ресурс с иконкой `assets/icon/heimdall.ico` (ID 1 — его же
/// загружает GPUI для окна) и блоком VERSIONINFO.
fn embed_windows_resource(description: &str, original_filename: &str) {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let manifest_dir = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let icon = manifest_dir.join("../../assets/icon/heimdall.ico");
    println!("cargo:rerun-if-changed={}", icon.display());
    println!("cargo:rerun-if-changed=../../assets/windows-resource.rs");

    let version = std::env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION");
    let mut nums = version.split(['.', '-', '+']).map(|p| p.parse::<u16>().unwrap_or(0));
    let (a, b, c) = (nums.next().unwrap_or(0), nums.next().unwrap_or(0), nums.next().unwrap_or(0));
    let icon = icon.canonicalize().expect("assets/icon/heimdall.ico (собирается примером make_icon)");
    let icon = icon.to_string_lossy().trim_start_matches(r"\\?\").replace('\\', "\\\\");
    let internal = original_filename.trim_end_matches(".exe");

    let rc = format!(
        r#"#pragma code_page(65001)
1 ICON "{icon}"
1 VERSIONINFO
FILEVERSION {a},{b},{c},0
PRODUCTVERSION {a},{b},{c},0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "041904B0"
    BEGIN
      VALUE "CompanyName", "Heimdall"
      VALUE "FileDescription", "{description}"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "{internal}"
      VALUE "LegalCopyright", "GPL-3.0-or-later"
      VALUE "OriginalFilename", "{original_filename}"
      VALUE "ProductName", "Heimdall"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x419, 1200
  END
END
"#
    );
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR")).join("heimdall.rc");
    std::fs::write(&out, rc).expect("запись .rc");
    embed_resource::compile(&out, embed_resource::NONE).manifest_optional().expect("компиляция ресурсов");
}
