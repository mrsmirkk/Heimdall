//! Флаги компоновки и ресурсы `heimdall.exe`.

include!("../../assets/windows-resource.rs");

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // Статически импортируемые DLL — только из System32 (LOAD_LIBRARY_SEARCH_SYSTEM32):
        // установщик запускается с правами администратора из «Загрузок», и DLL,
        // подложенная рядом, иначе загрузилась бы раньше системной.
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    embed_windows_resource("Heimdall", "heimdall.exe");
}
