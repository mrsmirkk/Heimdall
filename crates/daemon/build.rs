//! Ресурсы `heimdalld.exe`: иконка и сведения о версии.

include!("../../assets/windows-resource.rs");

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    embed_windows_resource("Heimdall — служба защиты", "heimdalld.exe");
}
