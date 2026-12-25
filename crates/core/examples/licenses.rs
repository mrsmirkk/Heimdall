//! Собирает `THIRD-PARTY-LICENSES.txt` — лицензии всех библиотек, которые входят в программу.
//!
//! `cargo run -p heimdall-core --example licenses -- <файл>`
//!
//! Список берётся из `cargo metadata`, тексты — из исходников самих библиотек. Одинаковые
//! тексты печатаются один раз. Библиотека с незнакомой лицензией и без текста — ошибка:
//! выпускать установщик с неполным списком нельзя.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const MIT: &str = include_str!("licenses_text/MIT.txt");
const BSD3: &str = include_str!("licenses_text/BSD-3-Clause.txt");
/// Текст, который есть у множества библиотек; его берём у первой, где он вложен.
const APACHE_LLVM: [&str; 2] = ["Apache License", "LLVM Exceptions"];

/// Библиотеки, у которых в пакете нет ни текста лицензии, ни подходящей строки об авторах.
const COPYRIGHT: [(&str, &str); 2] =
    [("yara-x", "Copyright (c) 2024. The YARA-X Authors. All Rights Reserved."), ("zune-", "Copyright (c) zune-image developers")];

struct Library {
    name: String,
    title: String,
    license: String,
    authors: Vec<String>,
    dir: PathBuf,
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_owned()
}

/// Библиотеки, от которых программа зависит не только в тестах и при сборке.
fn libraries() -> Result<Vec<Library>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let args = ["metadata", "--format-version", "1", "--locked", "--filter-platform", "x86_64-pc-windows-msvc", "--features", "heimdall-ui/sandbox"];
    let out = Command::new(std::env::var_os("CARGO").unwrap_or("cargo".into())).args(args).current_dir(root).output()?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into());
    }
    let meta: Value = serde_json::from_slice(&out.stdout)?;
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let nodes: HashMap<String, Value> = list(&meta["resolve"]["nodes"]).into_iter().map(|n| (text(&n["id"]), n)).collect();
    let own: BTreeSet<String> = list(&meta["workspace_members"]).iter().map(text).collect();

    let mut queue: Vec<String> = own.iter().cloned().collect();
    let mut seen = BTreeSet::new();
    while let Some(id) = queue.pop() {
        for dep in list(&nodes[&id]["deps"]) {
            if list(&dep["dep_kinds"]).iter().any(|k| k["kind"].is_null()) && !seen.contains(&text(&dep["pkg"])) {
                queue.push(text(&dep["pkg"]));
            }
        }
        seen.insert(id);
    }
    let mut found: Vec<Library> = list(&meta["packages"])
        .iter()
        .filter(|p| seen.contains(&text(&p["id"])) && !own.contains(&text(&p["id"])))
        .map(|p| Library {
            name: text(&p["name"]),
            title: format!("{} {}", text(&p["name"]), text(&p["version"])),
            license: text(&p["license"]),
            authors: list(&p["authors"]).iter().map(|a| text(a).split('<').next().unwrap_or_default().trim().to_owned()).filter(|a| !a.is_empty()).collect(),
            dir: Path::new(&text(&p["manifest_path"])).parent().map(Path::to_path_buf).unwrap_or_default(),
        })
        .collect();
    found.sort_by(|a, b| a.title.cmp(&b.title));
    Ok(found)
}

/// Файлы с лицензиями в папке библиотеки, вместе с вложенными папками `LICENSES`.
fn license_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().to_lowercase();
        if ["license", "licence", "copying", "copyright", "notice", "unlicense"].iter().any(|p| name.starts_with(p)) {
            if e.path().is_dir() {
                files.extend(std::fs::read_dir(e.path()).into_iter().flatten().flatten().map(|f| f.path()).filter(|f| f.is_file()));
            } else {
                files.push(e.path());
            }
        }
    }
    files.sort();
    files
}

/// Из лицензий на выбор берём MIT: она самая короткая и совместима с GPL.
fn offers_mit(license: &str) -> bool {
    !license.contains("AND") && license.replace('/', " ").split_whitespace().any(|w| w.trim_matches(['(', ')']) == "MIT")
}

fn read(path: &Path) -> Result<String> {
    let text = String::from_utf8_lossy(&std::fs::read(path)?).replace("\r\n", "\n");
    let lines: Vec<&str> = text.trim_start_matches('\u{feff}').trim_end().lines().map(str::trim_end).collect();
    Ok(lines.join("\n").trim_start_matches('\n').to_owned())
}

fn texts(lib: &Library) -> Result<Vec<String>> {
    let mut files = license_files(&lib.dir);
    let name = |f: &PathBuf| f.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    if offers_mit(&lib.license) && files.iter().any(|f| name(f).contains("mit")) {
        files.retain(|f| name(f).contains("mit") || name(f).starts_with("copyright") || name(f).starts_with("notice"));
    }
    files.iter().map(|f| read(f)).collect()
}

/// Стандартный текст для библиотеки, которая не вложила свой.
fn standard(lib: &Library, apache_llvm: Option<&String>) -> Result<String> {
    let known = COPYRIGHT.iter().find(|(prefix, _)| lib.name.starts_with(prefix)).map(|(_, c)| (*c).to_owned());
    let author = || match known.clone() {
        Some(c) => c,
        None if lib.authors.is_empty() => format!("Copyright (c) {} contributors", lib.name),
        None => format!("Copyright (c) {}", lib.authors.join(", ")),
    };
    if offers_mit(&lib.license) {
        return Ok(MIT.replace("\r\n", "\n").replace("{copyright}", &author()).trim_end().to_owned());
    }
    if lib.license == "Apache-2.0 WITH LLVM-exception" {
        return apache_llvm.cloned().ok_or_else(|| "нет ни одного текста Apache-2.0 WITH LLVM-exception".into());
    }
    if lib.license == "BSD-3-Clause" && known.is_some() {
        return Ok(BSD3.replace("\r\n", "\n").replace("{copyright}", &author()).trim_end().to_owned());
    }
    Err(format!("{}: лицензия «{}», но её текста в пакете нет", lib.title, lib.license).into())
}

fn main() -> Result<()> {
    let target = std::env::args_os().nth(1).ok_or("укажите файл, в который записать список")?;
    let libraries = libraries()?;
    let mut found = Vec::new();
    for lib in &libraries {
        found.push(texts(lib)?);
    }
    let apache_llvm = found.iter().flatten().find(|t| APACHE_LLVM.iter().all(|part| t.contains(part))).cloned();

    // Текст → кому он принадлежит. Ключ без пробелов: переносы строк у копий разные.
    let mut groups: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    let mut add = |title: String, text: String| {
        let key = text.split_whitespace().collect::<Vec<_>>().join(" ");
        groups.entry(key).or_insert_with(|| (text, Vec::new())).1.push(title);
    };
    for (lib, own) in libraries.iter().zip(found) {
        let own = if own.is_empty() { vec![standard(lib, apache_llvm.as_ref())?] } else { own };
        for text in own {
            add(format!("{} ({})", lib.title, lib.license), text);
        }
    }
    let vendor = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vendor");
    add("rust-glass 0.4.0 (MIT)".into(), read(&vendor.join("LICENSE-rust-glass-MIT"))?);
    add("Rust standard library (MIT OR Apache-2.0)".into(), MIT.replace("\r\n", "\n").replace("{copyright}", "Copyright (c) The Rust Project Contributors").trim_end().to_owned());

    let mut groups: Vec<(String, Vec<String>)> = groups.into_values().collect();
    groups.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.1.cmp(&b.1)));
    let line = "=".repeat(80);
    let mut out = format!(
        "Heimdall is free software under the GNU General Public License, version 3 or later\n\
         (see LICENSE.txt). It includes the {} third-party components listed below, each under\n\
         its own license. The gpui and gpui_renderer_d3d11 libraries are modified.\n",
        libraries.len() + 2
    );
    for (text, mut titles) in groups {
        titles.dedup();
        out.push_str(&format!("\n{line}\n{}\n{line}\n\n{text}\n", titles.join("\n")));
    }
    std::fs::write(&target, out.replace('\n', "\r\n"))?;
    println!("Библиотек: {}, файл: {}", libraries.len(), Path::new(&target).display());
    Ok(())
}
