//! YARA на `yara-x`: компиляция наборов правил из архивов репозиториев и проверка.
//!
//! Каждый файл `.yar` компилируется в своём пространстве имён: файл с ошибкой
//! (устаревший синтаксис, неизвестный модуль, `include`) пропускается, остальные
//! правила набора работают. Скомпилированный набор сериализуется в файл рядом
//! с БД; в память демона он загружается только на время проверки.

use std::io::{Read, Seek};
use std::path::Path;
use std::time::Duration;

use heimdall_core::scan::ModuleVerdict;

use crate::feed_updater::parse::{CountingReader, ValidationError};

/// Внешние переменные, которые используют публичные наборы (signature-base, LOKI/THOR).
const GLOBALS: [&str; 5] = ["filename", "filepath", "extension", "filetype", "owner"];
/// Один файл правил больше этого — не правила, а что-то иное.
const MAX_RULE_FILE: u64 = 8 * 1024 * 1024;
/// Сколько сработавших правил показывать в отчёте.
const MAX_REPORTED_RULES: usize = 10;

#[derive(Debug)]
pub struct CompiledRuleset {
    pub serialized: Vec<u8>,
    pub rule_count: usize,
    pub files_ok: usize,
    pub files_failed: usize,
    /// Первые ошибки компиляции — для лога.
    pub sample_errors: Vec<String>,
}

fn new_compiler() -> yara_x::Compiler<'static> {
    let mut c = yara_x::Compiler::new();
    // Наборы пишут под libyara: её регулярные выражения мягче.
    c.relaxed_re_syntax(true);
    // `include` читал бы файлы с диска демона — недопустимо для правил из сети.
    c.enable_includes(false);
    for g in GLOBALS {
        c.define_global(g, "").expect("строковая глобальная переменная");
    }
    c
}

/// Компилирует `.yar`/`.yara` из zip-архива репозитория. `subdir` — подкаталог
/// относительно корня репозитория (у архивов GitHub есть общий верхний каталог).
pub fn compile_zip(
    file: impl Read + Seek,
    subdir: Option<&str>,
    unpacked_limit: u64,
) -> Result<CompiledRuleset, ValidationError> {
    let mut archive = zip::ZipArchive::new(file).map_err(|e| ValidationError::Archive(e.to_string()))?;
    let prefix = subdir.map(|d| format!("{}/", d.trim_matches('/')));
    let mut compiler = new_compiler();
    let (mut ok, mut failed, mut budget) = (0usize, 0usize, unpacked_limit);
    let mut sample_errors = Vec::new();

    for i in 0..archive.len() {
        let entry = archive.by_index(i).map_err(|e| ValidationError::Archive(e.to_string()))?;
        let Ok(name) = entry.name().map(|n| n.replace('\\', "/")) else { continue };
        let lower = name.to_ascii_lowercase();
        if entry.is_dir() || !(lower.ends_with(".yar") || lower.ends_with(".yara")) {
            continue;
        }
        // `signature-base-master/yara/x.yar` → `yara/x.yar`
        let rel = name.split_once('/').map_or(name.as_str(), |(_, r)| r);
        if prefix.as_deref().is_some_and(|p| !rel.starts_with(p)) {
            continue;
        }
        let mut reader = CountingReader { inner: entry.take(MAX_RULE_FILE.min(budget) + 1), count: 0 };
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf)?;
        if reader.count > budget {
            return Err(ValidationError::UnpackedTooLarge(unpacked_limit));
        }
        budget -= reader.count;
        if reader.count > MAX_RULE_FILE {
            failed += 1;
            continue;
        }

        compiler.new_namespace(rel);
        match compiler.add_source(buf.as_slice()) {
            Ok(_) => ok += 1,
            Err(e) => {
                failed += 1;
                if sample_errors.len() < 5 {
                    let first = e.to_string().lines().next().unwrap_or_default().to_owned();
                    sample_errors.push(format!("{rel}: {first}"));
                }
            }
        }
    }

    let rules = compiler.build();
    let rule_count = rules.iter().len();
    if rule_count == 0 {
        return Err(ValidationError::NoYaraRules(sample_errors.first().cloned().unwrap_or_else(|| "нет файлов .yar".into())));
    }
    let serialized = rules.serialize().map_err(|e| ValidationError::Archive(format!("сериализация YARA: {e}")))?;
    Ok(CompiledRuleset { serialized, rule_count, files_ok: ok, files_failed: failed, sample_errors })
}

/// Один файл правил (`.yar` без архива): офлайн-импорт и свои источники.
pub fn compile_single(source: &[u8]) -> Result<CompiledRuleset, ValidationError> {
    if source.len() as u64 > MAX_RULE_FILE {
        return Err(ValidationError::UnpackedTooLarge(MAX_RULE_FILE));
    }
    let mut compiler = new_compiler();
    compiler.new_namespace("rules");
    if let Err(e) = compiler.add_source(source) {
        return Err(ValidationError::NoYaraRules(e.to_string().lines().next().unwrap_or_default().to_owned()));
    }
    let rules = compiler.build();
    let rule_count = rules.iter().len();
    if rule_count == 0 {
        return Err(ValidationError::NoYaraRules("в файле нет правил".into()));
    }
    let serialized = rules.serialize().map_err(|e| ValidationError::Archive(format!("сериализация YARA: {e}")))?;
    Ok(CompiledRuleset { serialized, rule_count, files_ok: 1, files_failed: 0, sample_errors: Vec::new() })
}

/// Zip-архив правил или одиночный файл — по сигнатуре содержимого.
pub fn compile_any(bytes: Vec<u8>, subdir: Option<&str>, unpacked_limit: u64) -> Result<CompiledRuleset, ValidationError> {
    if bytes.starts_with(b"PK\x03\x04") {
        compile_zip(std::io::Cursor::new(bytes), subdir, unpacked_limit)
    } else {
        compile_single(&bytes)
    }
}

/// Набор, загруженный для проверки.
pub struct LoadedRuleset {
    pub source_id: String,
    pub rules: yara_x::Rules,
    pub rule_count: usize,
}

pub fn load(source_id: &str, path: &Path) -> anyhow::Result<LoadedRuleset> {
    let bytes = std::fs::read(path)?;
    let rules = yara_x::Rules::deserialize(&bytes)?;
    let rule_count = rules.iter().len();
    Ok(LoadedRuleset { source_id: source_id.to_owned(), rules, rule_count })
}

/// Значения внешних переменных для конкретного файла.
pub struct FileVars<'a> {
    pub path: &'a Path,
    pub data: &'a [u8],
}

/// Сканеры всех наборов: создаются один раз на задачу и переиспользуются
/// для каждого файла (создание сканера на тысячи правил не бесплатно).
pub struct Scanners<'r> {
    items: Vec<(&'r str, yara_x::Scanner<'r>)>,
}

impl<'r> Scanners<'r> {
    pub fn new(sets: &'r [LoadedRuleset], timeout: Duration) -> Self {
        let items = sets
            .iter()
            .map(|set| {
                let mut scanner = yara_x::Scanner::new(&set.rules);
                scanner.set_timeout(timeout);
                (set.source_id.as_str(), scanner)
            })
            .collect();
        Self { items }
    }

    /// Проверяет данные всеми наборами. Ошибка одного набора (таймаут) не отменяет остальные.
    pub fn scan(&mut self, vars: &FileVars<'_>) -> ModuleVerdict {
        let filename = vars.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let filepath = vars.path.to_string_lossy().into_owned();
        // Как в LOKI: расширение с точкой, в нижнем регистре; тип — по сигнатуре.
        let extension =
            vars.path.extension().map(|e| format!(".{}", e.to_string_lossy().to_lowercase())).unwrap_or_default();
        let filetype = if vars.data.starts_with(b"MZ") { "EXE" } else { "" };

        let mut matched: Vec<String> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        for (source_id, scanner) in &mut self.items {
            for (name, value) in [
                ("filename", filename.as_str()),
                ("filepath", &filepath),
                ("extension", &extension),
                ("filetype", filetype),
                ("owner", ""),
            ] {
                // Набор мог не объявить переменную (компилировался бы без неё) — не ошибка.
                let _ = scanner.set_global(name, value);
            }
            match scanner.scan(vars.data) {
                Ok(results) => {
                    for rule in results.matching_rules() {
                        let description = rule.metadata().find_map(|(k, v)| match (k, v) {
                            ("description", yara_x::MetaValue::String(d)) => Some(d.to_owned()),
                            _ => None,
                        });
                        matched.push(match description {
                            Some(d) => format!("{source_id}: {} — {d}", rule.identifier()),
                            None => format!("{source_id}: {}", rule.identifier()),
                        });
                    }
                }
                Err(e) => errors.push(format!("{source_id}: {e}")),
            }
        }

        if !matched.is_empty() {
            let name = matched[0].split(" — ").next().unwrap_or_default().to_owned();
            let more = matched.len().saturating_sub(MAX_REPORTED_RULES);
            let mut details: Vec<String> = matched.into_iter().take(MAX_REPORTED_RULES).collect();
            if more > 0 {
                details.push(format!("и ещё {more}"));
            }
            ModuleVerdict::Detected { name, details }
        } else if !errors.is_empty() {
            ModuleVerdict::Error { message: errors.join("; ") }
        } else {
            ModuleVerdict::Clean
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};

    pub(crate) fn zip_of(files: &[(&str, &str)]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, body) in files {
            w.start_file(*name, zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored))
                .unwrap();
            w.write_all(body.as_bytes()).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    const GOOD: &str = r#"
rule Test_Marker {
    meta:
        description = "тестовый маркер"
    strings:
        $a = "HEIMDALL-YARA-TEST"
    condition:
        $a and filename != "skip.bin"
}"#;

    #[test]
    fn single_file_or_zip_is_detected_by_content() {
        let single = compile_any(GOOD.as_bytes().to_vec(), None, 1 << 20).unwrap();
        assert_eq!(single.rule_count, 1);
        let zipped = compile_any(zip_of(&[("r/good.yar", GOOD)]), None, 1 << 20).unwrap();
        assert_eq!(zipped.rule_count, 1);
        assert!(compile_any(b"rule Broken { condition: nope }".to_vec(), None, 1 << 20).is_err());
        assert!(compile_any(b"// only a comment".to_vec(), None, 1 << 20).is_err());
    }

    #[test]
    fn broken_files_are_skipped_and_good_rules_match() {
        let zip = zip_of(&[
            ("repo-main/yara/good.yar", GOOD),
            ("repo-main/yara/broken.yar", "rule Broken { condition: unknown_identifier }"),
            ("repo-main/yara/incl.yar", "include \"other.yar\"\nrule X { condition: false }"),
            ("repo-main/other/outside.yar", "rule Outside { condition: true }"),
            ("repo-main/README.md", "not rules"),
        ]);
        let set = compile_zip(Cursor::new(zip), Some("yara"), 1 << 20).unwrap();
        let names: Vec<String> =
            yara_x::Rules::deserialize(&set.serialized).unwrap().iter().map(|r| r.identifier().to_owned()).collect();
        // Ошибочное правило и файл вне подкаталога не попадают в набор; из файла
        // с запрещённым include остаются его собственные (корректные) правила.
        assert_eq!(names, ["Test_Marker", "X"]);
        assert_eq!(set.files_failed, 2);

        let rules = yara_x::Rules::deserialize(&set.serialized).unwrap();
        let loaded = [LoadedRuleset { source_id: "test".into(), rules, rule_count: 1 }];
        let data = b"xx HEIMDALL-YARA-TEST xx";
        let mut scanners = Scanners::new(&loaded, Duration::from_secs(5));
        let hit = scanners.scan(&FileVars { path: Path::new(r"C:\x\sample.bin"), data });
        let ModuleVerdict::Detected { name, details } = hit else { panic!("{hit:?}") };
        assert_eq!(name, "test: Test_Marker");
        assert!(details[0].contains("тестовый маркер"));

        // Внешняя переменная filename действительно передаётся.
        // Тот же сканер для следующего файла: глобальные переменные обновляются.
        let skipped = scanners.scan(&FileVars { path: Path::new(r"C:\x\skip.bin"), data });
        assert_eq!(skipped, ModuleVerdict::Clean);
    }

    #[test]
    fn archive_without_rules_is_rejected() {
        let zip = zip_of(&[("r/a.yar", "rule A { condition: nonsense( }")]);
        assert!(matches!(compile_zip(Cursor::new(zip), None, 1 << 20), Err(ValidationError::NoYaraRules(_))));
    }

    #[test]
    fn zip_bomb_is_rejected() {
        let big = format!("{GOOD}\n// {}", "x".repeat(4096));
        let zip = zip_of(&[("r/a.yar", &big)]);
        assert!(matches!(compile_zip(Cursor::new(zip), None, 1024), Err(ValidationError::UnpackedTooLarge(_))));
    }
}
