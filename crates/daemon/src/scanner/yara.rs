//! YARA на `yara-x`: компиляция наборов правил из архивов репозиториев и проверка.
//!
//! Каждый файл `.yar` компилируется в своём пространстве имён: файл с ошибкой
//! (устаревший синтаксис, неизвестный модуль, `include`) пропускается, остальные
//! правила набора работают. Скомпилированный набор сериализуется в файл рядом
//! с БД; в память демона он загружается только на время проверки.

use std::collections::HashSet;
use std::io::{Read, Seek};
use std::path::Path;
use std::time::Duration;

use anyhow::Context;
use heimdall_core::scan::ModuleVerdict;

use super::{archive, yara_split};
use crate::feed_updater::parse::{CountingReader, ValidationError};

use heimdall_core::i18n::t;
use heimdall_core::tr;
/// Внешние переменные, которые используют публичные наборы (signature-base, LOKI/THOR).
const GLOBALS: [&str; 5] = ["filename", "filepath", "extension", "filetype", "owner"];
/// Один файл правил больше этого — не правила, а что-то иное.
const MAX_RULE_FILE: u64 = 8 * 1024 * 1024;
/// Сколько сработавших правил показывать в отчёте.
const MAX_REPORTED_RULES: usize = 10;

/// Два набора в одном файле: для программ и для остального (см. `yara_split`). У файлов
/// прежних версий такого начала нет — в них один набор на всё.
const PAIR: &[u8] = b"HEIMDALL-YARA-PAIR\n";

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

/// Собирает сразу оба набора.
struct Pair([yara_x::Compiler<'static>; 2]);

impl Pair {
    fn new() -> Self {
        Self([new_compiler(), new_compiler()])
    }

    fn add(&mut self, namespace: &str, source: &[u8]) -> Result<(), String> {
        let (programs, others) = yara_split::split(source);
        let mut result = Ok(());
        for (compiler, source) in self.0.iter_mut().zip([programs, others]) {
            compiler.new_namespace(namespace);
            if let Err(e) = compiler.add_source(source.as_slice()) {
                result = Err(e.to_string().lines().next().unwrap_or_default().to_owned());
            }
        }
        result
    }

    fn build(self) -> [yara_x::Rules; 2] {
        self.0.map(yara_x::Compiler::build)
    }
}

/// Сколько в двух наборах разных правил.
fn count(sets: &[yara_x::Rules; 2]) -> usize {
    sets.iter().flat_map(|s| s.iter().map(|r| (r.namespace(), r.identifier()))).collect::<HashSet<_>>().len()
}

fn serialize(sets: &[yara_x::Rules; 2]) -> Result<Vec<u8>, ValidationError> {
    let bytes = |set: &yara_x::Rules| {
        set.serialize().map_err(|e| ValidationError::Archive(tr!("сериализация YARA: {e}", "YARA serialization: {e}")))
    };
    let (programs, others) = (bytes(&sets[0])?, bytes(&sets[1])?);
    Ok([PAIR, &(programs.len() as u64).to_le_bytes(), &programs, &others].concat())
}

/// Набор собран прежней версией или пропал: его надо скачать и собрать заново.
pub fn outdated(path: &Path) -> bool {
    let mut start = [0; PAIR.len()];
    !std::fs::File::open(path).is_ok_and(|mut f| f.read_exact(&mut start).is_ok() && start == *PAIR)
}

fn deserialize(bytes: &[u8]) -> anyhow::Result<[yara_x::Rules; 2]> {
    let (programs, others) = match bytes.strip_prefix(PAIR) {
        None => (bytes, bytes),
        Some(rest) => {
            let (len, rest) = rest.split_first_chunk::<8>().context("набор YARA обрезан")?;
            rest.split_at_checked(u64::from_le_bytes(*len) as usize).context("набор YARA обрезан")?
        }
    };
    Ok([yara_x::Rules::deserialize(programs)?, yara_x::Rules::deserialize(others)?])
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
    let mut pair = Pair::new();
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

        match pair.add(rel, &buf) {
            Ok(()) => ok += 1,
            Err(first) => {
                failed += 1;
                if sample_errors.len() < 5 {
                    sample_errors.push(format!("{rel}: {first}"));
                }
            }
        }
    }

    let sets = pair.build();
    let rule_count = count(&sets);
    if rule_count == 0 {
        return Err(ValidationError::NoYaraRules(sample_errors.first().cloned().unwrap_or_else(|| t("нет файлов .yar", "no .yar files").into())));
    }
    let serialized = serialize(&sets)?;
    Ok(CompiledRuleset { serialized, rule_count, files_ok: ok, files_failed: failed, sample_errors })
}

/// Один файл правил (`.yar` без архива): офлайн-импорт и свои источники.
pub fn compile_single(source: &[u8]) -> Result<CompiledRuleset, ValidationError> {
    if source.len() as u64 > MAX_RULE_FILE {
        return Err(ValidationError::UnpackedTooLarge(MAX_RULE_FILE));
    }
    let mut pair = Pair::new();
    pair.add("rules", source).map_err(ValidationError::NoYaraRules)?;
    let sets = pair.build();
    let rule_count = count(&sets);
    if rule_count == 0 {
        return Err(ValidationError::NoYaraRules(t("в файле нет правил", "the file has no rules").into()));
    }
    let serialized = serialize(&sets)?;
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
    /// Для программ и для остального.
    rules: [yara_x::Rules; 2],
    pub rule_count: usize,
}

pub fn load(source_id: &str, path: &Path) -> anyhow::Result<LoadedRuleset> {
    let bytes = std::fs::read(path)?;
    let rules = deserialize(&bytes)?;
    let rule_count = count(&rules);
    Ok(LoadedRuleset { source_id: source_id.to_owned(), rules, rule_count })
}

#[cfg(test)]
pub fn loaded_for_tests(text: &str) -> LoadedRuleset {
    let rules = || {
        let mut c = yara_x::Compiler::new();
        c.add_source(text).unwrap();
        c.build()
    };
    LoadedRuleset { source_id: "t".into(), rules: [rules(), rules()], rule_count: 1 }
}

/// Правило указывает на подозрительное, а не на вирус: авторы наборов отмечают это баллом
/// (`score`) или именем. `severity` из elastic не в счёт: 50 стоит и у правил на руткиты.
/// `MalCert` узнаёт только сертификат: украденным у NVIDIA подписаны и её настоящие файлы. Такие правила пишут для аналитиков, и на безопасных
/// файлах они срабатывают часто: упаковщик, уязвимый драйвер, необычный документ.
fn is_hint(name: &str, score: Option<i64>) -> bool {
    /// Балл, с которого правило из signature-base считается уверенным.
    const SURE: i64 = 75;
    const WEAK: i64 = 60;
    let lower = name.to_ascii_lowercase();
    let named = ["susp_", "pua_", "pup_", "methodology_", "vuln_"].iter().any(|p| lower.starts_with(p))
        || ["_susp_", "hunting", "anomaly", "suspicious", "vulndriver", "malcert", "cloaked_rar"].iter().any(|w| lower.contains(w));
    // Без балла — как в самом signature-base: 75, если имя не говорит об обратном.
    // Общее правило, а не на известное семейство, уверенным делает только высокий балл.
    let doubtful = named || lower.contains("generic");
    score.map_or(named, |s| s < if doubtful { SURE } else { WEAK })
}

/// Правило сработало не на том, для чего написано: слова из программы нашлись в тексте,
/// правило для Linux — на файле, который там не запустится, а байты программы — в сжатых
/// данных. Содержимое архива проверяется отдельно, уже распакованным.
fn out_of_place(name: &str, description: &str, data: &[u8]) -> bool {
    let elf = data.starts_with(b"\x7FELF");
    let mac = data.first_chunk().is_some_and(|m| {
        matches!(u32::from_be_bytes(*m), 0xFEED_FACE | 0xFEED_FACF | 0xCEFA_EDFE | 0xCFFA_EDFE | 0xCAFE_BABE)
    });
    let about = description.to_ascii_lowercase();
    let of_program = ["string in executable", "keyword in executable", "string in an executable"].iter().any(|p| about.contains(p));
    (name.starts_with("Linux_") && !elf)
        || (name.starts_with("MacOS_") && !mac)
        || (of_program && !(elf || mac || data.starts_with(yara_split::PROGRAM)))
        // Собранные правила YARA содержат приметы всех угроз сразу.
        || ([PAIR, b"YARA"].iter().any(|m| data.starts_with(m)) && archive::binary(data))
        || (["Windows_", "Multi_"].iter().any(|p| name.starts_with(p)) && archive::is_packed(data))
}

/// Журнал или заметка: Windows откроет такой файл в редакторе, а не запустит. Слова из описаний
/// вирусов там — рассказ о них, и правило видит в них только подсказку. Имя запоминается вместе
/// с ответом: переименованный в сценарий файл проверяется заново. Программа, сценарий со своей
/// первой строкой и поток внутри другого файла (`x.exe:a.txt`) текстом не считаются.
fn is_plain_text(path: &Path, data: &[u8]) -> bool {
    const TEXT: [&str; 4] = ["txt", "log", "jsonl", "md"];
    let text = path.extension().is_some_and(|e| TEXT.iter().any(|t| e.eq_ignore_ascii_case(t)));
    if !text || path.file_name().is_some_and(|n| n.to_string_lossy().contains(':')) {
        return false;
    }
    let start = &data[..data.len().min(512)];
    let start = if data.starts_with(b"\xFF\xFE") {
        // Так пишет в файл Windows PowerShell: по два байта на букву.
        String::from_utf16_lossy(&start[2..].as_chunks().0.iter().map(|c| u16::from_le_bytes(*c)).collect::<Vec<_>>())
    } else if data.starts_with(yara_split::PROGRAM) || data.contains(&0) {
        return false;
    } else {
        String::from_utf8_lossy(start).into_owned()
    };
    let start = start.trim_start_matches('\u{FEFF}').trim_start().to_ascii_lowercase();
    !start.contains('\0') && !["#!", "<?", "<%", "<script", "<job"].iter().any(|s| start.starts_with(s))
}

/// Значения внешних переменных для конкретного файла.
pub struct FileVars<'a> {
    pub path: &'a Path,
    pub data: &'a [u8],
}

/// Сканеры всех наборов: создаются один раз на задачу и переиспользуются
/// для каждого файла (создание сканера на тысячи правил не бесплатно).
pub struct Scanners<'r> {
    sets: &'r [LoadedRuleset],
    timeout: Duration,
    items: [Vec<(&'r str, yara_x::Scanner<'r>)>; 2],
}

impl<'r> Scanners<'r> {
    pub fn new(sets: &'r [LoadedRuleset], timeout: Duration) -> Self {
        let scanner = |rules: &'r yara_x::Rules| {
            let mut scanner = yara_x::Scanner::new(rules);
            scanner.set_timeout(timeout);
            // Важно, сработало ли правило, а не сколько раз встретилась строка.
            scanner.fast_scan(true);
            scanner
        };
        let items = [0, 1].map(|n| sets.iter().map(|set| (set.source_id.as_str(), scanner(&set.rules[n]))).collect());
        Self { sets, timeout, items }
    }

    /// После паники внутри сканера его состоянию верить нельзя.
    pub fn reset(&mut self) {
        *self = Self::new(self.sets, self.timeout);
    }

    /// Проверяет данные всеми наборами. Ошибка одного набора (таймаут) не отменяет остальные.
    pub fn scan(&mut self, vars: &FileVars<'_>) -> ModuleVerdict {
        let filename = vars.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let filepath = vars.path.to_string_lossy().into_owned();
        // Как в LOKI: расширение с точкой, в нижнем регистре; тип — по сигнатуре.
        let extension =
            vars.path.extension().map(|e| format!(".{}", e.to_string_lossy().to_lowercase())).unwrap_or_default();
        let program = vars.data.starts_with(yara_split::PROGRAM);
        let filetype = if program { "EXE" } else { "" };

        // Уверенные правила и подсказки.
        let (mut matched, mut hints) = (Vec::new(), Vec::new());
        let mut errors: Vec<String> = Vec::new();
        let mut plain_text = None;
        for (source_id, scanner) in &mut self.items[usize::from(!program)] {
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
                        let score = rule.metadata().find_map(|(k, v)| match (k, v) {
                            ("score", yara_x::MetaValue::Integer(n)) => Some(n),
                            _ => None,
                        });
                        let doubtful = is_hint(rule.identifier(), score)
                            || out_of_place(rule.identifier(), description.as_deref().unwrap_or_default(), vars.data)
                            // Учебный «вирус» EICAR как раз и хранят в текстовом файле.
                            || (!rule.identifier().to_ascii_lowercase().contains("eicar")
                                && *plain_text.get_or_insert_with(|| is_plain_text(vars.path, vars.data)));
                        let list = if doubtful { &mut hints } else { &mut matched };
                        list.push(match description {
                            Some(d) => format!("{source_id}: {} — {d}", rule.identifier()),
                            None => format!("{source_id}: {}", rule.identifier()),
                        });
                    }
                }
                Err(e) => errors.push(format!("{source_id}: {e}")),
            }
        }

        let sure = !matched.is_empty();
        matched.append(&mut hints);
        if sure || (!matched.is_empty() && errors.is_empty()) {
            let name = matched[0].split(" — ").next().unwrap_or_default().to_owned();
            let more = matched.len().saturating_sub(MAX_REPORTED_RULES);
            let mut details: Vec<String> = matched.into_iter().take(MAX_REPORTED_RULES).collect();
            if more > 0 {
                details.push(tr!("и ещё {more}", "and {more} more"));
            }
            if sure { ModuleVerdict::Detected { name, details } } else { ModuleVerdict::Unusual { name, details } }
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
            deserialize(&set.serialized).unwrap()[0].iter().map(|r| r.identifier().to_owned()).collect();
        // Ошибочное правило и файл вне подкаталога не попадают в набор; из файла
        // с запрещённым include остаются его собственные (корректные) правила.
        assert_eq!(names, ["Test_Marker", "X"]);
        assert_eq!(set.files_failed, 2);

        let rules = deserialize(&set.serialized).unwrap();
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
    fn each_kind_of_file_gets_its_own_rules() {
        let source = br#"
            rule Program { strings: $a = "MARK" condition: uint16(0) == 0x5a4d and $a }
            rule Script { strings: $a = "MARK" condition: uint32(0) == 0x68703f3c and $a }
            rule Any { strings: $a = "MARK" condition: $a }"#;
        let set = compile_single(source).unwrap();
        assert_eq!(set.rule_count, 3);
        let dir = std::env::temp_dir().join(format!("heimdall-yara-{}", uuid::Uuid::new_v4()));
        // Набор прежней версии: один на все файлы.
        let mut old = new_compiler();
        old.new_namespace("rules").add_source(source.as_slice()).unwrap();
        for bytes in [set.serialized, old.build().serialize().unwrap()] {
            std::fs::write(&dir, bytes).unwrap();
            let loaded = [load("t", &dir).unwrap()];
            assert_eq!(loaded[0].rule_count, 3);
            let mut scanners = Scanners::new(&loaded, Duration::from_secs(5));
            let mut hits = |data| match scanners.scan(&FileVars { path: Path::new("x"), data }) {
                ModuleVerdict::Detected { details, .. } => details,
                other => panic!("{other:?}"),
            };
            assert_eq!(hits(b"MZ MARK"), ["t: Program", "t: Any"]);
            assert_eq!(hits(b"<?ph MARK"), ["t: Script", "t: Any"]);
        }
        std::fs::write(&dir, [PAIR, b"\xff"].concat()).unwrap();
        assert!(load("t", &dir).is_err(), "обрезанный файл");
        std::fs::remove_file(&dir).unwrap();
    }

    #[test]
    fn rules_met_out_of_place_are_only_hints() {
        let miner = "Detects mining pool protocol string in Executable";
        assert!(out_of_place("CoinMiner_Strings", miner, b"let pool = \"stratum\";"));
        assert!(!out_of_place("CoinMiner_Strings", miner, b"MZ\x90") && !out_of_place("CoinMiner_Strings", miner, b"\x7FELF"));
        assert!(out_of_place("Linux_Trojan_Generic_d3fe3fae", "", b"pub fn ptrace()") && !out_of_place("Linux_Trojan_X", "", b"\x7FELF"));
        let seven = b"7z\xBC\xAF\x27\x1C\0\x04....";
        assert!(out_of_place("Windows_Trojan_Generic_9997489c", "", seven));
        let rules = |head: &[u8]| [head, b"\0\0\x01"].concat();
        assert!(out_of_place("Windows_Hacktool_Mimikatz_674fd079", "", &rules(b"YARA-X")));
        assert!(out_of_place("Windows_Hacktool_Mimikatz_674fd079", "", &rules(PAIR)));
        assert!(!out_of_place("Windows_Hacktool_Mimikatz_674fd079", "", b"YARA-X\r\npowershell -enc"), "сценарий так не спрячется");
        // Приёмы против самих архиваторов и скрипты — по-прежнему тревога.
        assert!(!out_of_place("EXPL_WinRAR_CVE_2023_38831", "", b"Rar!\x1A\x07\x01\0"));
        assert!(!out_of_place("Windows_Trojan_Powershell", "", b"powershell -enc") && !out_of_place("Gen_Base64_EXE", "Detects Base64 encoded Executable in Executable", b"TVqQ"));
    }

    #[test]
    fn words_about_viruses_in_plain_text_are_only_hints() {
        let loaded = [loaded_for_tests(
            r#"rule Windows_Trojan_Kronos { strings: $a = "MARK" ascii wide condition: $a }
               rule Multi_EICAR { strings: $a = "EICAR" condition: $a }"#,
        )];
        let mut scanners = Scanners::new(&loaded, Duration::from_secs(5));
        let mut alarm = |path: &str, data: &[u8]| match scanners.scan(&FileVars { path: Path::new(path), data }) {
            ModuleVerdict::Detected { .. } => true,
            ModuleVerdict::Unusual { .. } => false,
            other => panic!("{path}: {other:?}"),
        };
        let wide = |s: &str| [b"\xFF\xFE".to_vec(), s.encode_utf16().flat_map(u16::to_le_bytes).collect()].concat();
        for name in [r"C:\x\notes.txt", r"C:\x\scan.LOG", r"C:\x\chat.jsonl", r"C:\x\README.md"] {
            assert!(!alarm(name, b"found: MARK"), "{name}");
        }
        assert!(!alarm(r"C:\x\notes.txt", &wide("found: MARK")));
        // То же содержимое под именем, которое запускается или ничего не говорит.
        for name in [r"C:\x\notes.ps1", r"C:\x\notes.txt.vbs", r"C:\x\notes", r"C:\x\a.html", r"C:\x\a.exe:notes.txt", r"C:\x\notes.txt:a"] {
            assert!(alarm(name, b"found: MARK"), "{name}");
        }
        // Имя текста не прячет программу, двоичные данные и сценарий.
        for data in [&b"MZ MARK"[..], b"text\0 MARK", b"<?php MARK", b"\xEF\xBB\xBF\r\n<Script> MARK", b"#!/bin/sh\nMARK", &wide("<?php MARK")] {
            assert!(alarm(r"C:\x\notes.txt", data), "{data:?}");
        }
        assert!(alarm(r"C:\x\eicar.txt", b"EICAR"));
    }

    #[test]
    fn hints_are_unusual_and_do_not_hide_a_sure_rule() {
        assert!(is_hint("SUSP_NET_NAME_ConfuserEx", Some(40)) && is_hint("Brooxml_Hunting", Some(70)));
        assert!(is_hint("Windows_VulnDriver_Cpuz_8e4b0e76", None) && is_hint("SUSP_X", None));
        assert!(!is_hint("SUSP_X", Some(80)) && !is_hint("webshell_php", Some(70)));
        assert!(is_hint("VULN_KeePass_DB_Brute_Forcible", Some(60)) && !is_hint("VULN_PHP_Hack_Backdoored_Phpass_May21", Some(75)));
        assert!(is_hint("PowerShell_Susp_Parameter_Combo", Some(60)) && !is_hint("PowerShell_Susp_Parameter_Combo", Some(80)));
        assert!(is_hint("Cloaked_RAR_File", None) && !is_hint("EXE_cloaked_as_TXT", None));
        assert!(is_hint("Windows_Generic_MalCert_370fedab", None));
        assert!(is_hint("WEBSHELL_PHP_Generic_Callback", Some(60)) && !is_hint("WildNeutron_Sample_1", Some(60)));
        assert!(!is_hint("Windows_Generic_Threat_604a8763", None) && !is_hint("Windows_Trojan_CobaltStrike", None) && !is_hint("PoisonIvy", None));

        let set = compile_single(
            br#"
            rule SUSP_Packed { meta: score = 40 description = "packer" strings: $a = "HINT" condition: $a }
            rule Trojan { meta: score = 80 strings: $a = "EVIL" condition: $a }"#,
        )
        .unwrap();
        let loaded = [LoadedRuleset { source_id: "t".into(), rules: deserialize(&set.serialized).unwrap(), rule_count: 2 }];
        let mut scanners = Scanners::new(&loaded, Duration::from_secs(5));
        let mut scan = |data| scanners.scan(&FileVars { path: Path::new("x"), data });
        assert_eq!(scan(b"HINT"), ModuleVerdict::Unusual { name: "t: SUSP_Packed".into(), details: vec!["t: SUSP_Packed — packer".into()] });
        let ModuleVerdict::Detected { name, details } = scan(b"HINT EVIL") else { panic!() };
        assert_eq!((name.as_str(), details.len()), ("t: Trojan", 2));
        assert_eq!(scan(b"-"), ModuleVerdict::Clean);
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
