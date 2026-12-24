//! YARA на `yara-x`: компиляция наборов правил из архивов репозиториев и проверка.
//!
//! Каждый файл `.yar` компилируется в своём пространстве имён: файл с ошибкой
//! (устаревший синтаксис, неизвестный модуль, `include`) пропускается, остальные
//! правила набора работают. От каждого источника на диске остаётся сжатый текст правил, а
//! из всех вместе собираются общие наборы — по одному на вид файлов ([`SETS`]): искать всё
//! сразу быстрее, чем по очереди. В память набор загружается, когда понадобился.

use std::io::{Read, Seek, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use anyhow::Context;
use heimdall_core::scan::ModuleVerdict;

use super::yara_split::{Filter, Kind};
use super::{archive, lock, yara_split};
use crate::feed_updater::parse::{CountingReader, ValidationError};

use heimdall_core::i18n::t;
use heimdall_core::tr;
/// Внешние переменные, которые используют публичные наборы (signature-base, LOKI/THOR).
const GLOBALS: [&str; 5] = ["filename", "filepath", "extension", "filetype", "owner"];
/// Один файл правил больше этого — не правила, а что-то иное.
const MAX_RULE_FILE: u64 = 8 * 1024 * 1024;
/// Сколько сработавших правил показывать в отчёте.
const MAX_REPORTED_RULES: usize = 10;

/// Тексты правил одного источника, сжатые.
const SOURCES: &[u8] = b"HEIMDALL-YARA-SOURCES\n";
/// Собранные из всех источников наборы.
const COMBINED: &[u8] = b"HEIMDALL-YARA-COMBINED\n";
/// Так начинался файл источника в прежних версиях: набор для программ и для остального.
/// Он работает, пока источник не скачается заново.
const PAIR: &[u8] = b"HEIMDALL-YARA-PAIR\n";

/// С такого размера правила «только для небольших файлов» уже не нужны.
const LARGE: u64 = 1024 * 1024;
const SETS: [Filter; 6] = [
    Filter::Files(Kind::Program, 0),
    Filter::Files(Kind::Program, LARGE),
    Filter::Files(Kind::Other, 0),
    Filter::Files(Kind::Other, LARGE),
    Filter::Files(Kind::Unix, 0),
    Filter::ByPath,
];
const BY_PATH: usize = SETS.len() - 1;

/// Номер набора в [`SETS`] для файла.
fn set_for(data: &[u8]) -> usize {
    let large = usize::from(data.len() as u64 >= LARGE);
    match Kind::of(data) {
        Kind::Program => large,
        Kind::Other => 2 + large,
        Kind::Unix => 4,
    }
}

#[derive(Debug)]
pub struct CompiledRuleset {
    /// Что записать в файл источника.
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

/// Правила одного источника: имя файла и текст.
type Sources = Vec<(String, Vec<u8>)>;

fn pack(sources: &Sources) -> std::io::Result<Vec<u8>> {
    let mut out = flate2::write::ZlibEncoder::new(SOURCES.to_vec(), flate2::Compression::fast());
    for part in sources.iter().flat_map(|(name, text)| [name.as_bytes(), text]) {
        out.write_all(&(part.len() as u64).to_le_bytes())?;
        out.write_all(part)?;
    }
    out.finish()
}

fn unpack(bytes: &[u8]) -> anyhow::Result<Sources> {
    let packed = bytes.strip_prefix(SOURCES).context("не набор правил")?;
    let mut all = Vec::new();
    flate2::read::ZlibDecoder::new(packed).read_to_end(&mut all)?;
    let mut parts = split_parts(&all)?.into_iter();
    let mut out = Vec::new();
    while let (Some(name), Some(text)) = (parts.next(), parts.next()) {
        out.push((String::from_utf8(name.to_vec())?, text.to_vec()));
    }
    Ok(out)
}

/// Куски, перед каждым из которых записана его длина.
fn split_parts(mut bytes: &[u8]) -> anyhow::Result<Vec<&[u8]>> {
    let mut parts = Vec::new();
    while !bytes.is_empty() {
        let (len, rest) = bytes.split_first_chunk::<8>().context("набор YARA обрезан")?;
        let (part, rest) = rest.split_at_checked(u64::from_le_bytes(*len) as usize).context("набор YARA обрезан")?;
        parts.push(part);
        bytes = rest;
    }
    Ok(parts)
}

/// Файл источника записан прежней версией или пропал: его надо скачать заново.
pub fn outdated(path: &Path) -> bool {
    let mut start = [0; SOURCES.len()];
    !std::fs::File::open(path).is_ok_and(|mut f| f.read_exact(&mut start).is_ok() && start == *SOURCES)
}

fn combined_path(dir: &Path, key: &[u8; 32]) -> PathBuf {
    let name: String = key[..8].iter().map(|b| format!("{b:02x}")).collect();
    dir.join(format!("{COMBINED_PREFIX}{name}.yarc"))
}

const COMBINED_PREFIX: &str = "combined-";

/// Собирает общие наборы, если для `key` они ещё не собраны. `key` меняется вместе с
/// правилами и программой. При ошибке — источник, который не читается.
pub fn combine(dir: &Path, key: &[u8; 32], sources: &[(String, PathBuf)]) -> Result<PathBuf, (Option<String>, anyhow::Error)> {
    /// Обновление правил и проверка файла могут прийти сюда одновременно.
    static ONE: Mutex<()> = Mutex::new(());
    let _one = lock(&ONE);
    let path = combined_path(dir, key);
    if read_combined(&path).is_ok() {
        return Ok(path);
    }
    let started = std::time::Instant::now();
    let mut texts = Sources::new();
    for (id, file) in sources {
        let read = || unpack(&std::fs::read(file)?);
        let list = read().map_err(|e| (Some(id.clone()), e))?;
        texts.extend(list.into_iter().map(|(name, text)| (format!("{id}/{name}"), text)));
    }
    let build = |filter| -> anyhow::Result<Vec<u8>> {
        let mut compiler = new_compiler();
        for (namespace, text) in &texts {
            compiler.new_namespace(namespace);
            // Об ошибках в правилах сообщила проверка источника, верные остаются.
            let _ = compiler.add_source(yara_split::keep(text, filter).as_slice());
        }
        Ok(compiler.build().serialize()?)
    };
    // По два: сборка тысяч правил занимает сотни мегабайт.
    let mut sets = Vec::new();
    for two in SETS.chunks(2) {
        let built: Vec<_> = std::thread::scope(|s| {
            let running: Vec<_> = two.iter().map(|f| s.spawn(|| build(*f))).collect();
            running.into_iter().map(|t| t.join().unwrap_or_else(|_| Err(anyhow::anyhow!("сборка набора прервана")))).collect()
        });
        for set in built {
            sets.push(set.map_err(|e| (None, e))?);
        }
    }
    let mut body = Vec::new();
    for set in &sets {
        body.extend_from_slice(&(set.len() as u64).to_le_bytes());
        body.extend_from_slice(set);
    }
    let digest = <sha2::Sha256 as sha2::Digest>::digest(&body);
    let part = path.with_extension("part");
    let write = || -> std::io::Result<()> {
        std::fs::write(&part, [COMBINED, &digest[..], &body].concat())?;
        std::fs::rename(&part, &path)
    };
    write().map_err(|e| (None, e.into()))?;
    forget_old(dir, &path);
    tracing::info!(files = texts.len(), secs = started.elapsed().as_secs_f32(), "общие наборы YARA собраны");
    Ok(path)
}

/// Прежний набор остаётся: пока новые правила не записаны в базу, нужен он.
fn forget_old(dir: &Path, new: &Path) {
    let Ok(list) = std::fs::read_dir(dir) else { return };
    let mut old: Vec<_> = list
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(COMBINED_PREFIX) && e.path() != new)
        .map(|e| (e.metadata().and_then(|m| m.modified()).ok(), e.path()))
        .collect();
    old.sort();
    old.pop();
    for (_, path) in old {
        let _ = std::fs::remove_file(path);
    }
}

fn read_combined(path: &Path) -> anyhow::Result<Vec<Vec<u8>>> {
    let bytes = std::fs::read(path)?;
    let (digest, body) = bytes.strip_prefix(COMBINED).and_then(|b| b.split_first_chunk::<32>()).context("не общий набор YARA")?;
    anyhow::ensure!(<sha2::Sha256 as sha2::Digest>::digest(body)[..] == digest[..], "общий набор YARA повреждён");
    let sets = split_parts(body)?;
    anyhow::ensure!(sets.len() == SETS.len(), "общий набор YARA другой версии");
    Ok(sets.into_iter().map(<[u8]>::to_vec).collect())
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
    let mut sources = Sources::new();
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
                    sample_errors.push(format!("{rel}: {}", e.to_string().lines().next().unwrap_or_default()));
                }
            }
        }
        // И файл с ошибкой: верные правила из него работают.
        sources.push((rel.to_owned(), buf));
    }

    let rule_count = compiler.build().iter().count();
    if rule_count == 0 {
        return Err(ValidationError::NoYaraRules(sample_errors.first().cloned().unwrap_or_else(|| t("нет файлов .yar", "no .yar files").into())));
    }
    let serialized = pack(&sources)?;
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
    let rule_count = compiler.build().iter().count();
    if rule_count == 0 {
        return Err(ValidationError::NoYaraRules(t("в файле нет правил", "the file has no rules").into()));
    }
    let serialized = pack(&vec![("rules".to_owned(), source.to_vec())])?;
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
    /// У набора прежней версии источник один, у общего он в пространстве имён правила.
    source_id: Option<String>,
    sets: Vec<LazyRules>,
    pub rule_count: usize,
}

/// Набор разбирается при первой надобности: для одного файла нужен один из шести.
struct LazyRules {
    bytes: Mutex<Vec<u8>>,
    rules: OnceLock<Result<yara_x::Rules, String>>,
}

impl LazyRules {
    fn new(bytes: Vec<u8>) -> Self {
        Self { bytes: Mutex::new(bytes), rules: OnceLock::new() }
    }

    fn get(&self) -> Result<&yara_x::Rules, &str> {
        let load = || yara_x::Rules::deserialize(std::mem::take(&mut *lock(&self.bytes))).map_err(|e| e.to_string());
        self.rules.get_or_init(load).as_ref().map_err(String::as_str)
    }
}

impl LoadedRuleset {
    /// Набор для файла; у прежней версии их два.
    fn set(&self, n: usize) -> Option<&LazyRules> {
        if self.source_id.is_none() { self.sets.get(n) } else { self.sets.get(usize::from(n > 1)).filter(|_| n != BY_PATH) }
    }
}

/// Общие наборы, собранные [`combine`].
pub fn load(path: &Path, rule_count: usize) -> anyhow::Result<LoadedRuleset> {
    Ok(LoadedRuleset { source_id: None, sets: read_combined(path)?.into_iter().map(LazyRules::new).collect(), rule_count })
}

/// Набор источника, собранный прежней версией.
pub fn load_old(source_id: &str, path: &Path, rule_count: usize) -> anyhow::Result<LoadedRuleset> {
    let bytes = std::fs::read(path)?;
    let (len, rest) = bytes.strip_prefix(PAIR).and_then(|b| b.split_first_chunk::<8>()).context("не набор YARA")?;
    let (programs, others) = rest.split_at_checked(u64::from_le_bytes(*len) as usize).context("набор YARA обрезан")?;
    let sets: Vec<_> = [programs, others].into_iter().map(|b| LazyRules::new(b.to_vec())).collect();
    for set in &sets {
        set.get().map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    Ok(LoadedRuleset { source_id: Some(source_id.to_owned()), sets, rule_count })
}

#[cfg(test)]
pub fn loaded_for_tests(text: &str) -> LoadedRuleset {
    let rules = |filter| {
        let mut c = new_compiler();
        c.new_namespace("t/rules");
        c.add_source(yara_split::keep(text.as_bytes(), filter).as_slice()).unwrap();
        LazyRules::new(c.build().serialize().unwrap())
    };
    LoadedRuleset { source_id: None, sets: SETS.map(rules).into(), rule_count: 1 }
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
    // В общих наборах таких правил для чужих файлов и нет, а в наборе прежней версии есть.
    (yara_split::is_for_unix(name) && !(elf || mac))
        || (of_program && !(elf || mac || data.starts_with(yara_split::PROGRAM)))
        // Собранные правила YARA содержат приметы всех угроз сразу.
        || ([PAIR, b"YARA"].iter().any(|m| data.starts_with(m)) && archive::binary(data))
        || (["Windows_", "Multi_"].iter().any(|p| name.starts_with(p)) && (archive::is_packed(data) || archive::is_git_pack(data)))
}

/// Записи, а не программа: текст или база данных.
fn is_record(path: &Path, data: &[u8]) -> bool {
    is_plain_text(path, data) || is_database(path, data)
}

/// База данных под своим именем. В ней оседает всё, что показывали пользователю, — в том числе
/// уведомления самого Heimdall с описанием найденного: без этого он поднимал бы тревогу на
/// собственную тревогу. Имя важно: в базу с именем `x.php` прячут сценарий, и сервер его выполнит.
fn is_database(path: &Path, data: &[u8]) -> bool {
    let named = path.extension().is_none_or(|e| {
        let e = e.to_string_lossy().to_ascii_lowercase();
        let e = e.strip_suffix("-wal").unwrap_or(&e);
        ["db", "db3", "sqlite", "sqlite3"].contains(&e)
    });
    named && !is_stream(path) && archive::is_database(data)
}

/// Поток внутри другого файла: `x.exe:a.txt`.
fn is_stream(path: &Path) -> bool {
    path.file_name().is_some_and(|n| n.to_string_lossy().contains(':'))
}

/// Журнал или заметка: Windows откроет такой файл в редакторе, а не запустит. Слова из описаний
/// вирусов там — рассказ о них, и правило видит в них только подсказку. Имя запоминается вместе
/// с ответом: переименованный в сценарий файл проверяется заново. Программа, сценарий со своей
/// первой строкой и поток внутри другого файла текстом не считаются. `out` и `output` — вывод
/// команд, `pay` — списки подстановок Burp Suite, по строке на пример.
fn is_plain_text(path: &Path, data: &[u8]) -> bool {
    const TEXT: [&str; 7] = ["txt", "log", "jsonl", "md", "out", "output", "pay"];
    let text = path.extension().is_some_and(|e| TEXT.iter().any(|t| e.eq_ignore_ascii_case(t)));
    if !text || is_stream(path) {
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
    items: [Option<Vec<OneScanner<'r>>>; SETS.len()],
}

/// Источник, если он один, и сканер; или почему набора нет.
type OneScanner<'r> = (Option<&'r str>, Result<yara_x::Scanner<'r>, &'r str>);

impl<'r> Scanners<'r> {
    pub fn new(sets: &'r [LoadedRuleset], timeout: Duration) -> Self {
        Self { sets, timeout, items: Default::default() }
    }

    /// После паники внутри сканера его состоянию верить нельзя.
    pub fn reset(&mut self) {
        self.items = Default::default();
    }

    /// Сканеры набора с номером `n` из [`SETS`].
    fn ready(&mut self, n: usize) -> &mut Vec<OneScanner<'r>> {
        let (sets, timeout) = (self.sets, self.timeout);
        self.items[n].get_or_insert_with(|| {
            let scanner = |rules: &'r yara_x::Rules| {
                let mut scanner = yara_x::Scanner::new(rules);
                scanner.set_timeout(timeout);
                // Важно, сработало ли правило, а не сколько раз встретилась строка.
                scanner.fast_scan(true);
                scanner
            };
            sets.iter().filter_map(|s| Some((s.source_id.as_deref(), s.set(n)?.get().map(scanner)))).collect()
        })
    }

    /// Файл с тем же именем и содержимым уже признан чистым в другой папке: осталось
    /// спросить правила, которым важен путь. `true` — и они молчат.
    pub fn silent_about_path(&mut self, vars: &FileVars<'_>) -> bool {
        // У наборов прежней версии таких правил отдельно нет.
        self.sets.iter().all(|s| s.source_id.is_none()) && self.scan_with(BY_PATH, vars) == ModuleVerdict::Clean
    }

    pub fn scan(&mut self, vars: &FileVars<'_>) -> ModuleVerdict {
        self.scan_with(set_for(vars.data), vars)
    }

    /// Проверяет данные всеми наборами. Ошибка одного набора (таймаут) не отменяет остальные.
    fn scan_with(&mut self, n: usize, vars: &FileVars<'_>) -> ModuleVerdict {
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
        let mut record = None;
        for (source, scanner) in self.ready(n) {
            let scanner = match scanner {
                Ok(s) => s,
                Err(e) => {
                    errors.push((*e).to_owned());
                    continue;
                }
            };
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
                                && *record.get_or_insert_with(|| is_record(vars.path, vars.data)));
                        let source_id = source.unwrap_or_else(|| rule.namespace().split('/').next().unwrap_or_default());
                        let list = if doubtful { &mut hints } else { &mut matched };
                        list.push(match description {
                            Some(d) => format!("{source_id}: {} — {d}", rule.identifier()),
                            None => format!("{source_id}: {}", rule.identifier()),
                        });
                    }
                }
                Err(e) => errors.push(e.to_string()),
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
        // Ошибочное правило и файл вне подкаталога не попадают в набор; из файла
        // с запрещённым include остаются его собственные (корректные) правила.
        assert_eq!((set.rule_count, set.files_failed), (2, 2));

        let dir = temp_dir();
        let loaded = [combined_of(&dir, &[("test", &set.serialized)])];
        std::fs::remove_dir_all(&dir).unwrap();
        let names: Vec<_> = loaded[0].sets[2].get().unwrap().iter().map(|r| r.identifier().to_owned()).collect();
        assert_eq!(names, ["Test_Marker", "X"]);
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

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("heimdall-yara-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Как в службе: файлы источников, общий набор, загрузка.
    fn combined_of(dir: &Path, sources: &[(&str, &[u8])]) -> LoadedRuleset {
        let files: Vec<_> = sources
            .iter()
            .map(|(id, bytes)| {
                let path = dir.join(format!("{id}.yarc"));
                std::fs::write(&path, bytes).unwrap();
                ((*id).to_owned(), path)
            })
            .collect();
        load(&combine(dir, &[7; 32], &files).unwrap(), 1).unwrap()
    }

    fn hits(scanners: &mut Scanners<'_>, data: &[u8]) -> Vec<String> {
        match scanners.scan(&FileVars { path: Path::new("x"), data }) {
            ModuleVerdict::Detected { details, .. } => details,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn each_kind_of_file_gets_its_own_rules() {
        let first = br#"
            rule Program { strings: $a = "MARK" condition: uint16(0) == 0x5a4d and $a }
            rule Script { strings: $a = "MARK" condition: uint32(0) == 0x68703f3c and $a }
            rule Small { strings: $a = "MARK" condition: filesize < 1MB and $a }"#;
        let second = br#"rule Any { strings: $a = "MARK" condition: $a }
            rule Linux_X { strings: $a = "MARK" condition: $a }"#;
        let (first, second) = (compile_single(first).unwrap(), compile_single(second).unwrap());
        assert_eq!((first.rule_count, second.rule_count), (3, 2));
        let dir = temp_dir();
        let loaded = [combined_of(&dir, &[("a", &first.serialized), ("b", &second.serialized)])];
        let mut scanners = Scanners::new(&loaded, Duration::from_secs(5));
        assert_eq!(hits(&mut scanners, b"MZ MARK"), ["a: Program", "a: Small", "b: Any"]);
        assert_eq!(hits(&mut scanners, b"<?ph MARK"), ["a: Script", "a: Small", "b: Any"]);
        assert_eq!(hits(&mut scanners, b"\x7FELF MARK"), ["a: Small", "b: Any", "b: Linux_X"]);
        let large = |head: &[u8]| [head, b" MARK", &vec![b'.'; LARGE as usize]].concat();
        assert_eq!(hits(&mut scanners, &large(b"MZ")), ["a: Program", "b: Any"]);
        assert_eq!(hits(&mut scanners, &large(b"<?ph")), ["a: Script", "b: Any"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn combined_set_is_rebuilt_when_damaged_and_old_ones_are_forgotten() {
        let dir = temp_dir();
        let set = compile_single(GOOD.as_bytes()).unwrap().serialized;
        std::fs::write(dir.join("s.yarc"), &set).unwrap();
        let sources = [("s".to_owned(), dir.join("s.yarc"))];
        let first = combine(&dir, &[1; 32], &sources).unwrap();
        let written = std::fs::read(&first).unwrap();
        std::fs::write(&first, &written[..written.len() - 1]).unwrap();
        assert!(load(&first, 1).is_err(), "обрезанный файл");
        assert_eq!(combine(&dir, &[1; 32], &sources).unwrap(), first);
        assert_eq!(load(&first, 1).unwrap().sets.len(), SETS.len());
        let paths = [2, 3].map(|n| combine(&dir, &[n; 32], &sources).unwrap());
        assert!(!first.exists() && paths.iter().all(|p| p.exists()));

        assert!(!outdated(&sources[0].1));
        std::fs::write(&sources[0].1, b"HEIMDALL-YARA-PAIR").unwrap();
        assert!(outdated(&sources[0].1));
        assert_eq!(combine(&dir, &[4; 32], &sources).unwrap_err().0.as_deref(), Some("s"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// После обновления программы наборы прежней версии работают, пока не скачаются новые.
    #[test]
    fn sets_of_the_previous_version_still_work() {
        let build = |text: &str| {
            let mut c = new_compiler();
            c.new_namespace("r.yar").add_source(text).unwrap();
            c.build().serialize().unwrap()
        };
        let any = r#"rule Any { strings: $a = "MARK" condition: $a }"#;
        let programs = build(&format!(r#"rule Program {{ strings: $a = "MARK" condition: uint16(0) == 0x5a4d and $a }} {any}"#));
        let dir = temp_dir();
        let path = dir.join("old.yarc");
        std::fs::write(&path, [PAIR, &(programs.len() as u64).to_le_bytes(), &programs, &build(any)].concat()).unwrap();
        let loaded = [load_old("t", &path, 2).unwrap()];
        let mut scanners = Scanners::new(&loaded, Duration::from_secs(5));
        assert_eq!(hits(&mut scanners, b"MZ MARK"), ["t: Program", "t: Any"]);
        assert_eq!(hits(&mut scanners, b"\x7FELF MARK"), ["t: Any"]);
        assert!(!scanners.silent_about_path(&FileVars { path: Path::new("x"), data: b"" }), "нет набора — проверяем целиком");
        std::fs::write(&path, [PAIR, b"\xff"].concat()).unwrap();
        assert!(load_old("t", &path, 2).is_err(), "обрезанный файл");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn copy_of_a_clean_file_is_asked_only_about_its_path() {
        let loaded = [loaded_for_tests(
            r#"rule Here { condition: filepath contains "Temp" and filename == "a.txt" }
               rule Content { condition: filesize > 0 }"#,
        )];
        let mut scanners = Scanners::new(&loaded, Duration::from_secs(5));
        let mut silent = |path| scanners.silent_about_path(&FileVars { path: Path::new(path), data: b"x" });
        assert!(silent(r"C:\Docs\a.txt"));
        assert!(!silent(r"C:\Temp\a.txt"));
    }

    #[test]
    fn rules_met_out_of_place_are_only_hints() {
        let miner = "Detects mining pool protocol string in Executable";
        assert!(out_of_place("CoinMiner_Strings", miner, b"let pool = \"stratum\";"));
        assert!(!out_of_place("CoinMiner_Strings", miner, b"MZ\x90") && !out_of_place("CoinMiner_Strings", miner, b"\x7FELF"));
        assert!(out_of_place("Linux_Trojan_Generic_d3fe3fae", "", b"pub fn ptrace()") && !out_of_place("Linux_Trojan_X", "", b"\x7FELF"));
        let seven = b"7z\xBC\xAF\x27\x1C\0\x04....";
        assert!(out_of_place("Windows_Trojan_Generic_9997489c", "", seven));
        assert!(out_of_place("Windows_Trojan_Generic_9997489c", "", b"PACK\0\0\0\x02\0\x11\xCB\x1C"));
        assert!(!out_of_place("Windows_Trojan_Generic_9997489c", "", b"PACK\r\npowershell -enc"));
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
        for name in [r"C:\x\notes.txt", r"C:\x\scan.LOG", r"C:\x\chat.jsonl", r"C:\x\README.md", r"C:\x\job.output", r"a.jar\Fuzzing - full.pay"] {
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
        // База данных помнит тексты уведомлений, а сценарий с её началом остаётся сценарием.
        for (start, name) in [(&b"SQLite format 3\0"[..], r"C:\x\wpndatabase.db"), (b"\x37\x7F\x06\x82\0", r"C:\x\wpndatabase.DB-wal"), (b"SQLite format 3\0", r"C:\x\History")] {
            assert!(!alarm(name, &[start, b" MARK"].concat()), "{name}");
            for bad in [r"C:\x\shell.php", r"C:\x\a.exe", r"C:\x\a.exe:b.db"] {
                assert!(alarm(bad, &[start, b" MARK"].concat()), "{bad}");
            }
        }
        assert!(alarm(r"C:\x\a.db", b"MZ MARK") && alarm(r"C:\x\a.db", b"<?php MARK"));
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

        let loaded = [loaded_for_tests(
            r#"
            rule SUSP_Packed { meta: score = 40 description = "packer" strings: $a = "HINT" condition: $a }
            rule Trojan { meta: score = 80 strings: $a = "EVIL" condition: $a }"#,
        )];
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
