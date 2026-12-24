//! Отбирает правила под вид и размер файла.
//!
//! Условие вида `uint16(0) == 0x5A4D and …` на картинке или скрипте не выполнится никогда,
//! `filesize < 500KB` — на большом файле, но YARA всё равно ищет строки такого правила.
//! Поэтому для каждого вида файлов собирается свой набор — без правил, которые на нём
//! заведомо не могут сработать. Находок от этого не меньше: сомневаемся — оставляем.

use std::collections::HashSet;

use yara_x_parser::Parser;
use yara_x_parser::ast::{AST, Expr, Rule, RuleFlags, WithSpan};
use yara_x_parser::cst::{Event, SyntaxKind};

/// С этого начинается любая программа Windows.
pub const PROGRAM: &[u8] = b"MZ";
/// Программы Linux и macOS.
const UNIX: [&[u8]; 5] = [b"\x7FELF", b"\xFE\xED\xFA\xCE", b"\xFE\xED\xFA\xCF", b"\xCE\xFA\xED\xFE", b"\xCF\xFA\xED\xFE"];
/// Программа macOS для нескольких процессоров — или класс Java.
const FAT: &[u8] = b"\xCA\xFE\xBA\xBE";

/// Для каких файлов набор.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Program,
    Unix,
    Other,
}

impl Kind {
    pub fn of(data: &[u8]) -> Self {
        if data.starts_with(PROGRAM) {
            Kind::Program
        } else if UNIX.iter().any(|m| data.starts_with(m)) || is_fat(data) {
            Kind::Unix
        } else {
            Kind::Other
        }
    }

    /// Файл этого вида может начинаться с `start`.
    fn may_start(self, start: &[u8]) -> bool {
        let common = |m: &[u8]| start.iter().zip(m).all(|(a, b)| a == b);
        match self {
            Kind::Program => common(PROGRAM),
            Kind::Unix => common(FAT) || UNIX.iter().any(|m| common(m)),
            Kind::Other => ![PROGRAM].iter().chain(&UNIX).any(|m| start.starts_with(m)),
        }
    }
}

/// Дальше у macOS число процессоров, а у Java — версия, и она всегда больше.
fn is_fat(data: &[u8]) -> bool {
    data.strip_prefix(FAT).and_then(|d| d.first_chunk()).is_some_and(|n| u32::from_be_bytes(*n) < 45)
}

/// Правило написано для Linux или macOS: на чужом файле оно ничего не значит.
pub fn is_for_unix(name: &str) -> bool {
    ["linux_", "macos_"].iter().any(|p| name.get(..p.len()).is_some_and(|n| n.eq_ignore_ascii_case(p)))
}

/// Для каких файлов набор и что в него входит.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filter {
    /// Файлы этого вида размером от стольких байт.
    Files(Kind, u64),
    /// Любые файлы, но только правила, которым важен путь к файлу.
    ByPath,
}

/// Исходник без лишних для набора правил. Убранное заменено пробелами, чтобы номера строк
/// в ошибках не съехали.
pub fn keep(source: &[u8], filter: Filter) -> Vec<u8> {
    let mut left = source.to_vec();
    let spans: Vec<std::ops::Range<usize>> = Parser::new(source)
        .filter_map(|e| match e {
            Event::Begin { kind: SyntaxKind::RULE_DECL, span } => Some(span.range()),
            _ => None,
        })
        .collect();
    let ast = AST::from(source);
    let words = |r: &Rule<'_>| words(&source[r.condition.span().range()]).collect::<HashSet<_>>();
    let rules: Vec<_> = ast.rules().map(|r| (r, words(r))).collect();
    let used: HashSet<&[u8]> = rules.iter().flat_map(|(_, w)| w.iter().copied()).collect();
    let by_path = if filter == Filter::ByPath { by_path(&rules) } else { HashSet::new() };
    for (rule, _) in &rules {
        // Глобальное правило влияет на соседей, а на упомянутое ссылается другое.
        let name = rule.identifier.name;
        if rule.flags.contains(RuleFlags::Global) || used.contains(name.as_bytes()) {
            continue;
        }
        let fits = match filter {
            Filter::ByPath => by_path.contains(name.as_bytes()),
            Filter::Files(kind, min_size) => {
                starts(&rule.condition).is_none_or(|s| s.iter().any(|s| kind.may_start(s)))
                    && largest(&rule.condition).is_none_or(|max| max >= min_size)
                    && (kind == Kind::Unix || !is_for_unix(name))
            }
        };
        let at = rule.identifier.span().range().start;
        if !fits && let Some(span) = spans.iter().find(|s| s.contains(&at)) {
            blank(&mut left[span.clone()]);
        }
    }
    left
}

/// Правила, ответ которых зависит от пути: сами или через правило, на которое ссылаются.
fn by_path<'s>(rules: &[(&Rule<'s>, HashSet<&[u8]>)]) -> HashSet<&'s [u8]> {
    let mut found: HashSet<&[u8]> = HashSet::from([b"filepath".as_slice()]);
    loop {
        let before = found.len();
        for (rule, words) in rules {
            if words.iter().any(|w| found.contains(w)) {
                found.insert(rule.identifier.name.as_bytes());
            }
        }
        if found.len() == before {
            return found;
        }
    }
}

fn blank(text: &mut [u8]) {
    text.iter_mut().filter(|b| **b != b'\n').for_each(|b| *b = b' ');
}

fn words(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split(|b| !(b.is_ascii_alphanumeric() || *b == b'_'))
}

/// С каких байтов обязан начинаться файл, чтобы условие выполнилось. `None` — с любых.
fn starts(e: &Expr<'_>) -> Option<Vec<Vec<u8>>> {
    match e {
        Expr::And(all) => all.operands.iter().find_map(starts),
        Expr::Or(any) => any.operands.iter().map(starts).collect::<Option<Vec<_>>>().map(|v| v.concat()),
        Expr::Eq(pair) => magic(&pair.lhs, &pair.rhs).or_else(|| magic(&pair.rhs, &pair.lhs)).map(|m| vec![m]),
        _ => None,
    }
}

/// Самый большой файл, на котором условие может выполниться. `None` — любой.
fn largest(e: &Expr<'_>) -> Option<u64> {
    let below = |size: &Expr<'_>, limit: &Expr<'_>, less: u64| match (size, limit) {
        (Expr::Filesize { .. }, Expr::LiteralInteger(n)) => Some(u64::try_from(n.value).ok()?.saturating_sub(less)),
        _ => None,
    };
    match e {
        Expr::And(all) => all.operands.iter().filter_map(largest).min(),
        Expr::Or(any) => any.operands.iter().map(largest).collect::<Option<Vec<_>>>()?.into_iter().max(),
        Expr::Lt(pair) => below(&pair.lhs, &pair.rhs, 1),
        Expr::Le(pair) | Expr::Eq(pair) => below(&pair.lhs, &pair.rhs, 0),
        Expr::Gt(pair) => below(&pair.rhs, &pair.lhs, 1),
        Expr::Ge(pair) => below(&pair.rhs, &pair.lhs, 0),
        _ => None,
    }
}

/// `uint16(0) == 0x5A4D` → `MZ`.
fn magic(call: &Expr<'_>, value: &Expr<'_>) -> Option<Vec<u8>> {
    let (Expr::FuncCall(call), Expr::LiteralInteger(value)) = (call, value) else { return None };
    let ([Expr::LiteralInteger(at)], None) = (call.args.as_slice(), &call.object) else { return None };
    if at.value != 0 {
        return None;
    }
    Some(match call.identifier.name {
        "uint8" => u8::try_from(value.value).ok()?.to_le_bytes().to_vec(),
        "uint16" => u16::try_from(value.value).ok()?.to_le_bytes().to_vec(),
        "uint32" => u32::try_from(value.value).ok()?.to_le_bytes().to_vec(),
        "uint16be" => u16::try_from(value.value).ok()?.to_be_bytes().to_vec(),
        "uint32be" => u32::try_from(value.value).ok()?.to_be_bytes().to_vec(),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn left(source: &str, filter: Filter) -> Vec<String> {
        AST::from(keep(source.as_bytes(), filter).as_slice()).rules().map(|r| r.identifier.name.to_owned()).collect()
    }

    fn files(source: &str, kind: Kind) -> Vec<String> {
        left(source, Filter::Files(kind, 0))
    }

    #[test]
    fn only_impossible_rules_are_dropped() {
        let source = r#"import "pe"
            rule Pe { strings: $a = "x" condition: uint16(0) == 0x5A4D and $a }
            rule Swapped { condition: filesize < 10 and 0x4d5a == uint16be(0) }
            rule Elf { condition: uint32(0) == 0x464c457f and filesize > 1 }
            rule Either { condition: (uint16(0) == 0x5a4d or uint16(0) == 0x4b50) and filesize > 1 }
            rule Loose { condition: uint16(0) == 0x5a4d or filesize > 1 }
            rule Not { condition: not uint16(0) == 0x5a4d }
            rule Inner { condition: uint16(4) == 0x5a4d }
            rule Letter { condition: uint8(0) == 0x4d }
            rule Java { condition: uint32be(0) == 0xcafebabe }
            rule Linux_X { condition: filesize > 1 }"#;
        assert_eq!(files(source, Kind::Program), ["Pe", "Swapped", "Either", "Loose", "Not", "Inner", "Letter"]);
        assert_eq!(files(source, Kind::Other), ["Either", "Loose", "Not", "Inner", "Letter", "Java"]);
        assert_eq!(files(source, Kind::Unix), ["Elf", "Loose", "Not", "Inner", "Java", "Linux_X"]);
        assert_eq!([&b"\xCA\xFE\xBA\xBE\0\0\0\x02"[..], b"\xCA\xFE\xBA\xBE\0\0\0\x34"].map(Kind::of), [Kind::Unix, Kind::Other]);
        assert_eq!([&b"MZ"[..], b"\x7FELF\x02", b"PK", b"", b"M"].map(Kind::of), [Kind::Program, Kind::Unix, Kind::Other, Kind::Other, Kind::Other]);
    }

    #[test]
    fn rules_for_small_files_are_not_run_on_big_ones() {
        let source = r#"
            rule Small { condition: filesize < 1MB and uint8(9) == 1 }
            rule Edge { condition: filesize <= 1048576 }
            rule Swapped { condition: 500KB >= filesize }
            rule Both { condition: (filesize < 10KB or filesize < 2MB) and filesize < 3MB }
            rule Big { condition: filesize > 10KB }
            rule Loose { condition: filesize < 10KB or uint8(9) == 1 }
            rule Not { condition: not filesize < 10KB }"#;
        let mib = 1 << 20;
        assert_eq!(left(source, Filter::Files(Kind::Other, mib)), ["Edge", "Both", "Big", "Loose", "Not"]);
        assert_eq!(files(source, Kind::Other).len(), 7);
    }

    #[test]
    fn rules_about_the_path_are_found_through_others() {
        let source = r#"
            rule InCache { condition: filepath contains "Cache" }
            rule User { condition: InCache and filesize > 5 }
            rule Name { condition: filename == "a" }
            rule Plain { condition: filesize > 5 }"#;
        assert_eq!(left(source, Filter::ByPath), ["InCache", "User"]);
    }

    #[test]
    fn referenced_and_global_rules_stay_everywhere() {
        let source = r#"
            global rule Gate { condition: uint16(0) == 0x5a4d }
            private rule IsPe { condition: uint16(0) == 0x5a4d }
            rule Group_1 { condition: uint16(0) == 0x5a4d }
            rule Alone { condition: uint16(0) == 0x5a4d }
            rule User { condition: not IsPe and (filesize > 5 or Group_1) }"#;
        assert_eq!(files(source, Kind::Other), ["Gate", "IsPe", "Group_1", "User"]);
        assert_eq!(files(source, Kind::Program).len(), 5);
    }
}
