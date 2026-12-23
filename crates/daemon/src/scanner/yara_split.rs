//! Делит файл правил на два: для программ и для всего остального.
//!
//! Условие вида `uint16(0) == 0x5A4D and …` на картинке или скрипте не выполнится никогда,
//! но YARA всё равно ищет строки такого правила. Поэтому из каждого набора убираются
//! правила, которые на нём заведомо не могут сработать. Находок от этого не меньше:
//! сомневаемся — оставляем правило в обоих наборах.

use yara_x_parser::Parser;
use yara_x_parser::ast::{AST, Expr, RuleFlags, WithSpan};
use yara_x_parser::cst::{Event, SyntaxKind};

/// С этого начинается любая программа Windows.
pub const PROGRAM: &[u8] = b"MZ";

/// Исходник без лишних правил: `(для программ, для остального)`. Убранное заменено
/// пробелами, чтобы номера строк в ошибках не съехали.
pub fn split(source: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (mut programs, mut others) = (source.to_vec(), source.to_vec());
    let spans: Vec<std::ops::Range<usize>> = Parser::new(source)
        .filter_map(|e| match e {
            Event::Begin { kind: SyntaxKind::RULE_DECL, span } => Some(span.range()),
            _ => None,
        })
        .collect();
    let ast = AST::from(source);
    let used: std::collections::HashSet<&[u8]> = ast.rules().flat_map(|r| words(&source[r.condition.span().range()])).collect();
    for rule in ast.rules() {
        // Глобальное правило влияет на соседей, а на упомянутое ссылается другое.
        let name = rule.identifier.name.as_bytes();
        if rule.flags.contains(RuleFlags::Global) || used.contains(&name) {
            continue;
        }
        let Some(starts) = starts(&rule.condition) else { continue };
        let at = rule.identifier.span().range().start;
        let Some(span) = spans.iter().find(|s| s.contains(&at)) else { continue };
        if !starts.iter().any(|s| s.iter().zip(PROGRAM).all(|(a, b)| a == b)) {
            blank(&mut programs[span.clone()]);
        }
        if starts.iter().all(|s| s.starts_with(PROGRAM)) {
            blank(&mut others[span.clone()]);
        }
    }
    (programs, others)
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

    fn left(source: &str) -> (Vec<String>, Vec<String>) {
        let (a, b) = split(source.as_bytes());
        let names = |s: Vec<u8>| AST::from(s.as_slice()).rules().map(|r| r.identifier.name.to_owned()).collect();
        (names(a), names(b))
    }

    #[test]
    fn only_impossible_rules_are_dropped() {
        let (programs, others) = left(
            r#"import "pe"
            rule Pe { strings: $a = "x" condition: uint16(0) == 0x5A4D and $a }
            rule Swapped { condition: filesize < 10 and 0x4d5a == uint16be(0) }
            rule Elf { condition: uint32(0) == 0x464c457f and filesize > 1 }
            rule Either { condition: (uint16(0) == 0x5a4d or uint16(0) == 0x4b50) and filesize > 1 }
            rule Loose { condition: uint16(0) == 0x5a4d or filesize > 1 }
            rule Not { condition: not uint16(0) == 0x5a4d }
            rule Inner { condition: uint16(4) == 0x5a4d }
            rule Letter { condition: uint8(0) == 0x4d }"#,
        );
        assert_eq!(programs, ["Pe", "Swapped", "Either", "Loose", "Not", "Inner", "Letter"]);
        assert_eq!(others, ["Elf", "Either", "Loose", "Not", "Inner", "Letter"]);
    }

    #[test]
    fn referenced_and_global_rules_stay_everywhere() {
        let source = r#"
            global rule Gate { condition: uint16(0) == 0x5a4d }
            private rule IsPe { condition: uint16(0) == 0x5a4d }
            rule Group_1 { condition: uint16(0) == 0x5a4d }
            rule Alone { condition: uint16(0) == 0x5a4d }
            rule User { condition: not IsPe and (filesize > 5 or Group_1) }"#;
        assert_eq!(left(source).1, ["Gate", "IsPe", "Group_1", "User"]);
        assert_eq!(left(source).0.len(), 5);
    }
}
