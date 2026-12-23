//! Разбор ярлыков `.lnk` (формат MS-SHLLINK) без COM.
//!
//! `IShellLink` в службе с правами SYSTEM загружал бы расширения оболочки и мог бы
//! полезть в сеть за чужим файлом; здесь — только чтение байтов с проверкой границ.
//!
//! Цель в ярлыке записана в нескольких местах: блок с переменными среды, список
//! идентификаторов оболочки и сведения о томе. Обычно они совпадают; расхождение —
//! известный способ показать одну программу, а запустить другую, поэтому
//! возвращаются все варианты в том порядке, в каком их пробует Windows.

use std::path::Path;

/// Настоящие ярлыки — единицы килобайт; крупнее не читаем.
const MAX_FILE: u64 = 1024 * 1024;

const HAS_ID_LIST: u32 = 0x1;
const HAS_LINK_INFO: u32 = 0x2;
const HAS_NAME: u32 = 0x4;
const HAS_RELATIVE_PATH: u32 = 0x8;
const HAS_WORKING_DIR: u32 = 0x10;
const HAS_ARGUMENTS: u32 = 0x20;
const HAS_ICON: u32 = 0x40;
const IS_UNICODE: u32 = 0x80;
const FORCE_NO_LINK_INFO: u32 = 0x100;
const HAS_EXP_STRING: u32 = 0x200;

const CLSID: [u8; 16] = [0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
const ENVIRONMENT_BLOCK: u32 = 0xA000_0001;
const FILE_ENTRY_EXTENSION: u32 = 0xBEEF_0004;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shortcut {
    /// Варианты цели без раскрытия переменных среды; первый — основной.
    pub targets: Vec<String>,
    pub arguments: String,
}

/// `None` — не ярлык или цель не файл (приложение Магазина, «рекламируемый» ярлык MSI).
pub fn read(path: &Path) -> Option<Shortcut> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut data = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut data).ok()?;
    if data.len() as u64 > MAX_FILE {
        return None;
    }
    parse(&data)
}

fn parse(d: &[u8]) -> Option<Shortcut> {
    if u32_at(d, 0)? != 0x4C || d.get(4..20)? != CLSID {
        return None;
    }
    let flags = u32_at(d, 20)?;
    let mut pos = 0x4C;

    let mut from_ids = None;
    if flags & HAS_ID_LIST != 0 {
        let len = u16_at(d, pos)? as usize;
        from_ids = id_list_path(d.get(pos + 2..pos + 2 + len)?);
        pos += 2 + len;
    }
    let mut from_info = None;
    if flags & HAS_LINK_INFO != 0 {
        let len = u32_at(d, pos)? as usize;
        // Размер включает само поле.
        if len < 4 {
            return None;
        }
        if flags & FORCE_NO_LINK_INFO == 0 {
            from_info = link_info_path(d.get(pos..pos.checked_add(len)?)?);
        }
        pos = pos.checked_add(len)?;
    }

    let mut arguments = String::new();
    for flag in [HAS_NAME, HAS_RELATIVE_PATH, HAS_WORKING_DIR, HAS_ARGUMENTS, HAS_ICON] {
        if flags & flag == 0 {
            continue;
        }
        let chars = u16_at(d, pos)? as usize;
        let bytes = if flags & IS_UNICODE != 0 { chars * 2 } else { chars };
        let raw = d.get(pos + 2..pos + 2 + bytes)?;
        if flag == HAS_ARGUMENTS {
            arguments = tidy(&if flags & IS_UNICODE != 0 { utf16(raw) } else { ansi(raw) });
        }
        pos += 2 + bytes;
    }

    let from_env = if flags & HAS_EXP_STRING != 0 { environment_path(d.get(pos..)?) } else { None };

    let mut targets: Vec<String> = Vec::new();
    for t in [from_env, from_ids, from_info].into_iter().flatten() {
        if !t.is_empty() && !targets.contains(&t) {
            targets.push(t);
        }
    }
    (!targets.is_empty()).then_some(Shortcut { targets, arguments })
}

/// Путь из списка идентификаторов: диск и цепочка папок. Другие элементы
/// (известные папки, приложения Магазина) в путь без оболочки не превратить.
fn id_list_path(mut list: &[u8]) -> Option<String> {
    let mut path = String::new();
    while let Some(size) = u16_at(list, 0).map(usize::from).filter(|s| *s > 2) {
        let item = list.get(..size)?;
        list = &list[size..];
        match item[2] & 0x70 {
            // «Этот компьютер».
            0x10 if path.is_empty() => {}
            0x20 if path.is_empty() => {
                let drive = ansi(until_zero(item.get(3..)?));
                let b = drive.as_bytes();
                if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
                    return None;
                }
                path = drive[..2].to_string();
            }
            0x30 if !path.is_empty() => {
                path.push('\\');
                path.push_str(&file_entry_name(item)?);
            }
            _ => return None,
        }
    }
    (path.len() > 3).then_some(path)
}

fn file_entry_name(item: &[u8]) -> Option<String> {
    // Длинное имя — в блоке расширения; его смещение записано последним.
    let long = || {
        let ext = item.get(u16_at(item, item.len().checked_sub(2)?)? as usize..)?;
        if u32_at(ext, 4)? != FILE_ENTRY_EXTENSION {
            return None;
        }
        let offset = match u16_at(ext, 2)? {
            v if v >= 9 => 46,
            8 => 42,
            7 => 38,
            v if v >= 3 => 20,
            _ => return None,
        };
        Some(utf16(ext.get(offset..)?)).filter(|s| !s.is_empty())
    };
    let short = || {
        let raw = item.get(14..)?;
        Some(if item[2] & 0x04 != 0 { utf16(raw) } else { ansi(until_zero(raw)) }).filter(|s| !s.is_empty())
    };
    long().or_else(short)
}

fn link_info_path(info: &[u8]) -> Option<String> {
    const LOCAL: u32 = 1;
    const NETWORK: u32 = 2;
    let unicode = u32_at(info, 4)? >= 0x24;
    let flags = u32_at(info, 8)?;
    let text = |ansi_field: usize, unicode_field: usize| -> Option<String> {
        if unicode && let Some(o) = u32_at(info, unicode_field).filter(|o| *o != 0) {
            return Some(utf16(info.get(o as usize..)?));
        }
        Some(ansi(until_zero(info.get(u32_at(info, ansi_field).filter(|o| *o != 0)? as usize..)?)))
    };
    let suffix = text(24, 32).unwrap_or_default();
    if flags & LOCAL != 0 {
        return Some(join(&text(16, 28)?, &suffix));
    }
    if flags & NETWORK != 0 {
        let net = info.get(u32_at(info, 20)? as usize..)?;
        let share = ansi(until_zero(net.get(u32_at(net, 8)? as usize..)?));
        return Some(join(&share, &suffix));
    }
    None
}

fn join(base: &str, suffix: &str) -> String {
    if suffix.is_empty() || base.ends_with('\\') { format!("{base}{suffix}") } else { format!("{base}\\{suffix}") }
}

fn environment_path(mut d: &[u8]) -> Option<String> {
    loop {
        let size = u32_at(d, 0)? as usize;
        if size < 8 {
            return None;
        }
        let block = d.get(..size)?;
        if u32_at(block, 4)? == ENVIRONMENT_BLOCK {
            let wide = utf16(block.get(268..)?);
            return Some(if wide.is_empty() { ansi(until_zero(block.get(8..268)?)) } else { wide });
        }
        d = &d[size..];
    }
}

/// Аргументы прячут за сотнями пробелов и переводов строк, чтобы их не было видно
/// в свойствах ярлыка: длинные промежутки сжимаются до одного пробела.
fn tidy(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut gap = String::new();
    for c in s.trim_matches(|c: char| c.is_whitespace() || c.is_control()).chars() {
        if c.is_whitespace() || c.is_control() {
            gap.push(if c.is_control() { ' ' } else { c });
            continue;
        }
        if !gap.is_empty() {
            out.push_str(if gap.chars().count() > 3 { " " } else { &gap });
            gap.clear();
        }
        out.push(c);
    }
    out
}

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn until_zero(d: &[u8]) -> &[u8] {
    &d[..d.iter().position(|b| *b == 0).unwrap_or(d.len())]
}

/// UTF-16LE до нуля или конца.
fn utf16(d: &[u8]) -> String {
    let units: Vec<u16> = d.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|u| *u != 0).collect();
    String::from_utf16_lossy(&units)
}

/// Строка в кодовой странице системы.
fn ansi(d: &[u8]) -> String {
    use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_ACP};
    if d.is_ascii() {
        return String::from_utf8_lossy(d).into_owned();
    }
    let Ok(len) = i32::try_from(d.len()) else { return String::new() };
    // Символов UTF-16 не больше, чем байтов.
    let mut out = vec![0u16; d.len()];
    // SAFETY: длины буферов переданы явно, оба живы на время вызова.
    let n = unsafe { MultiByteToWideChar(CP_ACP, 0, d.as_ptr(), len, out.as_mut_ptr(), len) };
    String::from_utf16_lossy(&out[..usize::try_from(n).unwrap_or(0).min(out.len())])
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn item(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut v = ((body.len() + 3) as u16).to_le_bytes().to_vec();
        v.push(kind);
        v.extend(body);
        v
    }

    /// Ярлык с целью в списке идентификаторов и, если задано, в блоке переменных среды.
    pub(crate) fn build(ids: &str, env: Option<&str>, args: &str) -> Vec<u8> {
        let mut flags = HAS_ID_LIST | HAS_ARGUMENTS | IS_UNICODE;
        if env.is_some() {
            flags |= HAS_EXP_STRING;
        }
        let mut d = vec![0x4C, 0, 0, 0];
        d.extend(CLSID);
        d.extend(flags.to_le_bytes());
        d.resize(0x4C, 0);

        let mut parts = ids.split('\\');
        let mut list = item(0x1F, &[0x50; 17]);
        list.extend(item(0x2F, format!("{}\\\0", parts.next().unwrap()).as_bytes()));
        for p in parts {
            // Короткое имя намеренно другое: должно победить длинное.
            let mut body = vec![0; 11];
            body.extend(b"SHORT~1\0");
            let at = (body.len() + 3) as u16;
            let mut ext = vec![0, 0, 9, 0];
            ext.extend(FILE_ENTRY_EXTENSION.to_le_bytes());
            ext.resize(46, 0);
            ext.extend(wide(p));
            ext.extend([0, 0]);
            body.extend(ext);
            body.extend(at.to_le_bytes());
            list.extend(item(0x32, &body));
        }
        list.extend([0, 0]);
        d.extend((list.len() as u16).to_le_bytes());
        d.extend(list);

        d.extend((args.encode_utf16().count() as u16).to_le_bytes());
        d.extend(wide(args));
        if let Some(env) = env {
            d.extend(0x314u32.to_le_bytes());
            d.extend(ENVIRONMENT_BLOCK.to_le_bytes());
            let start = d.len();
            d.resize(start + 260, 0);
            d.extend(wide(env));
            d.resize(start + 780, 0);
        }
        d.extend([0; 4]);
        d
    }

    #[test]
    fn target_and_arguments() {
        let s = parse(&build(r"C:\Программы\My App\app.exe", None, "--tray \"a b\"")).unwrap();
        assert_eq!(s, Shortcut { targets: vec![r"C:\Программы\My App\app.exe".into()], arguments: "--tray \"a b\"".into() });
    }

    #[test]
    fn differing_targets_are_all_reported() {
        let s = parse(&build(r"C:\Users\u\evil.exe", Some(r"%windir%\notepad.exe"), "")).unwrap();
        assert_eq!(s.targets, [r"%windir%\notepad.exe", r"C:\Users\u\evil.exe"]);
    }

    #[test]
    fn hidden_arguments_are_brought_into_view() {
        let padded = format!("a  b{}\r\n\t{}-enc AAAA", " ".repeat(300), "\n".repeat(20));
        assert_eq!(tidy(&padded), "a  b -enc AAAA");
    }

    /// Обрезанный или испорченный ярлык не должен ронять службу.
    #[test]
    fn damaged_input_never_panics() {
        let good = build(r"C:\a\b.exe", Some(r"%windir%\c.exe"), "x");
        for n in 0..good.len() {
            let _ = parse(&good[..n]);
            for v in [0u8, 1, 0x7F, 0xFF] {
                let mut bad = good.clone();
                bad[n] = v;
                let _ = parse(&bad);
            }
        }
        assert!(parse(b"MZ").is_none());
    }

    /// Сверка с оболочкой: печатает разбор каждого пути из файла `HEIMDALL_LNK_LIST`.
    #[test]
    #[ignore = "читает ярлыки этой машины"]
    fn print_shortcuts() {
        for line in std::fs::read_to_string(std::env::var("HEIMDALL_LNK_LIST").unwrap()).unwrap().lines() {
            let s = read(Path::new(line.trim_start_matches('\u{feff}'))).unwrap_or_default();
            println!("LNK\t{}\t{}\t{}", line.trim_start_matches('\u{feff}'), s.targets.join("|"), s.arguments);
        }
    }
}
