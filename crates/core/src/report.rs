//! Экспорт отчёта по файлу: JSON для машин, самодостаточный HTML и Markdown для людей.
//!
//! HTML собирается без скриптов и внешних ресурсов (CSP `default-src 'none'`),
//! все строки экранируются: имена секций, путь PDB, имена правил и экспорт
//! приходят из недоверенного файла или фидов. Адреса из строк файла
//! «обезврежены» (`hxxp://evil[.]example`), чтобы просмотрщик не сделал их ссылками.

use std::fmt::Write as _;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::hash::Sha256;
use crate::inspect::{FileInspection, FoundString, PeKind, PeReport, StringKind};
use crate::ipc::VtVerdict;
use crate::process::ProcessInfo;
use crate::scan::{ModuleVerdict, MultiScanReport};
use crate::scoring::RiskAssessment;
use crate::time::Timestamp;

/// Версия формата JSON-отчёта (поле `format_version`).
pub const REPORT_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileReport {
    pub format_version: u32,
    pub generator: String,
    pub generated_at: Timestamp,
    pub path: PathBuf,
    pub sha256: Sha256,
    pub inspection: Option<FileInspection>,
    pub scan: Option<MultiScanReport>,
    pub virustotal: Option<VtVerdict>,
    /// Если отчёт снят из «Процессов»: сам процесс и почему у него такой риск.
    pub process: Option<ProcessInfo>,
    pub risk: Option<RiskAssessment>,
}

impl FileReport {
    pub fn new(path: PathBuf, sha256: Sha256, generator: impl Into<String>, now: Timestamp) -> Self {
        Self {
            format_version: REPORT_FORMAT_VERSION,
            generator: generator.into(),
            generated_at: now,
            path,
            sha256,
            inspection: None,
            scan: None,
            virustotal: None,
            process: None,
            risk: None,
        }
    }

    pub fn to_json(&self) -> serde_json::Result<String> {
        serde_json::to_string_pretty(self)
    }

    /// Имя файла по умолчанию: `heimdall-<имя>-<sha8>.<ext>` (только безопасные символы).
    pub fn suggested_name(&self, ext: &str) -> String {
        let stem: String = self
            .path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
            .chars()
            .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .take(40)
            .collect();
        format!("heimdall-{stem}-{}.{ext}", &self.sha256.to_string()[..8])
    }

    pub fn to_html(&self) -> String {
        let mut h = String::with_capacity(16 * 1024);
        let title = format!("Heimdall — {}", file_name(&self.path));
        let _ = write!(
            h,
            "<!DOCTYPE html>\n<html lang=\"ru\"><head><meta charset=\"utf-8\">\
             <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\
             <meta name=\"referrer\" content=\"no-referrer\">\
             <title>{}</title><style>{CSS}</style></head><body>\n<h1>{}</h1>\n",
            esc(&title),
            esc(&title)
        );
        let _ = writeln!(
            h,
            "<p class=\"muted\">Отчёт {} · {} · формат {}</p>",
            esc(&self.generator),
            self.generated_at.to_utc_string(),
            self.format_version
        );

        section(&mut h, "Файл");
        let mut rows = vec![("Путь", self.path.display().to_string()), ("SHA-256", self.sha256.to_string())];
        if let Some(i) = &self.inspection {
            rows.push(("Размер", format!("{} байт", i.size)));
            rows.push(("Энтропия", format!("{:.2}", i.entropy)));
            rows.push(("Подпись", i.signature.to_string()));
        }
        table(&mut h, &rows);

        if let Some(scan) = &self.scan {
            let (d, m) = scan.detection_ratio();
            section(&mut h, &format!("Проверка сканером: сработало {d} из {m}"));
            let _ = write!(h, "<p class=\"muted\">{}</p>\n<table>", scan.scanned_at.to_utc_string());
            for r in &scan.results {
                let (class, text) = match &r.verdict {
                    ModuleVerdict::Clean => ("ok", "чисто".to_owned()),
                    ModuleVerdict::Detected { name, details } => {
                        let mut t = name.clone();
                        for d in details {
                            t.push('\n');
                            t.push_str(d);
                        }
                        ("bad", t)
                    }
                    ModuleVerdict::Unavailable { reason } => ("muted", format!("не участвует: {reason}")),
                    ModuleVerdict::Error { message } => ("warn", format!("ошибка: {message}")),
                };
                let _ = write!(
                    h,
                    "<tr><th>{}</th><td class=\"{class}\">{}</td></tr>",
                    esc(r.module.title()),
                    esc(&text).replace('\n', "<br>")
                );
            }
            h.push_str("</table>\n");
        }

        if let Some(v) = &self.virustotal {
            section(&mut h, "VirusTotal");
            let mut rows = vec![("Получено", v.fetched_at.to_utc_string())];
            if v.found {
                let total = v.malicious + v.suspicious + v.undetected + v.harmless;
                rows.push(("Вердикт", format!("вредоносный: {} из {total}, подозрительный: {}", v.malicious, v.suspicious)));
                if let Some(d) = v.analysis_date {
                    rows.push(("Дата анализа", d.to_utc_string()));
                }
            } else {
                rows.push(("Вердикт", "файл не известен VirusTotal".into()));
            }
            table(&mut h, &rows);
        }

        if let Some(p) = &self.process {
            section(&mut h, "Процесс");
            let opt = |v: &Option<String>| v.clone().unwrap_or_else(|| "—".into());
            table(
                &mut h,
                &[
                    ("Имя", p.name.clone()),
                    ("PID", p.pid.to_string()),
                    ("Пользователь", opt(&p.user)),
                    ("Командная строка", opt(&p.cmdline)),
                    ("Подпись", p.signature.to_string()),
                ],
            );
        }
        if let Some(r) = &self.risk {
            section(&mut h, &format!("Оценка риска: {}", r.total));
            if r.hits.is_empty() {
                h.push_str("<p>Ни одно правило не сработало.</p>\n");
            } else {
                h.push_str("<table><tr><th>Баллы</th><th>Правило</th></tr>");
                for hit in &r.hits {
                    let mut t = esc(&hit.title);
                    for e in &hit.evidence {
                        let _ = write!(t, "<br><span class=\"muted\">{}</span>", esc(e));
                    }
                    let _ = write!(h, "<tr><td>+{}</td><td>{t}<br><code>{}</code></td></tr>", hit.points, esc(&hit.rule_id));
                }
                h.push_str("</table>\n");
            }
        }

        if let Some(i) = &self.inspection {
            match &i.pe {
                Some(pe) => pe_html(&mut h, pe),
                None => {
                    section(&mut h, "Структура");
                    let _ = writeln!(h, "<p>{}</p>", esc(i.not_pe.as_deref().unwrap_or("не PE-файл")));
                }
            }
        }

        if let Some(i) = &self.inspection
            && !i.strings.is_empty()
        {
            section(&mut h, &format!("Строки ({})", i.strings.len()));
            for (kind, items) in group_strings(&i.strings) {
                let _ = write!(h, "<h3>{} ({})</h3><ul class=\"small\">", esc(kind.title()), items.len());
                for s in items {
                    let _ = write!(h, "<li><code>{}</code>{}</li>", esc(&shown(s)), if s.wide { " <span class=\"muted\">UTF-16</span>" } else { "" });
                }
                h.push_str("</ul>\n");
            }
        }

        h.push_str(
            "<p class=\"muted\">Отчёт создан локально. Heimdall ничего не отправляет без вашего решения; \
             строки из файла показаны как есть и могут быть подделаны автором файла.</p>\n</body></html>\n",
        );
        h
    }
}

/// Строки по группам, в порядке `StringKind`.
fn group_strings(strings: &[FoundString]) -> Vec<(StringKind, Vec<&FoundString>)> {
    let mut groups: Vec<(StringKind, Vec<&FoundString>)> = Vec::new();
    for s in strings {
        match groups.iter_mut().find(|(k, _)| *k == s.kind) {
            Some((_, v)) => v.push(s),
            None => groups.push((s.kind, vec![s])),
        }
    }
    groups.sort_by_key(|(k, _)| *k);
    groups
}

/// Текст строки для отчёта: адреса обезврежены (`hxxp://evil[.]example`).
fn shown(s: &FoundString) -> String {
    if s.kind == StringKind::Url { defang(&s.text) } else { s.text.clone() }
}

pub fn defang(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    let lower = s.to_ascii_lowercase();
    let mut i = 0;
    while i < s.len() {
        let rest = &lower[i..];
        if rest.starts_with("http") {
            out.push_str(&s[i..i + 1]);
            out.push_str("xx");
            out.push_str(&s[i + 3..i + 4]);
            i += 4;
        } else if rest.starts_with("ftp") {
            out.push_str(&s[i..i + 1]);
            out.push('x');
            out.push_str(&s[i + 2..i + 3]);
            i += 3;
        } else if rest.starts_with('.') {
            out.push_str("[.]");
            i += 1;
        } else {
            let ch = s[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

impl FileReport {
    /// Markdown (GitHub/CommonMark): для заметок, тикетов и баг-репортов.
    /// Текст из файла — в `code` или с экранированием, адреса обезврежены.
    pub fn to_markdown(&self) -> String {
        let mut m = String::with_capacity(8 * 1024);
        let _ = writeln!(m, "# Heimdall — {}\n", md(&file_name(&self.path)));
        let _ = writeln!(
            m,
            "_Отчёт {} · {} · формат {}_\n",
            md(&self.generator),
            self.generated_at.to_utc_string(),
            self.format_version
        );

        m.push_str("## Файл\n\n");
        let mut rows = vec![("Путь", code(&self.path.display().to_string())), ("SHA-256", code(&self.sha256.to_string()))];
        if let Some(i) = &self.inspection {
            rows.push(("Размер", format!("{} байт", i.size)));
            rows.push(("Энтропия", format!("{:.2}", i.entropy)));
            rows.push(("Подпись", md(&i.signature.to_string())));
        }
        md_table(&mut m, &rows);

        if let Some(scan) = &self.scan {
            let (d, n) = scan.detection_ratio();
            let _ = writeln!(m, "## Проверка сканером: сработало {d} из {n}\n");
            for r in &scan.results {
                let text = match &r.verdict {
                    ModuleVerdict::Clean => "чисто".to_owned(),
                    ModuleVerdict::Detected { name, details } => {
                        let mut t = format!("**сработал**: {}", code(name));
                        for d in details {
                            let _ = write!(t, "; {}", md(d));
                        }
                        t
                    }
                    ModuleVerdict::Unavailable { reason } => format!("не участвует: {}", md(reason)),
                    ModuleVerdict::Error { message } => format!("ошибка: {}", md(message)),
                };
                let _ = writeln!(m, "- **{}** — {text}", md(r.module.title()));
            }
            m.push('\n');
        }

        if let Some(v) = &self.virustotal {
            m.push_str("## VirusTotal\n\n");
            let verdict = if v.found {
                let total = v.malicious + v.suspicious + v.undetected + v.harmless;
                format!("вредоносный: {} из {total}, подозрительный: {}", v.malicious, v.suspicious)
            } else {
                "файл не известен VirusTotal".into()
            };
            md_table(&mut m, &[("Получено", v.fetched_at.to_utc_string()), ("Вердикт", verdict)]);
        }

        if let Some(p) = &self.process {
            m.push_str("## Процесс\n\n");
            let opt = |v: &Option<String>| v.as_deref().map(code).unwrap_or_else(|| "—".into());
            md_table(
                &mut m,
                &[
                    ("Имя", code(&p.name)),
                    ("PID", p.pid.to_string()),
                    ("Пользователь", opt(&p.user)),
                    ("Командная строка", opt(&p.cmdline)),
                    ("Подпись", md(&p.signature.to_string())),
                ],
            );
        }
        if let Some(r) = &self.risk {
            let _ = writeln!(m, "## Оценка риска: {}\n", r.total);
            if r.hits.is_empty() {
                m.push_str("Ни одно правило не сработало.\n\n");
            }
            for hit in &r.hits {
                let _ = writeln!(m, "- **+{}** {} ({})", hit.points, md(&hit.title), code(&hit.rule_id));
                for e in &hit.evidence {
                    let _ = writeln!(m, "  - {}", md(e));
                }
            }
            if !r.hits.is_empty() {
                m.push('\n');
            }
        }

        if let Some(i) = &self.inspection {
            match &i.pe {
                Some(pe) => pe_markdown(&mut m, pe),
                None => {
                    let _ = writeln!(m, "## Структура\n\n{}\n", md(i.not_pe.as_deref().unwrap_or("не PE-файл")));
                }
            }
            if !i.strings.is_empty() {
                let _ = writeln!(m, "## Строки ({})\n", i.strings.len());
                for (kind, items) in group_strings(&i.strings) {
                    let _ = writeln!(m, "### {} ({})\n", kind.title(), items.len());
                    for s in items {
                        let _ = writeln!(m, "- {}{}", code(&shown(s)), if s.wide { " _UTF-16_" } else { "" });
                    }
                    m.push('\n');
                }
            }
        }

        m.push_str(
            "---\n\n_Отчёт создан локально. Heimdall ничего не отправляет без вашего решения; строки из файла \
             показаны как есть и могут быть подделаны автором файла._\n",
        );
        m
    }
}

fn pe_markdown(m: &mut String, pe: &PeReport) {
    m.push_str("## Структура PE\n\n");
    let kind = match pe.kind {
        PeKind::Exe => "программа (EXE)",
        PeKind::Dll => "библиотека (DLL)",
        PeKind::Driver => "драйвер",
    };
    let mi = &pe.mitigations;
    let flag = |b: bool| if b { "да" } else { "нет" };
    let mut rows = vec![
        ("Тип", kind.to_owned()),
        ("Архитектура", format!("{}{}", md(&pe.machine), if pe.is_64 { ", 64-бит" } else { "" })),
        ("Подсистема", md(&pe.subsystem)),
        ("Метка сборки", pe.timestamp.map(|t| t.to_utc_string()).unwrap_or_else(|| "—".into())),
        ("Точка входа", format!("0x{:X} ({})", pe.entry_point, pe.entry_section.as_deref().map(code).unwrap_or_else(|| "вне секций".into()))),
        ("ASLR / DEP / CFG", format!("{} / {} / {}", flag(mi.aslr), flag(mi.dep), flag(mi.cfg))),
        (".NET", flag(pe.dotnet).into()),
        ("TLS-колбэки", flag(pe.tls_callbacks).into()),
        ("Оверлей", format!("{} байт", pe.overlay_size)),
    ];
    if let Some(pdb) = &pe.pdb_path {
        rows.push(("PDB", code(pdb)));
    }
    md_table(m, &rows);

    if !pe.indicators.is_empty() {
        m.push_str("### Признаки\n\n");
        for i in &pe.indicators {
            let _ = writeln!(m, "- {}", md(i));
        }
        m.push('\n');
    }
    m.push_str("### Секции\n\n| Имя | Вирт. размер | На диске | Энтропия | Права |\n|---|---:|---:|---:|---|\n");
    for s in &pe.sections {
        let rights = format!(
            "{}{}{}",
            if s.readable { "R" } else { "-" },
            if s.writable { "W" } else { "-" },
            if s.executable { "X" } else { "-" }
        );
        let rights = if s.writable && s.executable { format!("**{rights}**") } else { rights };
        let _ = writeln!(m, "| {} | {} | {} | {:.2} | {rights} |", code(&s.name), s.virtual_size, s.raw_size, s.entropy);
    }
    m.push('\n');
    if !pe.notable_imports.is_empty() {
        let list: Vec<String> = pe.notable_imports.iter().map(|i| code(i)).collect();
        let _ = writeln!(m, "### Заметные импорты\n\n{}\n", list.join(", "));
    }
    let _ = writeln!(m, "### Импорт ({} DLL)\n", pe.imports.len());
    for dll in &pe.imports {
        let names: Vec<String> = dll.functions.iter().map(|f| code(f)).collect();
        let _ = writeln!(m, "- {} — {}: {}", code(&dll.dll), dll.function_count, names.join(", "));
    }
    m.push('\n');
    if pe.export_count > 0 {
        let names: Vec<String> = pe.exports.iter().map(|f| code(f)).collect();
        let _ = writeln!(m, "### Экспорт ({})\n\n{}\n", pe.export_count, names.join(", "));
    }
}

fn md_table(m: &mut String, rows: &[(&str, String)]) {
    m.push_str("| | |\n|---|---|\n");
    for (k, v) in rows {
        let _ = writeln!(m, "| {} | {v} |", md(k));
    }
    m.push('\n');
}

/// Экранирование текста Markdown: разметка, HTML и разделители таблиц — буквально.
pub fn md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '|' | '#' | '~' | '!' | '(' | ')' => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' | '\t' => out.push(' '),
            c if c.is_control() => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}

/// Строка в `code`: обрамление длиннее любой серии обратных кавычек внутри.
pub fn code(s: &str) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c == '\n' || c == '\r' || c == '\t' { ' ' } else if c.is_control() { '\u{FFFD}' } else { c })
        .collect();
    // `|` внутри кода в таблице GFM всё равно делит ячейку — экранируем.
    let clean = clean.replace('|', "\\|");
    let mut run = 0;
    let mut longest = 0;
    for c in clean.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat(longest + 1);
    let pad = if clean.starts_with('`') || clean.ends_with('`') || clean.is_empty() { " " } else { "" };
    format!("{fence}{pad}{clean}{pad}{fence}")
}

fn pe_html(h: &mut String, pe: &PeReport) {
    section(h, "Структура PE");
    let kind = match pe.kind {
        PeKind::Exe => "программа (EXE)",
        PeKind::Dll => "библиотека (DLL)",
        PeKind::Driver => "драйвер",
    };
    let m = &pe.mitigations;
    let flag = |b: bool| if b { "да" } else { "нет" };
    let mut rows = vec![
        ("Тип", kind.to_owned()),
        ("Архитектура", format!("{}{}", pe.machine, if pe.is_64 { ", 64-бит" } else { "" })),
        ("Подсистема", pe.subsystem.clone()),
        ("Метка сборки", pe.timestamp.map(|t| t.to_utc_string()).unwrap_or_else(|| "—".into())),
        ("Точка входа", format!("0x{:X} ({})", pe.entry_point, pe.entry_section.as_deref().unwrap_or("вне секций"))),
        ("ASLR / DEP / CFG", format!("{} / {} / {}", flag(m.aslr), flag(m.dep), flag(m.cfg))),
        (".NET", flag(pe.dotnet).into()),
        ("TLS-колбэки", flag(pe.tls_callbacks).into()),
        ("Оверлей", format!("{} байт", pe.overlay_size)),
    ];
    if let Some(pdb) = &pe.pdb_path {
        rows.push(("PDB", pdb.clone()));
    }
    table(h, &rows);

    if !pe.indicators.is_empty() {
        h.push_str("<h3>Признаки</h3><ul>");
        for i in &pe.indicators {
            let _ = write!(h, "<li class=\"warn\">{}</li>", esc(i));
        }
        h.push_str("</ul>\n");
    }

    h.push_str("<h3>Секции</h3><table><tr><th>Имя</th><th>Вирт. размер</th><th>На диске</th><th>Энтропия</th><th>Права</th></tr>");
    for s in &pe.sections {
        let rights = format!(
            "{}{}{}",
            if s.readable { "R" } else { "-" },
            if s.writable { "W" } else { "-" },
            if s.executable { "X" } else { "-" }
        );
        let class = if s.writable && s.executable { " class=\"bad\"" } else { "" };
        let _ = write!(
            h,
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{:.2}</td><td{class}>{rights}</td></tr>",
            esc(&s.name),
            s.virtual_size,
            s.raw_size,
            s.entropy
        );
    }
    h.push_str("</table>\n");

    if !pe.notable_imports.is_empty() {
        h.push_str("<h3>Заметные импорты</h3><p>");
        let list: Vec<String> = pe.notable_imports.iter().map(|i| format!("<code>{}</code>", esc(i))).collect();
        h.push_str(&list.join(", "));
        h.push_str("</p>\n");
    }
    let _ = write!(h, "<h3>Импорт ({} DLL)</h3>", pe.imports.len());
    for dll in &pe.imports {
        let names: Vec<String> = dll.functions.iter().map(|f| esc(f)).collect();
        let _ = write!(
            h,
            "<details><summary><code>{}</code> — {}</summary><p class=\"small\">{}</p></details>",
            esc(&dll.dll),
            dll.function_count,
            names.join(", ")
        );
    }
    if pe.export_count > 0 {
        let names: Vec<String> = pe.exports.iter().map(|f| esc(f)).collect();
        let _ = writeln!(
            h,
            "<h3>Экспорт ({})</h3><p class=\"small\">{}</p>",
            pe.export_count,
            names.join(", ")
        );
    }
}

const CSS: &str = "body{font:14px/1.5 'Segoe UI',system-ui,sans-serif;max-width:980px;margin:24px auto;padding:0 16px;color:#1f2328}\
h1{font-size:22px}h2{font-size:17px;margin-top:28px;border-bottom:1px solid #d0d7de;padding-bottom:4px}h3{font-size:15px}\
table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:4px 8px;border-bottom:1px solid #eaeef2}\
th{width:200px;font-weight:600}code{font-family:Consolas,monospace;word-break:break-all}.muted{color:#656d76}\
.small{font-size:12px;word-break:break-all}.ok{color:#1a7f37}.bad{color:#cf222e;font-weight:600}.warn{color:#9a6700}";

fn section(h: &mut String, title: &str) {
    let _ = writeln!(h, "<h2>{}</h2>", esc(title));
}

fn table(h: &mut String, rows: &[(&str, String)]) {
    h.push_str("<table>");
    for (k, v) in rows {
        let _ = write!(h, "<tr><th>{}</th><td>{}</td></tr>", esc(k), esc(v));
    }
    h.push_str("</table>\n");
}

fn file_name(p: &std::path::Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.display().to_string())
}

/// Экранирование для текста и значений атрибутов HTML.
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            // Управляющие символы (кроме перевода строки и табуляции) из файла не нужны в отчёте.
            c if c.is_control() && c != '\n' && c != '\t' => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspect::{Mitigations, PeImportDll, PeSection};
    use crate::process::SignatureStatus;
    use crate::scan::{ModuleResult, ScanModule};

    fn sample() -> FileReport {
        let mut r = FileReport::new(r"C:\x\evil<script>.exe".into(), Sha256([0xab; 32]), "Heimdall 0.1.0", Timestamp(0));
        r.inspection = Some(FileInspection {
            path: r.path.clone(),
            sha256: r.sha256,
            size: 10,
            entropy: 7.9,
            signature: SignatureStatus::Unsigned,
            pe: Some(PeReport {
                kind: PeKind::Exe,
                machine: "x64".into(),
                is_64: true,
                subsystem: "GUI".into(),
                timestamp: None,
                image_base: 0x1_4000_0000,
                entry_point: 0x1000,
                entry_section: Some(".text".into()),
                mitigations: Mitigations::default(),
                sections: vec![PeSection {
                    name: "<img src=x onerror=alert(1)>".into(),
                    virtual_address: 0x1000,
                    virtual_size: 10,
                    raw_size: 10,
                    entropy: 7.9,
                    readable: true,
                    writable: true,
                    executable: true,
                }],
                imports: vec![PeImportDll { dll: "KERNEL32.dll".into(), functions: vec!["WriteProcessMemory".into()], function_count: 1 }],
                notable_imports: vec!["WriteProcessMemory".into()],
                exports: vec![],
                export_count: 0,
                dotnet: false,
                tls_callbacks: false,
                overlay_size: 0,
                pdb_path: Some("C:\\b\\\"x\".pdb".into()),
                indicators: vec!["Секция .text одновременно исполняемая и доступная на запись".into()],
            }),
            not_pe: None,
            inspected_at: Timestamp(0),
            strings: vec![
                FoundString { kind: StringKind::Url, text: "http://evil.example/x.exe".into(), wide: false },
                FoundString { kind: StringKind::Other, text: "Hello `tick` | <b>bold</b>".into(), wide: true },
            ],
        });
        r.scan = Some(MultiScanReport {
            sha256: r.sha256,
            size: 10,
            scanned_at: Timestamp(0),
            results: vec![ModuleResult {
                module: ScanModule::Yara,
                verdict: ModuleVerdict::Detected { name: "src: <b>rule</b>".into(), details: vec!["d & e".into()] },
                db_version: None,
            }],
            entropy: Some(7.9),
        });
        r
    }

    #[test]
    fn html_is_escaped_and_self_contained() {
        let html = sample().to_html();
        assert!(html.contains("default-src 'none'"));
        assert!(!html.contains("<script"), "имя файла экранировано");
        assert!(!html.contains("<img"), "имя секции экранировано");
        assert!(!html.contains("<b>rule"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("d &amp; e"));
        assert!(html.contains("сработало 1 из 1"));
        assert!(!html.contains("http://") && !html.contains("https://"), "никаких внешних ссылок");
    }

    #[test]
    fn json_roundtrips_and_name_is_safe() {
        let r = sample();
        let back: FileReport = serde_json::from_str(&r.to_json().unwrap()).unwrap();
        assert_eq!(back, r);
        assert_eq!(r.suggested_name("html"), "heimdall-evil_script_-abababab.html");
    }

    #[test]
    fn markdown_is_escaped_and_urls_defanged() {
        let md = sample().to_markdown();
        assert!(md.starts_with("# Heimdall — evil\\<script\\>.exe"));
        assert!(md.contains("hxxp://evil[.]example/x[.]exe"));
        assert!(!md.contains("http://"), "адреса из файла не становятся ссылками");
        assert!(md.contains("``Hello `tick` \\| <b>bold</b>`` _UTF-16_"), "{md}");
        assert!(md.contains("## Проверка сканером: сработало 1 из 1"));
        assert!(md.contains("| `<img src=x onerror=alert(1)>` | 10 | 10 | 7.90 | **RWX** |"));
        assert!(md.contains("### Адреса (URL) (1)"));
    }

    #[test]
    fn defang_and_code_spans() {
        assert_eq!(defang("HTTPS://a.b/c"), "HxxPS://a[.]b/c");
        assert_eq!(defang("ftp://x.y"), "fxp://x[.]y");
        assert_eq!(code("a`b"), "``a`b``");
        assert_eq!(code("`x"), "`` `x ``");
    }

    #[test]
    fn control_chars_are_replaced() {
        assert_eq!(esc("a\u{1b}[31mb\n"), "a\u{FFFD}[31mb\n");
    }
}
