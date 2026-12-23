//! Карточка инспектора на экране «Сканер»: структура PE, экспорт отчёта, песочница.

use gpui::{div, prelude::*, px, AnyElement, Context, SharedString};
use heimdall_core::inspect::{FileInspection, FoundString, PeKind, PeReport, StringKind};

use super::{Confirm, MainView};
use crate::app::{AppState, ExportFormat};
use crate::format;
use crate::icons::Icon;
use crate::theme::ThemeColors;
use crate::widgets::{self, Tone};

use heimdall_core::i18n::t;
use heimdall_core::tr;
/// Сколько DLL и имён экспорта показывать на экране (полный список — в отчёте).
const SHOWN_DLLS: usize = 16;
const SHOWN_EXPORTS: usize = 20;
/// Сколько строк каждой группы показывать на экране.
const SHOWN_STRINGS: usize = 25;

pub fn card(c: &ThemeColors, state: &AppState, i: &FileInspection, cx: &Context<MainView>) -> AnyElement {
    let name = i.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let sig_tone = if i.signature.is_trusted() { Tone::Safe } else { Tone::Neutral };

    let mut actions = div()
        .flex()
        .flex_wrap()
        .gap_2()
        .child(widgets::button_icon(c, "export-html", Icon::Download, t("Экспорт HTML…", "Export HTML…"), Tone::Accent).on_click(
            cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.export_report(ExportFormat::Html, cx))),
        ))
        .child(widgets::button_icon(c, "export-md", Icon::Download, "Markdown…", Tone::Neutral).on_click(
            cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.export_report(ExportFormat::Markdown, cx))),
        ))
        .child(widgets::button_icon(c, "export-json", Icon::Download, "JSON…", Tone::Neutral).on_click(
            cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.export_report(ExportFormat::Json, cx))),
        ))
        .child(widgets::button(c, "inspect-close", t("Закрыть", "Close"), Tone::Neutral).on_click(cx.listener(|this, _, _, cx| {
            this.state.update(cx, |s, cx| {
                s.inspection = None;
                cx.notify();
            })
        })));
    let mut sandbox_note = None;
    match &state.sandbox {
        Some(Ok(())) => {
            let (path, sha256) = (i.path.clone(), i.sha256);
            actions = actions.child(widgets::button_icon(c, "sandbox-run", Icon::Flask, t("Запустить в песочнице…", "Run in sandbox…"), Tone::Warn).on_click(
                cx.listener(move |this, _, _, cx| {
                    this.confirm = Some(Confirm::Sandbox { path: path.clone(), sha256 });
                    cx.notify();
                }),
            ));
        }
        Some(Err(reason)) => sandbox_note = Some(widgets::muted(c, tr!("Песочница недоступна: {reason}", "Sandbox unavailable: {reason}"))),
        None => {}
    }

    let mut card = widgets::card(c)
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(widgets::icon_tile(c, Icon::Eye, Tone::Accent, 32.))
                .child(div().flex_1().min_w_0().truncate().child(widgets::heading(c, tr!("Инспектор: {name}", "Inspector: {name}"))))
                .child(widgets::badge(c, sig_tone, i.signature.to_string())),
        )
        .child(widgets::path_line(c, i.path.display().to_string()))
        .child(div().text_xs().text_color(c.text_muted).child(tr!(
            "SHA-256 {} · {} · энтропия {:.2}", "SHA-256 {} · {} · entropy {:.2}",
            i.sha256,
            format::bytes(i.size),
            i.entropy
        )))
        .child(actions)
        .children(sandbox_note);

    match &i.pe {
        Some(pe) => card = card.child(pe_view(c, pe)),
        None => card = card.child(widgets::muted(c, i.not_pe.clone().unwrap_or_else(|| t("не PE-файл", "not a PE file").into()))),
    }
    if !i.strings.is_empty() {
        card = card.child(strings_view(c, &i.strings));
    }
    card.into_any_element()
}

/// Строки файла по группам: заметные (адреса, реестр, команды) первыми.
fn strings_view(c: &ThemeColors, strings: &[FoundString]) -> impl IntoElement {
    let mut col = div().flex().flex_col().gap_2().child(subheading(tr!("Строки: {}", "Strings: {}", strings.len()))).child(widgets::muted(
        c,
        t("Текст, найденный в файле. Адреса и команды внутри программы — повод присмотреться, но не доказательство: \
         автор файла может вписать что угодно.", "Text found in the file. Addresses and commands inside a program are a reason to look closer, not proof: the author can write anything there."),
    ));
    let mut kinds: Vec<StringKind> = strings.iter().map(|s| s.kind).collect();
    kinds.dedup();
    for kind in kinds {
        let items: Vec<&FoundString> = strings.iter().filter(|s| s.kind == kind).collect();
        let tone = match kind {
            StringKind::Url | StringKind::Ip | StringKind::Command => Some(Tone::Warn),
            _ => None,
        };
        let mut group = div().flex().flex_col().gap(px(2.)).child(
            div().text_xs().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_muted).child(format!("{} · {}", kind.title(), items.len())),
        );
        for s in items.iter().take(SHOWN_STRINGS) {
            group = group.child(
                div()
                    .min_w_0()
                    .truncate()
                    .text_xs()
                    .font_family(widgets::MONO_FONT)
                    .text_color(tone.map_or(c.text_primary, |t| t.color(c)))
                    .child(s.text.clone()),
            );
        }
        if items.len() > SHOWN_STRINGS {
            group = group.child(widgets::muted(c, tr!("и ещё {} — полный список в экспорте", "and {} more; the full list is in the export", items.len() - SHOWN_STRINGS)));
        }
        col = col.child(group);
    }
    col
}

fn pe_view(c: &ThemeColors, pe: &PeReport) -> impl IntoElement {
    let kind = match pe.kind {
        PeKind::Exe => t("программа (EXE)", "program (EXE)"),
        PeKind::Dll => t("библиотека (DLL)", "library (DLL)"),
        PeKind::Driver => t("драйвер", "driver"),
    };
    let m = &pe.mitigations;
    let mitigation = |label: &'static str, on: bool| widgets::badge(c, if on { Tone::Safe } else { Tone::Warn }, label);

    let mut col = div()
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(widgets::field(c, t("Тип", "Type"), format!("{kind}, {}{}", pe.machine, if pe.is_64 { t(", 64-бит", ", 64-bit") } else { "" })))
                .child(widgets::field(c, t("Подсистема", "Subsystem"), pe.subsystem.clone()))
                .child(widgets::field(
                    c,
                    t("Метка сборки", "Build timestamp"),
                    pe.timestamp.map(|t| t.to_utc_string()).unwrap_or_else(|| "—".into()),
                ))
                .child(widgets::field(
                    c,
                    t("Точка входа", "Entry point"),
                    format!("0x{:X} · {}", pe.entry_point, pe.entry_section.as_deref().unwrap_or(t("вне секций", "outside sections"))),
                ))
                .child(widgets::field(c, t("Оверлей", "Overlay"), if pe.overlay_size > 0 { format::bytes(pe.overlay_size) } else { t("нет", "no").into() }))
                .children(pe.pdb_path.clone().map(|p| widgets::field(c, "PDB", p))),
        )
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap_2()
                .child(mitigation("ASLR", m.aslr))
                .child(mitigation("DEP", m.dep))
                .child(mitigation("CFG", m.cfg))
                .child(mitigation("High-entropy VA", m.high_entropy_va))
                .when(pe.dotnet, |d| d.child(widgets::badge(c, Tone::Info, ".NET")))
                .when(pe.tls_callbacks, |d| d.child(widgets::badge(c, Tone::Warn, t("TLS-колбэки", "TLS callbacks")))),
        );

    if !pe.indicators.is_empty() {
        let mut list = div().flex().flex_col().gap_1().child(subheading(t("Признаки", "Indicators")));
        for ind in &pe.indicators {
            list = list.child(div().text_sm().text_color(c.status_warn).child(ind.clone()));
        }
        col = col.child(list);
    }

    let mut sections = div().flex().flex_col().gap_1().child(subheading(t("Секции", "Sections"))).child(
        section_row(c, t("Имя", "Name"), t("Вирт.", "Virtual"), t("На диске", "On disk"), t("Энтропия", "Entropy"), t("Права", "Access"), None),
    );
    for s in &pe.sections {
        let rights = format!(
            "{}{}{}",
            if s.readable { "R" } else { "-" },
            if s.writable { "W" } else { "-" },
            if s.executable { "X" } else { "-" }
        );
        let warn = (s.writable && s.executable).then_some(Tone::Danger);
        sections = sections.child(section_row(
            c,
            &s.name,
            &format::bytes(u64::from(s.virtual_size)),
            &format::bytes(u64::from(s.raw_size)),
            &format!("{:.2}", s.entropy),
            &rights,
            warn,
        ));
    }
    col = col.child(sections);

    if !pe.notable_imports.is_empty() {
        col = col.child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(subheading(t("Заметные импорты", "Notable imports")))
                .child(widgets::muted(
                    c,
                    t("Встречаются и у честных программ (отладчики, удалённая помощь), но характерны для внедрения \
                     кода, перехвата клавиатуры и кражи данных.", "Honest programs use them too (debuggers, remote help), but they are typical of code injection, keylogging and data theft."),
                ))
                .child(div().text_sm().text_color(c.status_warn).child(pe.notable_imports.join(", "))),
        );
    }

    let total: u32 = pe.imports.iter().map(|d| d.function_count).sum();
    let mut imports = div().flex().flex_col().gap_1().child(subheading(tr!("Импорт: {} DLL, {total} функций", "Imports: {} DLLs, {total} functions", pe.imports.len())));
    for d in pe.imports.iter().take(SHOWN_DLLS) {
        imports = imports.child(
            div()
                .flex()
                .gap_2()
                .text_sm()
                .child(div().flex_1().min_w_0().truncate().child(d.dll.clone()))
                .child(div().text_color(c.text_muted).child(d.function_count.to_string())),
        );
    }
    if pe.imports.len() > SHOWN_DLLS {
        imports = imports.child(widgets::muted(c, tr!("и ещё {} — полный список в экспорте", "and {} more; the full list is in the export", pe.imports.len() - SHOWN_DLLS)));
    }
    col = col.child(imports);

    if pe.export_count > 0 {
        let shown: Vec<&str> = pe.exports.iter().take(SHOWN_EXPORTS).map(String::as_str).collect();
        let more = (pe.export_count as usize).saturating_sub(shown.len());
        col = col.child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(subheading(tr!("Экспорт: {}", "Exports: {}", pe.export_count)))
                .child(div().text_xs().text_color(c.text_muted).child(if more > 0 {
                    tr!("{} и ещё {more}", "{} and {more} more", shown.join(", "))
                } else {
                    shown.join(", ")
                })),
        );
    }
    col
}

fn subheading(text: impl Into<SharedString>) -> gpui::Div {
    div().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).child(text.into())
}

fn section_row(c: &ThemeColors, name: &str, vsize: &str, raw: &str, entropy: &str, rights: &str, warn: Option<Tone>) -> impl IntoElement {
    let cell = |w: f32, t: &str| div().w(px(w)).flex_shrink_0().child(t.to_owned());
    div()
        .flex()
        .gap_2()
        .text_sm()
        .child(cell(110., name).truncate())
        .child(cell(90., vsize).text_color(c.text_muted))
        .child(cell(90., raw).text_color(c.text_muted))
        .child(cell(70., entropy))
        .child(cell(60., rights).text_color(warn.map_or(c.text_primary, |t| t.color(c))))
}
