//! «Автозагрузка»: отличия от эталона (baseline).

use gpui::{div, prelude::*, AnyElement, Context};
use heimdall_core::baseline::{AutorunEntry, BaselineDiff};
use heimdall_core::process::SignatureStatus;

use super::{Confirm, MainView};
use crate::app::{now, AppState};
use crate::format;
use crate::icons::Icon;
use crate::theme::ThemeColors;
use crate::widgets::{self, Tone};

pub fn render(_view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let now = now();
    let changes = state.baseline.len();
    let intro = widgets::card(c)
        .child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(widgets::icon_tile(c, Icon::Autorun, if changes > 0 { Tone::Warn } else { Tone::Safe }, 40.))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .child(widgets::heading(c, if changes > 0 {
                            format!("Изменений относительно эталона: {changes}")
                        } else {
                            "Автозагрузка не менялась".to_owned()
                        }))
                        .child(div().text_xs().text_color(c.text_muted).child("Реестр, папки автозапуска, службы и планировщик")),
                )
                .when(changes > 0, |d| {
                    d.child(widgets::button(c, "baseline-accept", "Принять как эталон…", Tone::Accent).on_click(cx.listener(
                        move |this, _, _, cx| {
                            this.confirm = Some(Confirm::AcceptBaseline { changes });
                            cx.notify();
                        },
                    )))
                }),
        )
        .child(widgets::muted(
            c,
            "Эталон — снимок автозагрузки (реестр, папки, службы, планировщик). Новые и изменённые \
             записи показываются здесь, пока вы их не примете. Принятие требует прав администратора.",
        ));

    let mut list = div().flex().flex_col().gap_2();
    if changes == 0 {
        list = list.child(widgets::empty_state(c, "Автозагрузка совпадает с эталоном"));
    }
    for d in &state.baseline {
        list = list.child(diff_row(c, d, now));
    }

    div()
        .id("autorun")
        .flex()
        .flex_col()
        .gap_3()
        .size_full()
        .overflow_y_scroll()
        .child(intro)
        .child(list)
        .into_any_element()
}

fn diff_row(c: &ThemeColors, d: &BaselineDiff, now: heimdall_core::time::Timestamp) -> impl IntoElement {
    let (tone, label, entry, before, at) = match d {
        BaselineDiff::Added { entry, detected_at } => {
            let tone = if matches!(entry.signature, SignatureStatus::Valid { .. }) { Tone::Info } else { Tone::Warn };
            (tone, "Добавлено", entry, None, *detected_at)
        }
        BaselineDiff::Modified { before, after, detected_at } => (Tone::Warn, "Изменено", after, Some(before), *detected_at),
        BaselineDiff::Removed { entry, detected_at } => (Tone::Neutral, "Удалено", entry, None, *detected_at),
    };
    let mut col = div()
        .flex()
        .flex_col()
        .gap_1()
        .p_3()
        .rounded_md()
        .bg(c.bg_surface)
        .border_1()
        .border_color(c.border_subtle)
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(widgets::badge(c, tone, label))
                .child(div().flex_1().min_w_0().truncate().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).child(format::task_leaf(&entry.name).to_owned()))
                .child(div().text_xs().text_color(c.text_muted).child(format::ago(at, now))),
        )
        .child(entry_fields(c, entry));
    if let Some(b) = before
        && b.command != entry.command
    {
        col = col.child(widgets::field(c, "Было", b.command.clone()).text_color(c.text_muted));
    }
    col
}

fn entry_fields(c: &ThemeColors, e: &AutorunEntry) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(widgets::field(c, "Где", format::autorun_location(&e.location)))
        .children(format::task_folder(&e.name).map(|f| widgets::field(c, "Папка задания", f.to_owned())))
        .child(widgets::field(c, "Команда", e.command.clone()))
        .child(widgets::field(c, "Подпись", format::signature(&e.signature)))
        .children(e.sha256.map(|h| widgets::field(c, "SHA-256", h.to_string())))
}
