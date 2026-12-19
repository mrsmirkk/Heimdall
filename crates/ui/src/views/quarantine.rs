//! «Карантин»: убранные файлы, восстановление и удаление навсегда.

use gpui::{div, prelude::*, px, AnyElement, Context, SharedString};
use heimdall_core::quarantine::QuarantineEntry;

use super::{Confirm, MainView};
use crate::app::{now, AppState};
use crate::format;
use crate::icons::Icon;
use crate::theme::ThemeColors;
use crate::widgets::{self, Tone};

pub fn render(_view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let active = state.quarantine.iter().filter(|e| e.is_active()).count();
    let intro = widgets::card(c)
        .child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(widgets::icon_tile(c, Icon::Archive, Tone::Accent, 40.))
                .child(widgets::heading(c, format!("Файлов в карантине: {active}"))),
        )
        .child(widgets::muted(
            c,
            "Файл в карантине удалён со своего места и хранится зашифрованным в каталоге службы: \
             его нельзя запустить, а другие антивирусы его не трогают. Свои файлы вы можете \
             восстановить или удалить сами, чужие — только администратор. В карантин можно убрать \
             лишь то, что ваша учётная запись и так могла бы удалить.",
        ));

    let mut list = widgets::card(c).child(widgets::card_header(c, Icon::List, "Записи", None));
    if state.quarantine.is_empty() {
        list = list.child(widgets::empty_state(c, "Карантин пуст"));
    }
    for (i, e) in state.quarantine.iter().enumerate() {
        list = list.child(entry_row(c, e, i, cx));
    }

    div()
        .id("quarantine")
        .flex()
        .flex_col()
        .gap_3()
        .size_full()
        .overflow_y_scroll()
        .child(intro)
        .child(list)
        .into_any_element()
}

fn entry_row(c: &ThemeColors, e: &QuarantineEntry, i: usize, cx: &Context<MainView>) -> impl IntoElement {
    let name = e.original_path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let now = now();
    let mut meta = vec![format::ago(e.quarantined_at, now), format::bytes(e.size)];
    if let Some(by) = &e.quarantined_by {
        meta.push(by.clone());
    }
    let (id, path) = (e.id, e.original_path.clone());

    let mut actions = div().flex().gap_2();
    if e.is_active() {
        actions = actions
            .child(
                widgets::button_icon(c, SharedString::from(format!("q-restore-{i}")), Icon::Undo, "Восстановить…", Tone::Neutral).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.confirm = Some(Confirm::Restore { id, path: path.clone() });
                        cx.notify();
                    }),
                ),
            )
            .child(
                widgets::button_icon(c, SharedString::from(format!("q-delete-{i}")), Icon::Trash, "Удалить…", Tone::Danger).on_click(
                    cx.listener({
                        let name = name.clone();
                        move |this, _, _, cx| {
                            this.confirm = Some(Confirm::DeleteQuarantine { id, name: name.clone() });
                            cx.notify();
                        }
                    }),
                ),
            );
    }

    div()
        .flex()
        .items_start()
        .gap_3()
        .p_4()
        .rounded(px(widgets::RADIUS_CARD - 2.))
        .bg(c.bg_base)
        .border_1()
        .border_color(c.border_subtle)
        .when(!e.is_active(), |d| d.opacity(0.65))
        .child(widgets::icon_tile(c, Icon::File, if e.is_active() { Tone::Warn } else { Tone::Neutral }, 36.))
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .gap_1()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(div().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).truncate().child(name))
                        .children(e.restored_at.map(|t| widgets::badge(c, Tone::Neutral, format!("восстановлен {}", format::ago(t, now))))),
                )
                .child(widgets::path_line(c, e.original_path.display().to_string()))
                .child(div().text_xs().text_color(c.text_muted).child(format!("Причина: {}", e.reason)))
                .child(div().text_xs().text_color(c.text_muted).child(format!("{} · SHA-256 {}", meta.join(" · "), e.sha256))),
        )
        .child(actions)
}
