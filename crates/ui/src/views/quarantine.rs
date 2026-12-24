//! «Карантин»: убранные файлы, восстановление и удаление навсегда.

use gpui::{div, prelude::*, px, AnyElement, Context, SharedString};
use heimdall_core::quarantine::QuarantineEntry;

use super::{Confirm, MainView};
use crate::app::{now, AppState};
use crate::format;
use crate::icons::Icon;
use crate::theme::ThemeColors;
use crate::widgets::{self, Tone};

use heimdall_core::i18n::t;
use heimdall_core::tr;
pub fn render(_view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let active = state.quarantine.iter().filter(|e| e.is_active()).count();
    let intro = widgets::card(c)
        .child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(widgets::icon_tile(c, Icon::Archive, Tone::Accent, 40.))
                .child(widgets::heading(c, tr!("Файлов в карантине: {active}", "Files in quarantine: {active}"))),
        )
        .child(widgets::muted(
            c,
            t("Файл в карантине удалён со своего места и хранится зашифрованным в каталоге службы: \
             его нельзя запустить, а другие антивирусы его не трогают. Свои файлы вы можете \
             восстановить или удалить сами, чужие — только администратор. В карантин можно убрать \
             лишь то, что ваша учётная запись и так могла бы удалить.", "A quarantined file is removed from its place and stored encrypted in the service folder: it cannot be run, and other antivirus programs leave it alone. You can restore or delete your own files; other users' files need an administrator. You can only quarantine what your account could delete anyway."),
        ));

    let mut list = widgets::card(c).child(widgets::card_header(c, Icon::List, t("Записи", "Entries"), None));
    if state.quarantine.is_empty() {
        list = list.child(widgets::empty_state(c, t("Карантин пуст", "Quarantine is empty")));
    }
    for (i, e) in state.quarantine.iter().enumerate() {
        list = list.child(entry_row(c, e, i, cx));
    }

    div()
        .id("quarantine")
        .flex()
        .flex_col()
        .gap_3()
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
                widgets::button_icon(c, SharedString::from(format!("q-restore-{i}")), Icon::Undo, t("Восстановить…", "Restore…"), Tone::Neutral).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.confirm = Some(Confirm::Restore { id, path: path.clone() });
                        cx.notify();
                    }),
                ),
            )
            .child(
                widgets::button_icon(c, SharedString::from(format!("q-delete-{i}")), Icon::Trash, t("Удалить…", "Delete…"), Tone::Danger).on_click(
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
        .rounded(if c.glass { widgets::inset_radius(c) } else { px(widgets::RADIUS_CARD - 2.) })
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
                        .children(e.restored_at.map(|t| widgets::badge(c, Tone::Neutral, tr!("восстановлен {}", "restored {}", format::ago(t, now))))),
                )
                .child(widgets::path_line(c, e.original_path.display().to_string()))
                .child(div().text_xs().text_color(c.text_muted).child(tr!("Причина: {}", "Reason: {}", e.reason)))
                .child(div().text_xs().text_color(c.text_muted).child(format!("{} · SHA-256 {}", meta.join(" · "), e.sha256))),
        )
        .child(actions)
}
