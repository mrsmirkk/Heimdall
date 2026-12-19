//! «Обзор»: состояние защиты, ресурсы службы, фиды и последние тревоги.

use gpui::{div, prelude::*, px, AnyElement, Context, SharedString};
use heimdall_core::alert::{AlertAction, SecurityAlert, Severity};
use heimdall_core::ipc::ProcessAction;

use super::{Confirm, MainView};
use crate::app::{now, AppState};
use crate::format;
use crate::theme::ThemeColors;
use crate::widgets::{self, Tone};

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let _ = view;
    let now = now();
    let mut top = div().flex().gap_3();

    match &state.status {
        None => top = top.child(widgets::card(c).flex_1().child(widgets::muted(c, "Получение статуса…"))),
        Some(st) => {
            let (tone, title) = if st.protection_active {
                (Tone::Safe, "Защита активна")
            } else {
                (Tone::Danger, "Защита выключена")
            };
            let uptime = now.duration_since(st.started_at).map(format::duration).unwrap_or_default();
            top = top
                .child(
                    widgets::card(c)
                        .flex_1()
                        .child(div().flex().items_center().gap_2().child(div().size(px(10.)).rounded_full().bg(tone.color(c))).child(widgets::heading(c, title)))
                        .child(widgets::field(c, "Версия службы", st.daemon_version.clone()))
                        .child(widgets::field(c, "Работает", uptime))
                        .child(widgets::field(
                            c,
                            "Ресурсы службы",
                            format!(
                                "CPU {:.1}% · память {} · диск {}",
                                st.resources.cpu_percent,
                                format::bytes(st.resources.memory_bytes),
                                format::bytes(st.resources.disk_bytes)
                            ),
                        )),
                )
                .child(counter(c, "Новые тревоги", st.unacknowledged_alerts, Tone::Warn))
                .child(counter(c, "Изменения автозагрузки", st.baseline_changes, Tone::Info))
                .child(counter(c, "В карантине", st.quarantine_items, Tone::Neutral));
        }
    }

    let feeds = state.status.as_ref().map(|st| {
        let mut card = widgets::card(c).child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(widgets::heading(c, "Фиды угроз"))
                .child(
                    widgets::button(c, "feeds-update", "Обновить сейчас", Tone::Neutral)
                        .on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.update_feeds(cx)))),
                ),
        );
        if st.feeds.is_empty() {
            card = card.child(widgets::muted(c, "Фиды ещё не загружались"));
        }
        for f in &st.feeds {
            let (tone, status) = match (&f.last_error, f.last_success) {
                (Some(e), _) => (Tone::Danger, e.clone()),
                (None, Some(t)) => (Tone::Safe, format!("обновлён {}", format::ago(t, now))),
                (None, None) => (Tone::Neutral, "ещё не загружался".into()),
            };
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .text_sm()
                    .child(div().size(px(8.)).flex_shrink_0().rounded_full().bg(tone.color(c)))
                    .child(div().w(px(200.)).flex_shrink_0().text_color(c.text_primary).child(f.source_id.clone()))
                    .child(div().w(px(110.)).flex_shrink_0().text_color(c.text_muted).child(format!("{} записей", f.item_count)))
                    .child(div().flex_1().min_w_0().truncate().text_color(c.text_muted).child(status)),
            );
        }
        card
    });

    let alerts: Vec<&SecurityAlert> = state.alerts.iter().take(100).collect();
    let mut list = div().flex().flex_col().gap_2();
    if alerts.is_empty() {
        list = list.child(widgets::empty_state(c, "Тревог нет"));
    }
    for (i, a) in alerts.into_iter().enumerate() {
        list = list.child(alert_row(c, a, i, now, cx));
    }

    div()
        .id("overview")
        .flex()
        .flex_col()
        .gap_3()
        .size_full()
        .overflow_y_scroll()
        .child(top)
        .children(feeds)
        .child(widgets::card(c).child(widgets::heading(c, "Тревоги")).child(list))
        .into_any_element()
}

fn counter(c: &ThemeColors, label: &str, value: u32, tone: Tone) -> impl IntoElement {
    let color = if value > 0 { tone.color(c) } else { c.text_primary };
    widgets::card(c)
        .w(px(150.))
        .child(div().text_2xl().font_weight(gpui::FontWeight::SEMIBOLD).text_color(color).child(value.to_string()))
        .child(widgets::muted(c, label.to_owned()))
}

fn alert_row(c: &ThemeColors, a: &SecurityAlert, i: usize, now: heimdall_core::time::Timestamp, cx: &Context<MainView>) -> impl IntoElement {
    let tone = match a.severity {
        Severity::Info => Tone::Info,
        Severity::Warning => Tone::Warn,
        Severity::Critical => Tone::Danger,
    };
    let id = a.id;
    let mut meta = vec![format::alert_kind(a.kind).to_owned(), format::ago(a.last_seen, now)];
    if a.count > 1 {
        meta.push(format!("повторов: {}", a.count));
    }
    if let Some(score) = a.risk_score {
        meta.push(format!("риск {score}"));
    }
    if let Some(r) = a.remote {
        meta.push(r.to_string());
    }

    let mut actions = div().flex().gap_2();
    if let Some(pid) = a.pid {
        actions = actions.child(
            widgets::button(c, SharedString::from(format!("alert-open-{i}")), "Процесс", Tone::Neutral)
                .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.open_process(pid, cx)))),
        );
        if a.actions.contains(&AlertAction::Freeze) {
            actions = actions.child(
                widgets::button(c, SharedString::from(format!("alert-freeze-{i}")), "Заморозить", Tone::Warn).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.state.update(cx, |s, cx| s.process_action(pid, ProcessAction::Freeze, cx))
                    }),
                ),
            );
        }
    }
    if a.actions.contains(&AlertAction::Quarantine)
        && !a.acknowledged
        && let Some(path) = a.process_path.clone()
    {
        actions = actions.child(
            widgets::button(c, SharedString::from(format!("alert-quarantine-{i}")), "В карантин…", Tone::Danger).on_click(
                cx.listener(move |this, _, _, cx| {
                    this.confirm = Some(Confirm::Quarantine { path: path.clone(), alert_id: Some(id) });
                    cx.notify();
                }),
            ),
        );
    }
    if !a.acknowledged {
        actions = actions.child(
            widgets::button(c, SharedString::from(format!("alert-ack-{i}")), "Прочитано", Tone::Neutral)
                .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.acknowledge(id, cx)))),
        );
    }

    div()
        .flex()
        .items_start()
        .gap_3()
        .p_3()
        .rounded_md()
        .bg(c.bg_elevated)
        .border_l_2()
        .border_color(tone.color(c))
        .when(a.acknowledged, |d| d.opacity(0.65))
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
                        .child(widgets::badge(c, tone, format::severity(a.severity)))
                        .child(div().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).truncate().child(a.title.clone())),
                )
                .child(div().text_sm().text_color(c.text_muted).child(a.details.clone()))
                .child(div().text_xs().text_color(c.text_muted).child(meta.join(" · "))),
        )
        .child(actions)
}
