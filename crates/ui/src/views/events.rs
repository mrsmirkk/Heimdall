//! «События»: журнал тревог защиты. Слева — список (виртуальный, с ползунком для
//! быстрой прокрутки), справа — подробности и действия по выбранной тревоге.
//!
//! Просмотренные тревоги отмечаются прочитанными сами: строка, пробывшая на экране
//! активного окна [`READ_AFTER`], считается прочитанной. Исключение — замороженный
//! процесс: решение за пользователем, и тревога ждёт его, пока он не выберет.

use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, Instant};

use gpui::{div, prelude::*, px, uniform_list, AnyElement, Context, SharedString, UniformListScrollHandle, Window};
use heimdall_core::alert::{AlertAction, AlertKind, SecurityAlert, Severity};
use heimdall_core::ipc::ProcessAction;
use heimdall_core::time::Timestamp;
use uuid::Uuid;

use super::{Confirm, MainView};
use crate::app::{now, AppState, Screen};
use crate::format;
use crate::icons::Icon;
use crate::theme::ThemeColors;
use crate::widgets::{self, ScrollbarState, Tone};

use heimdall_core::i18n::t;
use heimdall_core::tr;
const ROW_H: f32 = 60.;
/// Сколько непрочитанная строка должна провисеть на экране, чтобы стать прочитанной.
const READ_AFTER: Duration = Duration::from_millis(1200);
const TICK: Duration = Duration::from_millis(400);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Filter {
    #[default]
    All,
    Threats,
    Warnings,
    Info,
}

impl Filter {
    const ALL: [Filter; 4] = [Filter::All, Filter::Threats, Filter::Warnings, Filter::Info];

    fn label(self) -> &'static str {
        match self {
            Filter::All => t("Все", "All"),
            Filter::Threats => t("Угрозы", "Threats"),
            Filter::Warnings => t("Предупреждения", "Warnings"),
            Filter::Info => t("Сведения", "Info"),
        }
    }

    fn accepts(self, a: &SecurityAlert) -> bool {
        match self {
            Filter::All => true,
            Filter::Threats => a.severity == Severity::Critical,
            Filter::Warnings => a.severity == Severity::Warning,
            Filter::Info => a.severity == Severity::Info,
        }
    }
}

/// Состояние вкладки, которое живёт вместе с окном.
#[derive(Default)]
pub struct EventsUi {
    pub filter: Filter,
    scroll: UniformListScrollHandle,
    scrollbar: ScrollbarState,
    /// Непрочитанные тревоги, видимые сейчас в списке, и с какого момента.
    visible_since: HashMap<Uuid, Instant>,
}

/// Тревога ждёт решения пользователя: процесс заморожен защитой на лету.
pub fn needs_decision(a: &SecurityAlert) -> bool {
    !a.acknowledged && a.actions.contains(&AlertAction::Resume)
}

fn tone(s: Severity) -> Tone {
    match s {
        Severity::Info => Tone::Info,
        Severity::Warning => Tone::Warn,
        Severity::Critical => Tone::Danger,
    }
}

fn severity_icon(s: Severity) -> Icon {
    match s {
        Severity::Info => Icon::Info,
        Severity::Warning => Icon::AlertTriangle,
        Severity::Critical => Icon::ShieldAlert,
    }
}

/// Таймер автоматического прочтения: пока окно существует.
pub fn start_auto_read(window: &mut Window, cx: &mut Context<MainView>) {
    cx.spawn_in(window, async move |this, cx| {
        loop {
            cx.background_executor().timer(TICK).await;
            let alive = this.update_in(cx, |view, window, cx| view.auto_read(window.is_window_active(), cx));
            if alive.is_err() {
                break;
            }
        }
    })
    .detach();
}

impl MainView {
    fn auto_read(&mut self, active: bool, cx: &mut Context<Self>) {
        if self.state.read(cx).screen != Screen::Events {
            self.events.visible_since.clear();
            return;
        }
        let now = Instant::now();
        if !active {
            // Окно в фоне — на него не смотрят: отсчёт начнётся заново.
            self.events.visible_since.values_mut().for_each(|t| *t = now);
            return;
        }
        let due: Vec<Uuid> =
            self.events.visible_since.iter().filter(|(_, t)| now.duration_since(**t) >= READ_AFTER).map(|(id, _)| *id).collect();
        if due.is_empty() {
            return;
        }
        for id in &due {
            self.events.visible_since.remove(id);
        }
        self.state.update(cx, |s, cx| s.acknowledge_many(due, cx));
    }

    /// Вызывается при отрисовке видимых строк: запоминает, какие непрочитанные
    /// тревоги на экране, и забывает ушедшие из вида.
    fn note_visible(&mut self, rows: &[SecurityAlert]) {
        let now = Instant::now();
        let seen = &mut self.events.visible_since;
        seen.retain(|id, _| rows.iter().any(|a| a.id == *id && !a.acknowledged));
        for a in rows.iter().filter(|a| !a.acknowledged && !needs_decision(a)) {
            seen.entry(a.id).or_insert(now);
        }
    }
}

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let now = now();
    let filter = view.events.filter;
    let rows: Rc<Vec<SecurityAlert>> = Rc::new(state.alerts.iter().filter(|a| filter.accepts(a)).cloned().collect());
    let unread = state.alerts.iter().filter(|a| !a.acknowledged && !needs_decision(a)).count();
    let selected = state.selected_alert.and_then(|id| state.alerts.iter().find(|a| a.id == id));

    let mut tabs = widgets::segmented(c, "events-filters");
    for f in Filter::ALL {
        tabs = tabs.child(widgets::segment(c, SharedString::from(format!("events-filter-{f:?}")), f.label(), f == filter).on_click(
            cx.listener(move |this, _, _, cx| {
                this.events.filter = f;
                this.events.scroll.scroll_to_item(0, gpui::ScrollStrategy::Top);
                cx.notify();
            }),
        ));
    }

    // При открытой панели подробностей список узкий: шапка переносится, счётчик скрыт.
    let header = div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap_3()
        .px_4()
        .py_3()
        .border_b_1()
        .border_color(c.border_subtle)
        .child(tabs)
        .child(div().flex_1())
        .when(selected.is_none(), |d| d.child(widgets::badge(c, Tone::Neutral, tr!("{} из {}", "{} of {}", rows.len(), state.alerts.len()))))
        .when(unread > 0, |d| {
            d.child(widgets::small_button_icon(c, "events-read-all", Icon::CheckCircle, t("Прочитать все", "Mark all read"), Tone::Neutral).on_click(
                cx.listener(|this, _, _, cx| {
                    this.state.update(cx, |s, cx| {
                        let ids = s.alerts.iter().filter(|a| !a.acknowledged && !needs_decision(a)).map(|a| a.id).collect();
                        s.acknowledge_many(ids, cx);
                    })
                }),
            ))
        })
        .when(!state.alerts.is_empty(), |d| {
            d.child(widgets::small_button_icon(c, "events-clear", Icon::Trash, t("Очистить историю", "Clear history"), Tone::Neutral).on_click(
                cx.listener(|this, _, _, cx| this.request_clear(super::ClearTarget::Alerts, cx)),
            ))
        });

    let body: AnyElement = if rows.is_empty() {
        widgets::empty_state(c, if state.alerts.is_empty() { t("Событий нет — всё спокойно", "No events: all quiet") } else { t("В этой категории событий нет", "No events in this category") })
    } else {
        let list_rows = Rc::clone(&rows);
        let row_colors = *c;
        let selected_id = state.selected_alert;
        let list = uniform_list(
            "events",
            rows.len(),
            cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                let visible = &list_rows[range.clone()];
                this.note_visible(visible);
                visible
                    .iter()
                    .enumerate()
                    .map(|(i, a)| row(&row_colors, a, range.start + i, selected_id == Some(a.id), now, cx))
                    .collect::<Vec<_>>()
            }),
        )
        .track_scroll(&view.events.scroll)
        .size_full();
        let handle = view.events.scroll.0.borrow().base_handle.clone();
        div()
            .relative()
            .flex_1()
            .min_h_0()
            .when(c.glass, |d| d.mb(px(12.)))
            .child(list)
            .child(widgets::scrollbar(c, handle, view.events.scrollbar.clone()))
            .into_any_element()
    };

    let table = widgets::table_card(c).flex_1().min_w_0().child(header).child(body);
    // Узкое окно: подробности вместо списка (закрываются крестиком).
    let stacked = view.stacked() && selected.is_some();
    let mut layout = div().flex().gap_3().size_full();
    if !stacked {
        layout = layout.child(table);
    }
    if let Some(a) = selected {
        layout = layout.child(details_panel(c, a, now, stacked, cx));
    }
    layout.into_any_element()
}

fn row(c: &ThemeColors, a: &SecurityAlert, ix: usize, selected: bool, now: Timestamp, cx: &Context<MainView>) -> AnyElement {
    let id = a.id;
    let unread = !a.acknowledged;
    let decision = needs_decision(a);
    let tone = tone(a.severity);
    let hover = c.bg_hover();
    let mut meta = vec![format::alert_kind(a.kind).to_owned(), format::ago(a.last_seen, now)];
    if a.count > 1 {
        meta.push(tr!("повторов: {}", "repeats: {}", a.count));
    }
    div()
        .id(("alert", ix))
        .w_full()
        .h(px(ROW_H))
        .flex()
        .items_center()
        .gap_3()
        .pl_3()
        // Справа — место под ползунок прокрутки.
        .pr(px(22.))
        .cursor_pointer()
        .border_b_1()
        .border_color(c.border_subtle.fade(0.5))
        .when(selected, |d| d.bg(c.bg_selected()))
        .when(!selected, |d| d.hover(move |s| s.bg(hover)))
        .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.select_alert(Some(id), cx))))
        // Точка «новое» — как в почте; место под неё есть всегда, чтобы строки не прыгали.
        .child(div().w(px(8.)).flex_shrink_0().flex().justify_center().when(unread, |d| d.child(widgets::dot(c.accent, 7.))))
        .child(widgets::icon_tile(c, severity_icon(a.severity), if unread { tone } else { Tone::Neutral }, 32.))
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .gap(px(2.))
                .child(
                    div()
                        .text_sm()
                        .truncate()
                        .text_color(if unread { c.text_primary } else { c.text_muted })
                        .when(unread, |d| d.font_weight(gpui::FontWeight::SEMIBOLD))
                        .child(format::compact_title(&a.title)),
                )
                .child(div().text_xs().truncate().text_color(c.text_muted).child(meta.join(" · "))),
        )
        .when(decision, |d| d.child(widgets::badge(c, Tone::Danger, t("Ждёт решения", "Awaiting decision"))))
        .when(unread && !decision, |d| d.child(widgets::badge(c, tone, format::severity(a.severity))))
        .into_any_element()
}

/// «20.12.2026 13:15 (2 ч назад)».
fn stamp(t: Timestamp, now: Timestamp) -> String {
    format!("{} ({})", format::datetime(t), format::ago(t, now))
}

fn details_panel(c: &ThemeColors, a: &SecurityAlert, now: Timestamp, full: bool, cx: &Context<MainView>) -> AnyElement {
    let short = format::compact_title(&a.title);
    let id = a.id;
    let tone = tone(a.severity);
    let decision = needs_decision(a);
    let close = widgets::ghost_icon_button(c, "alert-close", Icon::X, 28.)
        .on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.select_alert(None, cx))));

    let mut actions = div().flex().flex_wrap().gap_2();
    if let (true, Some(pid)) = (decision, a.pid) {
        let name = a.process_path.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        actions = actions
            .child(widgets::small_button_solid(c, "alert-kill", Icon::XCircle, t("Завершить", "End"), Tone::Danger).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.confirm = Some(Confirm::Kill { pid, name: name.clone(), alert_id: Some(id) });
                    cx.notify();
                },
            )))
            .child(widgets::small_button_icon(c, "alert-resume", Icon::Undo, t("Возобновить", "Resume"), Tone::Neutral).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.state.update(cx, |s, cx| {
                        s.process_action(pid, ProcessAction::Resume, cx);
                        s.acknowledge(id, cx);
                    })
                },
            )));
    } else if let Some(pid) = a.pid
        && a.actions.contains(&AlertAction::Freeze)
    {
        actions = actions.child(widgets::small_button_icon(c, "alert-freeze", Icon::Stop, t("Заморозить", "Freeze"), Tone::Neutral).on_click(
            cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.process_action(pid, ProcessAction::Freeze, cx))),
        ));
    }
    // Кнопка карантина живёт, пока файл на месте: прочтение тревоги её не убирает.
    if a.actions.contains(&AlertAction::Quarantine)
        && let Some(path) = a.process_path.clone()
        && path.exists()
    {
        actions = actions.child(widgets::small_button_solid(c, "alert-quarantine", Icon::Lock, t("В карантин", "Quarantine"), Tone::Danger).on_click(
            cx.listener(move |this, _, _, cx| {
                this.confirm = Some(Confirm::Quarantine { path: path.clone(), alert_id: Some(id) });
                cx.notify();
            }),
        ));
    }
    if let Some(pid) = a.pid {
        actions = actions.child(widgets::small_button_icon(c, "alert-open", Icon::Activity, t("Процесс", "Process"), Tone::Neutral).on_click(
            cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.open_process(pid, cx))),
        ));
    }
    if a.kind == AlertKind::Firewall {
        actions = actions.child(widgets::small_button_icon(c, "alert-firewall", Icon::Globe, t("Параметры брандмауэра", "Firewall settings"), Tone::Neutral).on_click(
            cx.listener(|this, _, _, cx| {
                this.network_tab = super::network::Tab::Firewall;
                this.state.update(cx, |s, cx| s.navigate(crate::app::Screen::Network, cx));
            }),
        ));
    }
    if decision {
        actions = actions.child(widgets::small_button_icon(c, "alert-keep", Icon::CheckCircle, t("Оставить замороженным", "Keep frozen"), Tone::Neutral).on_click(
            cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.acknowledge(id, cx))),
        ));
    }

    let label_w = 112.;
    let mut fields = div().flex().flex_col().gap_1();
    fields = fields.child(widgets::field_w(c, t("Тип", "Type"), format::alert_kind(a.kind), label_w));
    fields = fields.child(widgets::field_w(c, t("Впервые", "First seen"), stamp(a.first_seen, now), label_w));
    if a.count > 1 {
        fields = fields
            .child(widgets::field_w(c, t("Последний раз", "Last seen"), stamp(a.last_seen, now), label_w))
            .child(widgets::field_w(c, t("Повторов", "Repeats"), a.count.to_string(), label_w));
    }
    if let Some(score) = a.risk_score {
        fields = fields.child(widgets::field_w(c, t("Балл риска", "Risk score"), score.to_string(), label_w));
    }
    if let Some(pid) = a.pid {
        fields = fields.child(widgets::field_w(c, "PID", pid.to_string(), label_w));
    }
    if let Some(r) = a.remote {
        fields = fields.child(widgets::field_w(c, t("Адрес", "Address"), r.to_string(), label_w));
    }

    let details = div().flex().flex_col().gap_1().children(a.details.lines().filter(|l| !l.trim().is_empty()).map(|line| {
        let line = line.trim().to_owned();
        if widgets::looks_like_path(&line) {
            widgets::path_line(c, line).text_sm()
        } else {
            div().text_sm().text_color(c.text_primary).child(line)
        }
    }));

    widgets::panel_width(widgets::card(c), full)
        .id("alert-details")
        .h_full()
        .overflow_y_scroll()
        .child(
            div()
                .flex()
                .items_start()
                .gap_3()
                .child(widgets::icon_tile(c, severity_icon(a.severity), tone, 40.))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w_0()
                        .gap_1()
                        .child(div().text_base().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(short.clone()))
                        .child(
                            div()
                                .flex()
                                .gap_2()
                                .child(widgets::badge(c, tone, format::severity(a.severity)))
                                .when(decision, |d| d.child(widgets::badge(c, Tone::Danger, t("Ждёт решения", "Awaiting decision")))),
                        ),
                )
                .child(close),
        )
        .child(details)
        .child(actions)
        .child(widgets::divider(c))
        .child(fields)
        // Полный путь задания, сокращённого в заголовке.
        .when(short != a.title, |d| {
            d.child(widgets::field_block(c, t("Задание", "Task"), a.title.split_once(": ").map_or(a.title.as_str(), |(_, t)| t).to_owned()))
        })
        .children(a.process_path.as_ref().map(|p| widgets::field_block(c, t("Файл", "File"), p.to_string_lossy().into_owned())))
        .children(a.sha256.map(|h| widgets::field_block(c, "SHA-256", h.to_string())))
        .when(!a.rule_ids.is_empty(), |d| d.child(widgets::field_block(c, t("Сработавшие правила", "Triggered rules"), a.rule_ids.join(", "))))
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use heimdall_core::alert::DedupKey;

    fn alert(severity: Severity, actions: Vec<AlertAction>) -> SecurityAlert {
        let mut a = SecurityAlert::new(severity, AlertKind::PotentialMiner, "t", DedupKey::Custom("t".into()), Timestamp(0));
        a.actions = actions;
        a
    }

    #[test]
    fn frozen_process_waits_for_decision() {
        let mut frozen = alert(Severity::Critical, vec![AlertAction::Kill, AlertAction::Resume]);
        assert!(needs_decision(&frozen));
        frozen.acknowledged = true;
        assert!(!needs_decision(&frozen));
        assert!(!needs_decision(&alert(Severity::Warning, vec![AlertAction::Quarantine])));
    }

    #[test]
    fn filters_split_by_severity() {
        let all = [alert(Severity::Critical, vec![]), alert(Severity::Warning, vec![]), alert(Severity::Info, vec![])];
        for (f, n) in [(Filter::All, 3), (Filter::Threats, 1), (Filter::Warnings, 1), (Filter::Info, 1)] {
            assert_eq!(all.iter().filter(|a| f.accepts(a)).count(), n, "{f:?}");
        }
    }
}
