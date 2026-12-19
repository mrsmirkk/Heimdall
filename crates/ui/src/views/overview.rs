//! «Обзор»: состояние защиты, ресурсы службы, фиды и последние тревоги.

use gpui::{div, prelude::*, px, AnyElement, Context, SharedString};
use heimdall_core::alert::{AlertAction, SecurityAlert, Severity};
use heimdall_core::ipc::{DaemonStatus, ProcessAction};
use heimdall_core::scan::ScanTarget;
use heimdall_core::time::Timestamp;

use super::{Confirm, MainView};
use crate::app::{now, AppState, Screen, LOAD_HISTORY};
use crate::icons::{icon, Icon};
use crate::format;
use crate::theme::ThemeColors;
use crate::widgets::{self, Tone};

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let _ = view;
    let now = now();

    let unread: Vec<&SecurityAlert> = state.alerts.iter().filter(|a| !a.acknowledged).collect();
    let critical = unread.iter().filter(|a| a.severity == Severity::Critical).count();
    let warnings = unread.iter().filter(|a| a.severity == Severity::Warning).count();

    let alerts: Vec<&SecurityAlert> = state.alerts.iter().take(100).collect();
    let mut list = div().flex().flex_col();
    if alerts.is_empty() {
        list = list.child(widgets::empty_state(c, "Событий нет — всё спокойно"));
    }
    for (i, a) in alerts.into_iter().enumerate() {
        if i > 0 {
            list = list.child(widgets::divider(c));
        }
        list = list.child(alert_row(c, a, i, now, cx));
    }

    div()
        .id("overview")
        .flex()
        .flex_col()
        .gap_4()
        .size_full()
        .overflow_y_scroll()
        .child(hero(c, state, critical, warnings, now, cx))
        .children(state.status.as_ref().map(|st| monitor_card(c, state, st, cx)))
        .children(state.status.as_ref().map(|st| tiles(c, state, st, now, cx)))
        .child(
            widgets::card(c)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .child(widgets::icon_tile(c, Icon::Bell, Tone::Accent, 32.))
                        .child(div().flex_1().child(widgets::heading(c, "События")))
                        .when(!unread.is_empty(), |d| {
                            d.child(widgets::badge(c, Tone::Warn, format!("непрочитанных: {}", unread.len())))
                        }),
                )
                .child(list),
        )
        .children(state.status.as_ref().map(|st| feeds_card(c, st, now, cx)))
        .into_any_element()
}

/// Главный блок: общий вердикт, как в Defender/Malwarebytes.
fn hero(c: &ThemeColors, state: &AppState, critical: usize, warnings: usize, now: Timestamp, cx: &Context<MainView>) -> impl IntoElement {
    let feed_error = state.status.as_ref().is_some_and(|st| st.feeds.iter().any(|f| f.last_error.is_some()));
    let (tone, ic, title, text): (Tone, Icon, &str, String) = match &state.status {
        None => (Tone::Neutral, Icon::Shield, "Получение состояния…", "Ждём ответа службы".into()),
        Some(st) if !st.realtime.enabled => (
            Tone::Danger,
            Icon::ShieldOff,
            "Защита на лету выключена",
            "Запускаемые программы и новые файлы не проверяются автоматически".into(),
        ),
        Some(st) if !st.protection_active => (
            Tone::Danger,
            Icon::ShieldOff,
            "Защита на лету не работает",
            st.realtime.problems.first().cloned().unwrap_or_else(|| "Источники событий не запустились — проверьте службу Heimdall".into()),
        ),
        Some(_) if critical > 0 => (
            Tone::Danger,
            Icon::ShieldAlert,
            "Обнаружены угрозы",
            format!("{} — требуется ваше решение", plural(critical, "критическое событие", "критических события", "критических событий")),
        ),
        Some(_) if warnings > 0 => (
            Tone::Warn,
            Icon::ShieldAlert,
            "Требуется внимание",
            format!("{} — просмотрите их ниже", plural(warnings, "новое предупреждение", "новых предупреждения", "новых предупреждений")),
        ),
        Some(_) if feed_error => (
            Tone::Warn,
            Icon::ShieldAlert,
            "Базы угроз не обновлены",
            "Защита работает, но часть источников недоступна — подробности ниже".into(),
        ),
        Some(_) => (
            Tone::Safe,
            Icon::ShieldCheck,
            "Компьютер защищён",
            "Защита на лету и мониторинг работают, новых угроз нет".into(),
        ),
    };
    let color = tone.color(c);
    let meta = state.status.as_ref().map(|st| {
        let rt = if st.realtime.active() {
            format!("Защита на лету: проверено файлов {} · ", format::count(st.realtime.files_scanned))
        } else {
            String::new()
        };
        format!(
            "{rt}Служба {} · работает {}",
            st.daemon_version,
            now.duration_since(st.started_at).map(format::duration).unwrap_or_default()
        )
    });
    let realtime_off = state.status.as_ref().is_some_and(|st| !st.realtime.enabled) && state.daemon_config.is_some();
    let scanning = state.scan_running();

    div()
        .relative()
        .overflow_hidden()
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap_5()
        .pl_8()
        .pr_6()
        .py_6()
        .rounded(px(widgets::RADIUS_CARD))
        .bg(c.bg_surface)
        .border_1()
        .border_color(c.border_subtle)
        .shadow_xs()
        // Цвет статуса — только полоса слева и сам щит.
        .child(div().absolute().left_0().top_0().bottom_0().w(px(4.)).bg(color))
        .child(icon(ic, 56., color))
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .gap_1()
                .child(div().text_size(px(24.)).font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(title))
                .child(div().text_sm().text_color(c.text_primary).child(text))
                .children(meta.map(|m| div().pt_1().text_xs().text_color(c.text_muted).child(m))),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .flex_shrink_0()
                .gap_2()
                .when(realtime_off, |d| {
                    d.child(widgets::button_icon(c, "hero-realtime", Icon::ShieldCheck, "Включить защиту", Tone::Accent).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.state.update(cx, |s, cx| {
                                s.update_daemon_config("Защита на лету включена", cx, |d| d.realtime.enabled = true)
                            })
                        }),
                    ))
                })
                .child(
                    widgets::button_icon(
                        c,
                        "hero-scan",
                        Icon::Scan,
                        if scanning { "Идёт проверка…" } else { "Быстрая проверка" },
                        if realtime_off { Tone::Neutral } else { Tone::Accent },
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.update(cx, |s, cx| {
                            if !s.scan_running() {
                                s.start_scan(ScanTarget::Quick, cx);
                            }
                            s.navigate(Screen::Scanner, cx);
                        })
                    })),
                )
                .child(
                    widgets::button_icon(c, "hero-feeds", Icon::Refresh, "Обновить базы", Tone::Neutral)
                        .on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.update_feeds(cx)))),
                ),
        )
}

/// Мониторинг в реальном времени: живой график загрузки и текущие цифры.
fn monitor_card(c: &ThemeColors, state: &AppState, st: &DaemonStatus, cx: &Context<MainView>) -> impl IntoElement {
    let (tone, status) = if st.protection_active { (Tone::Safe, "Включён") } else { (Tone::Danger, "Выключен") };
    let last = state.load.back().copied();
    let values: Vec<f32> = state.load.iter().map(|s| s.cpu).collect();
    let warming_up = values.len() < 8;
    let scale = chart_scale(values.iter().copied().fold(0.0, f32::max));
    let stat = |label: &'static str, value: String| {
        div()
            .flex()
            .flex_col()
            .items_end()
            .min_w(px(84.))
            .child(div().text_xl().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(value))
            .child(div().text_xs().text_color(c.text_muted).child(label))
    };
    let hover = c.border_subtle.mix(c.text_primary, 0.3);
    let gridline = |top: f32| div().absolute().left_0().right_0().top(px(top)).h(px(1.)).bg(c.border_subtle.with_alpha(0.6));
    let chart_h = 112.;

    div()
        .id("monitor")
        .flex()
        .flex_col()
        .gap_4()
        .p_5()
        .rounded(px(widgets::RADIUS_CARD))
        .bg(c.bg_surface)
        .border_1()
        .border_color(c.border_subtle)
        .shadow_xs()
        .cursor_pointer()
        .hover(move |s| s.border_color(hover))
        .on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.navigate(Screen::Processes, cx))))
        .child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(widgets::icon_tile(c, Icon::Activity, Tone::Accent, 40.))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .gap(px(2.))
                        .child(div().text_base().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child("Мониторинг"))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .text_sm()
                                .text_color(c.text_primary)
                                .child(widgets::dot(tone.color(c), 7.))
                                .child(status),
                        ),
                )
                .child(stat("Загрузка ЦП", last.map(|l| format!("{:.0}%", l.cpu)).unwrap_or_else(|| "—".into())))
                .child(stat("Процессы", last.map(|l| format::count(u64::from(l.processes))).unwrap_or_else(|| "—".into())))
                .child(stat("Соединения", last.map(|l| format::count(u64::from(l.connections))).unwrap_or_else(|| "—".into()))),
        )
        .child(
            div()
                .relative()
                .h(px(chart_h))
                .w_full()
                .child(gridline(0.))
                .child(gridline(chart_h / 2.))
                .child(gridline(chart_h - 1.))
                .child(div().absolute().inset_0().child(widgets::area_chart(values, scale, LOAD_HISTORY, c.accent)))
                .when(warming_up, |d| {
                    d.child(
                        div()
                            .absolute()
                            .inset_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(
                                div()
                                    .px_3()
                                    .py_1()
                                    .rounded_full()
                                    .bg(c.bg_surface)
                                    .border_1()
                                    .border_color(c.border_subtle)
                                    .text_xs()
                                    .text_color(c.text_muted)
                                    .child("Сбор данных…"),
                            ),
                    )
                })
                .child(
                    div()
                        .absolute()
                        .top(px(4.))
                        .left_0()
                        .text_xs()
                        .text_color(c.text_muted)
                        .child(format!("{scale:.0}%")),
                ),
        )
        .child(
            div()
                .flex()
                .justify_between()
                .text_xs()
                .text_color(c.text_muted)
                .child(format!("{} мин назад", LOAD_HISTORY * 2 / 60))
                .child("Загрузка процессора всеми процессами")
                .child("сейчас"),
        )
}

/// Верх шкалы графика: «круглое» значение с запасом над максимумом.
fn chart_scale(max: f32) -> f32 {
    [10.0, 20.0, 25.0, 40.0, 50.0, 75.0, 100.0].into_iter().find(|s| *s >= max * 1.15).unwrap_or(100.0)
}

/// Плитки «Безопасность с первого взгляда» — каждая ведёт на свой экран.
fn tiles(c: &ThemeColors, state: &AppState, st: &DaemonStatus, now: Timestamp, cx: &Context<MainView>) -> impl IntoElement {
    let scan = match &state.scan_job {
        Some(j) if j.state.is_active() => (Tone::Info, format!("Проверка: {}", format::count(j.scanned))),
        Some(j) if j.findings_total > 0 => (Tone::Danger, format!("Угроз: {}", j.findings_total)),
        Some(_) => (Tone::Safe, "Угроз нет".to_string()),
        None => (Tone::Neutral, "Не запускался".to_string()),
    };

    let autorun = if st.baseline_changes > 0 {
        (Tone::Warn, plural(st.baseline_changes as usize, "изменение", "изменения", "изменений"))
    } else {
        (Tone::Safe, "Без изменений".to_string())
    };

    let quarantine = if st.quarantine_items > 0 {
        (Tone::Neutral, plural(st.quarantine_items as usize, "файл", "файла", "файлов"))
    } else {
        (Tone::Safe, "Пусто".to_string())
    };

    let errors = st.feeds.iter().filter(|f| f.last_error.is_some()).count();
    let latest = st.feeds.iter().filter_map(|f| f.last_success).max();
    let feeds = if errors > 0 {
        (Tone::Danger, "Ошибка обновления".to_string())
    } else if let Some(t) = latest {
        (Tone::Safe, coarse_ago(t, now))
    } else {
        (Tone::Neutral, "Не загружались".to_string())
    };

    let vt = if st.vt.enabled && st.vt.key_set {
        (Tone::Safe, "Включён".to_string())
    } else if st.vt.enabled {
        (Tone::Warn, "Нет ключа API".to_string())
    } else {
        (Tone::Neutral, "Выключен".to_string())
    };

    div()
        .grid()
        .grid_cols(5)
        .gap_4()
        .child(tile(c, Screen::Scanner, Icon::Scan, "Сканер", scan, cx))
        .child(tile(c, Screen::Autorun, Icon::Autorun, "Автозагрузка", autorun, cx))
        .child(tile(c, Screen::Quarantine, Icon::Archive, "Карантин", quarantine, cx))
        .child(tile(c, Screen::Settings, Icon::Database, "Базы угроз", feeds, cx))
        .child(tile(c, Screen::Settings, Icon::Cloud, "VirusTotal", vt, cx))
}

fn tile(
    c: &ThemeColors,
    screen: Screen,
    ic: Icon,
    title: &'static str,
    (tone, status): (Tone, String),
    cx: &Context<MainView>,
) -> impl IntoElement {
    let hover = c.border_subtle.mix(c.text_primary, 0.3);
    let hover_bg = c.bg_hover();
    div()
        .id(SharedString::from(format!("tile-{title}")))
        .flex()
        .flex_col()
        .gap_3()
        .p_4()
        .rounded(px(widgets::RADIUS_CARD))
        .bg(c.bg_surface)
        .border_1()
        .border_color(c.border_subtle)
        .shadow_xs()
        .cursor_pointer()
        .hover(move |s| s.border_color(hover).bg(hover_bg))
        .child(
            div()
                .flex()
                .items_start()
                .justify_between()
                .child(widgets::icon_tile(c, ic, Tone::Accent, 36.))
                .child(icon(Icon::ChevronRight, 16., c.text_muted)),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(3.))
                .child(div().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(title))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(widgets::dot(tone.color(c), 7.))
                        .child(div().min_w_0().truncate().text_sm().text_color(c.text_muted).child(status)),
                ),
        )
        .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.navigate(screen, cx))))
}

/// «только что», «12 мин назад», «3 ч назад», «2 дн назад» — для коротких статусов.
fn coarse_ago(t: Timestamp, now: Timestamp) -> String {
    let min = now.0.saturating_sub(t.0).max(0) / 60_000;
    match min {
        0 => "Только что".into(),
        1..=59 => format!("{min} мин назад"),
        60..=1439 => format!("{} ч назад", min / 60),
        _ => format!("{} дн назад", min / 1440),
    }
}

fn feeds_card(c: &ThemeColors, st: &DaemonStatus, now: Timestamp, cx: &Context<MainView>) -> impl IntoElement {
    let mut card = widgets::card(c).child(
        div()
            .flex()
            .items_center()
            .gap_3()
            .child(widgets::icon_tile(c, Icon::Database, Tone::Accent, 32.))
            .child(div().flex_1().child(widgets::heading(c, "Источники угроз")))
            .child(
                widgets::button_icon(c, "feeds-update", Icon::Refresh, "Обновить сейчас", Tone::Neutral)
                    .on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.update_feeds(cx)))),
            ),
    );
    if st.feeds.is_empty() {
        card = card.child(widgets::muted(c, "Источники ещё не загружались"));
    }
    let mut rows = div().flex().flex_col();
    for (i, f) in st.feeds.iter().enumerate() {
        let (tone, status) = match (&f.last_error, f.last_success) {
            (Some(e), _) => (Tone::Danger, e.clone()),
            (None, Some(t)) => (Tone::Safe, format!("обновлён {}", format::ago(t, now))),
            (None, None) => (Tone::Neutral, "ещё не загружался".into()),
        };
        if i > 0 {
            rows = rows.child(widgets::divider(c));
        }
        rows = rows.child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .py_2()
                .text_sm()
                .child(widgets::dot(tone.color(c), 8.))
                .child(div().w(px(220.)).flex_shrink_0().text_color(c.text_primary).child(f.source_id.clone()))
                .child(div().w(px(130.)).flex_shrink_0().text_color(c.text_muted).child({
                    let n = f.item_count as usize;
                    let word = plural(n, "запись", "записи", "записей");
                    word.replacen(&n.to_string(), &format::count(f.item_count), 1)
                }))
                .child(div().flex_1().min_w_0().truncate().text_color(if f.last_error.is_some() { tone.color(c) } else { c.text_muted }).child(status)),
        );
    }
    card.child(rows)
}

/// «1 файл», «3 файла», «7 файлов».
fn plural(n: usize, one: &str, few: &str, many: &str) -> String {
    let word = match (n % 10, n % 100) {
        (1, r) if r != 11 => one,
        (2..=4, r) if !(12..=14).contains(&r) => few,
        _ => many,
    };
    format!("{n} {word}")
}

fn alert_row(c: &ThemeColors, a: &SecurityAlert, i: usize, now: Timestamp, cx: &Context<MainView>) -> impl IntoElement {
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
    let frozen = a.actions.contains(&AlertAction::Resume) && !a.acknowledged;
    if let (true, Some(pid)) = (frozen, a.pid) {
        // Процесс заморожен защитой на лету: решение — за пользователем.
        let name = a.process_path.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        actions = actions.child(
            widgets::small_button_icon(c, SharedString::from(format!("alert-kill-{i}")), Icon::XCircle, "Завершить", Tone::Danger)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.confirm = Some(Confirm::Kill { pid, name: name.clone() });
                    cx.notify();
                })),
        );
    } else if let Some(pid) = a.pid {
        actions = actions.child(
            widgets::small_button_icon(c, SharedString::from(format!("alert-open-{i}")), Icon::Activity, "Процесс", Tone::Neutral)
                .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.open_process(pid, cx)))),
        );
        if a.actions.contains(&AlertAction::Freeze) {
            actions = actions.child(
                widgets::small_button_icon(c, SharedString::from(format!("alert-freeze-{i}")), Icon::Stop, "Заморозить", Tone::Neutral).on_click(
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
            widgets::small_button_solid(c, SharedString::from(format!("alert-quarantine-{i}")), Icon::Lock, "В карантин", Tone::Danger).on_click(
                cx.listener(move |this, _, _, cx| {
                    this.confirm = Some(Confirm::Quarantine { path: path.clone(), alert_id: Some(id) });
                    cx.notify();
                }),
            ),
        );
    }
    if let (true, Some(pid)) = (frozen, a.pid) {
        actions = actions.child(
            widgets::small_button_icon(c, SharedString::from(format!("alert-resume-{i}")), Icon::Undo, "Возобновить", Tone::Neutral)
                .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.process_action(pid, ProcessAction::Resume, cx)))),
        );
    }
    if !a.acknowledged {
        actions = actions.child(
            widgets::small_button_icon(c, SharedString::from(format!("alert-ack-{i}")), Icon::CheckCircle, "Прочитано", Tone::Neutral)
                .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.acknowledge(id, cx)))),
        );
    }

    let ic = match a.severity {
        Severity::Info => Icon::Info,
        Severity::Warning => Icon::AlertTriangle,
        Severity::Critical => Icon::ShieldAlert,
    };
    div()
        .flex()
        .items_start()
        .gap_3()
        .py_3()
        .child(widgets::icon_tile(c, ic, if a.acknowledged { Tone::Neutral } else { tone }, 36.))
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .gap(px(3.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(if a.acknowledged { c.text_muted } else { c.text_primary })
                                .truncate()
                                .child(a.title.clone()),
                        )
                        .when(!a.acknowledged, |d| d.child(widgets::badge(c, tone, format::severity(a.severity)))),
                )
                .children(a.details.lines().filter(|l| !l.trim().is_empty()).take(4).map(|line| {
                    // Путь — в одну строку с сокращением посередине, текст — не больше двух строк.
                    let line = line.trim().to_owned();
                    if widgets::looks_like_path(&line) {
                        widgets::path_line(c, line).text_sm()
                    } else {
                        div().text_sm().text_color(c.text_muted).line_clamp(2).child(line)
                    }
                }))
                .child(div().text_xs().text_color(c.text_muted).child(meta.join(" · "))),
        )
        .child(actions)
}
