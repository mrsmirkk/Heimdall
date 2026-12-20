//! «Главная»: состояние защиты, мониторинг и базы угроз. Тревоги — на вкладке «События».

use gpui::{div, prelude::*, px, AnyElement, Context, SharedString};
use heimdall_core::alert::{SecurityAlert, Severity};
use heimdall_core::ipc::DaemonStatus;
use heimdall_core::scan::{ScanJobState, ScanJobStatus, ScanTarget};
use heimdall_core::time::Timestamp;

use super::MainView;
use crate::app::{now, AppState, Screen, LOAD_HISTORY};
use crate::firewall::Profile;
use crate::icons::{icon, Icon};
use crate::format;
use crate::theme::ThemeColors;
use crate::widgets::{self, Tone};

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let now = now();
    // Узкая страница: кнопки вердикта под текстом, плитки в две колонки.
    let narrow = view.content_w < 720.;

    let unread: Vec<&SecurityAlert> = state.alerts.iter().filter(|a| !a.acknowledged).collect();
    let critical = unread.iter().filter(|a| a.severity == Severity::Critical).count();
    let warnings = unread.iter().filter(|a| a.severity == Severity::Warning).count();

    div()
        .id("overview")
        .flex()
        .flex_col()
        .gap_4()
        .size_full()
        .overflow_y_scroll()
        .child(hero(c, state, critical, warnings, now, narrow, cx))
        .children(state.status.as_ref().map(|st| monitor_card(c, state, st, cx)))
        .children(state.status.as_ref().map(|st| tiles(c, state, st, now, if narrow { 2 } else { 3 }, cx)))
        .into_any_element()
}

/// Что делает главная кнопка общего вердикта.
#[derive(Clone, Copy)]
enum Act {
    Open(Screen),
    EnableRealtime,
    QuickScan,
    UpdateFeeds,
    FirewallSettings,
}

/// Страница брандмауэра в «Безопасности Windows»: Heimdall его только читает.
pub const FIREWALL_URI: &str = "windowsdefender://network/";

fn run(act: Act, this: &mut MainView, cx: &mut Context<MainView>) {
    match act {
        Act::Open(screen) => this.state.update(cx, |s, cx| s.navigate(screen, cx)),
        Act::EnableRealtime => this.state.update(cx, |s, cx| {
            s.update_daemon_config("Защита на лету включена", cx, |d| d.realtime.enabled = true)
        }),
        Act::QuickScan => this.state.update(cx, |s, cx| {
            if !s.scan_running() {
                s.start_scan(ScanTarget::Quick, cx);
            }
            s.navigate(Screen::Scanner, cx);
        }),
        Act::UpdateFeeds => this.state.update(cx, |s, cx| s.update_feeds(cx)),
        Act::FirewallSettings => cx.open_url(FIREWALL_URI),
    }
}

/// Главный блок: общий вердикт по всем разделам, как «Безопасность с первого взгляда».
fn hero(c: &ThemeColors, state: &AppState, critical: usize, warnings: usize, now: Timestamp, narrow: bool, cx: &Context<MainView>) -> impl IntoElement {
    let feed_error = state.status.as_ref().is_some_and(|st| st.feeds.iter().any(|f| f.last_error.is_some()));
    let firewall_off = matches!(state.firewall, Some(Some(f)) if f.active_off());
    type Verdict = (Tone, Icon, &'static str, String, Option<(Icon, &'static str, Act)>);
    let (tone, ic, title, text, primary): Verdict = match &state.status {
        None => (Tone::Neutral, Icon::Shield, "Получение состояния…", "Ждём ответа службы".into(), None),
        Some(st) if !st.realtime.enabled => (
            Tone::Danger,
            Icon::ShieldOff,
            "Защита на лету выключена",
            "Запускаемые программы и новые файлы не проверяются автоматически".into(),
            state.daemon_config.is_some().then_some((Icon::ShieldCheck, "Включить защиту", Act::EnableRealtime)),
        ),
        Some(st) if !st.protection_active => (
            Tone::Danger,
            Icon::ShieldOff,
            "Защита на лету не работает",
            st.realtime.problems.first().cloned().unwrap_or_else(|| "Источники событий не запустились — проверьте службу Heimdall".into()),
            None,
        ),
        Some(_) if critical > 0 => (
            Tone::Danger,
            Icon::ShieldAlert,
            "Обнаружены угрозы",
            format!("{} — требуется ваше решение", plural(critical, "критическое событие", "критических события", "критических событий")),
            Some((Icon::Bell, "Открыть события", Act::Open(Screen::Events))),
        ),
        Some(_) if warnings > 0 => (
            Tone::Warn,
            Icon::ShieldAlert,
            "Требуется внимание",
            plural(warnings, "новое предупреждение", "новых предупреждения", "новых предупреждений"),
            Some((Icon::Bell, "Открыть события", Act::Open(Screen::Events))),
        ),
        Some(_) if firewall_off => (
            Tone::Warn,
            Icon::ShieldAlert,
            "Брандмауэр Windows выключен",
            "Входящие подключения к компьютеру из сети не фильтруются".into(),
            Some((Icon::Globe, "Параметры брандмауэра", Act::FirewallSettings)),
        ),
        Some(_) if feed_error => (
            Tone::Warn,
            Icon::ShieldAlert,
            "Базы угроз не обновлены",
            "Защита работает, но часть источников недоступна — подробности в разделе «Защита от угроз»".into(),
            Some((Icon::Refresh, "Повторить обновление", Act::UpdateFeeds)),
        ),
        Some(st) if st.baseline_changes > 0 => (
            Tone::Warn,
            Icon::ShieldAlert,
            "Автозагрузка изменилась",
            format!(
                "{} с последнего эталона — посмотрите, всё ли вам знакомо",
                plural(st.baseline_changes as usize, "новое изменение", "новых изменения", "новых изменений")
            ),
            Some((Icon::Autorun, "Открыть автозагрузку", Act::Open(Screen::Autorun))),
        ),
        Some(_) => (
            Tone::Safe,
            Icon::ShieldCheck,
            "Компьютер защищён",
            "Защита на лету и мониторинг работают, действий не требуется".into(),
            None,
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
    let scanning = state.scan_running();
    let has_primary = primary.is_some();

    let summary = div()
        .flex()
        .items_center()
        .gap_5()
        .w_full()
        .flex_1()
        .min_w_0()
        .child(icon(ic, if narrow { 44. } else { 56. }, color))
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .gap_1()
                .child(div().text_size(px(if narrow { 20. } else { 24. })).font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(title))
                .child(div().text_sm().text_color(c.text_primary).child(text))
                .children(meta.map(|m| div().pt_1().text_xs().text_color(c.text_muted).child(m))),
        );
    let buttons = div()
        .flex()
        .gap_2()
        .when(narrow, |d| d.flex_wrap())
        .when(!narrow, |d| d.flex_col().flex_shrink_0());

    div()
        .relative()
        .overflow_hidden()
        .flex_shrink_0()
        .flex()
        .when(narrow, |d| d.flex_col().items_start().gap_4())
        .when(!narrow, |d| d.items_center().gap_5())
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
        .child(summary)
        .child(
            buttons
                .children(primary.map(|(ic, label, act)| {
                    widgets::button_icon(c, "hero-primary", ic, label, Tone::Accent)
                        .on_click(cx.listener(move |this, _, _, cx| run(act, this, cx)))
                }))
                .child(
                    widgets::button_icon(
                        c,
                        "hero-scan",
                        Icon::Scan,
                        if scanning { "Идёт проверка…" } else { "Быстрая проверка" },
                        if has_primary { Tone::Neutral } else { Tone::Accent },
                    )
                    .on_click(cx.listener(|this, _, _, cx| run(Act::QuickScan, this, cx))),
                )
                .child(
                    widgets::button_icon(c, "hero-feeds", Icon::Refresh, "Обновить базы", Tone::Neutral)
                        .on_click(cx.listener(|this, _, _, cx| run(Act::UpdateFeeds, this, cx))),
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

/// Раздел на «Главной»: состояние одной строкой и действие, если оно нужно.
struct Area {
    screen: Screen,
    icon: Icon,
    title: &'static str,
    tone: Tone,
    status: String,
    action: Option<(&'static str, Act)>,
}

/// Плитки «Безопасность с первого взгляда»: у каждого раздела — отметка статуса
/// на иконке, короткое пояснение и кнопка, если требуется действие.
fn tiles(c: &ThemeColors, state: &AppState, st: &DaemonStatus, now: Timestamp, cols: u16, cx: &Context<MainView>) -> impl IntoElement {
    let rt = &st.realtime;
    let realtime = if !rt.enabled {
        (Tone::Danger, "Выключена: новые файлы не проверяются".to_string(), Some(("Включить", Act::EnableRealtime)))
    } else if !st.protection_active {
        (Tone::Danger, "Не работает — подробности в разделе защиты".to_string(), None)
    } else {
        let threats = if rt.threats > 0 { format!(", угроз: {}", rt.threats) } else { String::new() };
        (Tone::Safe, format!("Работает · проверено файлов {}{threats}", format::count(rt.files_scanned)), None)
    };

    let scan = match &state.scan_job {
        Some(j) if j.state.is_active() => (Tone::Info, format!("Идёт проверка: {} файлов", format::count(j.scanned)), None),
        Some(j) if j.findings_total > 0 => (
            Tone::Danger,
            format!("Найдено угроз: {} · {}", j.findings_total, scan_when(j, now)),
            Some(("Посмотреть", Act::Open(Screen::Scanner))),
        ),
        Some(j) if j.state == ScanJobState::Completed => (Tone::Safe, format!("Угроз нет · {}", scan_when(j, now)), None),
        Some(j) => (Tone::Warn, format!("Последняя проверка прервана · {}", scan_when(j, now)), Some(("Проверить", Act::QuickScan))),
        None => (Tone::Neutral, "Проверка ещё не запускалась".to_string(), Some(("Проверить", Act::QuickScan))),
    };

    let firewall = match state.firewall {
        None => (Tone::Neutral, "Проверяется…".to_string(), None),
        Some(None) => (Tone::Neutral, "Состояние недоступно".to_string(), None),
        Some(Some(f)) if f.active_off() => {
            // Выключенный профиль, подключённый — в первую очередь.
            let off = Profile::ALL.into_iter().filter(|p| !f.enabled(*p)).max_by_key(|p| f.is_active(*p)).unwrap_or(f.primary());
            (Tone::Warn, format!("Выключен: {}", off.title().to_lowercase()), Some(("Параметры", Act::FirewallSettings)))
        }
        Some(Some(f)) => (Tone::Safe, format!("Включён · {}", f.primary().title().to_lowercase()), None),
    };

    let autorun = if st.baseline_changes > 0 {
        (
            Tone::Warn,
            format!("{} с эталона", plural(st.baseline_changes as usize, "изменение", "изменения", "изменений")),
            Some(("Просмотреть", Act::Open(Screen::Autorun))),
        )
    } else {
        (Tone::Safe, "Без изменений".to_string(), None)
    };

    let errors = st.feeds.iter().filter(|f| f.last_error.is_some()).count();
    let latest = st.feeds.iter().filter_map(|f| f.last_success).max();
    let feeds = if errors > 0 {
        (Tone::Warn, format!("Не обновились: {} из {}", errors, st.feeds.len()), Some(("Повторить", Act::UpdateFeeds)))
    } else if let Some(t) = latest {
        (Tone::Safe, format!("Актуальны · обновлены {}", coarse_ago(t, now).to_lowercase()), None)
    } else {
        (Tone::Neutral, "Ещё не загружались".to_string(), Some(("Обновить", Act::UpdateFeeds)))
    };

    let quarantine = if st.quarantine_items > 0 {
        (Tone::Neutral, plural(st.quarantine_items as usize, "файл изолирован", "файла изолированы", "файлов изолировано"), None)
    } else {
        (Tone::Safe, "Пусто".to_string(), None)
    };

    let area = |screen, icon, title, (tone, status, action): (Tone, String, Option<(&'static str, Act)>)| Area {
        screen,
        icon,
        title,
        tone,
        status,
        action,
    };
    let areas = [
        area(Screen::Protection, Icon::Shield, "Защита на лету", realtime),
        area(Screen::Protection, Icon::Scan, "Проверка", scan),
        area(Screen::Network, Icon::Globe, "Брандмауэр Windows", firewall),
        area(Screen::Autorun, Icon::Autorun, "Автозагрузка", autorun),
        area(Screen::Protection, Icon::Database, "Базы угроз", feeds),
        area(Screen::Quarantine, Icon::Archive, "Карантин", quarantine),
    ];

    div().grid().grid_cols(cols).gap_4().children(areas.into_iter().map(|a| tile(c, a, cx)))
}

/// «сегодня 13:15» для завершённой проверки.
fn scan_when(job: &ScanJobStatus, now: Timestamp) -> String {
    format::when(job.finished_at.unwrap_or(job.started_at), now)
}

fn tile(c: &ThemeColors, a: Area, cx: &Context<MainView>) -> impl IntoElement {
    let hover = c.border_subtle.mix(c.text_primary, 0.3);
    let hover_bg = c.bg_hover();
    let screen = a.screen;
    div()
        .id(SharedString::from(format!("tile-{}", a.title)))
        .flex()
        .flex_col()
        .gap_3()
        .p_5()
        .min_h(px(168.))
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
                .child(widgets::status_icon(c, a.icon, a.tone, 34.))
                .child(icon(Icon::ChevronRight, 16., c.text_muted)),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(3.))
                .child(div().text_base().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(a.title))
                .child(div().text_sm().text_color(if a.tone == Tone::Danger { a.tone.color(c) } else { c.text_muted }).child(a.status)),
        )
        .child(div().flex_1())
        .children(a.action.map(|(label, act)| {
            div().flex().child(
                widgets::button(c, SharedString::from(format!("tile-act-{}", a.title)), label, Tone::Accent).on_click(cx.listener(
                    move |this, _, _, cx| {
                        cx.stop_propagation();
                        run(act, this, cx);
                    },
                )),
            )
        }))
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

/// «1 файл», «3 файла», «7 файлов».
pub(crate) fn plural(n: usize, one: &str, few: &str, many: &str) -> String {
    let word = match (n % 10, n % 100) {
        (1, r) if r != 11 => one,
        (2..=4, r) if !(12..=14).contains(&r) => few,
        _ => many,
    };
    format!("{n} {word}")
}
