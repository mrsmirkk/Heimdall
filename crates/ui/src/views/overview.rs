//! «Главная»: состояние защиты, мониторинг и базы угроз. Тревоги — на вкладке «События».

use gpui::{div, prelude::*, px, AnyElement, Context, SharedString};
use heimdall_core::alert::{SecurityAlert, Severity};
use heimdall_core::ipc::DaemonStatus;
use heimdall_core::scan::{ScanJobState, ScanJobStatus, ScanTarget};
use heimdall_core::time::Timestamp;

use super::MainView;
use crate::app::{now, AppState, Screen, LOAD_HISTORY};
use crate::firewall::Profile;
use crate::glass::{self, Pane};
use crate::icons::{icon, Icon};
use crate::format;
use crate::theme::ThemeColors;
use crate::widgets::{self, Tone};

use heimdall_core::i18n::t;
use heimdall_core::tr;
pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let now = now();
    // Узкая страница: кнопки вердикта под текстом, плитки в две колонки. В широком окне все
    // плитки встают в один ряд, и страница помещается без прокрутки.
    let cols = match view.content_w {
        w if w < 720. => 2,
        w if w < WIDE_FROM => 3,
        _ => 6,
    };

    let unread: Vec<&SecurityAlert> = state.alerts.iter().filter(|a| !a.acknowledged).collect();
    let critical = unread.iter().filter(|a| a.severity == Severity::Critical).count();
    let warnings = unread.iter().filter(|a| a.severity == Severity::Warning).count();

    div()
        .id("overview")
        .flex()
        .flex_col()
        .gap_4()
        .child(hero(state, critical, warnings, now, view.content_w, cx))
        .children(state.status.as_ref().map(|st| monitor_card(c, state, st, view.content_w, cx)))
        .children(state.status.as_ref().map(|st| tiles(c, state, st, now, cols, cx)))
        .into_any_element()
}

/// С какой ширины страницы шесть плиток помещаются в ряд.
const WIDE_FROM: f32 = 1440.;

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
            s.update_daemon_config(t("Защита на лету включена", "Real-time protection is on"), cx, |d| d.realtime.enabled = true)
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
fn hero(state: &AppState, critical: usize, warnings: usize, now: Timestamp, width: f32, cx: &Context<MainView>) -> AnyElement {
    let narrow = width < 720.;
    let feed_error = state.status.as_ref().is_some_and(|st| st.feeds.iter().any(|f| f.last_error.is_some()));
    let firewall_off = matches!(state.firewall, Some(Some(f)) if f.active_off());
    type Verdict = (Tone, Icon, &'static str, String, Option<(Icon, &'static str, Act)>);
    let (tone, ic, title, text, primary): Verdict = match &state.status {
        None => (Tone::Neutral, Icon::Shield, t("Получение состояния…", "Getting status…"), t("Ждём ответа службы", "Waiting for the service").into(), None),
        Some(st) if !st.realtime.enabled => (
            Tone::Danger,
            Icon::ShieldOff,
            t("Защита на лету выключена", "Real-time protection is off"),
            t("Запускаемые программы и новые файлы не проверяются автоматически", "Programs being started and new files are not scanned automatically").into(),
            state.daemon_config.is_some().then_some((Icon::ShieldCheck, t("Включить защиту", "Turn on protection"), Act::EnableRealtime)),
        ),
        Some(st) if !st.protection_active => (
            Tone::Danger,
            Icon::ShieldOff,
            t("Защита на лету не работает", "Real-time protection is not working"),
            st.realtime.problems.first().cloned().unwrap_or_else(|| t("Источники событий не запустились — проверьте службу Heimdall", "Event sources did not start: check the Heimdall service").into()),
            None,
        ),
        Some(_) if critical > 0 => (
            Tone::Danger,
            Icon::ShieldAlert,
            t("Обнаружены угрозы", "Threats detected"),
            tr!("{} — требуется ваше решение", "{}: your decision is needed", plural(critical, t("критическое событие", "critical event"), t("критических события", "critical events"), t("критических событий", "critical events"))),
            Some((Icon::Bell, t("Открыть события", "Open events"), Act::Open(Screen::Events))),
        ),
        Some(_) if warnings > 0 => (
            Tone::Warn,
            Icon::ShieldAlert,
            t("Требуется внимание", "Attention needed"),
            plural(warnings, t("новое предупреждение", "new warning"), t("новых предупреждения", "new warnings"), t("новых предупреждений", "new warnings")),
            Some((Icon::Bell, t("Открыть события", "Open events"), Act::Open(Screen::Events))),
        ),
        Some(_) if firewall_off => (
            Tone::Warn,
            Icon::ShieldAlert,
            t("Брандмауэр Windows выключен", "Windows Firewall is off"),
            t("Входящие подключения к компьютеру из сети не фильтруются", "Incoming network connections to this computer are not filtered").into(),
            Some((Icon::Globe, t("Параметры брандмауэра", "Firewall settings"), Act::FirewallSettings)),
        ),
        Some(_) if feed_error => (
            Tone::Warn,
            Icon::ShieldAlert,
            t("Базы угроз не обновлены", "Threat databases are not up to date"),
            t("Защита работает, но часть источников недоступна — подробности в разделе «Защита от угроз»", "Protection works, but some sources are unavailable; see Threat protection for details").into(),
            Some((Icon::Refresh, t("Повторить обновление", "Retry update"), Act::UpdateFeeds)),
        ),
        Some(st) if st.baseline_changes > 0 => (
            Tone::Warn,
            Icon::ShieldAlert,
            t("Автозагрузка изменилась", "Autorun changed"),
            tr!(
                "{} с последнего эталона — посмотрите, всё ли вам знакомо", "{} since the last baseline: check that you recognize them",
                plural(st.baseline_changes as usize, t("новое изменение", "new change"), t("новых изменения", "new changes"), t("новых изменений", "new changes"))
            ),
            Some((Icon::Autorun, t("Открыть автозагрузку", "Open autorun"), Act::Open(Screen::Autorun))),
        ),
        Some(_) => (
            Tone::Safe,
            Icon::ShieldCheck,
            t("Компьютер защищён", "Your computer is protected"),
            t("Защита на лету и мониторинг работают, действий не требуется", "Real-time protection and monitoring are running; no action needed").into(),
            None,
        ),
    };
    // На стекле главный блок лежит прямо на фоне, без карточки: и цвета у него — для фона.
    let wall = widgets::wall_colors(cx);
    let c = &wall;
    let color = tone.color(c);
    let meta = state.status.as_ref().map(|st| {
        let rt = if st.realtime.active() {
            tr!("Защита на лету: проверено файлов {} · ", "Real-time protection: files scanned {} · ", format::count(st.realtime.files_scanned))
        } else {
            String::new()
        };
        tr!(
            "{rt}Служба {} · работает {}", "{rt}Service {} · up {}",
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
    if c.glass {
        return glass_hero(c, state, summary, primary, color, narrow, cx);
    }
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
                        if scanning { t("Идёт проверка…", "Scanning…") } else { t("Быстрая проверка", "Quick scan") },
                        if has_primary { Tone::Neutral } else { Tone::Accent },
                    )
                    .on_click(cx.listener(|this, _, _, cx| run(Act::QuickScan, this, cx))),
                )
                .child(
                    widgets::button_icon(c, "hero-feeds", Icon::Refresh, t("Обновить базы", "Update databases"), Tone::Neutral)
                        .on_click(cx.listener(|this, _, _, cx| run(Act::UpdateFeeds, this, cx))),
                ),
        )
        .into_any_element()
}

/// Главный блок на стекле: вердикт и кнопки прямо на фоне, справа — круглая линза, которая
/// запускает быструю проверку и показывает её ход.
fn glass_hero(
    c: &ThemeColors,
    state: &AppState,
    summary: gpui::Div,
    primary: Option<(Icon, &'static str, Act)>,
    color: crate::theme::Rgba,
    narrow: bool,
    cx: &Context<MainView>,
) -> AnyElement {
    let job = state.scan_job.as_ref().filter(|j| j.state.is_active());
    let size = if narrow { 148. } else { 196. };
    let share = job.map(widgets::scan_fraction);
    let (big, small) = match (job, share) {
        (Some(j), Some(p)) if j.total.is_some() => (format!("{:.0}%", p * 100.), t("Подробнее", "Details")),
        (Some(_), _) => (t("Проверка", "Scanning").to_owned(), t("Подробнее", "Details")),
        _ => (t("Проверить", "Scan").to_owned(), t("Быстрая проверка", "Quick scan")),
    };
    let lens = div()
        .id("hero-scan")
        .relative()
        .flex()
        .flex_col()
        .flex_shrink_0()
        .items_center()
        .justify_center()
        .gap(px(4.))
        .size(px(size))
        .cursor_pointer()
        .child(glass::round_lens(share, color.into(), c.accent.into()))
        .child(div().text_size(px(size * if share.is_some() { 0.125 } else { 0.105 })).font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(big))
        .child(div().text_xs().text_color(c.text_muted).child(small))
        .on_click(cx.listener(|this, _, _, cx| run(Act::QuickScan, this, cx)));
    let buttons = div()
        .flex()
        .flex_wrap()
        .gap_3()
        .children(primary.map(|(ic, label, act)| {
            widgets::wall_button(c, "hero-primary", ic, label, Tone::Accent).on_click(cx.listener(move |this, _, _, cx| run(act, this, cx)))
        }))
        .child(
            widgets::wall_button(c, "hero-feeds", Icon::Refresh, t("Обновить базы", "Update databases"), Tone::Neutral)
                .on_click(cx.listener(|this, _, _, cx| run(Act::UpdateFeeds, this, cx))),
        );
    div()
        .flex()
        .flex_shrink_0()
        .items_center()
        .gap_6()
        .pt_2()
        .pb_4()
        .pr_3()
        .child(div().flex().flex_col().flex_1().min_w_0().gap_5().child(summary.flex_none()).child(buttons))
        .child(lens)
        .into_any_element()
}

/// Мониторинг в реальном времени: живой график загрузки и текущие цифры.
fn monitor_card(c: &ThemeColors, state: &AppState, st: &DaemonStatus, width: f32, cx: &Context<MainView>) -> impl IntoElement {
    let (tone, status) = if st.protection_active { (Tone::Safe, t("Включён", "On")) } else { (Tone::Danger, t("Выключен", "Off")) };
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
    let gridline = |top: f32| div().absolute().left_0().right_0().top(px(top)).h(px(1.)).bg(c.border_subtle.fade(0.6));
    let chart_h = if width >= WIDE_FROM { 200. } else { 112. };

    widgets::surface(div().id("monitor").flex().flex_col().gap_4().p_5(), c, Pane::Link)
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
                        .child(div().text_base().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(t("Мониторинг", "Monitoring")))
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
                .child(stat(t("Загрузка ЦП", "CPU usage"), last.map(|l| format!("{:.0}%", l.cpu)).unwrap_or_else(|| "—".into())))
                .child(stat(t("Процессы", "Processes"), last.map(|l| format::count(u64::from(l.processes))).unwrap_or_else(|| "—".into())))
                .child(stat(t("Соединения", "Connections"), last.map(|l| format::count(u64::from(l.connections))).unwrap_or_else(|| "—".into()))),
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
                                    .child(t("Сбор данных…", "Collecting data…")),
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
                .child(tr!("{} мин назад", "{} min ago", LOAD_HISTORY * 2 / 60))
                .child(t("Загрузка процессора всеми процессами", "CPU usage by all processes"))
                .child(t("сейчас", "now")),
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
        (Tone::Danger, t("Выключена: новые файлы не проверяются", "Off: new files are not scanned").to_string(), Some((t("Включить", "Turn on"), Act::EnableRealtime)))
    } else if !st.protection_active {
        (Tone::Danger, t("Не работает — подробности в разделе защиты", "Not working; see the protection section").to_string(), None)
    } else {
        let threats = if rt.threats > 0 { tr!(", угроз: {}", ", threats: {}", rt.threats) } else { String::new() };
        (Tone::Safe, tr!("Работает · проверено файлов {}{threats}", "Running · files scanned {}{threats}", format::count(rt.files_scanned)), None)
    };

    let scan = match &state.scan_job {
        Some(j) if j.state.is_active() => (Tone::Info, tr!("Идёт проверка: {} файлов", "Scanning: {} files", format::count(j.scanned)), None),
        Some(j) if j.findings_total > 0 => (
            Tone::Danger,
            tr!("Найдено угроз: {} · {}", "Threats found: {} · {}", j.findings_total, scan_when(j, now)),
            Some((t("Посмотреть", "View"), Act::Open(Screen::Scanner))),
        ),
        Some(j) if j.state == ScanJobState::Completed => (Tone::Safe, tr!("Угроз нет · {}", "No threats · {}", scan_when(j, now)), None),
        Some(j) => (Tone::Warn, tr!("Последняя проверка прервана · {}", "The last scan was interrupted · {}", scan_when(j, now)), Some((t("Проверить", "Scan"), Act::QuickScan))),
        None => (Tone::Neutral, t("Проверка ещё не запускалась", "No scan has run yet").to_string(), Some((t("Проверить", "Scan"), Act::QuickScan))),
    };

    let firewall = match state.firewall {
        None => (Tone::Neutral, t("Проверяется…", "Checking…").to_string(), None),
        Some(None) => (Tone::Neutral, t("Состояние недоступно", "Status unavailable").to_string(), None),
        Some(Some(f)) if f.active_off() => {
            // Выключенный профиль, подключённый — в первую очередь.
            let off = Profile::ALL.into_iter().filter(|p| !f.enabled(*p)).max_by_key(|p| f.is_active(*p)).unwrap_or(f.primary());
            (Tone::Warn, tr!("Выключен: {}", "Off: {}", off.title().to_lowercase()), Some((t("Параметры", "Settings"), Act::FirewallSettings)))
        }
        Some(Some(f)) => (Tone::Safe, tr!("Включён · {}", "On · {}", f.primary().title().to_lowercase()), None),
    };

    let autorun = if st.baseline_changes > 0 {
        (
            Tone::Warn,
            tr!("{} с эталона", "{} since baseline", plural(st.baseline_changes as usize, t("изменение", "change"), t("изменения", "changes"), t("изменений", "changes"))),
            Some((t("Просмотреть", "Review"), Act::Open(Screen::Autorun))),
        )
    } else {
        (Tone::Safe, t("Без изменений", "No changes").to_string(), None)
    };

    let errors = st.feeds.iter().filter(|f| f.last_error.is_some()).count();
    let latest = st.feeds.iter().filter_map(|f| f.last_success).max();
    let feeds = if errors > 0 {
        (Tone::Warn, tr!("Не обновились: {} из {}", "Not updated: {} of {}", errors, st.feeds.len()), Some((t("Повторить", "Retry"), Act::UpdateFeeds)))
    } else if let Some(t) = latest {
        (Tone::Safe, tr!("Актуальны · обновлены {}", "Up to date · updated {}", coarse_ago(t, now).to_lowercase()), None)
    } else {
        (Tone::Neutral, t("Ещё не загружались", "Not loaded yet").to_string(), Some((t("Обновить", "Update"), Act::UpdateFeeds)))
    };

    let quarantine = if st.quarantine_items > 0 {
        (Tone::Neutral, plural(st.quarantine_items as usize, t("файл изолирован", "file isolated"), t("файла изолированы", "files isolated"), t("файлов изолировано", "files isolated")), None)
    } else {
        (Tone::Safe, t("Пусто", "Empty").to_string(), None)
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
        area(Screen::Protection, Icon::Shield, t("Защита на лету", "Real-time protection"), realtime),
        area(Screen::Protection, Icon::Scan, t("Проверка", "Scan"), scan),
        area(Screen::Network, Icon::Globe, t("Брандмауэр Windows", "Windows Firewall"), firewall),
        area(Screen::Autorun, Icon::Autorun, t("Автозагрузка", "Autorun"), autorun),
        area(Screen::Protection, Icon::Database, t("Базы угроз", "Threat databases"), feeds),
        area(Screen::Quarantine, Icon::Archive, t("Карантин", "Quarantine"), quarantine),
    ];

    div().grid().grid_cols(cols).gap_4().children(areas.into_iter().map(|a| tile(c, a, cx)))
}

/// «сегодня 13:15» для завершённой проверки.
fn scan_when(job: &ScanJobStatus, now: Timestamp) -> String {
    format::when(job.finished_at.unwrap_or(job.started_at), now)
}

fn tile(c: &ThemeColors, a: Area, cx: &Context<MainView>) -> impl IntoElement {
    let hover = c.border_subtle.mix(c.text_primary, 0.3);
    let (hover_bg, glass) = (c.bg_hover(), c.glass);
    let screen = a.screen;
    let tile = div().id(SharedString::from(format!("tile-{}", a.title))).flex().flex_col().gap_3().p_5().min_h(px(168.));
    widgets::surface(tile, c, Pane::Link)
        .cursor_pointer()
        .hover(move |s| if glass { s } else { s.border_color(hover).bg(hover_bg) })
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
        0 => heimdall_core::i18n::t("Только что", "Just now").into(),
        1..=59 => tr!("{min} мин назад", "{min} min ago"),
        60..=1439 => tr!("{} ч назад", "{} h ago", min / 60),
        _ => tr!("{} дн назад", "{} d ago", min / 1440),
    }
}

/// «1 файл», «3 файла», «7 файлов».
pub(crate) fn plural(n: usize, one: &str, few: &str, many: &str) -> String {
    let word = heimdall_core::i18n::plural_form(n as u64, one, few, many);
    format!("{n} {word}")
}
