//! «Защита от угроз»: состояние проверок, защиты на лету, баз угроз и VirusTotal на
//! одной странице, как раздел «Защита от вирусов и угроз» в «Безопасности Windows».
//! «Сканер» и «Карантин» — её подстраницы.

use gpui::{div, prelude::*, px, AnyElement, Context, SharedString, Stateful};
use heimdall_core::alert::Severity;
use heimdall_core::ipc::DaemonStatus;
use heimdall_core::scan::{ScanJobState, ScanJobStatus, ScanTarget};
use heimdall_core::time::Timestamp;

use super::overview::plural;
use super::MainView;
use crate::app::{now, AppState, Screen};
use crate::format;
use crate::glass::{self, Pane};
use crate::icons::{icon, Icon};
use crate::theme::{Rgba, ThemeColors};
use crate::widgets::{self, Tone};

use heimdall_core::i18n::t;
use heimdall_core::tr;

/// Страница уже этого — карточки в один столбец, плитки в два.
const TWO_COLUMNS_FROM: f32 = 760.;

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let now = now();
    let wide = view.content_w >= TWO_COLUMNS_FROM;
    let mut page = div()
        .id("protection")
        .flex()
        .flex_col()
        .gap_4()
        .child(hero(view, state, now, view.content_w, cx))
        .children(state.scan_job.as_ref().map(|j| scan_card(c, j, now, wide)))
        .child(shortcuts(c, state, view.content_w, cx));
    if let Some(st) = state.status.as_ref() {
        let column = || div().flex().flex_col().gap_4().min_w_0().when(wide, |d| d.flex_1());
        page = page.child(
            div()
                .flex()
                .gap_4()
                .when(!wide, |d| d.flex_col())
                .when(wide, |d| d.items_start())
                .child(column().child(realtime_card(c, state, st, cx)))
                .child(column().child(updates_card(c, state, st, now, cx)).child(vt_card(c, st, cx))),
        );
    }
    page.into_any_element()
}

/// Шапка раздела: иконка с отметкой статуса и заголовок.
pub(crate) fn section(c: &ThemeColors, ic: Icon, tone: Tone, title: &'static str) -> gpui::Div {
    widgets::card(c).p_4().gap_3().child(
        div()
            .flex()
            .items_center()
            .gap_3()
            .child(widgets::status_icon(c, ic, tone, 26.))
            .child(widgets::heading(c, title)),
    )
}

/// Строки фактов под заголовком: первая — главная, остальные приглушённые.
pub(crate) fn facts(c: &ThemeColors, lead: impl Into<SharedString>, lines: Vec<String>) -> gpui::Div {
    div()
        .flex()
        .flex_col()
        .gap(px(1.))
        .child(div().text_sm().font_weight(gpui::FontWeight::MEDIUM).text_color(c.text_primary).child(lead.into()))
        .children(lines.into_iter().map(|l| div().text_sm().text_color(c.text_muted).child(l)))
}

fn capitalize(s: &str) -> String {
    let mut ch = s.chars();
    ch.next().map(|f| f.to_uppercase().chain(ch).collect()).unwrap_or_default()
}

fn scan_kind(job: &ScanJobStatus) -> String {
    match &job.target {
        ScanTarget::Quick => t("быстрая проверка", "quick scan").into(),
        ScanTarget::Full => t("полная проверка", "full scan").into(),
        ScanTarget::Path(p) => tr!("проверка {}", "scan {}", p.display()),
    }
}

/// Сколько уже пройдено — строкой под вердиктом.
pub(super) fn scan_progress(job: &ScanJobStatus) -> String {
    match job.total {
        Some(t) if t > 0 => tr!("Проверено {} из {} файлов", "Scanned {} of {} files", format::count(job.scanned), format::count(t)),
        _ if job.listed > 0 => tr!("Проверено {} из {} найденных · список файлов ещё собирается", "Scanned {} of {} found · still collecting files", format::count(job.scanned), format::count(job.listed)),
        _ if job.state == ScanJobState::Collecting => t("Собирается список файлов…", "Collecting files…").into(),
        _ => tr!("Проверено файлов: {}", "Files scanned: {}", format::count(job.scanned)),
    }
}

fn enable_realtime(this: &mut MainView, cx: &mut Context<MainView>) {
    this.state.update(cx, |s, cx| s.update_daemon_config(t("Защита на лету включена", "Real-time protection is on"), cx, |d| d.realtime.enabled = true));
}

/// Быстрая проверка; если проверка уже идёт — её ход.
fn quick_scan(this: &mut MainView, cx: &mut Context<MainView>) {
    this.state.update(cx, |s, cx| {
        if !s.scan_running() {
            s.start_scan(ScanTarget::Quick, cx);
        }
        s.navigate(Screen::Scanner, cx);
    });
}

/// Главный блок: круглая линза и вердикт прямо на фоне. Во время проверки линза показывает
/// её ход, нажатие на неё — то же, что главная кнопка проверки.
fn hero(view: &MainView, state: &AppState, now: Timestamp, width: f32, cx: &Context<MainView>) -> impl IntoElement {
    let wall = widgets::wall_colors(cx);
    let c = &wall;
    let narrow = width < 620.;
    // «Текущие угрозы» — непрочитанные критичные события: по ним нужно решение.
    let open = state.alerts.iter().filter(|a| !a.acknowledged && a.severity == Severity::Critical).count();
    let job = state.scan_job.as_ref();
    let active = job.filter(|j| j.state.is_active());
    let found = job.is_some_and(|j| !j.state.is_active() && j.findings_total > 0);
    let off = state.status.as_ref().is_some_and(|s| !s.realtime.enabled);
    let broken = state.status.as_ref().is_some_and(|s| !s.protection_active || !s.realtime.active());
    let (tone, ic, title) = if open > 0 {
        (Tone::Danger, Icon::ShieldAlert, tr!("Угрозы, ждущие решения: {open}", "Threats awaiting a decision: {open}"))
    } else if active.is_some() {
        (Tone::Info, Icon::Shield, t("Идёт проверка", "Scanning").to_owned())
    } else if state.status.is_none() {
        (Tone::Neutral, Icon::Shield, t("Узнаём состояние защиты…", "Checking protection status…").to_owned())
    } else if off {
        (Tone::Danger, Icon::ShieldOff, t("Защита на лету выключена", "Real-time protection is off").to_owned())
    } else if broken {
        (Tone::Danger, Icon::ShieldOff, t("Защита на лету не работает", "Real-time protection is not working").to_owned())
    } else if found {
        (Tone::Warn, Icon::ShieldAlert, t("Последняя проверка нашла угрозы", "The last scan found threats").to_owned())
    } else {
        (Tone::Safe, Icon::ShieldCheck, t("Угроз нет", "No threats").to_owned())
    };
    let text = match job {
        Some(j) if j.state.is_active() => scan_progress(j),
        Some(j) => tr!("Последняя проверка: {}", "Last scan: {}", format::when(j.finished_at.unwrap_or(j.started_at), now)),
        None => t("Проверка ещё не запускалась", "No scan has run yet").into(),
    };

    let size = if narrow { 124. } else { 172. };
    let share = active.map(widgets::scan_fraction);
    let color = tone.color(c);
    let face = match (active, share) {
        (Some(j), Some(p)) => {
            let big = if j.total.is_some() { format!("{:.0}%", p * 100.) } else { "…".into() };
            div()
                .flex()
                .flex_col()
                .items_center()
                .gap(px(2.))
                .child(div().text_size(px(size * 0.15)).font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(big))
                .child(div().text_xs().text_color(c.text_muted).child(t("Подробнее", "Details")))
        }
        _ => div().child(icon(ic, size * 0.36, color)),
    };
    let lens = div()
        .id("prot-lens")
        .relative()
        .flex()
        .flex_shrink_0()
        .items_center()
        .justify_center()
        .size(px(size))
        .cursor_pointer()
        .child(dial(c, share, color))
        .child(face)
        .on_click(cx.listener(|this, _, _, cx| quick_scan(this, cx)));

    let act = |id: &'static str, ic, label: &'static str, tone, run: fn(&mut MainView, &mut Context<MainView>)| {
        widgets::wall_button(c, id, ic, label, tone).on_click(cx.listener(move |this, _, _, cx| run(this, cx)))
    };
    let fix = off && state.daemon_config.is_some();
    let to_solve = open > 0 || fix;
    let buttons = div()
        .flex()
        .flex_wrap()
        .gap_3()
        .when(open > 0, |d| {
            d.child(act("prot-events", Icon::Bell, t("Открыть события", "Open events"), Tone::Accent, |this, cx| this.state.update(cx, |s, cx| s.navigate(Screen::Events, cx))))
        })
        .when(fix, |d| d.child(act("prot-rt-on", Icon::ShieldCheck, t("Включить защиту", "Turn on protection"), if open > 0 { Tone::Neutral } else { Tone::Accent }, enable_realtime)))
        .child(act(
            "prot-quick",
            Icon::Zap,
            if active.is_some() { t("Ход проверки", "Scan progress") } else { t("Быстрая проверка", "Quick scan") },
            if to_solve { Tone::Neutral } else { Tone::Accent },
            quick_scan,
        ))
        .when(active.is_none(), |d| d.child(view.scan_menu_button(c, cx)))
        .when(active.is_some(), |d| d.child(act("prot-cancel", Icon::Stop, t("Остановить", "Stop"), Tone::Neutral, |this, cx| this.state.update(cx, |s, cx| s.cancel_scan(cx)))))
        .when(found && open == 0, |d| {
            d.child(act("prot-findings", Icon::List, t("Посмотреть находки", "View findings"), Tone::Neutral, |this, cx| this.state.update(cx, |s, cx| s.navigate(Screen::Scanner, cx))))
        });

    div()
        .flex()
        .flex_shrink_0()
        .items_center()
        .gap(px(if narrow { 20. } else { 32. }))
        .pt_2()
        .pb_4()
        .pl_1()
        .child(lens)
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .child(div().text_size(px(if narrow { 22. } else { 30. })).line_height(gpui::relative(1.2)).font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(title))
                .child(div().mt_1().text_sm().text_color(c.text_muted).child(text))
                .child(buttons.mt_5()),
        )
}

/// Круг с кольцом: на стекле — линза, без него — ровный диск.
pub(super) fn dial(c: &ThemeColors, share: Option<f32>, color: Rgba) -> AnyElement {
    if c.glass {
        return glass::round_lens(share, color.into(), c.accent.into()).into_any_element();
    }
    let ring = if share.is_some() { c.accent } else { color };
    div()
        .absolute()
        .inset_0()
        .rounded_full()
        .bg(c.bg_surface)
        .border_1()
        .border_color(c.border_subtle)
        .child(div().absolute().inset(px(10.)).child(glass::ring(share.unwrap_or(1.), c.border_subtle, ring)))
        .into_any_element()
}

/// Числа проверки крупно, как показатели на часах: что найдено, сколько пройдено и за какое время.
pub(super) fn scan_numbers(c: &ThemeColors, job: &ScanJobStatus, now: Timestamp, wide: bool) -> gpui::Div {
    let active = job.state.is_active();
    let until = if active { Some(now) } else { job.finished_at };
    let took = until.and_then(|f| f.duration_since(job.started_at)).map(format::duration_full);
    let mut stats = vec![
        (format::count(job.findings_total), t("Найдено угроз", "Threats found"), (job.findings_total > 0).then_some(c.status_danger)),
        (format::count(job.scanned), t("Проверено файлов", "Files scanned"), None),
    ];
    if job.inside > 0 {
        stats.push((format::count(job.inside), t("Внутри архивов", "Inside archives"), None));
    }
    if job.skipped > 0 {
        stats.push((format::count(job.skipped), t("Пропущено", "Skipped"), None));
    }
    if let Some(took) = took {
        stats.push((took, if active { t("Прошло", "Elapsed") } else { t("Длилась", "Duration") }, None));
    }
    let size = if wide { 24. } else { 19. };
    div().flex().flex_wrap().gap_x(px(if wide { 16. } else { 26. })).gap_y_3().children(stats.into_iter().map(|(value, label, color)| {
        div()
            .when(wide, |d| d.flex_1())
            .flex()
            .flex_col()
            .whitespace_nowrap()
            .child(div().text_size(px(size)).line_height(gpui::relative(1.25)).font_weight(gpui::FontWeight::SEMIBOLD).text_color(color.unwrap_or(c.text_primary)).child(value))
            .child(div().text_xs().text_color(c.text_muted).child(label))
    }))
}

/// Последняя проверка: числа и что в ней не доделано.
fn scan_card(c: &ThemeColors, job: &ScanJobStatus, now: Timestamp, wide: bool) -> impl IntoElement {
    let active = job.state.is_active();
    let mut notes = Vec::new();
    match &job.state {
        ScanJobState::Cancelled => notes.push((Tone::Warn, t("Проверка остановлена до завершения", "The scan was stopped before it finished").to_owned())),
        ScanJobState::Failed { message } => notes.push((Tone::Danger, tr!("Ошибка: {message}", "Error: {message}"))),
        _ => {}
    }
    if job.unchecked_total > 0 {
        notes.push((Tone::Neutral, tr!("Архивов, проверенных не полностью: {}", "Archives not fully checked: {}", format::count(job.unchecked_total))));
    }
    let started = if active { tr!("начата {}", "started {}", format::when(job.started_at, now)) } else { format::when(job.finished_at.unwrap_or(job.started_at), now) };
    widgets::card(c)
        .gap_4()
        .child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(div().flex_1().min_w_0().truncate().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(capitalize(&scan_kind(job))))
                .child(div().flex_shrink_0().text_sm().text_color(c.text_muted).child(started)),
        )
        .child(scan_numbers(c, job, now, wide))
        .children(notes.into_iter().map(|(tone, text)| {
            div()
                .flex()
                .items_center()
                .gap_2()
                .text_sm()
                .text_color(c.text_muted)
                .child(widgets::dot(tone.color(c), 7.))
                .child(div().flex_1().min_w_0().child(text))
        }))
}

/// Плитки-переходы на подстраницы.
fn shortcuts(c: &ThemeColors, state: &AppState, width: f32, cx: &Context<MainView>) -> impl IntoElement {
    let quarantined = state.status.as_ref().map_or(0, |s| s.quarantine_items) as usize;
    let unread = state.status.as_ref().map_or(0, |s| s.unacknowledged_alerts) as usize;
    let empty = || t("Пусто", "Empty").to_owned();
    let items = [
        (
            "history",
            Icon::List,
            t("История проверок", "Scan history"),
            match state.scan_history.len() {
                0 => empty(),
                n => plural(n, t("проверка", "scan"), t("проверки", "scans"), t("проверок", "scans")),
            },
            Screen::ScanHistory,
        ),
        (
            "quarantine",
            Icon::Archive,
            t("Карантин", "Quarantine"),
            if quarantined > 0 { plural(quarantined, t("файл", "file"), t("файла", "files"), t("файлов", "files")) } else { empty() },
            Screen::Quarantine,
        ),
        (
            "events",
            Icon::Bell,
            t("Журнал защиты", "Protection log"),
            if unread > 0 { tr!("Новых: {unread}", "{unread} new") } else { t("Новых нет", "Nothing new").to_owned() },
            Screen::Events,
        ),
    ];
    let glass = c.glass;
    let hover = c.bg_hover();
    div().grid().grid_cols(if width >= 480. { 3 } else { 1 }).gap_4().children(items.into_iter().map(|(id, ic, title, note, screen)| {
        widgets::surface(div().id(SharedString::from(format!("prot-link-{id}"))).flex().flex_col().gap_3().p_4(), c, Pane::Link)
            .cursor_pointer()
            .hover(move |s| if glass { s } else { s.bg(hover) })
            .child(div().flex().items_start().justify_between().child(icon(ic, 24., c.accent)).child(icon(Icon::ChevronRight, 14., c.text_muted)))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .min_w_0()
                    .child(div().truncate().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(title))
                    .child(div().truncate().text_xs().text_color(c.text_muted).child(note)),
            )
            .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.navigate(screen, cx))))
    }))
}

/// Шапка карточки: иконка с отметкой, заголовок и под ним — состояние одной фразой.
fn head(c: &ThemeColors, ic: Icon, tone: Tone, title: &'static str, lead: String) -> gpui::Div {
    let loud = matches!(tone, Tone::Danger | Tone::Warn);
    div().flex().items_center().gap_4().pb_2().child(widgets::status_icon(c, ic, tone, 28.)).child(
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .child(widgets::heading(c, title))
            .child(div().text_sm().text_color(if loud { tone.color(c) } else { c.text_muted }).child(lead)),
    )
}

/// Отступ рядов от краёв карточки: подсветка ряда шире его текста.
const ROW_PAD: f32 = 10.;

fn list(c: &ThemeColors, rows: Vec<AnyElement>) -> gpui::Div {
    let mut list = div().flex().flex_col().mx(px(-ROW_PAD));
    for (i, row) in rows.into_iter().enumerate() {
        if i > 0 {
            list = list.child(div().px(px(ROW_PAD)).child(widgets::divider(c)));
        }
        list = list.child(row);
    }
    list
}

fn row(title: impl Into<SharedString>, c: &ThemeColors) -> gpui::Div {
    div()
        .flex()
        .items_center()
        .gap_3()
        .min_h(px(42.))
        .px(px(ROW_PAD))
        .py(px(6.))
        .text_sm()
        .child(div().flex_1().min_w_0().text_color(c.text_primary).child(title.into()))
}

/// Ряд-переход: справа значение и стрелка.
fn nav_row(c: &ThemeColors, id: &'static str, title: &'static str, value: Option<(&'static str, bool)>, screen: Screen, cx: &Context<MainView>) -> Stateful<gpui::Div> {
    let hover = c.bg_hover();
    row(title, c)
        .id(SharedString::from(format!("prot-row-{id}")))
        .rounded(px(if c.glass { 12. } else { widgets::RADIUS_CONTROL }))
        .cursor_pointer()
        .hover(move |s| s.bg(hover))
        .children(value.map(|(text, on)| {
            div()
                .flex()
                .flex_shrink_0()
                .items_center()
                .gap_2()
                .text_color(c.text_muted)
                .child(widgets::dot(if on { c.status_safe } else { c.text_muted }, 7.))
                .child(text)
        }))
        .child(icon(Icon::ChevronRight, 14., c.text_muted))
        .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.navigate(screen, cx))))
}

/// Ряд с числом справа.
fn value_row(c: &ThemeColors, title: &'static str, value: String) -> gpui::Div {
    row(title, c).child(div().flex_shrink_0().text_color(c.text_muted).child(value))
}

/// Итог одной проверки для журнала: тон и короткая надпись.
fn outcome(job: &ScanJobStatus) -> (Tone, String) {
    match &job.state {
        ScanJobState::Failed { .. } => (Tone::Danger, t("Ошибка", "Error").into()),
        _ if job.findings_total > 0 => (Tone::Danger, tr!("Найдено угроз: {}", "Threats found: {}", job.findings_total)),
        ScanJobState::Cancelled => (Tone::Warn, t("Остановлена", "Stopped").into()),
        _ => (Tone::Safe, t("Угроз нет", "No threats").into()),
    }
}

/// Подстраница «История проверок».
pub fn render_history(_view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    div().id("scan-history").child(history_card(c, state, now(), cx)).into_any_element()
}

/// Журнал проверок: последние завершённые проверки, новые сверху.
fn history_card(c: &ThemeColors, state: &AppState, now: Timestamp, cx: &Context<MainView>) -> gpui::Div {
    let history = &state.scan_history;
    if history.is_empty() {
        return widgets::card(c).child(widgets::empty_state(c, t("Завершённых проверок пока нет", "No finished scans yet")));
    }
    let header = div()
        .flex()
        .items_center()
        .gap_3()
        .child(div().flex_1().child(widgets::heading(c, tr!("Проверок: {}", "Scans: {}", history.len()))))
        .child(widgets::small_button_icon(c, "scan-history-clear", Icon::Trash, t("Очистить историю", "Clear history"), Tone::Neutral).on_click(
            cx.listener(|this, _, _, cx| this.request_clear(super::ClearTarget::ScanHistory, cx)),
        ));
    let card = widgets::card(c).p_4().gap_3().child(header);
    let mut rows = div().flex().flex_col();
    for (i, job) in history.iter().enumerate() {
        let (tone, result) = outcome(job);
        let took = job.finished_at.and_then(|f| f.duration_since(job.started_at)).map(format::duration_full).unwrap_or_default();
        if i > 0 {
            rows = rows.child(widgets::divider(c));
        }
        rows = rows.child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .py(px(6.))
                .text_sm()
                .child(div().w(px(130.)).flex_shrink_0().text_color(c.text_primary).child(format::when(job.finished_at.unwrap_or(job.started_at), now)))
                .child(div().flex_1().min_w_0().truncate().text_color(c.text_primary).child(capitalize(&scan_kind(job))))
                .child(
                    div()
                        .w(px(150.))
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(widgets::dot(tone.color(c), 7.))
                        .child(div().text_color(if tone == Tone::Safe { c.text_muted } else { tone.color(c) }).child(result)),
                )
                .child(div().w(px(130.)).flex_shrink_0().text_color(c.text_muted).child(tr!("файлов: {}", "files: {}", format::count(job.scanned))))
                .child(div().w(px(90.)).flex_shrink_0().text_color(c.text_muted).child(took)),
        );
    }
    card.child(rows)
}

fn realtime_card(c: &ThemeColors, state: &AppState, st: &DaemonStatus, cx: &Context<MainView>) -> impl IntoElement {
    let rt = &st.realtime;
    let cfg = state.daemon_config.as_ref().map(|d| &d.realtime);
    let partly_off = cfg.is_some_and(|r| r.enabled && !(r.scan_process_starts && r.watch_user_folders));
    let (tone, lead) = if !rt.enabled {
        (Tone::Danger, t("Выключена: программы и новые файлы не проверяются", "Off: programs and new files are not scanned").to_string())
    } else if !st.protection_active || !rt.active() {
        (Tone::Danger, rt.problems.first().cloned().unwrap_or_else(|| t("Включена, но не работает", "On but not working").into()))
    } else if matches!(st.self_protection.files, heimdall_core::ipc::FilesIntegrity::Modified(_)) {
        (Tone::Danger, t("Файлы Heimdall изменены — переустановите программу", "Heimdall files were changed: reinstall the program").to_string())
    } else if partly_off {
        (Tone::Warn, t("Работает не полностью", "Only partly working").to_string())
    } else if st.self_protection.supported && !st.self_protection.enabled {
        (Tone::Warn, t("Самозащита Heimdall выключена: службу можно остановить", "Heimdall self-protection is off: the service can be stopped").to_string())
    } else {
        (Tone::Safe, t("Работает, действий не требуется", "Running, no action needed").to_string())
    };
    let mut rows = Vec::new();
    if let Some(r) = cfg.filter(|r| r.enabled) {
        let mut option = |id, title, on: bool| {
            let value = if on { t("Вкл", "On") } else { t("Выкл", "Off") };
            rows.push(nav_row(c, id, title, Some((value, on)), Screen::Settings, cx).into_any_element());
        };
        option("programs", t("Проверка запускаемых программ", "Scan programs as they start"), r.scan_process_starts);
        option("folders", t("Наблюдение за папками пользователей", "Watch user folders"), r.watch_user_folders && rt.watched_folders > 0);
        option("freeze", t("Заморозка при уверенном обнаружении", "Freeze on a confident detection"), r.freeze_on_detection);
        if st.self_protection.supported {
            option("self", t("Самозащита Heimdall", "Heimdall self-protection"), st.self_protection.enabled && st.self_protection.service_locked);
        }
    }
    if rt.active() {
        rows.push(value_row(c, t("Проверено с запуска службы", "Scanned since the service started"), format::count(rt.files_scanned)).into_any_element());
        if rt.threats > 0 {
            rows.push(value_row(c, t("Обнаружено угроз", "Threats detected"), format::count(rt.threats)).into_any_element());
        }
    }
    rows.push(nav_row(c, "settings", t("Управление настройками", "Manage settings"), None, Screen::Settings, cx).into_any_element());
    widgets::card(c).gap_1().pb_2().child(head(c, Icon::Shield, tone, t("Защита на лету", "Real-time protection"), lead)).child(list(c, rows))
}

fn updates_card(c: &ThemeColors, state: &AppState, st: &DaemonStatus, now: Timestamp, cx: &Context<MainView>) -> impl IntoElement {
    let errors = st.feeds.iter().filter(|f| f.last_error.is_some()).count();
    let latest = st.feeds.iter().filter_map(|f| f.last_success).max();
    let (tone, lead) = if st.feeds.is_empty() || latest.is_none() {
        (Tone::Warn, t("Ещё не загружались", "Not loaded yet").to_string())
    } else if errors > 0 {
        (Tone::Warn, tr!("Не обновились: {} из {}", "Not updated: {} of {}", errors, st.feeds.len()))
    } else {
        (Tone::Safe, latest.map(|at| tr!("Обновлены {}", "Updated {}", format::when(at, now))).unwrap_or_default())
    };
    // Поимённо — только источники, требующие внимания; весь список — на странице источников.
    let (mut rows, mut records, mut rules) = (Vec::new(), 0, 0);
    for f in &st.feeds {
        let source = state.daemon_config.as_ref().and_then(|cfg| cfg.feeds.sources.iter().find(|s| s.id == f.source_id));
        if source.is_some_and(|s| s.kind == heimdall_core::config::FeedKind::YaraRules) {
            rules += f.item_count;
        } else {
            records += f.item_count;
        }
        if f.last_error.is_none() && f.last_success.is_some() {
            continue;
        }
        let (dot_tone, status) = match (&f.last_error, f.last_success) {
            (Some(e), _) => (Tone::Danger, e.clone()),
            (None, Some(t)) => (Tone::Safe, tr!("обновлён {}", "updated {}", format::ago(t, now))),
            (None, None) => (Tone::Neutral, t("ещё не загружался", "not loaded yet").into()),
        };
        let name = source.map_or_else(|| f.source_id.clone(), |s| s.name.clone());
        rows.push(
            div()
                .flex()
                .items_center()
                .gap_3()
                .px(px(ROW_PAD))
                .py(px(8.))
                .child(widgets::dot(dot_tone.color(c), 7.))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w_0()
                        .child(div().truncate().text_sm().text_color(c.text_primary).child(name))
                        .child(div().truncate().text_xs().text_color(if f.last_error.is_some() { dot_tone.color(c) } else { c.text_muted }).child(status)),
                )
                .into_any_element(),
        );
    }
    let fresh = st.feeds.len() - rows.len();
    rows.push(value_row(c, t("Источников обновлено", "Sources updated"), tr!("{fresh} из {}", "{fresh} of {}", st.feeds.len())).into_any_element());
    rows.push(value_row(c, t("Записей об угрозах", "Threat records"), format::count(records)).into_any_element());
    rows.push(value_row(c, t("Правил YARA", "YARA rules"), format::count(rules)).into_any_element());
    rows.push(nav_row(c, "feeds", t("Источники баз и импорт из файла", "Database sources and import from file"), None, Screen::Feeds, cx).into_any_element());
    rows.push(nav_row(c, "keys", t("Ключи доступа к источникам", "Source access keys"), None, Screen::Settings, cx).into_any_element());

    let refresh = widgets::small_button_icon(c, "prot-feeds", Icon::Refresh, t("Обновить", "Update"), Tone::Neutral)
        .on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.update_feeds(cx))));
    widgets::card(c)
        .gap_1()
        .pb_2()
        .child(head(c, Icon::Database, tone, t("Базы угроз", "Threat databases"), lead).child(refresh))
        .child(list(c, rows))
}

/// VirusTotal — только по желанию пользователя: выключенный — это норма, а не предупреждение.
fn vt_card(c: &ThemeColors, st: &DaemonStatus, cx: &Context<MainView>) -> impl IntoElement {
    let vt = &st.vt;
    let (tone, lead, note) = if !vt.enabled {
        (
            Tone::Neutral,
            t("Выключен", "Off").to_string(),
            Some(t("По умолчанию никакие данные не отправляются. Включается вашим ключом API в настройках.", "By default no data is sent. It is turned on with your API key in Settings.")),
        )
    } else if !vt.key_set {
        (Tone::Warn, t("Включён, но ключ API не задан", "On, but no API key is set").to_string(), None)
    } else {
        (
            Tone::Safe,
            t("Включён: проверка хеша — только вашей кнопкой", "On: a hash is checked only when you press the button").to_string(),
            None,
        )
    };
    let mut rows = Vec::new();
    if vt.enabled && vt.key_set {
        rows.push(value_row(c, t("Запросов сегодня", "Requests today"), tr!("{} из {}", "{} of {}", vt.requests_today, vt.daily_limit)).into_any_element());
        if vt.queued > 0 {
            rows.push(value_row(c, t("В очереди", "Queued"), format::count(vt.queued.into())).into_any_element());
        }
    }
    rows.push(nav_row(c, "vt", t("Настроить VirusTotal", "Set up VirusTotal"), None, Screen::Settings, cx).into_any_element());
    widgets::card(c)
        .gap_1()
        .pb_2()
        .child(head(c, Icon::Cloud, tone, t("Облачная проверка VirusTotal", "VirusTotal cloud check"), lead))
        .children(note.map(|n| div().pb_1().text_xs().text_color(c.text_muted).child(n)))
        .child(list(c, rows))
}
