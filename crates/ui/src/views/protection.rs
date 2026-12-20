//! «Защита от угроз»: состояние проверок, защиты на лету, баз угроз и VirusTotal на
//! одной странице, как раздел «Защита от вирусов и угроз» в «Безопасности Windows».
//! «Сканер» и «Карантин» — её подстраницы.

use gpui::{div, prelude::*, px, AnyElement, Context, SharedString};
use heimdall_core::alert::Severity;
use heimdall_core::ipc::DaemonStatus;
use heimdall_core::scan::{ScanJobState, ScanJobStatus, ScanTarget};
use heimdall_core::time::Timestamp;

use super::overview::plural;
use super::MainView;
use crate::app::{now, AppState, Screen};
use crate::format;
use crate::icons::Icon;
use crate::theme::ThemeColors;
use crate::widgets::{self, Tone};

pub fn render(_view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let now = now();
    let mut page = div()
        .id("protection")
        .flex()
        .flex_col()
        .gap_3()
        .child(status_card(c, state, now, cx));
    if let Some(st) = state.status.as_ref() {
        page = page.child(settings_card(c, state, st, cx)).child(updates_card(c, state, st, now, cx)).child(vt_card(c, st, cx));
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

/// Ссылки-переходы внизу раздела.
fn links(c: &ThemeColors, items: Vec<(&'static str, String, Screen)>, cx: &Context<MainView>) -> gpui::Div {
    div().flex().flex_wrap().items_center().gap_x_5().gap_y_1().children(items.into_iter().map(|(id, label, screen)| {
        widgets::link(c, SharedString::from(format!("prot-link-{id}")), label)
            .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.navigate(screen, cx))))
    }))
}

fn capitalize(s: &str) -> String {
    let mut ch = s.chars();
    ch.next().map(|f| f.to_uppercase().chain(ch).collect()).unwrap_or_default()
}

fn scan_kind(job: &ScanJobStatus) -> String {
    match &job.target {
        ScanTarget::Quick => "быстрая проверка".into(),
        ScanTarget::Path(p) => format!("проверка {}", p.display()),
    }
}

/// Сводка последней проверки: «Последняя проверка: 20.12.2026 13:15 (быстрая проверка)» и т. д.
pub fn last_scan_lines(job: &ScanJobStatus) -> Vec<String> {
    let mut v = Vec::new();
    if job.state.is_active() {
        let progress = match job.total {
            Some(t) if t > 0 => format!("Проверено {} из {} файлов", format::count(job.scanned), format::count(t)),
            _ if job.state == ScanJobState::Collecting => "Собирается список файлов…".into(),
            _ => format!("Проверено файлов: {}", format::count(job.scanned)),
        };
        v.push(format!("{} · начата {}", capitalize(&scan_kind(job)), format::datetime(job.started_at)));
        v.push(progress);
        return v;
    }
    // Две строки: когда и сколько длилась; что нашла и сколько проверила.
    let at = job.finished_at.unwrap_or(job.started_at);
    let took = job.finished_at.and_then(|f| f.duration_since(job.started_at)).map(|d| format!(" · длилась {}", format::duration_full(d)));
    v.push(format!("Последняя проверка: {} ({}){}", format::datetime(at), scan_kind(job), took.unwrap_or_default()));
    match &job.state {
        ScanJobState::Cancelled => v.push("Проверка остановлена до завершения".into()),
        ScanJobState::Failed { message } => v.push(format!("Ошибка: {message}")),
        _ => {}
    }
    let skipped = if job.skipped > 0 { format!(" · пропущено: {}", format::count(job.skipped)) } else { String::new() };
    v.push(format!("Найдено угроз: {} · проверено файлов: {}{skipped}", job.findings_total, format::count(job.scanned)));
    v
}

fn status_card(c: &ThemeColors, state: &AppState, now: Timestamp, cx: &Context<MainView>) -> impl IntoElement {
    let _ = now;
    // «Текущие угрозы» — непрочитанные критичные события: по ним нужно решение.
    let open = state.alerts.iter().filter(|a| !a.acknowledged && a.severity == Severity::Critical).count();
    let job = state.scan_job.as_ref();
    let running = state.scan_running();
    let found = job.is_some_and(|j| !j.state.is_active() && j.findings_total > 0);
    let (tone, lead) = if open > 0 {
        (Tone::Danger, format!("Угрозы, ждущие решения: {open}"))
    } else if running {
        (Tone::Info, "Идёт проверка".to_string())
    } else if found {
        (Tone::Warn, "Последняя проверка нашла угрозы".to_string())
    } else {
        (Tone::Safe, "Угроз нет.".to_string())
    };
    let lines = match job {
        Some(j) => last_scan_lines(j),
        None => vec!["Проверка ещё не запускалась".into()],
    };
    let quarantined = state.status.as_ref().map(|s| s.quarantine_items).unwrap_or(0);
    // Ход проверки — полосой с процентом под строкой «Проверено N из M файлов».
    let progress = job.filter(|j| j.state.is_active()).map(|j| {
        let fraction = widgets::scan_fraction(j.scanned, j.total);
        div()
            .flex()
            .items_center()
            .gap_2()
            .child(div().flex_1().child(widgets::progress_bar(c, fraction)))
            .child(
                div()
                    .w(px(30.))
                    .flex_shrink_0()
                    .flex()
                    .justify_end()
                    .text_xs()
                    .text_color(c.text_muted)
                    .child(if j.total.is_some() { format!("{:.0}%", fraction * 100.0) } else { "…".into() }),
            )
    });

    let buttons = div()
        .flex()
        .flex_wrap()
        .gap_2()
        .child(
            widgets::small_button_solid(c, "prot-quick", Icon::Zap, if running { "Ход проверки" } else { "Быстрая проверка" }, Tone::Accent).on_click(
                cx.listener(|this, _, _, cx| {
                    this.state.update(cx, |s, cx| {
                        if !s.scan_running() {
                            s.start_scan(ScanTarget::Quick, cx);
                        }
                        s.navigate(Screen::Scanner, cx);
                    })
                }),
            ),
        )
        .when(running, |d| {
            d.child(widgets::small_button_icon(c, "prot-cancel", Icon::Stop, "Остановить", Tone::Danger).on_click(cx.listener(
                |this, _, _, cx| this.state.update(cx, |s, cx| s.cancel_scan(cx)),
            )))
        })
        .when(open > 0, |d| {
            d.child(widgets::small_button_icon(c, "prot-events", Icon::Bell, "Открыть события", Tone::Neutral).on_click(cx.listener(
                |this, _, _, cx| this.state.update(cx, |s, cx| s.navigate(Screen::Events, cx)),
            )))
        })
        .when(found && open == 0, |d| {
            d.child(widgets::small_button_icon(c, "prot-findings", Icon::List, "Посмотреть находки", Tone::Neutral).on_click(cx.listener(
                |this, _, _, cx| this.state.update(cx, |s, cx| s.navigate(Screen::Scanner, cx)),
            )))
        });

    let quarantine = if quarantined > 0 { format!("Карантин ({quarantined})") } else { "Карантин".to_string() };
    section(c, Icon::Scan, tone, "Состояние защиты от угроз")
        // Обёртка-строка: блок фактов шириной по самой длинной строке, и полоса
        // с процентом заканчивается ровно под её концом.
        .child(div().flex().child(facts(c, lead, lines).children(progress.map(|p| p.w_full().mt_1()))))
        .child(buttons)
        .child(links(
            c,
            vec![
                ("scan", "Параметры проверки".into(), Screen::Scanner),
                ("history", "История проверок".into(), Screen::ScanHistory),
                ("quarantine", quarantine, Screen::Quarantine),
                ("events", "Журнал защиты".into(), Screen::Events),
            ],
            cx,
        ))
}

/// Итог одной проверки для журнала: тон и короткая надпись.
fn outcome(job: &ScanJobStatus) -> (Tone, String) {
    match &job.state {
        ScanJobState::Failed { .. } => (Tone::Danger, "Ошибка".into()),
        _ if job.findings_total > 0 => (Tone::Danger, format!("Найдено угроз: {}", job.findings_total)),
        ScanJobState::Cancelled => (Tone::Warn, "Остановлена".into()),
        _ => (Tone::Safe, "Угроз нет".into()),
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
        return widgets::card(c).child(widgets::empty_state(c, "Завершённых проверок пока нет"));
    }
    let header = div()
        .flex()
        .items_center()
        .gap_3()
        .child(div().flex_1().child(widgets::heading(c, format!("Проверок: {}", history.len()))))
        .child(widgets::small_button_icon(c, "scan-history-clear", Icon::Trash, "Очистить историю", Tone::Neutral).on_click(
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
                .child(div().w(px(130.)).flex_shrink_0().text_color(c.text_muted).child(format!("файлов: {}", format::count(job.scanned))))
                .child(div().w(px(90.)).flex_shrink_0().text_color(c.text_muted).child(took)),
        );
    }
    card.child(rows)
}

fn settings_card(c: &ThemeColors, state: &AppState, st: &DaemonStatus, cx: &Context<MainView>) -> impl IntoElement {
    let rt = &st.realtime;
    let cfg = state.daemon_config.as_ref().map(|d| &d.realtime);
    let partly_off = cfg.is_some_and(|r| r.enabled && !(r.scan_process_starts && r.watch_user_folders));
    let (tone, lead) = if !rt.enabled {
        (Tone::Danger, "Защита на лету выключена: программы и новые файлы не проверяются.".to_string())
    } else if !st.protection_active || !rt.active() {
        (Tone::Danger, rt.problems.first().cloned().unwrap_or_else(|| "Защита на лету включена, но не работает.".into()))
    } else if matches!(st.self_protection.files, heimdall_core::ipc::FilesIntegrity::Modified(_)) {
        (Tone::Danger, "Файлы Heimdall изменены — переустановите программу.".to_string())
    } else if partly_off {
        (Tone::Warn, "Защита на лету работает не полностью.".to_string())
    } else if st.self_protection.supported && !st.self_protection.enabled {
        (Tone::Warn, "Самозащита Heimdall выключена: службу можно остановить.".to_string())
    } else {
        (Tone::Safe, "Действий не требуется.".to_string())
    };
    let mut lines = Vec::new();
    if rt.active() {
        let threats = if rt.threats > 0 { format!(" · угроз: {}", rt.threats) } else { String::new() };
        lines.push(format!("С запуска службы проверено файлов: {}{threats}", format::count(rt.files_scanned)));
    }

    let option = |label: &'static str, on: bool| {
        div()
            .flex()
            .items_center()
            .gap_2()
            .text_sm()
            .child(widgets::dot(if on { c.status_safe } else { c.text_muted }, 7.))
            .child(div().text_color(c.text_primary).child(label))
            .child(div().text_color(c.text_muted).child(if on { "вкл" } else { "выкл" }))
    };
    let options = cfg.filter(|r| r.enabled).map(|r| {
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(option("Проверка запускаемых программ", r.scan_process_starts))
            .child(option("Наблюдение за папками пользователей", r.watch_user_folders && rt.watched_folders > 0))
            .child(option("Заморозка процесса при уверенном обнаружении", r.freeze_on_detection))
            .when(st.self_protection.supported, |d| {
                d.child(option("Самозащита Heimdall", st.self_protection.enabled && st.self_protection.service_locked))
            })
    });

    section(c, Icon::Shield, tone, "Параметры защиты от угроз")
        .child(facts(c, lead, lines))
        .children(options)
        .when(!rt.enabled && state.daemon_config.is_some(), |d| {
            d.child(div().flex().child(widgets::small_button_solid(c, "prot-rt-on", Icon::ShieldCheck, "Включить защиту", Tone::Accent).on_click(
                cx.listener(|this, _, _, cx| {
                    this.state.update(cx, |s, cx| s.update_daemon_config("Защита на лету включена", cx, |d| d.realtime.enabled = true))
                }),
            )))
        })
        .child(links(c, vec![("settings", "Управление настройками".into(), Screen::Settings)], cx))
}

fn updates_card(c: &ThemeColors, state: &AppState, st: &DaemonStatus, now: Timestamp, cx: &Context<MainView>) -> impl IntoElement {
    let errors = st.feeds.iter().filter(|f| f.last_error.is_some()).count();
    let latest = st.feeds.iter().filter_map(|f| f.last_success).max();
    let (tone, lead) = if st.feeds.is_empty() || latest.is_none() {
        (Tone::Warn, "Базы угроз ещё не загружались.".to_string())
    } else if errors > 0 {
        (Tone::Warn, format!("Не обновились источники: {} из {}.", errors, st.feeds.len()))
    } else {
        (Tone::Safe, "Базы угроз актуальны.".to_string())
    };
    let lines = latest.map(|t| vec![format!("Последнее обновление: {}", format::datetime(t))]).unwrap_or_default();

    let mut sources = div().flex().flex_col();
    for (i, f) in st.feeds.iter().enumerate() {
        let (dot_tone, status) = match (&f.last_error, f.last_success) {
            (Some(e), _) => (Tone::Danger, e.clone()),
            (None, Some(t)) => (Tone::Safe, format!("обновлён {}", format::ago(t, now))),
            (None, None) => (Tone::Neutral, "ещё не загружался".into()),
        };
        if i > 0 {
            sources = sources.child(widgets::divider(c));
        }
        let source = state.daemon_config.as_ref().and_then(|cfg| cfg.feeds.sources.iter().find(|s| s.id == f.source_id));
        let yara = source.is_some_and(|s| s.kind == heimdall_core::config::FeedKind::YaraRules);
        let name = source.map_or_else(|| f.source_id.clone(), |s| s.name.clone());
        let n = f.item_count as usize;
        let items = if yara { plural(n, "правило", "правила", "правил") } else { plural(n, "запись", "записи", "записей") }
            .replacen(&n.to_string(), &format::count(f.item_count), 1);
        sources = sources.child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .py(px(6.))
                .text_sm()
                .child(widgets::dot(dot_tone.color(c), 8.))
                .child(div().w(px(260.)).flex_shrink_0().min_w_0().truncate().text_color(c.text_primary).child(name))
                .child(div().w(px(130.)).flex_shrink_0().text_color(c.text_muted).child(items))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_color(if f.last_error.is_some() { dot_tone.color(c) } else { c.text_muted })
                        .child(status),
                ),
        );
    }

    section(c, Icon::Refresh, tone, "Обновления баз угроз")
        .child(facts(c, lead, lines))
        .when(!st.feeds.is_empty(), |d| d.child(sources))
        .child(div().flex().child(
            widgets::small_button_icon(c, "prot-feeds", Icon::Refresh, "Проверить обновления", Tone::Neutral)
                .on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.update_feeds(cx)))),
        ))
        .child(links(
            c,
            vec![
                ("feeds", "Источники баз и импорт из файла".into(), Screen::Feeds),
                ("keys", "Ключи доступа к источникам".into(), Screen::Settings),
            ],
            cx,
        ))
}

/// VirusTotal — только по желанию пользователя: выключенный — это норма, а не предупреждение.
fn vt_card(c: &ThemeColors, st: &DaemonStatus, cx: &Context<MainView>) -> impl IntoElement {
    let vt = &st.vt;
    let (tone, lead, lines) = if !vt.enabled {
        (
            Tone::Neutral,
            "Выключена.".to_string(),
            vec!["По умолчанию никакие данные не отправляются. Включается вашим ключом API в настройках.".to_string()],
        )
    } else if !vt.key_set {
        (Tone::Warn, "Включена, но ключ API не задан.".to_string(), vec![])
    } else {
        let queued = if vt.queued > 0 { format!(" · в очереди: {}", vt.queued) } else { String::new() };
        (
            Tone::Safe,
            "Включена: проверка хеша — только вашей кнопкой.".to_string(),
            vec![format!("Запросов сегодня: {} из {}{queued}", vt.requests_today, vt.daily_limit)],
        )
    };
    section(c, Icon::Cloud, tone, "Облачная проверка VirusTotal")
        .child(facts(c, lead, lines))
        .child(links(c, vec![("vt", "Настроить VirusTotal".into(), Screen::Settings)], cx))
}
