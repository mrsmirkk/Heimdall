//! «Сканер»: проверка по запросу и отчёт «N из M модулей».

use std::path::{Path, PathBuf};

use gpui::{div, prelude::*, px, AnyElement, Context, SharedString};
use heimdall_core::ipc::VtVerdict;
use heimdall_core::scan::{ModuleResult, ModuleState, ModuleVerdict, MultiScanReport, ScanJobState, ScanJobStatus, ScanModule, ScanTarget};

use super::{Confirm, MainView};
use crate::app::{now, AppState};
use crate::format;
use crate::icons::Icon;
use crate::theme::ThemeColors;
use crate::widgets::{self, Tone};

pub fn module_title(m: ScanModule) -> &'static str {
    m.title()
}

/// Тон бейджа «N / M»: что-то сработало — опасно, ничего — чисто.
pub fn ratio_tone(report: &MultiScanReport) -> Tone {
    match report.detection_ratio() {
        (0, 0) => Tone::Neutral,
        (0, _) => Tone::Safe,
        (d, _) if d >= 2 || report.results.iter().any(|r| r.detected() && r.module != ScanModule::Yara && r.module != ScanModule::StaticPe) => Tone::Danger,
        _ => Tone::Warn,
    }
}

pub fn ratio_label(report: &MultiScanReport) -> String {
    let (d, m) = report.detection_ratio();
    format!("{d} / {m}")
}

/// Путь из поля ввода: убирает кавычки, которые остаются при «Копировать как путь».
pub fn parse_path(text: &str) -> Result<PathBuf, &'static str> {
    let t = text.trim().trim_matches('"').trim();
    if t.is_empty() {
        return Err("Введите путь к файлу или папке");
    }
    let p = PathBuf::from(t);
    if p.is_absolute() { Ok(p) } else { Err("Нужен полный путь, например C:\\Users\\Имя\\Downloads") }
}

fn job_title(job: &ScanJobStatus) -> String {
    match &job.target {
        ScanTarget::Quick => "Быстрая проверка".into(),
        ScanTarget::Path(p) => format!("Проверка {}", p.display()),
    }
}

fn state_label(state: &ScanJobState) -> (Tone, String) {
    match state {
        ScanJobState::Collecting => (Tone::Info, "Сбор списка файлов…".into()),
        ScanJobState::Running => (Tone::Info, "Идёт проверка".into()),
        ScanJobState::Completed => (Tone::Safe, "Завершена".into()),
        ScanJobState::Cancelled => (Tone::Warn, "Остановлена".into()),
        ScanJobState::Failed { message } => (Tone::Danger, format!("Ошибка: {message}")),
    }
}

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let running = state.scan_running();

    let actions = widgets::card(c)
        .child(widgets::card_header(c, Icon::Scan, "Проверить", Some("Быстрая проверка, отдельный файл или папка".into())))
        .child(widgets::muted(
            c,
            "Быстрая проверка смотрит файлы запущенных процессов и автозагрузки, а также «Загрузки», \
             «Рабочий стол» и временные файлы. Файлы и папки, которые вы выбираете сами, служба открывает \
             с вашими правами: чужие файлы так прочитать нельзя. Содержимое файлов никуда не отправляется.",
        ))
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap_2()
                .child(widgets::button_icon(c, "scan-quick", Icon::Zap, "Быстрая проверка", Tone::Accent).when(!running, |b| {
                    b.on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.start_scan(ScanTarget::Quick, cx))))
                }))
                .child(widgets::button_icon(c, "scan-pick-file", Icon::File, "Выбрать файл…", Tone::Neutral).on_click(cx.listener(|this, _, _, cx| {
                    this.state.update(cx, |s, cx| s.pick_and_scan(false, cx))
                })))
                .child(widgets::button_icon(c, "scan-pick-folder", Icon::Folder, "Выбрать папку…", Tone::Neutral).when(!running, |b| {
                    b.on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.pick_and_scan(true, cx))))
                })),
        )
        .child(
            div()
                .flex()
                .gap_2()
                .child(div().flex_1().child(view.scan_path.clone()))
                .child(widgets::button_icon(c, "scan-path", Icon::Search, "Проверить путь", Tone::Neutral).on_click(cx.listener(|this, _, _, cx| {
                    let text = this.scan_path.read(cx).text().to_owned();
                    match parse_path(&text) {
                        Ok(path) => this.state.update(cx, |s, cx| {
                            if path.is_dir() {
                                if !s.scan_running() {
                                    s.start_scan(ScanTarget::Path(path), cx);
                                }
                            } else {
                                s.scan_file(path, cx);
                            }
                        }),
                        Err(e) => this.state.update(cx, |s, cx| {
                            s.set_notice(e, true);
                            cx.notify();
                        }),
                    }
                }))),
        );

    div()
        .id("scanner")
        .flex()
        .flex_col()
        .gap_3()
        .size_full()
        .overflow_y_scroll()
        .child(actions)
        .children(state.scan_job.as_ref().map(|job| job_card(c, state, job, cx)))
        .children(state.inspection.as_ref().map(|i| super::inspector::card(c, state, i, cx)))
        .children(state.file_report.as_ref().map(|(path, report)| {
            widgets::card(c)
                .child(widgets::card_header(c, Icon::File, "Отчёт по файлу", None))
                .child(report_view(c, state, path, report, None, cx))
                .into_any_element()
        }))
        .child(modules_card(c, state))
        .into_any_element()
}

fn job_card(c: &ThemeColors, state: &AppState, job: &ScanJobStatus, cx: &Context<MainView>) -> AnyElement {
    let (tone, label) = state_label(&job.state);
    let active = job.state.is_active();
    let elapsed = job.finished_at.unwrap_or_else(now).0.saturating_sub(job.started_at.0).max(0) as u64 / 1000;
    let progress = widgets::scan_fraction(job.scanned, job.total);

    let mut card = widgets::card(c)
        .child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(widgets::icon_tile(c, Icon::Scan, tone, 32.))
                .child(div().flex_1().min_w_0().truncate().child(widgets::heading(c, job_title(job))))
                .child(widgets::badge(c, tone, label))
                .when(active, |d| {
                    d.child(widgets::button_icon(c, "scan-cancel", Icon::Stop, "Остановить", Tone::Danger).on_click(cx.listener(|this, _, _, cx| {
                        this.state.update(cx, |s, cx| s.cancel_scan(cx))
                    })))
                }),
        )
        .child(widgets::progress_bar(c, progress))
        .child(widgets::muted(c, {
            let counts = format!(
                "проверено {}{} · пропущено {} · найдено {}",
                format::count(job.scanned),
                job.total.map(|t| format!(" из {}", format::count(t))).unwrap_or_default(),
                format::count(job.skipped),
                job.findings_total,
            );
            let took = format::duration(std::time::Duration::from_secs(elapsed));
            match job.finished_at.filter(|_| !active) {
                // Как «Последняя проверка» в «Безопасности Windows»: когда и сколько длилась.
                Some(at) => format!("Закончена {} · длилась {took} · {counts}", format::when(at, now())),
                None => format!("Идёт {took} · {counts}"),
            }
        }))
        .children(job.current.as_ref().filter(|_| active).map(|p| {
            widgets::path_line(c, p.display().to_string())
        }));

    if !active && job.skipped > 0 {
        card = card.child(widgets::muted(c, "Пропущены файлы без доступа, заблокированные системой или больше лимита размера."));
    }
    if job.findings.is_empty() {
        if job.state == ScanJobState::Completed {
            card = card.child(widgets::badge(c, Tone::Safe, "Угроз не найдено"));
        }
    } else {
        for (i, f) in job.findings.iter().enumerate() {
            card = card.child(report_view(c, state, &f.path, &f.report, Some(i), cx));
        }
        if job.findings_total as usize > job.findings.len() {
            card = card.child(widgets::muted(c, format!("Показаны первые {} находок; остальные — в тревогах.", job.findings.len())));
        }
    }
    card.into_any_element()
}

/// Отчёт по одному файлу: «N / M» и вердикт каждого модуля.
fn report_view(
    c: &ThemeColors,
    state: &AppState,
    path: &Path,
    report: &MultiScanReport,
    index: Option<usize>,
    cx: &Context<MainView>,
) -> AnyElement {
    let rows = report.results.iter().map(|r| module_row(c, r));
    let key = index.map_or("file".into(), |i| i.to_string());
    let sha = report.sha256;
    let mut actions = div()
        .flex()
        .flex_wrap()
        .gap_2()
        .child(
            widgets::button_icon(c, SharedString::from(format!("ri-{key}")), Icon::Eye, "Структура файла", Tone::Neutral).on_click(
                cx.listener({
                    let path = path.to_path_buf();
                    move |this, _, _, cx| {
                        let path = path.clone();
                        this.state.update(cx, |s, cx| s.inspect_file(path, cx))
                    }
                }),
            ),
        )
        .child(widgets::button_icon(c, SharedString::from(format!("rq-{key}")), Icon::Lock, "В карантин", Tone::Warn).on_click(
            cx.listener({
                let path = path.to_path_buf();
                move |this, _, _, cx| {
                    this.confirm = Some(Confirm::Quarantine { path: path.clone(), alert_id: None });
                    cx.notify();
                }
            }),
        ));
    if state.vt_enabled() {
        actions = actions
            .child(
                widgets::button(c, SharedString::from(format!("rvt-{key}")), "Проверить хеш в VirusTotal", Tone::Neutral)
                    .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.vt_check(sha, cx)))),
            )
            .child(
                widgets::button(c, SharedString::from(format!("rvts-{key}")), "Отправить файл…", Tone::Neutral).on_click(
                    cx.listener({
                        let path = path.to_path_buf();
                        move |this, _, _, cx| {
                            this.confirm = Some(Confirm::VtSubmit { path: path.clone() });
                            cx.notify();
                        }
                    }),
                ),
            );
    }
    div()
        .id(SharedString::from(format!("report-{key}")))
        .flex()
        .flex_col()
        .gap_1()
        .p_3()
        .rounded_md()
        .bg(c.bg_base)
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(widgets::badge(c, ratio_tone(report), ratio_label(report)))
                .child(div().flex_1().min_w_0().text_sm().text_color(c.text_primary).truncate().child(path.display().to_string())),
        )
        .child(
            div().text_xs().text_color(c.text_muted).child(format!(
                "SHA-256 {} · {}{}",
                report.sha256,
                format::bytes(report.size),
                report.entropy.map(|e| format!(" · энтропия {e:.2}")).unwrap_or_default()
            )),
        )
        .children(rows)
        .children(vt_line(c, state.vt_results.get(&sha), state.vt_queued.contains(&sha)))
        .child(actions)
        .into_any_element()
}

/// Строка с вердиктом VirusTotal (свежим или сохранённым).
pub fn vt_line(c: &ThemeColors, v: Option<&VtVerdict>, queued: bool) -> Option<gpui::Div> {
    let (tone, text) = match v {
        Some(v) if !v.found => (Tone::Neutral, "VirusTotal не знает этот файл".to_owned()),
        Some(v) => {
            let total = v.malicious + v.suspicious + v.undetected + v.harmless;
            let tone = if v.malicious > 0 {
                Tone::Danger
            } else if v.suspicious > 0 {
                Tone::Warn
            } else {
                Tone::Safe
            };
            (tone, format!("вредоносный: {} из {total}, подозрительный: {}", v.malicious, v.suspicious))
        }
        None if queued => (Tone::Info, "в очереди: проверим, когда появится сеть или освободится лимит".to_owned()),
        None => return None,
    };
    let when = v.filter(|v| v.from_cache).map(|v| format!(" · сохранённый ответ, {}", format::ago(v.fetched_at, now())));
    Some(
        div()
            .flex()
            .items_start()
            .gap_2()
            .text_sm()
            .child(div().w(px(110.)).flex_shrink_0().text_color(c.text_muted).child("VirusTotal"))
            .child(div().size(px(8.)).mt(px(6.)).flex_shrink_0().rounded_full().bg(tone.color(c)))
            .child(div().flex_1().min_w_0().child(format!("{text}{}", when.unwrap_or_default()))),
    )
}

fn module_row(c: &ThemeColors, r: &ModuleResult) -> impl IntoElement {
    let (tone, verdict, details): (Tone, String, Vec<String>) = match &r.verdict {
        ModuleVerdict::Clean => (Tone::Safe, "чисто".into(), Vec::new()),
        ModuleVerdict::Detected { name, details } => (Tone::Danger, name.clone(), details.clone()),
        ModuleVerdict::Unavailable { reason } => (Tone::Neutral, format!("не участвует: {reason}"), Vec::new()),
        ModuleVerdict::Error { message } => (Tone::Warn, format!("ошибка: {message}"), Vec::new()),
    };
    div()
        .flex()
        .flex_col()
        .child(
            div()
                .flex()
                .items_start()
                .gap_2()
                .text_sm()
                .child(div().w(px(110.)).flex_shrink_0().text_color(c.text_muted).child(module_title(r.module)))
                .child(div().size(px(8.)).mt(px(6.)).flex_shrink_0().rounded_full().bg(tone.color(c)))
                .child(div().flex_1().min_w_0().text_color(c.text_primary).child(verdict))
                .children(r.db_version.clone().map(|v| div().flex_shrink_0().text_xs().text_color(c.text_muted).child(v))),
        )
        .children(details.into_iter().filter(|d| !d.is_empty()).map(|d| {
            div().pl(px(128.)).text_xs().text_color(c.text_muted).child(d)
        }))
}

fn modules_card(c: &ThemeColors, state: &AppState) -> AnyElement {
    let mut card = widgets::card(c).child(widgets::card_header(c, Icon::Cpu, "Модули сканера", None));
    if state.scanner_info.is_empty() {
        card = card.child(widgets::muted(c, "Загрузка…"));
    }
    for m in &state.scanner_info {
        let (tone, text) = match &m.state {
            ModuleState::Ready { detail } => (Tone::Safe, detail.clone()),
            ModuleState::Unavailable { reason } => (Tone::Neutral, reason.clone()),
        };
        card = card.child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .text_sm()
                .child(div().w(px(110.)).flex_shrink_0().text_color(c.text_muted).child(module_title(m.module)))
                .child(div().size(px(8.)).flex_shrink_0().rounded_full().bg(tone.color(c)))
                .child(div().flex_1().min_w_0().child(text)),
        );
    }
    card.child(widgets::muted(
        c,
        "Вердикт «N / M»: сколько модулей сработало из участвовавших. Недоступный модуль не считается. \
         Одна эвристика PE тревогу не поднимает: упаковщики встречаются и у честных программ.",
    ))
    .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use heimdall_core::{Sha256, Timestamp};

    fn report(v: Vec<(ScanModule, ModuleVerdict)>) -> MultiScanReport {
        MultiScanReport {
            sha256: Sha256([0; 32]),
            size: 0,
            scanned_at: Timestamp(0),
            results: v.into_iter().map(|(module, verdict)| ModuleResult { module, verdict, db_version: None }).collect(),
            entropy: None,
        }
    }

    #[test]
    fn ratio_and_tone() {
        let hit = || ModuleVerdict::Detected { name: "x".into(), details: vec![] };
        let off = || ModuleVerdict::Unavailable { reason: "-".into() };
        let clean = report(vec![(ScanModule::Yara, ModuleVerdict::Clean), (ScanModule::ClamAv, off())]);
        assert_eq!((ratio_label(&clean), ratio_tone(&clean)), ("0 / 1".into(), Tone::Safe));
        let yara = report(vec![(ScanModule::Yara, hit()), (ScanModule::StaticPe, ModuleVerdict::Clean)]);
        assert_eq!(ratio_tone(&yara), Tone::Warn);
        let hash = report(vec![(ScanModule::HashDatabase, hit()), (ScanModule::Yara, ModuleVerdict::Clean)]);
        assert_eq!(ratio_tone(&hash), Tone::Danger);
    }

    #[test]
    fn paths_from_input() {
        assert_eq!(parse_path(r#" "C:\Users\u\x.exe" "#).unwrap(), PathBuf::from(r"C:\Users\u\x.exe"));
        assert!(parse_path("x.exe").is_err());
        assert!(parse_path("  ").is_err());
    }
}
