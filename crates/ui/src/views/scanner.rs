//! «Сканер»: проверка по запросу и отчёт «N из M модулей».

use std::path::{Path, PathBuf};

use gpui::{div, prelude::*, px, AnyElement, Context, SharedString};
use heimdall_core::ipc::VtVerdict;
use heimdall_core::scan::{ArchiveScan, ModuleResult, ModuleState, ModuleVerdict, MultiScanReport, ScanJobState, ScanJobStatus, ScanModule, ScanTarget};

use super::{Confirm, MainView};
use crate::app::{now, AppState};
use crate::format;
use crate::icons::Icon;
use crate::theme::ThemeColors;
use crate::widgets::{self, Tone};

use heimdall_core::i18n::t;
use heimdall_core::tr;
pub fn module_title(m: ScanModule) -> &'static str {
    m.title()
}

/// Тон бейджа «N / M»: что-то сработало — опасно, ничего — чисто.
pub fn ratio_tone(report: &MultiScanReport) -> Tone {
    match report.detection_ratio() {
        (0, _) if report.genuine => Tone::Safe,
        (0, 0) => Tone::Neutral,
        // Под паролем или сверх лимита: чистым такой архив назвать нельзя.
        (0, _) if report.archive_incomplete() => Tone::Warn,
        (0, _) => Tone::Safe,
        (d, _) if d >= 2 || report.results.iter().any(|r| r.detected() && r.module != ScanModule::Yara && r.module != ScanModule::StaticPe) => Tone::Danger,
        _ => Tone::Warn,
    }
}

pub fn ratio_label(report: &MultiScanReport) -> String {
    match report.detection_ratio() {
        // Правила на такой файл не тратятся, и «0 / 0» только сбивало бы с толку.
        (0, _) if report.genuine => t("Microsoft, не изменён", "Microsoft, unmodified").into(),
        (d, m) => format!("{d} / {m}"),
    }
}

/// Путь из поля ввода: убирает кавычки, которые остаются при «Копировать как путь».
pub fn parse_path(text: &str) -> Result<PathBuf, &'static str> {
    let s = text.trim().trim_matches('"').trim();
    if s.is_empty() {
        return Err(t("Введите путь к файлу или папке", "Enter a path to a file or folder"));
    }
    let p = PathBuf::from(s);
    if p.is_absolute() { Ok(p) } else { Err(t("Нужен полный путь, например C:\\Users\\Имя\\Downloads", "A full path is required, for example C:\\Users\\Name\\Downloads")) }
}

fn job_title(job: &ScanJobStatus) -> String {
    match &job.target {
        ScanTarget::Quick => t("Быстрая проверка", "Quick scan").into(),
        ScanTarget::Full => t("Полная проверка", "Full scan").into(),
        ScanTarget::Path(p) => tr!("Проверка {}", "Scan {}", p.display()),
    }
}

fn state_label(state: &ScanJobState) -> (Tone, String) {
    match state {
        ScanJobState::Collecting => (Tone::Info, t("Сбор списка файлов…", "Collecting files…").into()),
        ScanJobState::Running => (Tone::Info, t("Идёт проверка", "Scanning").into()),
        ScanJobState::Completed => (Tone::Safe, t("Завершена", "Finished").into()),
        ScanJobState::Cancelled => (Tone::Warn, t("Остановлена", "Stopped").into()),
        ScanJobState::Failed { message } => (Tone::Danger, tr!("Ошибка: {message}", "Error: {message}")),
    }
}

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let running = state.scan_running();

    let actions = widgets::card(c)
        .child(widgets::card_header(c, Icon::Scan, t("Проверить", "Scan"), Some(t("Быстрая или полная проверка, отдельный файл или папка", "Quick or full scan, a single file or a folder").into())))
        .child(widgets::muted(
            c,
            t("Быстрая проверка смотрит запущенные программы и их библиотеки, автозагрузку, папки Windows, \
             «Загрузки», «Рабочий стол», временные файлы и программы в папках данных. Полная — все файлы на всех дисках компьютера, вместе с содержимым архивов; первая может идти долго, следующие \
             намного быстрее. Закрытые от вас папки служба читает сама и показывает из них только угрозы. Файлы и папки, которые вы выбираете сами, служба открывает \
             с вашими правами: чужие файлы так прочитать нельзя. Содержимое файлов никуда не отправляется.", "A quick scan checks running programs and their libraries, autorun entries, Windows folders, Downloads, Desktop, temporary files and programs in app data folders. A full scan checks every file on all drives of this computer, including the contents of archives; the first one can take long, later ones are much faster. Folders closed to you are read by the service itself, and only threats from them are shown. Files and folders you choose yourself are opened by the service with your rights, so other users' files cannot be read this way. File contents are not sent anywhere."),
        ))
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap_2()
                .child(widgets::button_icon(c, "scan-quick", Icon::Zap, t("Быстрая проверка", "Quick scan"), Tone::Accent).when(!running, |b| {
                    b.on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.start_scan(ScanTarget::Quick, cx))))
                }))
                .child(widgets::button_icon(c, "scan-full", Icon::Scan, t("Полная проверка", "Full scan"), Tone::Neutral).when(!running, |b| {
                    b.on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.start_scan(ScanTarget::Full, cx))))
                }))
                .child(widgets::button_icon(c, "scan-pick-file", Icon::File, t("Выбрать файл…", "Choose file…"), Tone::Neutral).on_click(cx.listener(|this, _, _, cx| {
                    this.state.update(cx, |s, cx| s.pick_and_scan(false, cx))
                })))
                .child(widgets::button_icon(c, "scan-pick-folder", Icon::Folder, t("Выбрать папку…", "Choose folder…"), Tone::Neutral).when(!running, |b| {
                    b.on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.pick_and_scan(true, cx))))
                })),
        )
        .child(
            div()
                .flex()
                .gap_2()
                .child(div().flex_1().child(view.scan_path.clone()))
                .child(widgets::button_icon(c, "scan-path", Icon::Search, t("Проверить путь", "Scan path"), Tone::Neutral).on_click(cx.listener(|this, _, _, cx| {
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
        .child(actions)
        .children(state.scan_job.as_ref().map(|job| job_card(c, state, job, cx)))
        .children(state.inspection.as_ref().map(|i| super::inspector::card(c, state, i, cx)))
        .children(state.file_report.as_ref().map(|(path, report)| {
            widgets::card(c)
                .child(widgets::card_header(c, Icon::File, t("Отчёт по файлу", "File report"), None))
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
    let progress = widgets::scan_fraction(job);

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
                    d.child(widgets::button_icon(c, "scan-cancel", Icon::Stop, t("Остановить", "Stop"), Tone::Danger).on_click(cx.listener(|this, _, _, cx| {
                        this.state.update(cx, |s, cx| s.cancel_scan(cx))
                    })))
                }),
        )
        .child(widgets::progress_bar(c, progress))
        .child(widgets::muted(c, {
            // «Из скольких» имеет смысл, только пока проверка идёт.
            let total = match job.total {
                _ if !active => String::new(),
                Some(t) => tr!(" из {}", " of {}", format::count(t)),
                None if job.listed > 0 => tr!(" из {} (список ещё собирается)", " of {} (still collecting files)", format::count(job.listed)),
                None => String::new(),
            };
            let mut counts = tr!("проверено файлов: {}{total}", "files scanned: {}{total}", format::count(job.scanned));
            if job.inside > 0 {
                counts.push_str(&tr!(" · внутри архивов: {}", " · inside archives: {}", format::count(job.inside)));
            }
            if job.skipped > 0 {
                counts.push_str(&tr!(" · пропущено: {}", " · skipped: {}", format::count(job.skipped)));
            }
            counts.push_str(&tr!(" · найдено: {}", " · found: {}", job.findings_total));
            let took = format::duration(std::time::Duration::from_secs(elapsed));
            match job.finished_at.filter(|_| !active) {
                // Как «Последняя проверка» в «Безопасности Windows»: когда и сколько длилась.
                Some(at) => tr!("Закончена {} · длилась {took} · {counts}", "Finished {} · took {took} · {counts}", format::when(at, now())),
                None => tr!("Идёт {took} · {counts}", "Running {took} · {counts}"),
            }
        }))
        .children(job.current.as_ref().filter(|_| active).map(|p| {
            widgets::path_line(c, p.display().to_string())
        }));

    if !active && job.unchanged > 0 {
        card = card.child(widgets::muted(c, tr!(
            "Не изменились с прошлой проверки: {}. Их хеши заново сверены с базой, повторный разбор не нужен.", "Unchanged since the last scan: {}. Their hashes were checked against the database again, no repeat analysis was needed.",
            format::count(job.unchanged)
        )));
    }
    if !active && job.genuine > 0 {
        card = card.child(widgets::muted(c, tr!(
            "Подписаны Microsoft и не изменены: {}. Их хеши сверены с базой, правила на таких файлах не нужны.", "Signed by Microsoft and unmodified: {}. Their hashes were checked against the database, such files do not need the rules.",
            format::count(job.genuine)
        )));
    }
    if !active && job.skipped > 0 {
        card = card.child(widgets::muted(c, tr!("Не удалось проверить: {}", "Could not be checked: {}", format::count(job.skipped))));
        for (path, why) in &job.skipped_files {
            card = card.child(
                div()
                    .flex()
                    .flex_col()
                    .child(widgets::path_line(c, path.display().to_string()))
                    .child(div().text_xs().text_color(c.text_muted).child(why.clone())),
            );
        }
        let more = job.skipped.saturating_sub(job.skipped_files.len() as u64);
        if more > 0 && !job.skipped_files.is_empty() {
            card = card.child(widgets::muted(c, tr!("и ещё {more}", "and {more} more")));
        }
    }
    if !job.unchecked_archives.is_empty() {
        card = card.child(
            div().text_sm().text_color(c.status_warn).child(tr!(
                "Архивы, проверенные не полностью: {}", "Archives not fully checked: {}",
                format::count(job.unchecked_total)
            )),
        );
        for (path, why) in &job.unchecked_archives {
            card = card.child(
                div()
                    .flex()
                    .flex_col()
                    .child(widgets::path_line(c, path.display().to_string()))
                    .child(div().text_xs().text_color(c.text_muted).child(why.clone())),
            );
        }
        let more = job.unchecked_total.saturating_sub(job.unchecked_archives.len() as u64);
        if more > 0 {
            card = card.child(widgets::muted(c, tr!("и ещё {more}", "and {more} more")));
        }
    }
    if !job.notes.is_empty() {
        card = card.child(widgets::muted(c, tr!(
            "Необычное, но не угроза: {}. Так выглядят и безопасные файлы, например упакованные программы, поэтому тревоги нет.", "Unusual, but not a threat: {}. Safe files such as packed programs look like this too, so there is no alert.",
            format::count(job.notes_total)
        )));
        for (path, why) in &job.notes {
            card = card.child(
                div()
                    .flex()
                    .flex_col()
                    .child(widgets::path_line(c, path.display().to_string()))
                    .child(div().text_xs().text_color(c.text_muted).child(why.clone())),
            );
        }
    }
    if job.findings.is_empty() {
        if job.state == ScanJobState::Completed {
            // Непроверенные архивы — не повод для зелёной отметки.
            let tone = if job.unchecked_total > 0 { Tone::Neutral } else { Tone::Safe };
            card = card.child(div().flex().child(widgets::badge(c, tone, t("Угроз не найдено", "No threats found"))));
        }
    } else {
        for (i, f) in job.findings.iter().enumerate() {
            card = card.child(report_view(c, state, &f.path, &f.report, Some(i), cx));
        }
        if job.findings_total as usize > job.findings.len() {
            card = card.child(widgets::muted(c, tr!("Показаны первые {} находок; остальные — в тревогах.", "Showing the first {} findings; the rest are in the events.", job.findings.len())));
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
            widgets::button_icon(c, SharedString::from(format!("ri-{key}")), Icon::Eye, t("Структура файла", "File structure"), Tone::Neutral).on_click(
                cx.listener({
                    let path = path.to_path_buf();
                    move |this, _, _, cx| {
                        let path = path.clone();
                        this.state.update(cx, |s, cx| s.inspect_file(path, cx))
                    }
                }),
            ),
        )
        .child(widgets::button_icon(c, SharedString::from(format!("rq-{key}")), Icon::Lock, t("В карантин", "Quarantine"), Tone::Warn).on_click(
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
                widgets::button(c, SharedString::from(format!("rvt-{key}")), t("Проверить хеш в VirusTotal", "Check hash in VirusTotal"), Tone::Neutral)
                    .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.vt_check(sha, cx)))),
            )
            .child(
                widgets::button(c, SharedString::from(format!("rvts-{key}")), t("Отправить файл…", "Upload file…"), Tone::Neutral).on_click(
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
        .rounded(widgets::inset_radius(c))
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
                report.entropy.map(|e| tr!(" · энтропия {e:.2}", " · entropy {e:.2}")).unwrap_or_default()
            )),
        )
        .children(rows)
        .children(report.archive.as_ref().map(|a| archive_block(c, a)))
        .children(vt_line(c, state.vt_results.get(&sha), state.vt_queued.contains(&sha)))
        .child(actions)
        .into_any_element()
}

/// Строка с вердиктом VirusTotal (свежим или сохранённым).
pub fn vt_line(c: &ThemeColors, v: Option<&VtVerdict>, queued: bool) -> Option<gpui::Div> {
    let (tone, text) = match v {
        Some(v) if !v.found => (Tone::Neutral, t("VirusTotal не знает этот файл", "VirusTotal does not know this file").to_owned()),
        Some(v) => {
            let total = v.malicious + v.suspicious + v.undetected + v.harmless;
            let tone = if v.malicious > 0 {
                Tone::Danger
            } else if v.suspicious > 0 {
                Tone::Warn
            } else {
                Tone::Safe
            };
            (tone, tr!("вредоносный: {} из {total}, подозрительный: {}", "malicious: {} of {total}, suspicious: {}", v.malicious, v.suspicious))
        }
        None if queued => (Tone::Info, t("в очереди: проверим, когда появится сеть или освободится лимит", "queued: will check when the network or quota is available").to_owned()),
        None => return None,
    };
    let when = v.filter(|v| v.from_cache).map(|v| tr!(" · сохранённый ответ, {}", " · saved response, {}", format::ago(v.fetched_at, now())));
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

/// Содержимое архива: сколько проверено, что осталось непроверенным и где находки.
fn archive_block(c: &ThemeColors, a: &ArchiveScan) -> impl IntoElement {
    const SHOWN: usize = 10;
    let tone = match (a.hits_total > 0, a.complete()) {
        (true, _) => Tone::Danger,
        (false, true) => Tone::Safe,
        (false, false) => Tone::Warn,
    };
    let hits = a.hits.iter().take(SHOWN).map(|h| {
        let what: Vec<&str> = h.detections.iter().map(|(_, n)| n.as_str()).collect();
        div().text_xs().text_color(c.text_muted).child(format!("{} — {}", h.name, what.join(", ")))
    });
    let more = a.hits_total.saturating_sub(SHOWN as u64);
    div()
        .flex()
        .items_start()
        .gap_2()
        .text_sm()
        .child(div().w(px(110.)).flex_shrink_0().text_color(c.text_muted).child(t("Содержимое", "Contents")))
        .child(div().size(px(8.)).mt(px(6.)).flex_shrink_0().rounded_full().bg(tone.color(c)))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .child(a.summary())
                .children(hits)
                .children((more > 0).then(|| widgets::muted(c, tr!("и ещё {more}", "and {more} more")))),
        )
}

fn module_row(c: &ThemeColors, r: &ModuleResult) -> impl IntoElement {
    let (tone, verdict, details): (Tone, String, Vec<String>) = match &r.verdict {
        ModuleVerdict::Clean => (Tone::Safe, t("чисто", "clean").into(), Vec::new()),
        ModuleVerdict::Detected { name, details } => (Tone::Danger, name.clone(), details.clone()),
        ModuleVerdict::Unusual { name, details } => (Tone::Neutral, tr!("необычное, не угроза: {name}", "unusual, not a threat: {name}"), details.clone()),
        ModuleVerdict::Unavailable { reason } => (Tone::Neutral, tr!("не участвует: {reason}", "not used: {reason}"), Vec::new()),
        ModuleVerdict::Error { message } => (Tone::Warn, tr!("ошибка: {message}", "error: {message}"), Vec::new()),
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
    let mut card = widgets::card(c).child(widgets::card_header(c, Icon::Cpu, t("Модули сканера", "Scanner modules"), None));
    if state.scanner_info.is_empty() {
        card = card.child(widgets::muted(c, t("Загрузка…", "Loading…")));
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
        t("Вердикт «N / M»: сколько модулей сработало из участвовавших. Недоступный модуль не считается. \
         Одна эвристика PE тревогу не поднимает: упаковщики встречаются и у честных программ.", "The \"N / M\" verdict: how many of the participating modules triggered. An unavailable module does not count. PE heuristics alone never raise an alarm: honest programs use packers too."),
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
            archive: None,
            genuine: false,
        }
    }

    #[test]
    fn ratio_and_tone() {
        let hit = || ModuleVerdict::Detected { name: "x".into(), details: vec![] };
        let off = || ModuleVerdict::Unavailable { reason: "-".into() };
        let clean = report(vec![(ScanModule::Yara, ModuleVerdict::Clean), (ScanModule::ClamAv, off())]);
        assert_eq!((ratio_label(&clean), ratio_tone(&clean)), ("0 / 1".into(), Tone::Safe));
        let mut locked = clean.clone();
        locked.archive = Some(ArchiveScan { encrypted: 1, ..Default::default() });
        assert_eq!(ratio_tone(&locked), Tone::Warn, "архив под паролем — не «чисто»");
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
