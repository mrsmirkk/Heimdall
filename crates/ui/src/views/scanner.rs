//! «Сканер»: проверка по запросу и отчёт «N из M модулей».

use std::path::{Path, PathBuf};

use gpui::{div, prelude::*, px, AnyElement, Context, ExternalPaths, SharedString};
use heimdall_core::ipc::VtVerdict;
use heimdall_core::scan::{ArchiveScan, ModuleResult, ModuleState, ModuleVerdict, MultiScanReport, ScanJobState, ScanJobStatus, ScanModule, ScanTarget, ScannerModuleInfo};

use super::{protection, Confirm, MainView};
use crate::app::{now, AppState, Screen};
use crate::format;
use crate::glass::Pane;
use crate::icons::{icon, Icon};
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

/// Что раскрыто на странице.
#[derive(Default)]
pub struct ScannerUi {
    /// Подробности последней проверки.
    pub details: bool,
    /// Пояснение, как устроена проверка.
    pub info: bool,
}

/// Проверить путь из поля ввода.
pub fn scan_typed(this: &mut MainView, cx: &mut Context<MainView>) {
    let text = this.scan_path.read(cx).text().to_owned();
    this.state.update(cx, |s, cx| match parse_path(&text) {
        Ok(path) => s.scan_path(path, cx),
        Err(e) => {
            s.set_notice(e, true);
            cx.notify();
        }
    });
}

/// На окно бросили файл или папку.
pub fn dropped(this: &mut MainView, paths: &ExternalPaths, cx: &mut Context<MainView>) {
    this.state.update(cx, |s, cx| match paths.paths() {
        [path] => s.scan_path(path.clone(), cx),
        _ => {
            s.set_notice(t("За один раз можно проверить один файл или одну папку", "Drop one file or one folder at a time"), true);
            cx.notify();
        }
    });
}

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let now = now();
    let width = view.content_w;
    let job = state.scan_job.as_ref();
    let active = job.filter(|j| j.state.is_active());
    let report = state.file_report.as_ref();
    let inspector = |shown: bool| state.inspection.as_ref().filter(|_| shown).map(|i| super::inspector::card(c, state, i, cx));
    // Структура файла открывается рядом с тем, откуда её попросили.
    let from_finding = state.inspection.as_ref().is_some_and(|i| {
        report.is_none_or(|(p, _)| *p != i.path) && job.is_some_and(|j| j.findings.iter().any(|f| f.path == i.path))
    });

    let page = div().id("scanner").flex().flex_col().gap_4();
    let page = match (active, job) {
        (Some(job), _) => page
            .child(progress(state, job, width, cx))
            .child(widgets::card(c).child(protection::scan_numbers(c, job, now, width >= 760.)).children(findings(c, state, job, cx))),
        (None, Some(job)) => page.child(result_card(view, c, state, job, cx)),
        (None, None) => page,
    };
    page.children(inspector(from_finding))
        .when(active.is_none(), |d| d.child(kinds(c, state, width, cx)))
        .child(pick_card(view, c, active.is_some(), cx))
        .children(report.map(|(path, report)| {
            widgets::card(c)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .child(div().flex_1().min_w_0().child(widgets::heading(c, t("Отчёт по файлу", "File report"))))
                        .child(widgets::ghost_icon_button(c, "report-close", Icon::X, 28.).on_click(cx.listener(|this, _, _, cx| {
                            this.state.update(cx, |s, cx| {
                                s.file_report = None;
                                cx.notify();
                            })
                        }))),
                )
                .child(report_view(c, state, path, report, None, cx))
        }))
        .children(inspector(!from_finding))
        .child(modules(view, c, state, width, cx))
        .into_any_element()
}

/// Два вида проверки. Файл и папка — не вид, а выбор: они ниже, в [`pick_card`].
fn kinds(c: &ThemeColors, state: &AppState, width: f32, cx: &Context<MainView>) -> impl IntoElement {
    let items = [
        ("scan-quick", Icon::Zap, ScanTarget::Quick, t("Быстрая проверка", "Quick scan"), t("Места, где обычно прячутся угрозы", "The places where threats usually hide")),
        ("scan-full", Icon::HardDrive, ScanTarget::Full, t("Полная проверка", "Full scan"), t("Все файлы на всех дисках", "Every file on all drives")),
    ];
    let glass = c.glass;
    let hover = c.bg_hover();
    div().grid().grid_cols(if width >= 520. { 2 } else { 1 }).gap_4().children(items.into_iter().map(|(id, ic, target, title, note)| {
        let main = target == ScanTarget::Quick;
        let (fill, fg) = if main { (c.accent, widgets::on_accent(c)) } else { (c.text_primary.with_alpha(0.09), c.text_primary) };
        let last = last_run(state, &target).map(|(at, took)| tr!("Последняя: {at}, длилась {took}", "Last: {at}, took {took}"));
        widgets::surface(div().id(id).flex().items_center().gap_4().p_5(), c, Pane::Link)
            .cursor_pointer()
            .hover(move |s| if glass { s } else { s.bg(hover) })
            .child(div().flex().flex_shrink_0().items_center().justify_center().size(px(46.)).rounded_full().bg(fill).child(icon(ic, 22., fg)))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .child(widgets::heading(c, title))
                    .child(div().text_sm().text_color(c.text_muted).child(note))
                    .children(last.map(|l| div().mt_1().truncate().text_xs().text_color(c.text_muted).child(l))),
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                let target = target.clone();
                this.state.update(cx, |s, cx| s.start_scan(target, cx))
            }))
    }))
}

/// Когда такая проверка в последний раз дошла до конца и сколько длилась.
fn last_run(state: &AppState, target: &ScanTarget) -> Option<(String, String)> {
    let job = state.scan_history.iter().find(|j| j.target == *target && j.state == ScanJobState::Completed)?;
    let at = job.finished_at?;
    Some((format::when(at, now()), format::duration_full(at.duration_since(job.started_at)?)))
}

/// Свой файл или папка: бросить в окно, выбрать или вписать путь. Во время проверки
/// остаётся только файл — ради него не нужно ждать её конца.
fn pick_card(view: &MainView, c: &ThemeColors, running: bool, cx: &Context<MainView>) -> impl IntoElement {
    let over = cx.has_active_drag();
    let (title, note) = match (over, running) {
        (true, _) => (t("Отпустите, чтобы проверить", "Drop to scan"), t("Файл проверится на вашем компьютере", "The file is checked on your computer")),
        (_, true) => (t("Проверить файл, не дожидаясь конца", "Check a file without waiting"), t("Перетащите его сюда или выберите", "Drop it here or choose it")),
        _ => (t("Перетащите сюда файл или папку", "Drop a file or folder here"), t("Или выберите их на диске", "Or choose one yourself")),
    };
    let ink = c.text_primary;
    let zone = div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap_4()
        .px_4()
        .py_4()
        .rounded(px(if c.glass { 16. } else { widgets::RADIUS_CONTROL }))
        .border_1()
        .border_dashed()
        .border_color(if over { c.accent } else { ink.with_alpha(0.24) })
        .bg(if over { c.accent.with_alpha(0.14) } else { ink.with_alpha(0.03) })
        .child(icon(Icon::Download, 24., if over { c.accent } else { c.text_muted }))
        .child(
            div()
                .flex_1()
                .min_w(px(190.))
                .child(div().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(title))
                .child(div().text_xs().text_color(c.text_muted).child(note)),
        )
        .child(
            div()
                .flex()
                .flex_shrink_0()
                .gap_2()
                .child(widgets::button_icon(c, "scan-pick-file", Icon::File, t("Выбрать файл…", "Choose file…"), Tone::Neutral).on_click(cx.listener(|this, _, _, cx| {
                    this.state.update(cx, |s, cx| s.pick_and_scan(false, cx))
                })))
                .when(!running, |d| {
                    d.child(widgets::button_icon(c, "scan-pick-folder", Icon::Folder, t("Выбрать папку…", "Choose folder…"), Tone::Neutral).on_click(cx.listener(
                        |this, _, _, cx| this.state.update(cx, |s, cx| s.pick_and_scan(true, cx)),
                    )))
                }),
        );
    widgets::card(c).child(zone).child(
        div()
            .flex()
            .gap_2()
            .child(div().flex_1().min_w_0().child(view.scan_path.clone()))
            .child(widgets::button_icon(c, "scan-path", Icon::Search, t("Проверить", "Scan"), Tone::Neutral).on_click(cx.listener(|this, _, _, cx| scan_typed(this, cx)))),
    )
}

/// Ход проверки: линза с долей пройденного и текущий файл прямо на фоне.
fn progress(state: &AppState, job: &ScanJobStatus, width: f32, cx: &Context<MainView>) -> impl IntoElement {
    let wall = widgets::wall_colors(cx);
    let c = &wall;
    let narrow = width < 620.;
    let size = if narrow { 124. } else { 172. };
    let share = widgets::scan_fraction(job);
    let big = if job.total.is_some() { format!("{:.0}%", share * 100.) } else { "…".into() };
    // Оставшееся время честно не посчитать: файлы слишком разные. Прошлый раз — факт.
    let last = last_run(state, &job.target).map(|(_, took)| tr!("В прошлый раз длилась {took}", "Last time it took {took}"));
    let line = |text: String| div().truncate().text_color(c.text_muted).child(text);
    div()
        .flex()
        .flex_shrink_0()
        .items_center()
        .gap(px(if narrow { 20. } else { 32. }))
        .pt_2()
        .pb_4()
        .pl_1()
        .child(
            div()
                .relative()
                .flex()
                .flex_shrink_0()
                .items_center()
                .justify_center()
                .size(px(size))
                .child(protection::dial(c, Some(share), c.accent))
                .child(div().text_size(px(size * 0.17)).font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(big)),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .child(
                    div()
                        .truncate()
                        .text_size(px(if narrow { 22. } else { 30. }))
                        .line_height(gpui::relative(1.2))
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(c.text_primary)
                        .child(job_title(job)),
                )
                .child(line(protection::scan_progress(job)).mt_1().text_sm())
                .children(last.map(|l| line(l).text_sm()))
                // Строка есть всегда: иначе кнопка под ней прыгала бы.
                .child(line(job.current.as_ref().map_or_else(|| "\u{a0}".into(), |p| p.display().to_string())).mt_1().text_xs())
                .child(div().flex().mt_4().child(
                    widgets::wall_button(c, "scan-cancel", Icon::Stop, t("Остановить", "Stop"), Tone::Neutral)
                        .on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.cancel_scan(cx)))),
                )),
        )
}

/// Итог проверки одной фразой: тон и заголовок.
fn verdict(job: &ScanJobStatus) -> (Tone, String) {
    match &job.state {
        _ if job.findings_total > 0 => (Tone::Danger, tr!("Найдено угроз: {}", "Threats found: {}", format::count(job.findings_total))),
        ScanJobState::Failed { .. } => (Tone::Danger, t("Проверка прервалась", "The scan failed").into()),
        ScanJobState::Cancelled => (Tone::Warn, t("Проверка остановлена", "Scan stopped").into()),
        // Непроверенные архивы — не повод для зелёной отметки.
        _ if job.unchecked_total > 0 => (Tone::Neutral, t("Угроз не найдено", "No threats found").into()),
        _ => (Tone::Safe, t("Угроз не найдено", "No threats found").into()),
    }
}

/// Последняя проверка: итог, находки и по нажатию — подробности.
fn result_card(view: &MainView, c: &ThemeColors, state: &AppState, job: &ScanJobStatus, cx: &Context<MainView>) -> impl IntoElement {
    let (tone, title) = verdict(job);
    let mut facts = vec![job_title(job)];
    if let Some(at) = job.finished_at {
        facts.push(format::when(at, now()));
        facts.extend(at.duration_since(job.started_at).map(format::duration_full));
    }
    facts.push(tr!("файлов: {}", "files: {}", format::count(job.scanned)));
    if job.inside > 0 {
        facts.push(tr!("внутри архивов: {}", "inside archives: {}", format::count(job.inside)));
    }
    let unfinished = matches!(job.state, ScanJobState::Cancelled | ScanJobState::Failed { .. });
    let details = details(c, job);
    let open = view.scanner.details;
    let mut notes: Vec<(Tone, String)> = Vec::new();
    if let ScanJobState::Failed { message } = &job.state {
        notes.push((Tone::Danger, message.clone()));
    }
    if unfinished {
        notes.push((
            Tone::Warn,
            if job.findings_total == 0 { t("До остановки угроз не нашлось, остальные файлы не проверены", "Nothing was found before it stopped; the remaining files were not checked") } else { t("Остальные файлы не проверены", "The remaining files were not checked") }.into(),
        ));
    }
    if job.unchecked_total > 0 && !open {
        notes.push((Tone::Warn, tr!("Архивов, проверенных не полностью: {}", "Archives not fully checked: {}", format::count(job.unchecked_total))));
    }
    widgets::card(c)
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_4()
                .child(widgets::status_icon(c, Icon::Scan, tone, 28.))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(220.))
                        .child(widgets::heading(c, title))
                        .child(widgets::muted(c, facts.join(" · "))),
                )
                .child(
                    div()
                        .flex()
                        .flex_shrink_0()
                        .gap_2()
                        .when(!details.is_empty(), |d| {
                            let label = if open { t("Скрыть подробности", "Hide details") } else { t("Подробности", "Details") };
                            d.child(widgets::button(c, "scan-details", label, Tone::Neutral).on_click(cx.listener(|this, _, _, cx| {
                                this.scanner.details = !this.scanner.details;
                                cx.notify();
                            })))
                        })
                        .when(unfinished, |d| {
                            let target = job.target.clone();
                            d.child(widgets::button_icon(c, "scan-again", Icon::Refresh, t("Запустить снова", "Run again"), Tone::Neutral).on_click(cx.listener(move |this, _, _, cx| {
                                let target = target.clone();
                                this.state.update(cx, |s, cx| s.start_scan(target, cx))
                            })))
                        }),
                ),
        )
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
        .children(findings(c, state, job, cx))
        .when(open && !details.is_empty(), |d| d.child(widgets::divider(c)).children(details))
}

fn findings(c: &ThemeColors, state: &AppState, job: &ScanJobStatus, cx: &Context<MainView>) -> Vec<AnyElement> {
    let mut out: Vec<AnyElement> = job.findings.iter().enumerate().map(|(i, f)| report_view(c, state, &f.path, &f.report, Some(i), cx)).collect();
    if job.findings_total as usize > job.findings.len() && !job.findings.is_empty() {
        out.push(widgets::muted(c, tr!("Показаны первые {} находок; остальные — в тревогах.", "Showing the first {} findings; the rest are in the events.", job.findings.len())).into_any_element());
    }
    out
}

/// Подробности проверки: что пропущено и почему, что не потребовало разбора.
fn details(c: &ThemeColors, job: &ScanJobStatus) -> Vec<AnyElement> {
    let mut out = Vec::new();
    let mut group = |title: String, files: &[(PathBuf, String)], total: u64| {
        let more = total.saturating_sub(files.len() as u64);
        out.push(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(widgets::muted(c, title))
                .children(files.iter().map(|(path, why)| {
                    div()
                        .flex()
                        .flex_col()
                        .child(widgets::path_line(c, path.display().to_string()))
                        .child(div().text_xs().text_color(c.text_muted).child(why.clone()))
                }))
                .children((more > 0 && !files.is_empty()).then(|| widgets::muted(c, tr!("и ещё {more}", "and {more} more"))))
                .into_any_element(),
        );
    };
    if job.unchecked_total > 0 {
        group(tr!("Архивы, проверенные не полностью: {}", "Archives not fully checked: {}", format::count(job.unchecked_total)), &job.unchecked_archives, job.unchecked_total);
    }
    if job.skipped > 0 {
        group(tr!("Не удалось проверить: {}", "Could not be checked: {}", format::count(job.skipped)), &job.skipped_files, job.skipped);
    }
    if !job.notes.is_empty() {
        let title = tr!(
            "Необычное, но не угроза: {}. Так выглядят и безопасные файлы, например упакованные программы, поэтому тревоги нет.", "Unusual, but not a threat: {}. Safe files such as packed programs look like this too, so there is no alert.",
            format::count(job.notes_total)
        );
        group(title, &job.notes, job.notes_total);
    }
    if job.unchanged > 0 {
        let title = tr!(
            "Не изменились с прошлой проверки: {}. Их хеши заново сверены с базой, повторный разбор не нужен.", "Unchanged since the last scan: {}. Their hashes were checked against the database again, no repeat analysis was needed.",
            format::count(job.unchanged)
        );
        group(title, &[], 0);
    }
    if job.genuine > 0 {
        let title = tr!(
            "Подписаны Microsoft и не изменены: {}. Их хеши сверены с базой, правила на таких файлах не нужны.", "Signed by Microsoft and unmodified: {}. Their hashes were checked against the database, such files do not need the rules.",
            format::count(job.genuine)
        );
        group(title, &[], 0);
    }
    out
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

/// Состояние модуля в двух словах и страница, где недостающее можно добавить.
fn module_brief(m: &ScannerModuleInfo) -> (Tone, String, Option<Screen>) {
    match (&m.state, m.module) {
        (ModuleState::Ready { .. }, ScanModule::StaticPe) => (Tone::Safe, t("Работает", "Working").into(), None),
        (ModuleState::Ready { detail }, _) => (Tone::Safe, detail.clone(), None),
        (_, ScanModule::HashDatabase) => (Tone::Neutral, t("Нужен ключ", "Needs a key").into(), Some(Screen::Settings)),
        (_, ScanModule::Yara) => (Tone::Neutral, t("Правил пока нет", "No rules yet").into(), Some(Screen::Feeds)),
        _ => (Tone::Neutral, t("Не запущен", "Not running").into(), None),
    }
}

/// Модули плитками и пояснение, как устроена проверка.
fn modules(view: &MainView, c: &ThemeColors, state: &AppState, width: f32, cx: &Context<MainView>) -> impl IntoElement {
    let wall = widgets::wall_colors(cx);
    let open = view.scanner.info;
    let glass = c.glass;
    let (hover, bright) = (c.bg_hover(), wall.text_primary);
    let header = div()
        .flex()
        .items_center()
        .justify_between()
        .px_1()
        .child(div().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).text_color(wall.text_primary).child(t("Модули сканера", "Scanner modules")))
        .child(
            div()
                .id("scan-info")
                .flex()
                .items_center()
                .gap(px(6.))
                .text_sm()
                .text_color(wall.text_muted)
                .cursor_pointer()
                .hover(move |s| s.text_color(bright))
                .child(icon(Icon::Info, 15., wall.text_muted))
                .child(if open { t("Скрыть пояснение", "Hide explanation") } else { t("Как работает проверка", "How scanning works") })
                .on_click(cx.listener(|this, _, _, cx| {
                    this.scanner.info = !this.scanner.info;
                    cx.notify();
                })),
        );
    let tiles = state.scanner_info.iter().map(|m| {
        let (tone, text, fix) = module_brief(m);
        let tile = div().id(SharedString::from(format!("module-{:?}", m.module))).flex().items_center().gap_2().p_4();
        widgets::surface(tile, c, if fix.is_some() { Pane::Link } else { Pane::Card })
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .child(div().truncate().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(module_title(m.module)))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .text_xs()
                            .text_color(c.text_muted)
                            .child(widgets::dot(if tone == Tone::Safe { c.status_safe } else { c.text_muted }, 7.))
                            .child(div().flex_1().min_w_0().truncate().child(text)),
                    ),
            )
            .when_some(fix, |d, screen| {
                d.cursor_pointer()
                    .hover(move |s| if glass { s } else { s.bg(hover) })
                    .child(icon(Icon::ChevronRight, 14., c.text_muted))
                    .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.navigate(screen, cx))))
            })
    });
    let cols = if width >= 860. { 4 } else if width >= 440. { 2 } else { 1 };
    div()
        .flex()
        .flex_col()
        .gap_3()
        .child(header)
        .child(if state.scanner_info.is_empty() {
            div().px_1().text_sm().text_color(wall.text_muted).child(t("Загрузка…", "Loading…"))
        } else {
            div().grid().grid_cols(cols).gap_4().children(tiles)
        })
        .when(open, |d| d.child(info_card(c, state)))
}

/// Что именно смотрит каждая проверка и как читать отчёт.
fn info_card(c: &ThemeColors, state: &AppState) -> impl IntoElement {
    let topics = [
        (
            t("Быстрая проверка", "Quick scan"),
            t("Запущенные программы и их библиотеки, автозагрузка, папки Windows, «Загрузки», «Рабочий стол», временные файлы и программы в папках данных.",
              "Running programs and their libraries, autorun entries, Windows folders, Downloads, Desktop, temporary files and programs in app data folders."),
        ),
        (
            t("Полная проверка", "Full scan"),
            t("Все файлы на всех дисках вместе с содержимым архивов. Первая может идти долго, следующие намного быстрее. Закрытые от вас папки служба читает сама и показывает из них только угрозы.",
              "Every file on all drives, including the contents of archives. The first one can take long, later ones are much faster. Folders closed to you are read by the service itself, and only threats from them are shown."),
        ),
        (
            t("Свой файл или папка", "Your own file or folder"),
            t("Служба открывает их с вашими правами: чужие файлы так прочитать нельзя. Содержимое файлов никуда не отправляется.",
              "The service opens them with your rights, so other users' files cannot be read this way. File contents are not sent anywhere."),
        ),
        (
            t("Вердикт «N / M»", "The \"N / M\" verdict"),
            t("Сколько модулей сработало из участвовавших. Недоступный модуль не считается. Одна эвристика PE тревогу не поднимает: упаковщики встречаются и у честных программ.",
              "How many of the participating modules triggered. An unavailable module does not count. PE heuristics alone never raise an alarm: honest programs use packers too."),
        ),
    ];
    let topic = |title: &'static str, text: String| {
        div()
            .flex()
            .flex_col()
            .gap(px(2.))
            .child(div().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(title))
            .child(widgets::muted(c, text))
    };
    widgets::card(c)
        .gap_4()
        .children(topics.map(|(title, text)| topic(title, text.to_owned())))
        // На плитке — два слова, здесь — причина целиком.
        .children(state.scanner_info.iter().map(|m| match &m.state {
            ModuleState::Ready { detail: s } | ModuleState::Unavailable { reason: s } => topic(module_title(m.module), s.clone()),
        }))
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
