//! «Процессы»: таблица с риском и панель деталей с объяснением оценки.

use std::rc::Rc;

use gpui::{div, prelude::*, px, uniform_list, AnyElement, Context, SharedString};
use heimdall_core::config::ScoringConfig;
use heimdall_core::ipc::{ProcessAction, ProcessDetails, ProcessRow};
use heimdall_core::scan::{ModuleVerdict, MultiScanReport};
use heimdall_core::scoring::RiskLevel;

use super::{scanner, Confirm, MainView};
use crate::app::{now, AppState};
use crate::format;
use crate::icons::{icon, Icon};
use crate::theme::ThemeColors;
use crate::widgets::{self, Tone};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    Risk,
    Cpu,
    Memory,
    Name,
}

const ROW_H: f32 = 36.;

pub fn risk_tone(level: RiskLevel) -> Tone {
    match level {
        RiskLevel::Clean => Tone::Safe,
        RiskLevel::Suspicious => Tone::Warn,
        RiskLevel::Dangerous | RiskLevel::Critical => Tone::Danger,
    }
}

/// Фильтр и сортировка вынесены отдельно: их удобно проверять тестами.
pub fn visible_rows(rows: &[ProcessRow], filter: &str, sort: Sort) -> Vec<ProcessRow> {
    let needle = filter.trim().to_lowercase();
    let mut out: Vec<ProcessRow> = rows
        .iter()
        .filter(|r| {
            needle.is_empty()
                || r.info.name.to_lowercase().contains(&needle)
                || r.info.pid.to_string() == needle
                || r.info.exe_path.as_ref().is_some_and(|p| p.to_string_lossy().to_lowercase().contains(&needle))
                || r.info.user.as_ref().is_some_and(|u| u.to_lowercase().contains(&needle))
        })
        .cloned()
        .collect();
    match sort {
        Sort::Risk => out.sort_by(|a, b| {
            b.risk_score.cmp(&a.risk_score).then_with(|| b.info.cpu_percent.total_cmp(&a.info.cpu_percent))
        }),
        Sort::Cpu => out.sort_by(|a, b| b.info.cpu_percent.total_cmp(&a.info.cpu_percent)),
        Sort::Memory => out.sort_by_key(|r| std::cmp::Reverse(r.info.memory_bytes)),
        Sort::Name => out.sort_by_cached_key(|r| (r.info.name.to_lowercase(), r.info.pid)),
    }
    out
}

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let scoring = state.scoring();
    let filter = view.process_filter.read(cx).text().to_owned();
    let rows = Rc::new(visible_rows(&state.processes, &filter, view.process_sort));
    let selected = state.selected_pid;
    let total = state.processes.len();
    // С открытой панелью деталей таблица узкая: в колонке риска остаётся
    // только балл (уровень виден в панели и по цвету плашки).
    let compact = selected.is_some();
    let risk_w = if compact { RISK_W_COMPACT } else { RISK_W };

    let header = |label: &'static str, sort: Option<Sort>, w: Option<f32>| {
        let active = sort == Some(view.process_sort);
        let mut d = div()
            .id(SharedString::from(format!("hdr-{label}")))
            .flex()
            .items_center()
            .gap_1()
            .text_color(if active { c.accent } else { c.text_muted })
            .child(label)
            .when(active, |d| d.child("↓"));
        d = match w {
            Some(w) => d.w(px(w)).flex_shrink_0(),
            None => d.flex_1().min_w_0(),
        };
        if let Some(sort) = sort {
            d = d.cursor_pointer().on_click(cx.listener(move |this, _, _, cx| {
                this.process_sort = sort;
                cx.notify();
            }));
        }
        d
    };

    let list_rows = Rc::clone(&rows);
    let row_colors = *c;
    let list = uniform_list(
        "processes",
        rows.len(),
        cx.processor(move |_this, range: std::ops::Range<usize>, _window, cx| {
            let c = &row_colors;
            let scoring = scoring.clone();
            list_rows[range]
                .iter()
                .map(|r| process_row(c, r, selected == Some(r.info.pid), compact, &scoring, cx))
                .collect::<Vec<_>>()
        }),
    )
    .flex_1();

    let table = widgets::card(c)
        .flex_1()
        .min_w_0()
        .p_0()
        .gap_0()
        .child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .px_4()
                .py_3()
                .child(icon(Icon::Search, 16., c.text_muted))
                .child(div().flex_1().child(view.process_filter.clone()))
                .child(widgets::badge(c, Tone::Neutral, format!("{} из {total}", rows.len()))),
        )
        .child(
            widgets::table_header(c)
                .child(header("Риск", Some(Sort::Risk), Some(risk_w)))
                .child(header("Процесс", Some(Sort::Name), None))
                .when(!compact, |d| d.child(header("PID", None, Some(60.))))
                .child(header("CPU", Some(Sort::Cpu), Some(60.)))
                .child(header("Память", Some(Sort::Memory), Some(80.)))
                .when(!compact, |d| d.child(header("Сеть", None, Some(44.)))),
        )
        .child(if rows.is_empty() {
            widgets::empty_state(c, if total == 0 { "Загрузка списка процессов…" } else { "Ничего не найдено" })
        } else {
            list.into_any_element()
        });

    let mut layout = div().flex().gap_3().size_full().child(table);
    if selected.is_some() {
        layout = layout.child(details_panel(c, state, &state.scoring(), cx));
    }
    layout.into_any_element()
}

const RISK_W: f32 = 132.;
const RISK_W_COMPACT: f32 = 56.;

fn process_row(
    c: &ThemeColors,
    r: &ProcessRow,
    selected: bool,
    compact: bool,
    scoring: &ScoringConfig,
    cx: &Context<MainView>,
) -> AnyElement {
    let pid = r.info.pid;
    let level = format::risk_level(r.risk_score, scoring);
    let hover = c.bg_hover();
    div()
        .id(("proc", pid as usize))
        .w_full()
        .flex()
        .items_center()
        .gap_2()
        .h(px(ROW_H))
        .px_4()
        .text_sm()
        .cursor_pointer()
        .border_b_1()
        .border_color(c.border_subtle.with_alpha(0.5))
        .when(selected, |d| d.bg(c.bg_selected()))
        .when(!selected, |d| d.hover(move |s| s.bg(hover)))
        .on_click(cx.listener(move |this, _, _, cx| {
            this.state.update(cx, |s, cx| s.select_process(Some(pid), cx));
        }))
        .child(div().w(px(if compact { RISK_W_COMPACT } else { RISK_W })).flex_shrink_0().flex().child(if r.risk_score > 0 {
            let text = if compact {
                r.risk_score.to_string()
            } else {
                format!("{} · {}", r.risk_score, format::risk_label(level))
            };
            widgets::badge(c, risk_tone(level), text).into_any_element()
        } else {
            div().into_any_element()
        }))
        .child(div().flex_1().min_w_0().truncate().text_color(c.text_primary).font_weight(gpui::FontWeight::MEDIUM).child(r.info.name.clone()))
        .when(!compact, |d| d.child(div().w(px(60.)).flex_shrink_0().text_color(c.text_muted).child(pid.to_string())))
        .child(div().w(px(60.)).flex_shrink_0().text_color(c.text_muted).child(format!("{:.1}%", r.info.cpu_percent)))
        .child(div().w(px(80.)).flex_shrink_0().text_color(c.text_muted).child(format::bytes(r.info.memory_bytes)))
        .when(!compact, |d| {
            d.child(div().w(px(44.)).flex_shrink_0().text_color(c.text_muted).child(if r.connection_count > 0 {
                r.connection_count.to_string()
            } else {
                String::new()
            }))
        })
        .into_any_element()
}

fn details_panel(c: &ThemeColors, state: &AppState, scoring: &ScoringConfig, cx: &Context<MainView>) -> AnyElement {
    let panel = widgets::card(c).w(px(420.)).flex_shrink_0().h_full();
    let close = widgets::ghost_icon_button(c, "details-close", Icon::X, 28.)
        .on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.select_process(None, cx))));
    let Some(d) = &state.details else {
        return panel
            .child(div().flex().justify_between().child(widgets::muted(c, "Загрузка деталей…")).child(close))
            .into_any_element();
    };
    let info = &d.info;
    let pid = info.pid;
    let level = d.assessment.level;
    let name = info.name.clone();
    let exe = info.exe_path.clone();
    let sha = info.sha256;
    // Свежий ответ за сеанс важнее сохранённого в деталях.
    let vt = sha.and_then(|h| state.vt_results.get(&h)).or(d.vt.as_ref());
    let vt_queued = sha.is_some_and(|h| state.vt_queued.contains(&h));

    // Две группы в сетке по две колонки: сначала безопасный анализ, затем
    // действия, меняющие состояние процесса (опасные — красным).
    let analysis = div()
        .grid()
        .grid_cols(2)
        .gap_2()
        .children(exe.clone().map(|path| {
            widgets::button_icon(c, "act-scan", Icon::Scan, "Проверить файл", Tone::Neutral).w_full().on_click(cx.listener(
                move |this, _, _, cx| {
                    let path = path.clone();
                    this.state.update(cx, |s, cx| s.scan_file(path, cx))
                },
            ))
        }))
        .children(exe.clone().map(|path| {
            widgets::button_icon(c, "act-inspect", Icon::Eye, "Инспектор", Tone::Neutral).w_full().on_click(cx.listener(
                move |this, _, _, cx| {
                    let path = path.clone();
                    this.state.update(cx, |s, cx| s.inspect_file(path, cx))
                },
            ))
        }))
        .children(sha.filter(|_| state.vt_enabled()).map(|sha| {
            widgets::button_icon(c, "act-vt", Icon::Cloud, "VirusTotal", Tone::Neutral)
                .w_full()
                .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.vt_check(sha, cx))))
        }));
    let control = div()
        .grid()
        .grid_cols(2)
        .gap_2()
        .child(widgets::button(c, "act-freeze", "Заморозить", Tone::Warn).w_full().on_click(cx.listener(move |this, _, _, cx| {
            this.state.update(cx, |s, cx| s.process_action(pid, ProcessAction::Freeze, cx))
        })))
        .child(widgets::button(c, "act-resume", "Возобновить", Tone::Neutral).w_full().on_click(cx.listener(move |this, _, _, cx| {
            this.state.update(cx, |s, cx| s.process_action(pid, ProcessAction::Resume, cx))
        })))
        .child(widgets::button(c, "act-kill", "Завершить…", Tone::Danger).w_full().on_click(cx.listener(move |this, _, _, cx| {
            this.confirm = Some(Confirm::Kill { pid, name: name.clone() });
            cx.notify();
        })))
        .children(exe.map(|path| {
            widgets::button_icon(c, "act-quarantine", Icon::Lock, "В карантин", Tone::Danger).w_full().on_click(cx.listener(
                move |this, _, _, cx| {
                    this.confirm = Some(Confirm::Quarantine { path: path.clone(), alert_id: None });
                    cx.notify();
                },
            ))
        }));
    let actions = div()
        .flex()
        .flex_col()
        .gap_2()
        .child(widgets::section_label(c, "Анализ"))
        .child(analysis)
        .child(widgets::section_label(c, "Управление процессом"))
        .child(control);

    div()
        .id("details")
        .flex()
        .flex_col()
        .gap_3()
        .w(px(420.))
        .flex_shrink_0()
        .h_full()
        .overflow_y_scroll()
        .p_5()
        .rounded(px(widgets::RADIUS_CARD))
        .bg(c.bg_surface)
        .border_1()
        .border_color(c.border_subtle)
        .shadow_xs()
        .child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(widgets::icon_tile(c, Icon::Activity, risk_tone(level), 32.))
                .child(div().flex_1().min_w_0().child(widgets::heading(c, info.name.clone())))
                .child(close),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(widgets::badge(c, risk_tone(level), format!("Риск {} · {}", d.assessment.total, format::risk_label(level))))
                .child(widgets::muted(
                    c,
                    format!("пороги: {}/{}/{}", scoring.suspicious_threshold, scoring.dangerous_threshold, scoring.critical_threshold),
                )),
        )
        .child(widgets::divider(c))
        .child(facts(c, d))
        .child(widgets::divider(c))
        .child(actions)
        .child(widgets::divider(c))
        .children(scanner::vt_line(c, vt, vt_queued))
        .children(d.scan.as_ref().map(|r| scan_summary(c, r)))
        .child(hits(c, d))
        .child(connections(c, d))
        .into_any_element()
}

fn facts(c: &ThemeColors, d: &ProcessDetails) -> impl IntoElement {
    let i = &d.info;
    let opt = |v: Option<String>| v.unwrap_or_else(|| "недоступно".into());
    const LABEL_W: f32 = 110.;
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .flex()
                .flex_col()
                .child(widgets::field_w(c, "PID", i.pid.to_string(), LABEL_W))
                .child(widgets::field_w(c, "Родитель", opt(i.parent_pid.map(|p| p.to_string())), LABEL_W))
                .child(widgets::field_w(c, "Пользователь", opt(i.user.clone()), LABEL_W))
                .child(widgets::field_w(c, "Подпись", format::signature(&i.signature), LABEL_W))
                .child(widgets::field_w(c, "Потоки", i.thread_count.to_string(), LABEL_W)),
        )
        .child(widgets::field_block(c, "Путь", opt(i.exe_path.as_ref().map(|p| p.display().to_string()))))
        .child(widgets::field_block(c, "Командная строка", opt(i.cmdline.clone())))
        .child(widgets::field_block(c, "SHA-256", opt(i.sha256.map(|h| h.to_string()))))
}

/// Последний отчёт сканера по файлу процесса.
fn scan_summary(c: &ThemeColors, r: &MultiScanReport) -> impl IntoElement {
    let mut col = div()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(div().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).child("Проверка сканером"))
                .child(widgets::badge(c, scanner::ratio_tone(r), scanner::ratio_label(r)))
                .child(widgets::muted(c, format::ago(r.scanned_at, now()))),
        );
    for m in r.results.iter().filter(|m| m.detected()) {
        if let ModuleVerdict::Detected { name, .. } = &m.verdict {
            col = col.child(widgets::field(c, scanner::module_title(m.module), name.clone()));
        }
    }
    col
}

fn hits(c: &ThemeColors, d: &ProcessDetails) -> impl IntoElement {
    let mut col = div().flex().flex_col().gap_2().child(div().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).child("Почему такая оценка"));
    if d.assessment.hits.is_empty() {
        return col.child(widgets::muted(c, "Ни одно правило не сработало."));
    }
    for h in &d.assessment.hits {
        col = col.child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .p_3()
                .rounded(px(widgets::RADIUS_CONTROL + 2.))
                .bg(c.bg_base)
                .border_1()
                .border_color(c.border_subtle)
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .text_sm()
                        .child(div().w(px(36.)).flex_shrink_0().text_color(c.status_warn).child(format!("+{}", h.points)))
                        .child(div().flex_1().min_w_0().child(h.title.clone())),
                )
                .children(h.evidence.iter().map(|e| div().pl(px(44.)).text_xs().text_color(c.text_muted).child(e.clone())))
                .child(div().pl(px(44.)).text_xs().text_color(c.text_muted).child(format!("правило {}", h.rule_id))),
        );
    }
    if let Some(m) = &d.assessment.miner {
        col = col.child(widgets::muted(c, format!("Майнер: уверенность {:?}, слоёв с признаками: {}", m.confidence, m.layers.len())));
    }
    col
}

fn connections(c: &ThemeColors, d: &ProcessDetails) -> impl IntoElement {
    let mut col = div()
        .flex()
        .flex_col()
        .gap_1()
        .child(div().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).child(format!("Соединения ({})", d.connections.len())));
    for n in d.connections.iter().take(50) {
        let remote = n.remote.map(|r| r.to_string()).unwrap_or_else(|| "—".into());
        col = col.child(
            div()
                .flex()
                .gap_2()
                .text_xs()
                .text_color(c.text_muted)
                .child(div().w(px(32.)).child(format::protocol(n.protocol)))
                .child(div().flex_1().min_w_0().truncate().child(format!("{} → {remote}", n.local)))
                .child(div().child(format::conn_state(n.state))),
        );
    }
    col
}

#[cfg(test)]
mod tests {
    use super::*;
    use heimdall_core::process::ProcessInfo;

    fn row(pid: u32, name: &str, risk: u32, cpu: f32) -> ProcessRow {
        let mut info = ProcessInfo::new(pid, name);
        info.cpu_percent = cpu;
        ProcessRow { info, connection_count: 0, risk_score: risk }
    }

    #[test]
    fn filters_and_sorts() {
        let rows = vec![row(1, "explorer.exe", 0, 1.0), row(2, "xmrig.exe", 80, 90.0), row(3, "svchost.exe", 45, 0.5)];
        let by_risk: Vec<u32> = visible_rows(&rows, "", Sort::Risk).iter().map(|r| r.info.pid).collect();
        assert_eq!(by_risk, [2, 3, 1]);
        let by_name: Vec<u32> = visible_rows(&rows, "", Sort::Name).iter().map(|r| r.info.pid).collect();
        assert_eq!(by_name, [1, 3, 2]);
        assert_eq!(visible_rows(&rows, "XMR", Sort::Risk).len(), 1);
        assert_eq!(visible_rows(&rows, "3", Sort::Risk)[0].info.name, "svchost.exe");
    }
}
