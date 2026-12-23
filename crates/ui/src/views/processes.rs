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

use heimdall_core::i18n::t;
use heimdall_core::tr;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    Risk,
    Cpu,
    Memory,
    Network,
    Name,
}

impl Sort {
    /// Направление по умолчанию при выборе колонки: числа — от больших, имя — по алфавиту.
    pub fn default_desc(self) -> bool {
        self != Sort::Name
    }
}

/// Фильтр по уровню риска.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskFilter {
    All,
    Only(RiskLevel),
}

impl RiskFilter {
    pub const ALL: [RiskFilter; 5] = [
        RiskFilter::All,
        RiskFilter::Only(RiskLevel::Critical),
        RiskFilter::Only(RiskLevel::Dangerous),
        RiskFilter::Only(RiskLevel::Suspicious),
        RiskFilter::Only(RiskLevel::Clean),
    ];

    /// `short` — для узкой таблицы рядом с панелью деталей.
    fn label(self, short: bool) -> &'static str {
        match (self, short) {
            (RiskFilter::All, _) => t("Все", "All"),
            (RiskFilter::Only(RiskLevel::Critical), true) => t("Крит.", "Crit."),
            (RiskFilter::Only(RiskLevel::Suspicious), true) => t("Подозр.", "Susp."),
            (RiskFilter::Only(level), _) => format::risk_label(level),
        }
    }

    fn accepts(self, score: u32, scoring: &ScoringConfig) -> bool {
        match self {
            RiskFilter::All => true,
            RiskFilter::Only(level) => format::risk_level(score, scoring) == level,
        }
    }
}

/// Порядок сортировки и фильтры таблицы.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct View {
    pub sort: Sort,
    pub desc: bool,
    pub risk: RiskFilter,
}

impl Default for View {
    fn default() -> Self {
        Self { sort: Sort::Risk, desc: true, risk: RiskFilter::All }
    }
}

impl View {
    /// Щелчок по заголовку: та же колонка — обратный порядок, другая — её порядок по умолчанию.
    pub fn click(&mut self, sort: Sort) {
        if self.sort == sort {
            self.desc = !self.desc;
        } else {
            self.sort = sort;
            self.desc = sort.default_desc();
        }
    }
}

const ROW_H: f32 = 36.;

pub fn risk_tone(level: RiskLevel) -> Tone {
    match level {
        RiskLevel::Clean => Tone::Safe,
        RiskLevel::Suspicious => Tone::Warn,
        RiskLevel::Dangerous | RiskLevel::Critical => Tone::Danger,
    }
}

fn net_bps(r: &ProcessRow) -> u64 {
    r.info.net_rx_bps + r.info.net_tx_bps
}

/// Фильтр и сортировка вынесены отдельно: их удобно проверять тестами.
pub fn visible_rows(rows: &[ProcessRow], filter: &str, view: View, scoring: &ScoringConfig) -> Vec<ProcessRow> {
    let needle = filter.trim().to_lowercase();
    let mut out: Vec<ProcessRow> = rows
        .iter()
        .filter(|r| view.risk.accepts(r.risk_score, scoring))
        .filter(|r| {
            needle.is_empty()
                || r.info.name.to_lowercase().contains(&needle)
                || r.info.pid.to_string() == needle
                || r.info.exe_path.as_ref().is_some_and(|p| p.to_string_lossy().to_lowercase().contains(&needle))
                || r.info.user.as_ref().is_some_and(|u| u.to_lowercase().contains(&needle))
        })
        .cloned()
        .collect();
    // Сортировка по возрастанию; при равенстве — по имени, чтобы строки не прыгали.
    let by_name = |a: &ProcessRow, b: &ProcessRow| a.info.name.to_lowercase().cmp(&b.info.name.to_lowercase()).then(a.info.pid.cmp(&b.info.pid));
    out.sort_by(|a, b| {
        let primary = match view.sort {
            Sort::Risk => a.risk_score.cmp(&b.risk_score).then_with(|| a.info.cpu_percent.total_cmp(&b.info.cpu_percent)),
            Sort::Cpu => a.info.cpu_percent.total_cmp(&b.info.cpu_percent),
            Sort::Memory => a.info.memory_bytes.cmp(&b.info.memory_bytes),
            Sort::Network => net_bps(a).cmp(&net_bps(b)),
            Sort::Name => std::cmp::Ordering::Equal,
        };
        let primary = if view.desc { primary.reverse() } else { primary };
        primary.then_with(|| by_name(a, b))
    });
    if view.sort == Sort::Name && view.desc {
        out.reverse();
    }
    out
}

/// Загрузка машины для заголовков и подсветки: доля CPU, памяти и сети.
#[derive(Debug, Clone, Copy)]
struct Load {
    memory_total: u64,
    link_bps: u64,
}

impl Load {
    fn cpu(cpu_percent: f32) -> f32 {
        cpu_percent / 100.0
    }

    fn memory(self, bytes: u64) -> f32 {
        if self.memory_total == 0 { 0.0 } else { bytes as f32 / self.memory_total as f32 }
    }

    fn network(self, bytes_per_sec: u64) -> f32 {
        if self.link_bps == 0 { 0.0 } else { (bytes_per_sec * 8) as f32 / self.link_bps as f32 }
    }
}

/// Подсветка ячейки по доле ресурса машины, как в диспетчере задач: чем больше
/// процесс потребляет, тем плотнее заливка. `full` — доля, при которой цвет максимален.
fn heat(c: &ThemeColors, share: f32, full: f32) -> Option<crate::theme::Rgba> {
    let raw = share / full;
    // Слабая нагрузка не подсвечивается, иначе таблица пестрит.
    if raw < 0.04 {
        return None;
    }
    let t = raw.clamp(0.0, 1.0).sqrt();
    let color = if t > 0.75 { c.status_warn.mix(c.status_danger, (t - 0.75) * 4.0) } else { c.status_warn };
    Some(color.with_alpha(0.10 + 0.40 * t))
}

/// Насыщение подсветки: CPU и сеть — половина машины, память — четверть.
const CPU_FULL: f32 = 0.5;
const MEM_FULL: f32 = 0.25;
const NET_FULL: f32 = 0.5;

/// Ширина колонок метрик: обычная и рядом с панелью деталей.
fn metric_widths(compact: bool) -> (f32, f32, f32) {
    if compact { (62., 86., 70.) } else { (72., 92., 92.) }
}

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let scoring = state.scoring();
    let filter = view.process_filter.read(cx).text().to_owned();
    let pv = view.process_view;
    let rows = Rc::new(visible_rows(&state.processes, &filter, pv, &scoring));
    let selected = state.selected_pid;
    let total = state.processes.len();
    // С открытой панелью деталей таблица узкая: в колонке риска остаётся
    // только балл (уровень виден в панели и по цвету плашки).
    let stacked = view.stacked() && selected.is_some();
    let compact = selected.is_some() || view.content_w < 880.;
    let risk_w = if compact { RISK_W_COMPACT } else { RISK_W };
    let (cpu_w, mem_w, net_w) = metric_widths(compact);
    let load = Load { memory_total: state.system.memory_total, link_bps: state.system.link_bps };

    // Итоги по машине — над названиями колонок, как в диспетчере задач.
    let cpu_total: f32 = state.processes.iter().map(|r| r.info.cpu_percent).sum::<f32>().min(100.0);
    let net_total: u64 = state.processes.iter().map(net_bps).sum();
    let cpu_head = format!("{cpu_total:.0}%");
    let mem_head = if state.system.memory_total > 0 { format!("{}%", state.system.memory_load) } else { "—".into() };
    let net_head = if state.system.link_bps > 0 {
        let p = load.network(net_total) * 100.0;
        if p > 0.0 && p < 0.1 { "<0.1%".into() } else { format!("{p:.1}%") }
    } else {
        format::rate(net_total)
    };

    let header = |label: &'static str, sort: Option<Sort>, w: Option<f32>, total: Option<String>| {
        let active = sort == Some(pv.sort);
        let arrow = if pv.desc { "↓" } else { "↑" };
        // Одна строка: подпись приглушённая, итог по машине — ярче, рядом стрелка сортировки.
        let mut d = div()
            .id(SharedString::from(format!("hdr-{label}")))
            .flex()
            .items_center()
            .gap_1()
            .whitespace_nowrap()
            .overflow_hidden()
            .when(total.is_some(), |d| d.pl_2())
            .child(div().text_color(if active { c.accent } else { c.text_muted }).child(label))
            .children(total.map(|t| div().text_color(c.text_primary).child(t)))
            .when(active, |d| d.child(div().text_color(c.accent).child(arrow)));
        d = match w {
            Some(w) => d.w(px(w)).flex_shrink_0(),
            None => d.flex_1().min_w_0(),
        };
        if let Some(sort) = sort {
            d = d.cursor_pointer().on_click(cx.listener(move |this, _, _, cx| {
                this.process_view.click(sort);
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
                .map(|r| process_row(c, r, selected == Some(r.info.pid), compact, load, &scoring, cx))
                .collect::<Vec<_>>()
        }),
    );

    // Сколько процессов на каждом уровне — подписи у фильтра.
    let all_scoring = state.scoring();
    let count = |f: RiskFilter| state.processes.iter().filter(|r| f.accepts(r.risk_score, &all_scoring)).count();
    let risk_filter = widgets::segmented(c).children(RiskFilter::ALL.into_iter().enumerate().map(|(i, f)| {
        let n = count(f);
        let label = if f == RiskFilter::All || compact { f.label(compact).to_string() } else { format!("{} {n}", f.label(false)) };
        widgets::segment(c, ("risk-filter", i), label, pv.risk == f).on_click(cx.listener(move |this, _, _, cx| {
            this.process_view.risk = f;
            cx.notify();
        }))
    }));

    let table = widgets::card(c)
        .flex_1()
        .min_w_0()
        .p_0()
        .gap_0()
        .child(
            div()
                .flex()
                .flex_col()
                .gap_3()
                .px_4()
                .py_3()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .child(icon(Icon::Search, 16., c.text_muted))
                        .child(div().flex_1().min_w_0().child(view.process_filter.clone()))
                        .child(widgets::badge(c, Tone::Neutral, tr!("{} из {total}", "{} of {total}", rows.len()))),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_3()
                        .when(!compact, |d| d.child(div().text_sm().text_color(c.text_muted).child(t("Риск", "Risk"))))
                        .child(risk_filter),
                ),
        )
        .child(
            widgets::table_header(c)
                .pr(px(widgets::SCROLLBAR_GUTTER))
                .child(header(t("Риск", "Risk"), Some(Sort::Risk), Some(risk_w), None))
                .child(header(t("Процесс", "Process"), Some(Sort::Name), None, None))
                .when(!compact, |d| d.child(header("PID", None, Some(60.), None)))
                .child(header(t("ЦП", "CPU"), Some(Sort::Cpu), Some(cpu_w), Some(cpu_head)))
                .child(header(t("Память", "Memory"), Some(Sort::Memory), Some(mem_w), Some(mem_head)))
                .child(header(t("Сеть", "Network"), Some(Sort::Network), Some(net_w), Some(net_head))),
        )
        .child(if rows.is_empty() {
            widgets::empty_state(
                c,
                if total == 0 {
                    t("Загрузка списка процессов…", "Loading processes…")
                } else if pv.risk != RiskFilter::All && filter.trim().is_empty() {
                    t("Процессов с таким уровнем риска нет", "No processes at this risk level")
                } else {
                    t("Ничего не найдено", "Nothing found")
                },
            )
        } else {
            widgets::with_scrollbar(c, list, &view.process_scroll).into_any_element()
        });

    // Узкое окно: подробности вместо таблицы (закрываются крестиком).
    let mut layout = div().flex().gap_3().size_full();
    if !stacked {
        layout = layout.child(table);
    }
    if selected.is_some() {
        layout = layout.child(details_panel(c, state, &state.scoring(), stacked, cx));
    }
    layout.into_any_element()
}

const RISK_W: f32 = 132.;
const RISK_W_COMPACT: f32 = 56.;

/// Ячейка метрики с подсветкой по нагрузке.
fn metric(c: &ThemeColors, w: f32, text: String, fill: Option<crate::theme::Rgba>) -> gpui::Div {
    div()
        .w(px(w))
        .flex_shrink_0()
        .h(px(ROW_H - 8.))
        .flex()
        .items_center()
        .px_2()
        .rounded(px(4.))
        .text_color(if fill.is_some() { c.text_primary } else { c.text_muted })
        .when_some(fill, |d, f| d.bg(f))
        .child(text)
}

fn process_row(
    c: &ThemeColors,
    r: &ProcessRow,
    selected: bool,
    compact: bool,
    load: Load,
    scoring: &ScoringConfig,
    cx: &Context<MainView>,
) -> AnyElement {
    let pid = r.info.pid;
    let level = format::risk_level(r.risk_score, scoring);
    let hover = c.bg_hover();
    let net = net_bps(r);
    let (cpu_w, mem_w, net_w) = metric_widths(compact);
    div()
        .id(("proc", pid as usize))
        .w_full()
        .flex()
        .items_center()
        .gap_2()
        .h(px(ROW_H))
        .pl_4()
        .pr(px(widgets::SCROLLBAR_GUTTER))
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
            // Оценён, правил не сработало: балл 0 без плашки, чтобы не пестрило.
            div().pl(px(7.)).text_xs().text_color(c.text_muted).child(if compact { "0" } else { t("0 · чисто", "0 · clean") }).into_any_element()
        }))
        .child(div().flex_1().min_w_0().truncate().text_color(c.text_primary).font_weight(gpui::FontWeight::MEDIUM).child(r.info.name.clone()))
        .when(!compact, |d| d.child(div().w(px(60.)).flex_shrink_0().text_color(c.text_muted).child(pid.to_string())))
        .child(metric(c, cpu_w, format!("{:.1}%", r.info.cpu_percent), heat(c, Load::cpu(r.info.cpu_percent), CPU_FULL)))
        .child(metric(c, mem_w, format::bytes(r.info.memory_bytes), heat(c, load.memory(r.info.memory_bytes), MEM_FULL)))
        .child(metric(c, net_w, format::rate(net), heat(c, load.network(net), NET_FULL)))
        .into_any_element()
}

fn details_panel(c: &ThemeColors, state: &AppState, scoring: &ScoringConfig, full: bool, cx: &Context<MainView>) -> AnyElement {
    let panel = widgets::panel_width(widgets::card(c), full).h_full();
    let close = widgets::ghost_icon_button(c, "details-close", Icon::X, 28.)
        .on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.select_process(None, cx))));
    let Some(d) = &state.details else {
        return panel
            .child(div().flex().justify_between().child(widgets::muted(c, t("Загрузка деталей…", "Loading details…"))).child(close))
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
            widgets::button_icon(c, "act-scan", Icon::Scan, t("Проверить файл", "Scan file"), Tone::Neutral).w_full().on_click(cx.listener(
                move |this, _, _, cx| {
                    let path = path.clone();
                    this.state.update(cx, |s, cx| s.scan_file(path, cx))
                },
            ))
        }))
        .children(exe.clone().map(|path| {
            widgets::button_icon(c, "act-inspect", Icon::Eye, t("Инспектор", "Inspector"), Tone::Neutral).w_full().on_click(cx.listener(
                move |this, _, _, cx| {
                    let path = path.clone();
                    this.state.update(cx, |s, cx| s.inspect_file(path, cx))
                },
            ))
        }))
        .children(sha.map(|sha| {
            // Кнопка видна всегда: выключенный VirusTotal объясняет, где его включить.
            widgets::button_icon(c, "act-vt", Icon::Cloud, t("Проверить в VT", "Check in VT"), Tone::Neutral).w_full().on_click(cx.listener(
                move |this, _, _, cx| {
                    this.state.update(cx, |s, cx| {
                        if s.vt_enabled() {
                            s.vt_check(sha, cx)
                        } else {
                            s.set_notice(t("VirusTotal выключен: включите его и задайте свой ключ API в «Настройках»", "VirusTotal is off: turn it on and set your API key in Settings"), true);
                            cx.notify();
                        }
                    })
                },
            ))
        }))
        .children(exe.clone().zip(sha).filter(|_| state.sandbox.is_some()).map(|(path, sha256)| {
            let ready = state.sandbox.clone();
            widgets::button_icon(c, "act-sandbox", Icon::Flask, "Windows Sandbox", Tone::Neutral).w_full().on_click(cx.listener(
                move |this, _, _, cx| match &ready {
                    Some(Ok(())) => {
                        this.confirm = Some(Confirm::Sandbox { path: path.clone(), sha256 });
                        cx.notify();
                    }
                    Some(Err(reason)) => this.state.update(cx, |s, cx| {
                        s.set_notice(tr!("Песочница недоступна: {reason}", "Sandbox unavailable: {reason}"), true);
                        cx.notify();
                    }),
                    None => {}
                },
            ))
        }));
    let net_blocked = exe.as_deref().is_some_and(|p| state.app_blocked(p));
    let net_button = exe.clone().map(|path| {
        if net_blocked {
            widgets::button_icon(c, "act-net", Icon::Globe, t("Разблокировать сеть", "Unblock network"), Tone::Neutral)
                .w_full()
                .on_click(cx.listener(move |this, _, _, cx| {
                    let path = path.clone();
                    this.state.update(cx, |s, cx| s.unblock_app(path, cx))
                }))
        } else {
            let name = name.clone();
            widgets::button_icon(c, "act-net", Icon::Ban, t("Заблокировать сеть", "Block network"), Tone::Warn).w_full().on_click(cx.listener(
                move |this, _, _, cx| {
                    this.confirm = Some(Confirm::BlockApp { path: path.clone(), name: name.clone() });
                    cx.notify();
                },
            ))
        }
    });
    let control = div()
        .grid()
        .grid_cols(2)
        .gap_2()
        .child(widgets::button(c, "act-freeze", t("Заморозить", "Freeze"), Tone::Warn).w_full().on_click(cx.listener(move |this, _, _, cx| {
            this.state.update(cx, |s, cx| s.process_action(pid, ProcessAction::Freeze, cx))
        })))
        .child(widgets::button(c, "act-resume", t("Возобновить", "Resume"), Tone::Neutral).w_full().on_click(cx.listener(move |this, _, _, cx| {
            this.state.update(cx, |s, cx| s.process_action(pid, ProcessAction::Resume, cx))
        })))
        .children(net_button)
        .child(widgets::button(c, "act-kill", t("Завершить…", "End…"), Tone::Danger).w_full().on_click(cx.listener(move |this, _, _, cx| {
            this.confirm = Some(Confirm::Kill { pid, name: name.clone(), alert_id: None });
            cx.notify();
        })))
        .children(exe.map(|path| {
            widgets::button_icon(c, "act-quarantine", Icon::Lock, t("В карантин", "Quarantine"), Tone::Danger).w_full().on_click(cx.listener(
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
        .child(widgets::section_label(c, t("Анализ", "Analysis")))
        .child(analysis)
        .child(widgets::section_label(c, t("Управление процессом", "Process control")))
        .child(control);

    div()
        .id("details")
        .flex()
        .flex_col()
        .gap_3()
        .when(full, |d| d.flex_1().min_w_0())
        .when(!full, |d| d.w(px(widgets::PANEL_W)).flex_shrink_0())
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
                .child(widgets::badge(c, risk_tone(level), tr!("Риск {} · {}", "Risk {} · {}", d.assessment.total, format::risk_label(level))))
                .child(widgets::muted(
                    c,
                    tr!("пороги: {}/{}/{}", "thresholds: {}/{}/{}", scoring.suspicious_threshold, scoring.dangerous_threshold, scoring.critical_threshold),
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
    let opt = |v: Option<String>| v.unwrap_or_else(|| t("недоступно", "unavailable").into());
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
                .child(widgets::field_w(c, t("Родитель", "Parent"), opt(i.parent_pid.map(|p| p.to_string())), LABEL_W))
                .child(widgets::field_w(c, t("Пользователь", "User"), opt(i.user.clone()), LABEL_W))
                .child(widgets::field_w(c, t("Подпись", "Signature"), format::signature(&i.signature), LABEL_W))
                .child(widgets::field_w(c, t("Потоки", "Threads"), i.thread_count.to_string(), LABEL_W)),
        )
        .child(widgets::field_block(c, t("Путь", "Path"), opt(i.exe_path.as_ref().map(|p| p.display().to_string()))))
        .child(widgets::field_block(c, t("Командная строка", "Command line"), opt(i.cmdline.clone())))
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
                .child(div().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).child(t("Проверка сканером", "Scanner check")))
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
    let mut col = div().flex().flex_col().gap_2().child(div().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).child(t("Почему такая оценка", "Why this score")));
    if d.assessment.hits.is_empty() {
        return col.child(widgets::muted(c, t("Ни одно правило не сработало.", "No rules triggered.")));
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
                .child(div().pl(px(44.)).text_xs().text_color(c.text_muted).child(tr!("правило {}", "rule {}", h.rule_id))),
        );
    }
    if let Some(m) = &d.assessment.miner {
        col = col.child(widgets::muted(c, tr!("Майнер: уверенность {:?}, слоёв с признаками: {}", "Miner: confidence {:?}, layers with indicators: {}", m.confidence, m.layers.len())));
    }
    col
}

fn connections(c: &ThemeColors, d: &ProcessDetails) -> impl IntoElement {
    let mut col = div()
        .flex()
        .flex_col()
        .gap_1()
        .child(div().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).child(tr!("Соединения ({})", "Connections ({})", d.connections.len())));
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

    fn ids(rows: &[ProcessRow], view: View) -> Vec<u32> {
        visible_rows(rows, "", view, &ScoringConfig::default()).iter().map(|r| r.info.pid).collect()
    }

    #[test]
    fn filters_and_sorts() {
        let mut rows = vec![row(1, "explorer.exe", 0, 1.0), row(2, "xmrig.exe", 80, 90.0), row(3, "svchost.exe", 45, 0.5)];
        rows[0].info.memory_bytes = 300;
        rows[1].info.memory_bytes = 100;
        rows[2].info.memory_bytes = 200;
        rows[2].info.net_rx_bps = 5000;
        let v = |sort, desc| View { sort, desc, risk: RiskFilter::All };
        assert_eq!(ids(&rows, v(Sort::Risk, true)), [2, 3, 1]);
        assert_eq!(ids(&rows, v(Sort::Risk, false)), [1, 3, 2]);
        assert_eq!(ids(&rows, v(Sort::Name, false)), [1, 3, 2]);
        assert_eq!(ids(&rows, v(Sort::Name, true)), [2, 3, 1]);
        assert_eq!(ids(&rows, v(Sort::Cpu, true)), [2, 1, 3]);
        assert_eq!(ids(&rows, v(Sort::Memory, false)), [2, 3, 1]);
        assert_eq!(ids(&rows, v(Sort::Network, true))[0], 3);
        let cfg = ScoringConfig::default();
        assert_eq!(visible_rows(&rows, "XMR", View::default(), &cfg).len(), 1);
        assert_eq!(visible_rows(&rows, "3", View::default(), &cfg)[0].info.name, "svchost.exe");
    }

    #[test]
    fn risk_filter_by_level() {
        let rows = vec![row(1, "a.exe", 0, 0.0), row(2, "b.exe", 80, 0.0), row(3, "c.exe", 30, 0.0), row(4, "d.exe", 10, 0.0)];
        let only = |level| ids(&rows, View { risk: RiskFilter::Only(level), ..View::default() });
        assert_eq!(only(RiskLevel::Critical), [2]);
        assert_eq!(only(RiskLevel::Suspicious), [3]);
        assert_eq!(only(RiskLevel::Clean), [4, 1]);
        assert!(only(RiskLevel::Dangerous).is_empty());
    }

    #[test]
    fn header_click_toggles_direction() {
        let mut v = View::default();
        v.click(Sort::Risk);
        assert!(!v.desc);
        v.click(Sort::Name);
        assert_eq!((v.sort, v.desc), (Sort::Name, false));
        v.click(Sort::Memory);
        assert_eq!((v.sort, v.desc), (Sort::Memory, true));
    }
}
