//! «Процессы»: таблица с риском и панель деталей с объяснением оценки.

use std::rc::Rc;

use gpui::{div, prelude::*, px, uniform_list, AnyElement, Context, SharedString};
use heimdall_core::config::ScoringConfig;
use heimdall_core::ipc::{ProcessAction, ProcessDetails, ProcessRow};
use heimdall_core::process::SignatureStatus;
use heimdall_core::scan::{ModuleVerdict, MultiScanReport};
use heimdall_core::scoring::RiskLevel;

use super::{scanner, Confirm, MainView};
use crate::app::{now, AppState};
use crate::format;
use crate::glass::{Color, Pane};
use crate::icons::Icon;
use crate::theme::{Rgba, ThemeColors};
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
    Publisher,
}

impl Sort {
    /// Направление по умолчанию при выборе колонки: числа — от больших, слова — по алфавиту.
    pub fn default_desc(self) -> bool {
        !matches!(self, Sort::Name | Sort::Publisher)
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

const ROW_H: f32 = 44.;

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

/// Издатель по подписи файла.
pub fn publisher(s: &SignatureStatus) -> &str {
    match s {
        SignatureStatus::Valid { signer } => signer,
        SignatureStatus::Invalid { .. } => t("Подпись недействительна", "Invalid signature"),
        SignatureStatus::Unsigned => t("Нет подписи", "Unsigned"),
        SignatureStatus::Unknown => "—",
    }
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
                || publisher(&r.info.signature).to_lowercase().contains(&needle)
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
            Sort::Publisher => publisher(&a.info.signature).to_lowercase().cmp(&publisher(&b.info.signature).to_lowercase()),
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

/// Подсветка нагрузки, как в диспетчере задач: колонки чисел закрашены целиком, и чем больше
/// процесс потребляет, тем плотнее цвет. Цвет — акцент темы; красный и жёлтый остаются риску.
#[derive(Debug, Clone, Copy)]
struct Heat {
    color: Rgba,
    /// Цвет числа на заливке.
    text: Rgba,
    /// Самая плотная заливка, на которой число ещё легко прочитать.
    max: f32,
}

impl Heat {
    /// Цвет меняется ступенями, чтобы таблица не мерцала от каждого замера.
    const STEPS: f32 = 6.0;
    /// Заливка колонки без нагрузки.
    const REST: f32 = 0.05;

    fn new(c: &ThemeColors) -> Self {
        let back = c.bg_surface;
        // У светлых тем с мягким текстом сначала усиливается текст: бледная заливка ничего не покажет.
        let strongest = |text: Rgba| (0..=8).map(|i| 0.55 - 0.05 * i as f32).find(|a| text.contrast(back.mix(c.accent, *a)) >= 4.5);
        let (text, max) = stronger(c.text_primary, back)
            .filter_map(|text| strongest(text).map(|max| (text, max)))
            .find(|(_, max)| *max >= 0.35)
            .unwrap_or((c.text_primary, 0.3));
        Self { color: c.accent, text, max }
    }

    /// `full` — доля ресурса машины, при которой цвет самый плотный.
    fn step(share: f32, full: f32) -> f32 {
        ((share / full).clamp(0.0, 1.0).sqrt() * Self::STEPS).round()
    }

    fn fill(self, step: f32) -> Rgba {
        self.color.with_alpha(Self::REST + (self.max - Self::REST) * step / Self::STEPS)
    }
}

/// Цвет и всё более контрастные к фону его оттенки.
fn stronger(color: Rgba, back: Rgba) -> impl Iterator<Item = Rgba> {
    let end = if back.luminance() < 0.18 { Rgba::from(Color::WHITE) } else { Rgba::from(Color::gray(0.0)) };
    (0..=8).map(move |i| color.mix(end, 0.1 * i as f32))
}

/// Насыщение подсветки: CPU и сеть — половина машины, память — четверть.
const CPU_FULL: f32 = 0.5;
const MEM_FULL: f32 = 0.25;
const NET_FULL: f32 = 0.5;

/// Колонки таблицы: чем она уже, тем меньше второстепенных.
#[derive(Debug, Clone, Copy)]
struct Columns {
    publisher: bool,
    pid: Option<f32>,
    cpu: f32,
    memory: f32,
    network: Option<f32>,
    risk: f32,
}

impl Columns {
    fn new(table_w: f32) -> Self {
        let roomy = table_w >= 700.;
        Self {
            publisher: table_w >= 760.,
            pid: (table_w >= 600.).then_some(64.),
            cpu: if roomy { 88. } else { 76. },
            memory: if roomy { 112. } else { 96. },
            network: (table_w >= 440.).then_some(if roomy { 112. } else { 84. }),
            risk: if roomy { 76. } else { 48. },
        }
    }
}

/// Отступ содержимого строки от края: под скруглением подсветки.
const ROW_PAD: f32 = 8.;

/// Отступ парящей панели от краёв карточки и просвет под ней.
const BAR_INSET: f32 = 8.;
/// Строки уходят под панель и обрываются за стеклом, не доходя до её верхнего края: иначе они
/// выглядывали бы над панелью и в её скруглённых углах.
const LIST_TOP: f32 = BAR_INSET + 14.;
/// Отступ строк от краёв карточки: подсветка строки не вылезает за скругление.
const LIST_INSET: f32 = 8.;

impl MainView {
    /// Другой фильтр или порядок — список показывается с начала.
    pub(super) fn rewind_processes(&self) {
        self.process_scroll.handle.0.borrow().base_handle.set_offset(gpui::Point::default());
    }
}

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let scoring = state.scoring();
    let filter = view.process_filter.read(cx).text().to_owned();
    let pv = view.process_view;
    let rows = Rc::new(visible_rows(&state.processes, &filter, pv, &scoring));
    let selected = state.selected_pid;
    let total = state.processes.len();
    // Узкое окно: подробности вместо таблицы (закрываются крестиком).
    if view.stacked() && selected.is_some() {
        return div().flex().size_full().child(details_panel(c, state, &scoring, true, cx)).into_any_element();
    }
    let table_w = view.content_w - if selected.is_some() { widgets::PANEL_W + 12. } else { 0. };
    let cols = Columns::new(table_w);
    let load = Load { memory_total: state.system.memory_total, link_bps: state.system.link_bps };

    // Итоги по машине — рядом с названиями колонок, как в диспетчере задач.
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

    let header = |label: &'static str, sort: Option<Sort>, total: Option<String>| {
        let active = sort.is_some() && sort == Some(pv.sort);
        let arrow = if pv.desc { "↓" } else { "↑" };
        // Одна строка: подпись приглушённая, итог по машине — ярче, рядом стрелка сортировки.
        div()
            .id(SharedString::from(format!("hdr-{label}")))
            .h_full()
            .flex()
            .items_center()
            .gap_1()
            .whitespace_nowrap()
            .overflow_hidden()
            .child(div().text_color(if active { c.accent } else { c.text_muted }).child(label))
            .children(total.map(|t| div().text_color(c.text_primary).child(t)))
            .when(active, |d| d.child(div().text_color(c.accent).child(arrow)))
            .when_some(sort, |d, sort| {
                d.cursor_pointer().on_click(cx.listener(move |this, _, _, cx| {
                    this.process_view.click(sort);
                    this.rewind_processes();
                    cx.notify();
                }))
            })
    };
    let number = |d: gpui::Stateful<gpui::Div>, w: f32| d.w(px(w)).flex_shrink_0().justify_end().px(px(CELL_PAD));
    let net_label = if table_w < 700. { t("Сеть", "Net") } else { t("Сеть", "Network") };
    let head = div()
        .flex()
        .items_center()
        .gap(px(CELL_GAP))
        .h(px(30.))
        .pl(px(ROW_PAD + LIST_INSET - BAR_INSET))
        .pr(px(widgets::SCROLLBAR_GUTTER - BAR_INSET))
        .text_xs()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .child(header(t("Процесс", "Process"), Some(Sort::Name), None).flex_1().min_w_0())
        .when(cols.publisher, |d| d.child(header(t("Издатель", "Publisher"), Some(Sort::Publisher), None).flex_1().min_w_0()))
        .children(cols.pid.map(|w| header("PID", None, None).w(px(w)).flex_shrink_0()))
        .child(number(header(t("ЦП", "CPU"), Some(Sort::Cpu), Some(cpu_head)), cols.cpu))
        .child(number(header(t("Память", "Memory"), Some(Sort::Memory), Some(mem_head)), cols.memory))
        .children(cols.network.map(|w| number(header(net_label, Some(Sort::Network), Some(net_head)), w)))
        .child(header(t("Риск", "Risk"), Some(Sort::Risk), None).w(px(cols.risk)).flex_shrink_0().justify_center());

    let list_rows = Rc::clone(&rows);
    let row_colors = *c;
    let heat = Heat::new(c);
    let row_scoring = scoring.clone();
    let list = uniform_list(
        "processes",
        rows.len(),
        cx.processor(move |_this, range: std::ops::Range<usize>, _window, cx| {
            list_rows[range]
                .iter()
                .map(|r| process_row(&row_colors, r, selected == Some(r.info.pid), cols, heat, load, &row_scoring, cx))
                .collect::<Vec<_>>()
        }),
    );

    // Сколько процессов на каждом уровне — подписи у фильтра.
    let short = table_w < FULL_FILTER_FROM;
    let count = |f: RiskFilter| state.processes.iter().filter(|r| f.accepts(r.risk_score, &scoring)).count();
    let risk_filter = widgets::segmented(c, "process-risk").flex_nowrap().flex_shrink_0().children(RiskFilter::ALL.into_iter().enumerate().map(|(i, f)| {
        let label = if f == RiskFilter::All || short { f.label(short).to_string() } else { format!("{} {}", f.label(false), count(f)) };
        widgets::segment(c, ("risk-filter", i), label, pv.risk == f).on_click(cx.listener(move |this, _, _, cx| {
            this.process_view.risk = f;
            this.rewind_processes();
            cx.notify();
        }))
    }));
    // Парящая панель: поиск со счётчиком найденного, уровни риска и заголовки колонок.
    let narrow = table_w < ONE_LINE_FROM;
    let field = div().relative().flex_1().min_w_0().child(view.process_filter.clone()).when(narrow || table_w >= 700., |d| {
        d.child(
            div()
                .absolute()
                .top_0()
                .bottom_0()
                .right(px(14.))
                .flex()
                .items_center()
                .text_xs()
                .text_color(c.text_muted)
                .child(tr!("{} из {total}", "{} of {total}", rows.len())),
        )
    });
    let tools = div().flex().gap(px(8.)).px(px(8.)).pt(px(8.));
    let tools = if narrow {
        tools.flex_col().child(div().flex().child(field)).child(div().flex().child(risk_filter))
    } else {
        tools.items_center().child(field).child(risk_filter)
    };
    let measured = view.process_bar_h.clone();
    // Сквозь панель виден список, но щелчки до него не доходят, а колесо — доходит.
    let bar = widgets::surface(div().flex().flex_col().gap(px(2.)).pb(px(4.)).block_mouse_except_scroll(), c, Pane::Bar)
        .absolute()
        .top(px(BAR_INSET))
        .left(px(BAR_INSET))
        .right(px(BAR_INSET))
        .child(
            gpui::canvas(
                move |b, window, _| {
                    let h = f32::from(b.size.height);
                    if (measured.replace(h) - h).abs() > 0.5 {
                        window.request_animation_frame();
                    }
                },
                |_, _, _, _| (),
            )
            .absolute()
            .size_full(),
        )
        .child(tools)
        .child(head);
    let below = BAR_INSET + view.process_bar_h.get() + BAR_INSET;

    let empty = rows.is_empty().then(|| {
        div().absolute().top(px(below)).left_0().right_0().bottom_0().flex().flex_col().child(widgets::empty_state(
            c,
            if total == 0 {
                t("Загрузка списка процессов…", "Loading processes…")
            } else if pv.risk != RiskFilter::All && filter.trim().is_empty() {
                t("Процессов с таким уровнем риска нет", "No processes at this risk level")
            } else {
                t("Ничего не найдено", "Nothing found")
            },
        ))
    });
    let handle = view.process_scroll.handle.0.borrow().base_handle.clone();
    let list = list.track_scroll(&view.process_scroll.handle).size_full().pt(px(below - LIST_TOP));
    let table = widgets::table_card(c)
        .relative()
        .flex_1()
        .min_w_0()
        .h_full()
        .child(div().absolute().top(px(LIST_TOP)).bottom(px(1.)).left(px(LIST_INSET)).right(px(LIST_INSET)).child(list))
        .children(empty)
        .child(div().absolute().top(px(below)).bottom(px(14.)).left_0().right(px(2.)).child(widgets::scrollbar(c, handle, view.process_scroll.bar.clone())))
        .child(bar);

    div()
        .flex()
        .gap_3()
        .size_full()
        .child(table)
        .when(selected.is_some(), |d| d.child(details_panel(c, state, &scoring, false, cx)))
        .into_any_element()
}

/// Таблица уже этого — фильтр встаёт под поиском.
const ONE_LINE_FROM: f32 = 560.;
/// С этой ширины таблицы у уровней риска помещаются полные названия и количество.
const FULL_FILTER_FROM: f32 = 860.;
const CELL_PAD: f32 = 10.;
/// Просвет между закрашенными колонками.
const CELL_GAP: f32 = 1.;

/// Число с заливкой по нагрузке — на всю высоту строки, чтобы колонка была сплошной.
fn metric(c: &ThemeColors, w: f32, text: String, heat: Heat, step: f32) -> gpui::Div {
    div()
        .w(px(w))
        .flex_shrink_0()
        .h_full()
        .flex()
        .items_center()
        .justify_end()
        .px(px(CELL_PAD))
        .whitespace_nowrap()
        .bg(heat.fill(step))
        .text_color(if step > 0.0 { heat.text } else { c.text_muted })
        .child(text)
}

/// Балл риска: число, а с уровня «подозрительный» — цветная плашка.
fn risk_mark(c: &ThemeColors, score: u32, level: RiskLevel) -> gpui::Div {
    let d = div().text_size(px(13.)).font_weight(gpui::FontWeight::SEMIBOLD).child(score.to_string());
    if level == RiskLevel::Clean {
        return d.text_color(if score > 0 { c.text_primary } else { c.text_muted });
    }
    let color = risk_tone(level).color(c);
    let text = risk_text(c, color);
    d.flex().items_center().justify_center().min_w(px(40.)).h(px(24.)).rounded(px(12.)).bg(color.with_alpha(RISK_TINT)).text_color(text)
}

/// Цвет балла на плашке того же цвета.
fn risk_text(c: &ThemeColors, color: Rgba) -> Rgba {
    let fill = c.bg_surface.mix(color, RISK_TINT);
    stronger(color, fill).find(|t| t.contrast(fill) >= 4.5).unwrap_or(c.text_primary)
}

const RISK_TINT: f32 = 0.16;

#[allow(clippy::too_many_arguments)]
fn process_row(
    c: &ThemeColors,
    r: &ProcessRow,
    selected: bool,
    cols: Columns,
    heat: Heat,
    load: Load,
    scoring: &ScoringConfig,
    cx: &Context<MainView>,
) -> AnyElement {
    let pid = r.info.pid;
    let level = format::risk_level(r.risk_score, scoring);
    let hover = c.bg_hover();
    let net = net_bps(r);
    let bad_signature = matches!(r.info.signature, SignatureStatus::Invalid { .. });
    let (cpu_step, mem_step, net_step) = (
        Heat::step(Load::cpu(r.info.cpu_percent), CPU_FULL),
        Heat::step(load.memory(r.info.memory_bytes), MEM_FULL),
        Heat::step(load.network(net), NET_FULL),
    );
    div()
        .w_full()
        .h(px(ROW_H))
        .border_b_1()
        .border_color(c.border_subtle.fade(0.7))
        .child(
            div()
                .id(("proc", pid as usize))
                .size_full()
                .flex()
                .items_center()
                .gap(px(CELL_GAP))
                .pl(px(ROW_PAD))
                .pr(px(widgets::SCROLLBAR_GUTTER - LIST_INSET))
                .rounded(widgets::inset_radius(c))
                .text_sm()
                .cursor_pointer()
                // Выбор — нейтральный: цвет акцента в этой таблице означает нагрузку.
                .when(selected, |d| d.bg(c.bg_active()))
                .when(!selected, |d| d.hover(move |s| s.bg(hover)))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.state.update(cx, |s, cx| s.select_process(Some(pid), cx));
                }))
                .child(div().flex_1().min_w_0().pr_2().truncate().text_color(c.text_primary).font_weight(gpui::FontWeight::MEDIUM).child(r.info.name.clone()))
                .when(cols.publisher, |d| {
                    d.child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .pr_2()
                            .truncate()
                            .text_color(if bad_signature { c.status_danger } else { c.text_muted })
                            .child(publisher(&r.info.signature).to_owned()),
                    )
                })
                .children(cols.pid.map(|w| div().w(px(w)).flex_shrink_0().text_color(c.text_muted).child(pid.to_string())))
                .child(metric(c, cols.cpu, format!("{:.1}%", r.info.cpu_percent), heat, cpu_step))
                .child(metric(c, cols.memory, format::bytes(r.info.memory_bytes), heat, mem_step))
                .children(cols.network.map(|w| metric(c, w, format::rate(net), heat, net_step)))
                .child(div().w(px(cols.risk)).flex_shrink_0().flex().justify_center().child(risk_mark(c, r.risk_score, level))),
        )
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

    let content = div()
        .id("details")
        .flex()
        .flex_col()
        .gap_3()
        .size_full()
        .overflow_y_scroll()
        .p_5()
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
        .child(connections(c, d));
    // Подложка — отдельно от прокрутки: стекло стоит на месте, едет только содержимое.
    widgets::panel_width(widgets::surface(div().h_full(), c, Pane::Sheet), full).child(content).into_any_element()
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
                .rounded(widgets::inset_radius(c))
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
    use crate::glass::scheme;
    use crate::theme::{BUILTIN_FAMILIES, BuiltinFamily, Theme};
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
    fn publisher_is_searchable_and_sortable() {
        let mut rows = vec![row(1, "a.exe", 0, 0.0), row(2, "b.exe", 0, 0.0), row(3, "c.exe", 0, 0.0)];
        rows[0].info.signature = SignatureStatus::Valid { signer: "Mozilla Corporation".into() };
        rows[1].info.signature = SignatureStatus::Valid { signer: "Adobe Inc.".into() };
        rows[2].info.signature = SignatureStatus::Unsigned;
        let cfg = ScoringConfig::default();
        assert_eq!(visible_rows(&rows, "mozilla", View::default(), &cfg)[0].info.pid, 1);
        assert_eq!(visible_rows(&rows, publisher(&SignatureStatus::Unsigned), View::default(), &cfg)[0].info.pid, 3);
        let mut v = View::default();
        v.click(Sort::Publisher);
        assert_eq!(ids(&rows, v)[..2], [2, 1]);
    }

    /// Нагрузка видна ступенями, а числа читаются на заливке в каждой теме.
    #[test]
    fn heat_follows_theme_and_stays_readable() {
        assert_eq!(Heat::step(0.0, CPU_FULL), 0.0);
        assert!(Heat::step(0.05, CPU_FULL) > Heat::step(0.01, CPU_FULL));
        assert_eq!(Heat::step(0.9, CPU_FULL), Heat::STEPS);
        let mut bad = Vec::new();
        for v in BUILTIN_FAMILIES.iter().flat_map(BuiltinFamily::variants) {
            let theme = Theme::from(v);
            for c in [theme.colors.for_ui(), scheme(&theme).on_card] {
                let back = c.bg_surface;
                let heat = Heat::new(&c);
                let mut check = |what: &str, text: Rgba, fill: Rgba, alpha: f32, least: f64| {
                    let have = text.contrast(back.mix(fill, alpha));
                    if have < least {
                        bad.push(format!("{} (стекло: {}): {what} {have:.2}", v.id, c.glass));
                    }
                };
                check("полная нагрузка", heat.text, c.accent, heat.max, 4.45);
                check("без нагрузки", c.text_muted, c.accent, Heat::REST, 4.0);
                check("подозрительный", risk_text(&c, c.status_warn), c.status_warn, RISK_TINT, 4.45);
                check("опасный", risk_text(&c, c.status_danger), c.status_danger, RISK_TINT, 4.45);
                if heat.max < 0.35 {
                    bad.push(format!("{} (стекло: {}): заливка бледная {}", v.id, c.glass, heat.max));
                }
            }
        }
        assert!(bad.is_empty(), "{}", bad.join("\n"));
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
