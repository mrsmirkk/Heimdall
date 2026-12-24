//! Общие элементы интерфейса поверх токенов темы.

use std::ops::Range;

use gpui::{
    canvas, div, prelude::*, px, AnyElement, App, Bounds, Context, Div, ElementId, ElementInputHandler,
    EntityInputHandler, EventEmitter, FocusHandle, Focusable, Global, Hsla, KeyDownEvent, MouseButton, Pixels,
    SharedString, Stateful, UTF16Selection, Window,
};

use crate::glass::{self, Color, Pane};
use crate::icons::{self, Icon};
use crate::theme::{Rgba, ThemeColors};

use heimdall_core::i18n::t;
impl From<Rgba> for Hsla {
    fn from(c: Rgba) -> Self {
        gpui::rgba(c.0).into()
    }
}

impl From<Rgba> for gpui::Fill {
    fn from(c: Rgba) -> Self {
        Hsla::from(c).into()
    }
}

/// Цвета активной темы; обновляет главное окно при смене темы или системной яркости.
#[derive(Clone, Copy)]
pub struct Colors(pub ThemeColors);

impl Global for Colors {}

pub fn colors(cx: &App) -> ThemeColors {
    cx.try_global::<Colors>().map(|c| c.0).unwrap_or_else(|| crate::theme::Theme::default().colors.for_ui())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Accent,
    Safe,
    Warn,
    Danger,
    Info,
}

impl Tone {
    pub fn color(self, c: &ThemeColors) -> Rgba {
        match self {
            Tone::Neutral => c.text_muted,
            Tone::Accent => c.accent,
            Tone::Safe => c.status_safe,
            Tone::Warn => c.status_warn,
            Tone::Danger => c.status_danger,
            Tone::Info => c.status_info,
        }
    }
}

/// Скругление карточек и крупных блоков.
pub const RADIUS_CARD: f32 = 10.;
/// Скругление кнопок, полей и пунктов навигации.
pub const RADIUS_CONTROL: f32 = 6.;
/// Высота кнопок и полей ввода.
pub const CONTROL_H: f32 = 32.;

/// Скругление кнопок и полей: на стекле — капсула.
pub fn control_radius(c: &ThemeColors) -> gpui::Pixels {
    px(if c.glass { CONTROL_H / 2. } else { RADIUS_CONTROL })
}

/// Скругление вложенных блоков: пути, хеши, записи внутри карточки.
pub fn inset_radius(c: &ThemeColors) -> gpui::Pixels {
    px(if c.glass { 12. } else { RADIUS_CONTROL })
}

/// Подложка панели: стекло или ровная поверхность с рамкой. Вызывается до остальных детей —
/// стекло кладётся первым и остаётся под ними.
pub fn surface<E: Styled + ParentElement>(e: E, c: &ThemeColors, kind: Pane) -> E {
    if c.glass {
        e.relative().child(glass::pane(kind))
    } else {
        e.rounded(px(RADIUS_CARD)).bg(c.bg_surface).border_1().border_color(c.border_subtle).shadow_xs()
    }
}

/// Карточка на поверхности.
pub fn card(c: &ThemeColors) -> Div {
    surface(div().flex().flex_col().gap_3().p_5(), c, Pane::Card)
}

/// Карточка с длинным списком: без отступов, на стекле — плотнее обычной.
pub fn table_card(c: &ThemeColors) -> Div {
    surface(div().flex().flex_col(), c, Pane::Sheet)
}

/// Цвета текста прямо на фоне окна, без карточки.
pub fn wall_colors(cx: &App) -> ThemeColors {
    let c = colors(cx);
    if c.glass { cx.global::<glass::Look>().scheme.on_wall } else { c }
}

/// Заголовок карточки.
pub fn heading(c: &ThemeColors, text: impl Into<SharedString>) -> Div {
    div().text_base().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(text.into())
}

/// Шапка карточки: иконка, заголовок, необязательное пояснение.
pub fn card_header(c: &ThemeColors, icon: Icon, title: impl Into<SharedString>, hint: Option<SharedString>) -> Div {
    div()
        .flex()
        .items_center()
        .gap_3()
        .child(icon_tile(c, icon, Tone::Neutral, 32.))
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .child(heading(c, title))
                .children(hint.map(|h| div().text_xs().text_color(c.text_muted).child(h))),
        )
}

pub fn muted(c: &ThemeColors, text: impl Into<SharedString>) -> Div {
    div().text_sm().text_color(c.text_muted).child(text.into())
}

/// Подпись группы внутри карточки.
pub fn section_label(c: &ThemeColors, text: impl Into<SharedString>) -> Div {
    div().text_xs().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_muted).child(text.into())
}

/// Тонкая горизонтальная линия.
pub fn divider(c: &ThemeColors) -> Div {
    div().h(px(1.)).w_full().flex_shrink_0().bg(c.border_subtle)
}

/// Цветная точка статуса.
pub fn dot(color: Rgba, size: f32) -> Div {
    div().size(px(size)).flex_shrink_0().rounded_full().bg(color)
}

/// Иконка без подложки, цвет — по тону (`Neutral` — приглушённый).
/// `size` — место под иконку в макете; сама иконка чуть меньше.
pub fn icon_tile(c: &ThemeColors, icon: Icon, tone: Tone, size: f32) -> Div {
    let color = match tone {
        Tone::Neutral => c.text_muted,
        tone => tone.color(c),
    };
    let glyph = (size * 0.6).round();
    div().flex().flex_shrink_0().items_center().justify_center().size(px(glyph)).child(icons::icon(icon, glyph, color))
}

/// Иконка раздела с отметкой статуса в углу, как в «Безопасности Windows»:
/// галочка — всё в порядке, «!» — нужно внимание. Без отметки — `Neutral`, `Info`, `Accent`.
pub fn status_icon(c: &ThemeColors, icon: Icon, tone: Tone, size: f32) -> Div {
    let mark = match tone {
        Tone::Safe => Some(Icon::Check),
        Tone::Warn | Tone::Danger => Some(Icon::Exclaim),
        Tone::Neutral | Tone::Info | Tone::Accent => None,
    };
    let badge = (size * 0.5).round();
    div()
        .relative()
        .flex_shrink_0()
        .size(px(size))
        .child(icons::icon(icon, size, c.accent))
        .children(mark.map(|m| {
            let fill = tone.color(c);
            div()
                .absolute()
                .right(px(-badge * 0.3))
                .bottom(px(-badge * 0.2))
                .size(px(badge))
                .flex()
                .items_center()
                .justify_center()
                .rounded_full()
                .bg(fill)
                .border_2()
                .border_color(c.bg_surface)
                .child(icons::icon(m, (badge * 0.6).round(), on_color(c, fill)))
        }))
}

/// Цветная плашка: уровень риска, серьёзность, статус.
pub fn badge(c: &ThemeColors, tone: Tone, text: impl Into<SharedString>) -> Div {
    // Плотная нейтральная подложка и цветная точка: цвет несёт смысл, а не декор.
    let color = tone.color(c);
    div()
        .flex()
        .flex_shrink_0()
        .items_center()
        .gap(px(5.))
        .px(px(if c.glass { 9. } else { 7. }))
        .py(px(if c.glass { 2. } else { 1. }))
        .rounded(px(if c.glass { 10. } else { 4. }))
        .text_xs()
        .font_weight(gpui::FontWeight::MEDIUM)
        .whitespace_nowrap()
        .bg(c.bg_active())
        .text_color(if tone == Tone::Neutral { c.text_muted } else { color })
        .when(tone != Tone::Neutral, |d| d.child(dot(color, 6.)))
        .child(text.into())
}

/// Полоса прогресса; `fraction` — от 0 до 1.
pub fn progress_bar(c: &ThemeColors, fraction: f32) -> Div {
    meter(c, fraction, c.accent)
}

/// Полоса уровня заданного цвета (здоровье батареи, ресурс диска).
pub fn meter(c: &ThemeColors, fraction: f32, color: Rgba) -> Div {
    div()
        .h(px(6.))
        .w_full()
        .rounded_full()
        .bg(c.border_subtle)
        .child(div().h_full().rounded_full().bg(color).w(gpui::relative(fraction.clamp(0.0, 1.0))))
}

/// Пройденная доля списка; пока он собирается — 0. Пропущенные файлы тоже пройдены.
pub fn scan_fraction(job: &heimdall_core::scan::ScanJobStatus) -> f32 {
    match job.total {
        _ if job.state == heimdall_core::scan::ScanJobState::Completed => 1.0,
        Some(t) if t > 0 => ((job.scanned + job.skipped) as f32 / t as f32).min(1.0),
        Some(_) => 1.0,
        None => 0.0,
    }
}

/// Ссылка-переход внутри страницы, как в «Безопасности Windows».
pub fn link(c: &ThemeColors, id: impl Into<ElementId>, label: impl Into<SharedString>) -> Stateful<Div> {
    let hover = c.accent.mix(c.text_primary, 0.3);
    div()
        .id(id)
        .text_sm()
        .text_color(c.accent)
        .cursor_pointer()
        .hover(move |s| s.text_color(hover).underline())
        .child(label.into())
}

/// Кнопка: `Accent` — залитая акцентом (главное действие экрана), остальные —
/// контурные, текст в цвет тона.
pub fn button(c: &ThemeColors, id: impl Into<ElementId>, label: impl Into<SharedString>, tone: Tone) -> Stateful<Div> {
    button_base(c, id, tone).child(label.into())
}

/// Залитая кнопка цвета тона — подтверждение необратимого действия.
pub fn button_solid(c: &ThemeColors, id: impl Into<ElementId>, label: impl Into<SharedString>, tone: Tone) -> Stateful<Div> {
    let color = tone.color(c);
    let hover = color.mix(c.text_primary, 0.12);
    button_base(c, id, tone)
        .bg(color)
        .border_color(color)
        .text_color(on_color(c, color))
        .hover(move |s| s.bg(hover))
        .child(label.into())
}

/// Главная кнопка вопроса: заливка и иконка слева.
pub fn button_solid_icon(c: &ThemeColors, id: impl Into<ElementId>, icon: Icon, label: impl Into<SharedString>, tone: Tone) -> Stateful<Div> {
    let color = tone.color(c);
    let hover = color.mix(c.text_primary, 0.12);
    let fg = on_color(c, color);
    button_base(c, id, tone)
        .bg(color)
        .border_color(color)
        .text_color(fg)
        .hover(move |s| s.bg(hover))
        .child(icons::icon(icon, 15., fg))
        .child(label.into())
}

/// Кнопка с иконкой слева.
pub fn button_icon(
    c: &ThemeColors,
    id: impl Into<ElementId>,
    icon: Icon,
    label: impl Into<SharedString>,
    tone: Tone,
) -> Stateful<Div> {
    let fg = button_fg(c, tone);
    button_base(c, id, tone).child(icons::icon(icon, 15., fg)).child(label.into())
}

fn button_fg(c: &ThemeColors, tone: Tone) -> Rgba {
    match tone {
        Tone::Accent => on_accent(c),
        Tone::Neutral => c.text_primary,
        tone => tone.color(c),
    }
}

/// Текст поверх акцентной заливки.
pub fn on_accent(c: &ThemeColors) -> Rgba {
    on_color(c, c.accent)
}

/// Читаемый текст поверх произвольной заливки: пастельные палитры (Catppuccin,
/// Rosé Pine) требуют тёмного текста, насыщенные — белого.
pub fn on_color(c: &ThemeColors, fill: Rgba) -> Rgba {
    if c.glass {
        return Color::on(fill.into()).into();
    }
    if fill.luminance() > 0.45 { c.bg_base } else { Rgba::rgb(0xFFFFFF) }
}

fn button_base(c: &ThemeColors, id: impl Into<ElementId>, tone: Tone) -> Stateful<Div> {
    let fg = button_fg(c, tone);
    let base = div()
        .id(id)
        .flex()
        .flex_shrink_0()
        .items_center()
        .justify_center()
        .gap(px(6.))
        .h(px(CONTROL_H))
        .px(px(14.))
        .rounded(control_radius(c))
        .text_sm()
        .font_weight(gpui::FontWeight::MEDIUM)
        .whitespace_nowrap()
        .text_color(fg)
        .cursor_pointer();
    match tone {
        // На стекле — ровная заливка: стекло поверх стекла мутит оба.
        _ if c.glass && tone != Tone::Accent => fill_button(base, c),
        Tone::Accent => {
            let hover = c.accent.mix(c.text_primary, 0.12);
            base.bg(c.accent).hover(move |s| s.bg(hover))
        }
        Tone::Neutral => {
            let hover = c.bg_hover();
            base.bg(c.bg_surface).border_1().border_color(c.border_subtle).hover(move |s| s.bg(hover))
        }
        _ => {
            let hover = c.bg_hover();
            base.bg(c.bg_surface).border_1().border_color(c.border_subtle).hover(move |s| s.bg(hover))
        }
    }
}

/// Кнопка на стекле: заливка чуть светлее карточки, без рамки и тени.
fn fill_button(base: Stateful<Div>, c: &ThemeColors) -> Stateful<Div> {
    let (rest, hover, press) = (c.text_primary.with_alpha(0.09), c.text_primary.with_alpha(0.15), c.text_primary.with_alpha(0.20));
    base.bg(rest).hover(move |s| s.bg(hover)).active(move |s| s.bg(press))
}

/// Кнопка прямо на фоне: на стекле — выпуклая стеклянная, она поддаётся нажатию.
pub fn wall_button(c: &ThemeColors, id: impl Into<ElementId>, icon: Icon, label: impl Into<SharedString>, tone: Tone) -> Stateful<Div> {
    if !c.glass {
        return button_icon(c, id, icon, label, tone);
    }
    let tint = (tone == Tone::Accent).then(|| Color::from(c.accent));
    let fg = if tint.is_some() { on_accent(c) } else { c.text_primary };
    div()
        .id(id)
        .relative()
        .flex()
        .flex_shrink_0()
        .items_center()
        .justify_center()
        .gap(px(7.))
        .h(px(38.))
        .px(px(17.))
        .text_sm()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .whitespace_nowrap()
        .text_color(fg)
        .cursor_pointer()
        .child(glass::push_button(tint))
        .child(icons::icon(icon, 16., fg))
        .child(label.into())
}

/// Компактная кнопка с иконкой (строки событий, таблицы): поверхность с рамкой,
/// как у обычной кнопки, только ниже. Цвет тона — у текста.
pub fn small_button_icon(c: &ThemeColors, id: impl Into<ElementId>, ic: Icon, label: impl Into<SharedString>, tone: Tone) -> Stateful<Div> {
    let color = if tone == Tone::Neutral { c.text_primary } else { tone.color(c) };
    let hover = c.bg_hover();
    let base = small_base(c, id).text_color(color);
    let base = if c.glass {
        fill_button(base, c)
    } else {
        base.bg(c.bg_surface).border_1().border_color(c.border_subtle).shadow_xs().hover(move |s| s.bg(hover))
    };
    base
        .child(icons::icon(ic, 14., color))
        .child(label.into())
}

/// Компактная залитая кнопка: главное действие строки (например, «В карантин»).
pub fn small_button_solid(c: &ThemeColors, id: impl Into<ElementId>, ic: Icon, label: impl Into<SharedString>, tone: Tone) -> Stateful<Div> {
    let color = tone.color(c);
    let fg = on_color(c, color);
    let hover = color.mix(c.text_primary, 0.12);
    small_base(c, id)
        .bg(color)
        .when(!c.glass, |d| d.border_1().border_color(color).shadow_xs())
        .text_color(fg)
        .hover(move |s| s.bg(hover))
        .child(icons::icon(ic, 14., fg))
        .child(label.into())
}

/// Кнопка-иконка без рамки (закрыть, свернуть): видна подложка только при наведении.
pub fn ghost_icon_button(c: &ThemeColors, id: impl Into<ElementId>, ic: Icon, size: f32) -> Stateful<Div> {
    let hover = c.bg_hover();
    let fg = c.text_primary;
    div()
        .id(id)
        .flex()
        .flex_shrink_0()
        .items_center()
        .justify_center()
        .size(px(size))
        .rounded(if c.glass { px(size / 2.) } else { px(RADIUS_CONTROL) })
        .cursor_pointer()
        .hover(move |s| s.bg(hover).text_color(fg))
        .child(icons::icon(ic, (size * 0.55).round(), c.text_muted))
}

fn small_base(c: &ThemeColors, id: impl Into<ElementId>) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .flex_shrink_0()
        .items_center()
        .justify_center()
        .gap(px(6.))
        .h(px(28.))
        .px(px(if c.glass { 12. } else { 10. }))
        .rounded(control_radius(c))
        .text_xs()
        .font_weight(gpui::FontWeight::MEDIUM)
        .whitespace_nowrap()
        .cursor_pointer()
}

/// Ширина панели подробностей справа от списка.
pub const PANEL_W: f32 = 400.;

/// Панель подробностей: справа фиксированной ширины или (`full`, узкое окно)
/// на всё место вместо списка.
pub fn panel_width<E: Styled>(e: E, full: bool) -> E {
    if full { e.flex_1().min_w_0() } else { e.w(px(PANEL_W)).flex_shrink_0() }
}

/// Сегментный переключатель (вкладки): подложка с пунктами внутри. Если места
/// не хватает, пункты переносятся на следующую строку, а не вылезают за край.
/// `id` различает переключатели на странице: на стекле бегунок помнит, откуда едет.
pub fn segmented(c: &ThemeColors, id: impl Into<ElementId>) -> Stateful<Div> {
    let d = div().id(id).flex().flex_wrap().min_w_0().gap(px(2.)).p(px(3.));
    if c.glass {
        return d.relative().rounded(px(17.)).bg(c.text_primary.with_alpha(0.08)).child(glass::pill(glass::Fill::Tab));
    }
    d.rounded(px(RADIUS_CONTROL + 2.))
        .bg(c.bg_base.mix(c.text_primary, 0.05))
        .border_1()
        .border_color(c.border_subtle)
}

pub fn segment(c: &ThemeColors, id: impl Into<ElementId>, label: impl Into<SharedString>, selected: bool) -> Stateful<Div> {
    let hover = c.text_primary;
    let d = div()
        .id(id)
        .flex()
        .items_center()
        .h(px(28.))
        .px(px(14.))
        .rounded(control_radius(c))
        .text_sm()
        .cursor_pointer()
        .when(selected && c.glass, |d| d.relative().child(glass::mark()))
        .child(label.into());
    if selected && c.glass {
        d.text_color(c.text_primary).font_weight(gpui::FontWeight::SEMIBOLD)
    } else if selected {
        d.bg(c.bg_surface).text_color(c.text_primary).font_weight(gpui::FontWeight::SEMIBOLD).shadow_xs()
    } else {
        d.text_color(c.text_muted).hover(move |s| s.text_color(hover))
    }
}

/// Компактный переключатель без подписи (строки таблиц). `enabled = false` —
/// приглушён и не нажимается.
pub fn switch(c: &ThemeColors, id: impl Into<ElementId>, on: bool, enabled: bool) -> Stateful<Div> {
    toggle(c, on, enabled).id(id).when(enabled, |d| d.cursor_pointer()).when(!enabled, |d| d.opacity(0.45))
}

fn toggle(c: &ThemeColors, on: bool, enabled: bool) -> Div {
    let d = div().flex().flex_shrink_0().items_center();
    if c.glass {
        return d.relative().w(px(48.)).h(px(24.)).child(glass::knob(on, enabled, c.accent.into()));
    }
    let track = if on { c.accent } else { c.border_subtle.mix(c.text_muted, 0.35) };
    let knob = if on { on_accent(c) } else { c.bg_surface };
    d.w(px(40.))
        .h(px(22.))
        .p(px(3.))
        .rounded_full()
        .bg(track)
        .when(on, |d| d.justify_end())
        .child(div().size(px(16.)).rounded_full().bg(knob).shadow_xs())
}

/// Прокрутка блока с разной высотой строк (обычный `div`) и ползунок к нему.
#[derive(Clone, Default)]
pub struct DivScroll {
    pub handle: gpui::ScrollHandle,
    pub bar: ScrollbarState,
}

/// Блок с прокруткой и ползунком: `content` растягивается на всю ширину,
/// справа остаётся место под ползунок.
pub fn scroll_area(c: &ThemeColors, id: impl Into<ElementId>, content: impl IntoElement, scroll: &DivScroll) -> Div {
    div()
        .relative()
        .flex_1()
        .min_h_0()
        .child(
            div()
                .id(id)
                .size_full()
                .overflow_y_scroll()
                .track_scroll(&scroll.handle)
                .child(div().pr(px(SCROLLBAR_GUTTER)).child(content)),
        )
        .child(scrollbar(c, scroll.handle.clone(), scroll.bar.clone()))
}

/// Отступ страницы от нижнего края окна.
pub const PAGE_PAD_BOTTOM: f32 = 20.;

/// Запас вокруг страницы с прокруткой: без него тени и кромки карточек срезались бы по
/// границе прокрутки.
const BLEED: f32 = 24.;

/// Страница целиком с прокруткой и ползунком (экраны из карточек).
pub fn scroll_page(c: &ThemeColors, id: impl Into<ElementId>, content: impl IntoElement, scroll: &DivScroll) -> Div {
    div()
        .relative()
        .flex_1()
        .min_h_0()
        .mx(px(-BLEED))
        // Над складками фона обрез прокрутки виден, поэтому карточки уходят за край окна.
        .when(c.glass, |d| d.mb(px(-PAGE_PAD_BOTTOM)))
        .child(
            div()
                .id(id)
                .size_full()
                .overflow_y_scroll()
                .track_scroll(&scroll.handle)
                .child(div().pl(px(BLEED)).pr(px(SCROLLBAR_GUTTER + BLEED)).pb_6().child(content)),
        )
        .child(scrollbar(c, scroll.handle.clone(), scroll.bar.clone()))
}

/// Переключатель «вкл/выкл» с подписью и пояснением.
pub fn switch_row(
    c: &ThemeColors,
    id: impl Into<ElementId>,
    title: impl Into<SharedString>,
    hint: Option<SharedString>,
    on: bool,
) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .gap_4()
        .cursor_pointer()
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .child(div().text_sm().text_color(c.text_primary).child(title.into()))
                .children(hint.map(|h| div().text_xs().text_color(c.text_muted).child(h))),
        )
        // Подпись рядом с переключателем: состояние читается без расшифровки цвета.
        .child(div().flex_shrink_0().w(px(36.)).text_right().text_sm().text_color(c.text_muted).child(if on { t("Вкл", "On") } else { t("Выкл", "Off") }))
        .child(toggle(c, on, true))
}

/// Шапка таблицы: мелкие приглушённые подписи на тонированной полосе.
pub fn table_header(c: &ThemeColors) -> Div {
    div()
        .flex()
        .items_center()
        .gap_2()
        .h(px(34.))
        .px_4()
        .flex_shrink_0()
        .bg(if c.glass { c.text_primary.with_alpha(0.045) } else { c.bg_surface.mix(c.text_primary, 0.03) })
        .border_y_1()
        .border_color(c.border_subtle)
        .text_xs()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_color(c.text_muted)
}

/// Живой график-область: новые значения справа, шкала `0..max`, `capacity`
/// точек на всю ширину (пока замеров меньше, график растёт справа налево).
pub fn area_chart(values: Vec<f32>, max: f32, capacity: usize, line: Rgba) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            if values.len() < 2 || capacity < 2 {
                return;
            }
            let (w, h) = (f32::from(bounds.size.width), f32::from(bounds.size.height));
            let step = w / (capacity - 1) as f32;
            let n = values.len();
            let point = |i: usize, v: f32| {
                let x = w - (n - 1 - i) as f32 * step;
                let y = h - (v / max).clamp(0.0, 1.0) * (h - 2.0) - 1.0;
                bounds.origin + gpui::point(px(x), px(y))
            };
            let bottom = |i: usize| bounds.origin + gpui::point(px(w - (n - 1 - i) as f32 * step), px(h));

            let mut fill = gpui::PathBuilder::fill();
            fill.move_to(bottom(0));
            for (i, v) in values.iter().enumerate() {
                fill.line_to(point(i, *v));
            }
            fill.line_to(bottom(n - 1));
            fill.close();
            if let Ok(path) = fill.build() {
                window.paint_path(
                    path,
                    gpui::linear_gradient(180., gpui::linear_color_stop(line.with_alpha(0.32), 0.), gpui::linear_color_stop(line.with_alpha(0.02), 1.)),
                );
            }

            let mut stroke = gpui::PathBuilder::stroke(px(2.));
            stroke.move_to(point(0, values[0]));
            for (i, v) in values.iter().enumerate().skip(1) {
                stroke.line_to(point(i, *v));
            }
            if let Ok(path) = stroke.build() {
                window.paint_path(path, Hsla::from(line));
            }
        },
    )
    .size_full()
}

/// Моноширинный шрифт для путей, хешей и командных строк.
#[cfg(target_os = "windows")]
pub const MONO_FONT: &str = "Cascadia Mono";
#[cfg(not(target_os = "windows"))]
pub const MONO_FONT: &str = "DejaVu Sans Mono";

/// Строка «подпись: значение» с заданной шириной подписи (узкие панели).
pub fn field_w(c: &ThemeColors, label: &str, value: impl Into<SharedString>, label_w: f32) -> Div {
    div()
        .flex()
        .gap_3()
        .py(px(2.))
        .text_sm()
        .child(div().w(px(label_w)).flex_shrink_0().text_color(c.text_muted).child(SharedString::from(label.to_owned())))
        .child(div().flex_1().min_w_0().text_color(c.text_primary).child(value.into()))
}

/// Длинное значение (путь, командная строка, хеш): подпись сверху, значение
/// моноширинным шрифтом на подложке — переносится по символам и не ломает колонку.
pub fn field_block(c: &ThemeColors, label: &str, value: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(div().text_xs().text_color(c.text_muted).child(SharedString::from(label.to_owned())))
        .child(
            div()
                .px_2()
                .py(px(5.))
                .rounded(if c.glass { inset_radius(c) } else { px(RADIUS_CONTROL - 1.) })
                .bg(c.bg_base)
                .when(!c.glass, |d| d.border_1().border_color(c.border_subtle))
                .font_family(MONO_FONT)
                .text_xs()
                .text_color(c.text_primary)
                .child(value.into()),
        )
}

/// Однострочный путь: длинный сокращается в середине, чтобы были видны и диск,
/// и имя файла (`C:\Users\…\svchost.exe`).
pub fn path_line(c: &ThemeColors, text: impl Into<SharedString>) -> Div {
    div().min_w_0().overflow_hidden().whitespace_nowrap().text_ellipsis_middle().text_xs().text_color(c.text_muted).child(text.into())
}

/// Похоже ли на путь к файлу: переносить такую строку по словам бессмысленно.
pub fn looks_like_path(s: &str) -> bool {
    s.contains(":\\") || s.starts_with("\\\\") || s.contains('/') && !s.contains(' ')
}

/// Строка «подпись: значение» в карточке деталей.
pub fn field(c: &ThemeColors, label: &str, value: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .gap_4()
        .py(px(2.))
        .text_sm()
        .child(div().w(px(160.)).flex_shrink_0().text_color(c.text_muted).child(SharedString::from(label.to_owned())))
        .child(div().flex_1().min_w_0().text_color(c.text_primary).child(value.into()))
}

pub fn empty_state(c: &ThemeColors, text: impl Into<SharedString>) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .items_center()
        .gap_2()
        .py_8()
        .child(icon_tile(c, Icon::CheckCircle, Tone::Neutral, 40.))
        .child(div().text_sm().text_color(c.text_muted).child(text.into()))
        .into_any_element()
}

// ───────────── Поле ввода ─────────────

/// Однострочное поле ввода: курсор всегда в конце, без выделения — этого
/// достаточно для ключей API, адресов и фильтров.
///
/// Текст приходит через платформенный обработчик ввода (`WM_CHAR`/IME), а не
/// из `KeyDown`: так работают раскладки, IME, экранная клавиатура и менеджеры
/// паролей, вводящие символы через `VK_PACKET`. Секреты (`masked`) не
/// показываются и стираются из поля после отправки.
pub struct TextField {
    focus: FocusHandle,
    buf: EditBuffer,
    placeholder: Placeholder,
    masked: bool,
    icon: Option<Icon>,
}

/// Подсказка в пустом поле: постоянная или пара «русский, английский»,
/// чтобы смена языка в настройках сразу меняла и её.
pub enum Placeholder {
    Fixed(SharedString),
    Localized(&'static str, &'static str),
}

impl From<&'static str> for Placeholder {
    fn from(s: &'static str) -> Self {
        Placeholder::Fixed(s.into())
    }
}

impl From<(&'static str, &'static str)> for Placeholder {
    fn from((ru, en): (&'static str, &'static str)) -> Self {
        Placeholder::Localized(ru, en)
    }
}

impl Placeholder {
    fn text(&self) -> SharedString {
        match self {
            Placeholder::Fixed(s) => s.clone(),
            Placeholder::Localized(ru, en) => heimdall_core::i18n::t(ru, en).into(),
        }
    }
}

/// Текст поля и незавершённый ввод IME; вся арифметика UTF-16 ↔ UTF-8 здесь.
#[derive(Default)]
struct EditBuffer {
    text: String,
    /// Незавершённый ввод IME (байтовый диапазон в `text`).
    marked: Option<Range<usize>>,
}

impl EditBuffer {
    fn utf16_to_byte(&self, offset: usize) -> usize {
        let mut units = 0;
        for (i, ch) in self.text.char_indices() {
            if units >= offset {
                return i;
            }
            units += ch.len_utf16();
        }
        self.text.len()
    }

    fn byte_to_utf16(&self, offset: usize) -> usize {
        self.text[..offset.min(self.text.len())].encode_utf16().count()
    }

    fn range_from_utf16(&self, r: &Range<usize>) -> Range<usize> {
        self.utf16_to_byte(r.start)..self.utf16_to_byte(r.end)
    }

    fn range_to_utf16(&self, r: &Range<usize>) -> Range<usize> {
        self.byte_to_utf16(r.start)..self.byte_to_utf16(r.end)
    }

    /// Заменяет диапазон (по умолчанию — набор IME или конец) текстом без
    /// управляющих символов; возвращает байтовый диапазон вставки.
    fn splice(&mut self, range_utf16: Option<Range<usize>>, new_text: &str) -> Range<usize> {
        let end = self.text.len();
        let range = range_utf16
            .map(|r| self.range_from_utf16(&r))
            .or_else(|| self.marked.clone())
            .unwrap_or(end..end);
        let clean: String = new_text.chars().filter(|ch| !ch.is_control()).collect();
        self.text.replace_range(range.clone(), &clean);
        range.start..range.start + clean.len()
    }
}

pub enum TextFieldEvent {
    Changed,
    Submit,
}

impl EventEmitter<TextFieldEvent> for TextField {}

impl TextField {
    pub fn new(cx: &mut Context<Self>, placeholder: impl Into<Placeholder>, masked: bool) -> Self {
        Self { focus: cx.focus_handle(), buf: EditBuffer::default(), placeholder: placeholder.into(), masked, icon: None }
    }

    /// Значок внутри поля слева.
    pub fn with_icon(mut self, icon: Icon) -> Self {
        self.icon = Some(icon);
        self
    }

    pub fn text(&self) -> &str {
        &self.buf.text
    }

    /// Забирает значение и очищает поле (для секретов — чтобы не держать ключ в UI).
    pub fn take(&mut self, cx: &mut Context<Self>) -> String {
        cx.emit(TextFieldEvent::Changed);
        cx.notify();
        std::mem::take(&mut self.buf).text
    }

    pub fn clear(&mut self, cx: &mut Context<Self>) {
        let _ = self.take(cx);
    }

    fn changed(&mut self, cx: &mut Context<Self>) {
        cx.emit(TextFieldEvent::Changed);
        cx.notify();
    }

    fn on_key(&mut self, ev: &KeyDownEvent, _: &mut Window, cx: &mut Context<Self>) {
        let ks = &ev.keystroke;
        let ctrl_only = ks.modifiers.control && !ks.modifiers.alt;
        // Во время набора в IME клавиши принадлежат ему.
        if self.buf.marked.is_some() {
            return;
        }
        match ks.key.as_str() {
            "backspace" if ctrl_only => self.buf.text.clear(),
            "backspace" => {
                if self.buf.text.pop().is_none() {
                    return;
                }
            }
            "enter" => {
                cx.emit(TextFieldEvent::Submit);
                cx.stop_propagation();
                return;
            }
            "v" if ctrl_only => {
                let Some(t) = cx.read_from_clipboard().and_then(|i| i.text()) else { return };
                self.buf.splice(None, t.trim());
            }
            // Остальное (символы) придёт через обработчик ввода.
            _ => return,
        }
        cx.stop_propagation();
        self.changed(cx);
    }
}

impl EntityInputHandler for TextField {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.buf.range_from_utf16(&range_utf16);
        *actual_range = Some(self.buf.range_to_utf16(&range));
        Some(self.buf.text[range].to_owned())
    }

    fn selected_text_range(&mut self, _: bool, _: &mut Window, _: &mut Context<Self>) -> Option<UTF16Selection> {
        let end = self.buf.byte_to_utf16(self.buf.text.len());
        Some(UTF16Selection { range: end..end, reversed: false })
    }

    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        self.buf.marked.as_ref().map(|r| self.buf.range_to_utf16(r))
    }

    fn unmark_text(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        self.buf.marked = None;
        cx.notify();
    }

    fn replace_text_in_range(&mut self, range: Option<Range<usize>>, text: &str, _: &mut Window, cx: &mut Context<Self>) {
        self.buf.splice(range, text);
        self.buf.marked = None;
        self.changed(cx);
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        _: Option<Range<usize>>,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let inserted = self.buf.splice(range, text);
        self.buf.marked = (!inserted.is_empty()).then_some(inserted);
        self.changed(cx);
    }

    fn bounds_for_range(&mut self, _: Range<usize>, bounds: Bounds<Pixels>, _: &mut Window, _: &mut Context<Self>) -> Option<Bounds<Pixels>> {
        // Окно кандидатов IME — у поля целиком; точная позиция символа здесь не нужна.
        Some(bounds)
    }

    fn selection_bounds_for_range(
        &mut self,
        range: Range<usize>,
        bounds: Bounds<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<Bounds<Pixels>> {
        self.bounds_for_range(range, bounds, window, cx).into_iter().collect()
    }

    fn character_index_for_point(&mut self, _: gpui::Point<Pixels>, _: &mut Window, _: &mut Context<Self>) -> Option<usize> {
        None
    }
}

impl Focusable for TextField {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for TextField {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = colors(cx);
        let focused = self.focus.is_focused(window);
        let text = &self.buf.text;
        let (content, color) = if text.is_empty() {
            (self.placeholder.text(), c.text_muted)
        } else if self.masked {
            (SharedString::from("•".repeat(text.chars().count().min(64))), c.text_primary)
        } else {
            (SharedString::from(text.clone()), c.text_primary)
        };
        let entity = cx.entity();
        let focus = self.focus.clone();
        div()
            .id("text-field")
            .relative()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key))
            .on_mouse_down(MouseButton::Left, cx.listener(|this, _, window, cx| window.focus(&this.focus, cx)))
            .flex()
            .items_center()
            .min_w(px(160.))
            .h(px(CONTROL_H))
            .px(px(if c.glass { 14. } else { 10. }))
            .rounded(control_radius(&c))
            .bg(if c.glass { c.text_primary.with_alpha(0.07) } else { c.bg_elevated })
            .border_1()
            .border_color(if focused { c.accent } else { c.border_subtle })
            .cursor_text()
            .overflow_hidden()
            .children(self.icon.map(|i| div().flex_shrink_0().mr_2().child(crate::icons::icon(i, 15., c.text_muted))))
            .child(
                div()
                    .text_sm()
                    .whitespace_nowrap()
                    .text_color(color)
                    .when(self.buf.marked.is_some() && !self.masked, |d| d.underline())
                    .child(content),
            )
            .when(focused, |d| d.child(div().w(px(1.5)).h(px(16.)).ml(px(1.)).bg(c.accent)))
            .child(
                canvas(
                    |_, _, _| (),
                    move |bounds, _, window, cx| window.handle_input(&focus, ElementInputHandler::new(bounds, entity), cx),
                )
                .absolute()
                .top_0()
                .left_0()
                .size_full(),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn buf(text: &str) -> EditBuffer {
        EditBuffer { text: text.into(), marked: None }
    }

    #[test]
    fn splice_handles_utf16_ranges() {
        let mut b = buf("ключ🙂");
        // «🙂» — две UTF-16-единицы после 4 кириллических букв.
        assert_eq!(b.byte_to_utf16(b.text.len()), 6);
        b.splice(Some(4..6), "!");
        assert_eq!(b.text, "ключ!");
        b.splice(None, "\n42\t");
        assert_eq!(b.text, "ключ!42");
    }

    #[test]
    fn ime_composition_replaces_marked_text() {
        let mut b = buf("ab");
        let r = b.splice(None, "に");
        b.marked = Some(r);
        b.splice(None, "日本");
        assert_eq!(b.text, "ab日本");
    }
}

/// Состояние ползунка прокрутки между кадрами: смещение точки захвата внутри
/// ползунка, пока его тянут мышью.
#[derive(Clone, Default)]
pub struct ScrollbarState {
    grab: std::rc::Rc<std::cell::Cell<Option<f32>>>,
}

/// Вертикальный ползунок для быстрой прокрутки списка, привязанного к `handle`.
/// Кладётся поверх списка (`absolute`, у правого края): тонкий в покое, шире при
/// наведении; можно тянуть или щёлкнуть по дорожке, чтобы перейти к месту.
pub fn scrollbar(c: &ThemeColors, handle: gpui::ScrollHandle, state: ScrollbarState) -> impl IntoElement {
    let idle = c.text_muted.with_alpha(0.35);
    let active = c.text_muted.with_alpha(0.75);
    let track = c.text_muted.with_alpha(0.08);
    canvas(
        |bounds, window, _| window.insert_hitbox(bounds, gpui::HitboxBehavior::Normal),
        move |bounds, hitbox, window, _| {
            let view_h = f32::from(handle.bounds().size.height);
            let max = f32::from(handle.max_offset().y);
            if max <= 0.5 || view_h <= 0. {
                return;
            }
            let (top0, track_h) = (f32::from(bounds.origin.y), f32::from(bounds.size.height));
            let thumb_h = (track_h * view_h / (view_h + max)).clamp(28_f32.min(track_h), track_h);
            let range = (track_h - thumb_h).max(1.);
            let offset = (-f32::from(handle.offset().y)).clamp(0., max);
            let thumb_top = top0 + range * offset / max;
            let dragging = state.grab.get().is_some();
            let hovered = hitbox.is_hovered(window);
            let wide = dragging || hovered;

            let w = if wide { 8. } else { 4. };
            let right = f32::from(bounds.origin.x) + f32::from(bounds.size.width) - 2.;
            if wide {
                let t = Bounds::new(gpui::point(px(right - w), bounds.origin.y), gpui::size(px(w), bounds.size.height));
                window.paint_quad(gpui::fill(t, Hsla::from(track)).corner_radii(px(w / 2.)));
            }
            let thumb = Bounds::new(gpui::point(px(right - w), px(thumb_top)), gpui::size(px(w), px(thumb_h)));
            window.paint_quad(gpui::fill(thumb, Hsla::from(if wide { active } else { idle })).corner_radii(px(w / 2.)));
            window.set_cursor_style(gpui::CursorStyle::Arrow, &hitbox);

            // Смещение списка по положению верхнего края ползунка.
            let scroll_to = {
                let handle = handle.clone();
                move |top: f32| {
                    let y = (top - top0).clamp(0., range) / range * max;
                    handle.set_offset(gpui::point(handle.offset().x, px(-y)));
                }
            };
            {
                let (state, scroll_to, hitbox) = (state.clone(), scroll_to.clone(), hitbox.clone());
                window.on_mouse_event(move |e: &gpui::MouseDownEvent, phase, window, cx| {
                    if phase != gpui::DispatchPhase::Bubble || e.button != MouseButton::Left || !hitbox.is_hovered(window) {
                        return;
                    }
                    let y = f32::from(e.position.y);
                    let grab = if (thumb_top..thumb_top + thumb_h).contains(&y) {
                        y - thumb_top
                    } else {
                        // Щелчок по дорожке: ползунок встаёт серединой под курсор.
                        scroll_to(y - thumb_h / 2.);
                        thumb_h / 2.
                    };
                    state.grab.set(Some(grab));
                    cx.stop_propagation();
                    window.refresh();
                });
            }
            {
                let state = state.clone();
                window.on_mouse_event(move |e: &gpui::MouseMoveEvent, phase, window, cx| {
                    if phase != gpui::DispatchPhase::Bubble {
                        return;
                    }
                    match state.grab.get() {
                        Some(grab) if e.pressed_button == Some(MouseButton::Left) => {
                            scroll_to(f32::from(e.position.y) - grab);
                            cx.stop_propagation();
                            window.refresh();
                        }
                        Some(_) => {
                            state.grab.set(None);
                            window.refresh();
                        }
                        // Ползунок расширяется при наведении — перерисовка при входе и выходе.
                        None if bounds.contains(&e.position) != hovered => window.refresh(),
                        None => {}
                    }
                });
            }
            window.on_mouse_event(move |e: &gpui::MouseUpEvent, phase, window, _| {
                if phase == gpui::DispatchPhase::Bubble && e.button == MouseButton::Left && state.grab.take().is_some() {
                    window.refresh();
                }
            });
        },
    )
    .absolute()
    .top_0()
    .bottom_0()
    .right_0()
    .w(px(14.))
}

/// Прокрутка длинного списка с ползунком: дескриптор для `uniform_list` и
/// состояние ползунка. Хранится в представлении между кадрами.
#[derive(Clone, Default)]
pub struct ListScroll {
    pub handle: gpui::UniformListScrollHandle,
    pub bar: ScrollbarState,
}

/// Отступ справа у строк списка, чтобы содержимое не уходило под ползунок.
pub const SCROLLBAR_GUTTER: f32 = 22.;

/// Список с ползунком быстрой прокрутки поверх правого края.
pub fn with_scrollbar(c: &ThemeColors, list: gpui::UniformList, scroll: &ListScroll) -> Div {
    let handle = scroll.handle.0.borrow().base_handle.clone();
    div()
        .relative()
        .flex_1()
        .min_h_0()
        // Подсветка нижней строки не должна вылезать за скругление стекла.
        .when(c.glass, |d| d.mb(px(12.)))
        .child(list.track_scroll(&scroll.handle).size_full())
        .child(scrollbar(c, handle, scroll.bar.clone()))
}
