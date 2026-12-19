//! Общие элементы интерфейса поверх токенов темы.

use std::ops::Range;

use gpui::{
    canvas, div, prelude::*, px, AnyElement, App, Bounds, Context, Div, ElementId, ElementInputHandler,
    EntityInputHandler, EventEmitter, FocusHandle, Focusable, Global, Hsla, KeyDownEvent, MouseButton, Pixels,
    SharedString, Stateful, UTF16Selection, Window,
};

use crate::icons::{self, Icon};
use crate::theme::{Rgba, ThemeColors};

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

/// Карточка на поверхности.
pub fn card(c: &ThemeColors) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_3()
        .p_5()
        .rounded(px(RADIUS_CARD))
        .bg(c.bg_surface)
        .border_1()
        .border_color(c.border_subtle)
        .shadow_xs()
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

/// Цветная плашка: уровень риска, серьёзность, статус.
pub fn badge(c: &ThemeColors, tone: Tone, text: impl Into<SharedString>) -> Div {
    // Плотная нейтральная подложка и цветная точка: цвет несёт смысл, а не декор.
    let color = tone.color(c);
    div()
        .flex()
        .flex_shrink_0()
        .items_center()
        .gap(px(5.))
        .px(px(7.))
        .py(px(1.))
        .rounded(px(4.))
        .text_xs()
        .font_weight(gpui::FontWeight::MEDIUM)
        .whitespace_nowrap()
        .bg(c.bg_active())
        .text_color(if tone == Tone::Neutral { c.text_muted } else { color })
        .when(tone != Tone::Neutral, |d| d.child(dot(color, 6.)))
        .child(text.into())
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
        .rounded(px(RADIUS_CONTROL))
        .text_sm()
        .font_weight(gpui::FontWeight::MEDIUM)
        .whitespace_nowrap()
        .text_color(fg)
        .cursor_pointer();
    match tone {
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

/// Компактная кнопка для строк таблиц.
/// Компактная кнопка с иконкой (строки событий, таблицы): поверхность с рамкой,
/// как у обычной кнопки, только ниже. Цвет тона — у текста.
pub fn small_button_icon(c: &ThemeColors, id: impl Into<ElementId>, ic: Icon, label: impl Into<SharedString>, tone: Tone) -> Stateful<Div> {
    let color = if tone == Tone::Neutral { c.text_primary } else { tone.color(c) };
    let hover = c.bg_hover();
    small_base(id)
        .bg(c.bg_surface)
        .border_1()
        .border_color(c.border_subtle)
        .shadow_xs()
        .text_color(color)
        .hover(move |s| s.bg(hover))
        .child(icons::icon(ic, 14., color))
        .child(label.into())
}

/// Компактная залитая кнопка: главное действие строки (например, «В карантин»).
pub fn small_button_solid(c: &ThemeColors, id: impl Into<ElementId>, ic: Icon, label: impl Into<SharedString>, tone: Tone) -> Stateful<Div> {
    let color = tone.color(c);
    let fg = on_color(c, color);
    let hover = color.mix(c.text_primary, 0.12);
    small_base(id)
        .bg(color)
        .border_1()
        .border_color(color)
        .shadow_xs()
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
        .rounded(px(RADIUS_CONTROL))
        .cursor_pointer()
        .hover(move |s| s.bg(hover).text_color(fg))
        .child(icons::icon(ic, (size * 0.55).round(), c.text_muted))
}

fn small_base(id: impl Into<ElementId>) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .flex_shrink_0()
        .items_center()
        .justify_center()
        .gap(px(6.))
        .h(px(28.))
        .px(px(10.))
        .rounded(px(RADIUS_CONTROL))
        .text_xs()
        .font_weight(gpui::FontWeight::MEDIUM)
        .whitespace_nowrap()
        .cursor_pointer()
}

/// Сегментный переключатель (вкладки): подложка с пунктами внутри.
pub fn segmented(c: &ThemeColors) -> Div {
    div()
        .flex()
        .flex_shrink_0()
        .gap(px(2.))
        .p(px(3.))
        .rounded(px(RADIUS_CONTROL + 2.))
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
        .rounded(px(RADIUS_CONTROL))
        .text_sm()
        .cursor_pointer()
        .child(label.into());
    if selected {
        d.bg(c.bg_surface).text_color(c.text_primary).font_weight(gpui::FontWeight::SEMIBOLD).shadow_xs()
    } else {
        d.text_color(c.text_muted).hover(move |s| s.text_color(hover))
    }
}

/// Переключатель «вкл/выкл» с подписью и пояснением.
pub fn switch_row(
    c: &ThemeColors,
    id: impl Into<ElementId>,
    title: impl Into<SharedString>,
    hint: Option<SharedString>,
    on: bool,
) -> Stateful<Div> {
    let track = if on { c.accent } else { c.border_subtle.mix(c.text_muted, 0.35) };
    let knob = if on { on_accent(c) } else { c.bg_surface };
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
        .child(
            div()
                .flex()
                .flex_shrink_0()
                .items_center()
                .w(px(40.))
                .h(px(22.))
                .p(px(3.))
                .rounded_full()
                .bg(track)
                .when(on, |d| d.justify_end())
                .child(div().size(px(16.)).rounded_full().bg(knob).shadow_xs()),
        )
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
        .bg(c.bg_surface.mix(c.text_primary, 0.03))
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
                .rounded(px(RADIUS_CONTROL - 1.))
                .bg(c.bg_base)
                .border_1()
                .border_color(c.border_subtle)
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
    placeholder: SharedString,
    masked: bool,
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
    pub fn new(cx: &mut Context<Self>, placeholder: impl Into<SharedString>, masked: bool) -> Self {
        Self { focus: cx.focus_handle(), buf: EditBuffer::default(), placeholder: placeholder.into(), masked }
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
            (self.placeholder.clone(), c.text_muted)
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
            .px(px(10.))
            .rounded(px(RADIUS_CONTROL))
            .bg(c.bg_elevated)
            .border_1()
            .border_color(if focused { c.accent } else { c.border_subtle })
            .cursor_text()
            .overflow_hidden()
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
