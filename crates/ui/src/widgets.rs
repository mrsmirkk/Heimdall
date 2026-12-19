//! Общие элементы интерфейса поверх токенов темы.

use std::ops::Range;

use gpui::{
    canvas, div, prelude::*, px, AnyElement, App, Bounds, Context, Div, ElementId, ElementInputHandler,
    EntityInputHandler, EventEmitter, FocusHandle, Focusable, Global, Hsla, KeyDownEvent, MouseButton, Pixels,
    SharedString, Stateful, UTF16Selection, Window,
};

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
    cx.try_global::<Colors>().map(|c| c.0).unwrap_or(crate::theme::Theme::default().colors)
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

/// Карточка на поверхности.
pub fn card(c: &ThemeColors) -> Div {
    div().flex().flex_col().gap_2().p_4().rounded_md().bg(c.bg_surface).border_1().border_color(c.border_subtle)
}

pub fn heading(c: &ThemeColors, text: impl Into<SharedString>) -> Div {
    div().text_lg().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(text.into())
}

pub fn muted(c: &ThemeColors, text: impl Into<SharedString>) -> Div {
    div().text_sm().text_color(c.text_muted).child(text.into())
}

/// Цветная плашка: уровень риска, серьёзность, статус.
pub fn badge(c: &ThemeColors, tone: Tone, text: impl Into<SharedString>) -> Div {
    let color = tone.color(c);
    div()
        .flex_shrink_0()
        .px_2()
        .rounded_md()
        .text_xs()
        .whitespace_nowrap()
        .bg(color.with_alpha(0.16))
        .text_color(color)
        .child(text.into())
}

/// Кнопка. `primary` — залитая акцентом, иначе контурная.
pub fn button(c: &ThemeColors, id: impl Into<ElementId>, label: impl Into<SharedString>, tone: Tone) -> Stateful<Div> {
    let base = div()
        .id(id)
        .flex_shrink_0()
        .px_3()
        .py_1()
        .rounded_md()
        .text_sm()
        .cursor_pointer()
        .child(label.into());
    match tone {
        Tone::Accent => {
            let fg = if c.accent.luminance() > 0.45 { c.bg_base } else { Rgba::rgb(0xFFFFFF) };
            let hover = c.accent.mix(c.text_primary, 0.15);
            base.bg(c.accent).text_color(fg).hover(move |s| s.bg(hover))
        }
        tone => {
            let color = if tone == Tone::Neutral { c.text_primary } else { tone.color(c) };
            let hover = c.bg_hover();
            base.border_1().border_color(c.border_subtle).text_color(color).hover(move |s| s.bg(hover))
        }
    }
}

/// Пункт выбора (сегментный переключатель, список тем).
pub fn choice(c: &ThemeColors, id: impl Into<ElementId>, label: impl Into<SharedString>, selected: bool) -> Stateful<Div> {
    let hover = c.bg_hover();
    let d = div()
        .id(id)
        .px_3()
        .py_1()
        .rounded_md()
        .text_sm()
        .cursor_pointer()
        .border_1()
        .child(label.into());
    if selected {
        d.bg(c.bg_selected()).border_color(c.accent).text_color(c.text_primary)
    } else {
        d.border_color(c.border_subtle).text_color(c.text_muted).hover(move |s| s.bg(hover))
    }
}

/// Строка «подпись: значение» в карточке деталей.
pub fn field(c: &ThemeColors, label: &str, value: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .gap_3()
        .text_sm()
        .child(div().w(px(150.)).flex_shrink_0().text_color(c.text_muted).child(SharedString::from(label.to_owned())))
        .child(div().flex_1().min_w_0().text_color(c.text_primary).child(value.into()))
}

pub fn empty_state(c: &ThemeColors, text: impl Into<SharedString>) -> AnyElement {
    div().p_6().flex().justify_center().text_sm().text_color(c.text_muted).child(text.into()).into_any_element()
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
            .h(px(30.))
            .px_2()
            .rounded_md()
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
