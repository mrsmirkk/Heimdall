//! Поле поиска: набор, вставка, стирание, IME. Упрощённая копия поля из основного клиента.

use std::ops::Range;

use gpui::{
    App, Bounds, Context, ElementInputHandler, EntityInputHandler, FocusHandle, Focusable, KeyDownEvent, MouseButton, Pixels, UTF16Selection, Window, canvas, div,
    prelude::*, px,
};

use crate::icons::Icon;
use crate::pen::{Look, Pen};

pub struct Search {
    focus: FocusHandle,
    pub text: String,
    marked: Option<Range<usize>>,
}

impl Search {
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self { focus: cx.focus_handle(), text: String::new(), marked: None }
    }

    fn byte(&self, utf16: usize) -> usize {
        let mut units = 0;
        for (i, ch) in self.text.char_indices() {
            if units >= utf16 {
                return i;
            }
            units += ch.len_utf16();
        }
        self.text.len()
    }

    fn utf16(&self, byte: usize) -> usize {
        self.text[..byte.min(self.text.len())].encode_utf16().count()
    }

    fn splice(&mut self, range: Option<Range<usize>>, new: &str) -> Range<usize> {
        let end = self.text.len();
        let range = range.map(|r| self.byte(r.start)..self.byte(r.end)).or_else(|| self.marked.take()).unwrap_or(end..end);
        let clean: String = new.chars().filter(|c| !c.is_control()).collect();
        self.text.replace_range(range.clone(), &clean);
        range.start..range.start + clean.len()
    }

    fn key(&mut self, e: &KeyDownEvent, _: &mut Window, cx: &mut Context<Self>) {
        let ctrl = e.keystroke.modifiers.control && !e.keystroke.modifiers.alt;
        if self.marked.is_some() {
            return;
        }
        match e.keystroke.key.as_str() {
            "backspace" if ctrl => self.text.clear(),
            "backspace" => _ = self.text.pop(),
            "escape" => self.text.clear(),
            "v" if ctrl => {
                let Some(text) = cx.read_from_clipboard().and_then(|c| c.text()) else { return };
                self.splice(None, text.trim());
            }
            _ => return,
        }
        cx.stop_propagation();
        cx.notify();
    }
}

impl EntityInputHandler for Search {
    fn text_for_range(&mut self, range: Range<usize>, actual: &mut Option<Range<usize>>, _: &mut Window, _: &mut Context<Self>) -> Option<String> {
        let bytes = self.byte(range.start)..self.byte(range.end);
        *actual = Some(self.utf16(bytes.start)..self.utf16(bytes.end));
        Some(self.text[bytes].to_owned())
    }
    fn selected_text_range(&mut self, _: bool, _: &mut Window, _: &mut Context<Self>) -> Option<UTF16Selection> {
        let end = self.utf16(self.text.len());
        Some(UTF16Selection { range: end..end, reversed: false })
    }
    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        self.marked.as_ref().map(|r| self.utf16(r.start)..self.utf16(r.end))
    }
    fn unmark_text(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        self.marked = None;
        cx.notify();
    }
    fn replace_text_in_range(&mut self, range: Option<Range<usize>>, text: &str, _: &mut Window, cx: &mut Context<Self>) {
        self.splice(range, text);
        self.marked = None;
        cx.notify();
    }
    fn replace_and_mark_text_in_range(&mut self, range: Option<Range<usize>>, text: &str, _: Option<Range<usize>>, _: &mut Window, cx: &mut Context<Self>) {
        let inserted = self.splice(range, text);
        self.marked = (!inserted.is_empty()).then_some(inserted);
        cx.notify();
    }
    fn bounds_for_range(&mut self, _: Range<usize>, bounds: Bounds<Pixels>, _: &mut Window, _: &mut Context<Self>) -> Option<Bounds<Pixels>> {
        Some(bounds)
    }
    fn selection_bounds_for_range(&mut self, _: Range<usize>, bounds: Bounds<Pixels>, _: &mut Window, _: &mut Context<Self>) -> Vec<Bounds<Pixels>> {
        vec![bounds]
    }
    fn character_index_for_point(&mut self, _: gpui::Point<Pixels>, _: &mut Window, _: &mut Context<Self>) -> Option<usize> {
        None
    }
}

impl Focusable for Search {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for Search {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let focused = self.focus.is_focused(window);
        let (focus, entity, text) = (self.focus.clone(), cx.entity(), self.text.clone());
        div()
            .id("search")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::key))
            .on_mouse_down(MouseButton::Left, cx.listener(|this, _, window, cx| window.focus(&this.focus, cx)))
            .size_full()
            .overflow_hidden()
            .cursor_text()
            .child(
                canvas(
                    |_, _, _| (),
                    move |bounds, (), window, cx| {
                        let look = *cx.global::<Look>();
                        window.handle_input(&focus, ElementInputHandler::new(bounds, entity), cx);
                        let r = crate::pen::Rect::from(bounds);
                        let y = r.center().1;
                        let mut pen = Pen { window, cx, look };
                        pen.capsule(r, look.fill());
                        pen.icon((r.x + 21.0, y), 17.0, Icon::Search, look.secondary());
                        let (shown, color) = if text.is_empty() { ("Найти процесс".to_owned(), look.tertiary()) } else { (text.clone(), look.text()) };
                        let width = pen.text((r.x + 38.0, y), 0.0, shown, 14.0, gpui::FontWeight::NORMAL, color);
                        if focused {
                            let x = r.x + 38.0 + if text.is_empty() { 0.0 } else { width + 1.0 };
                            pen.fill(crate::pen::Rect::new(x, y - 9.0, 1.5, 18.0), 0.0, look.accent());
                        }
                    },
                )
                .size(px(0.0))
                .size_full(),
            )
    }
}
