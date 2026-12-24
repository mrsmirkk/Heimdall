//! Плавная прокрутка: колесо двигает цель, содержимое догоняет её пружиной и упруго упирается в края.

use std::cell::Cell;
use std::rc::Rc;

use gpui::{AnyElement, Context, IntoElement, ScrollEvent, Window, canvas, div, prelude::*, px};

use crate::controls::{Act, control};
use crate::motion::{POINTS, Spring, Tuning, rubber_band};
use crate::pen::{Look, Rect};
use crate::{Demo, on, place};

#[derive(Default)]
pub struct Scroll {
    pub target: f32,
    pub offset: Spring,
    /// Высота содержимого, измеренная в прошлом кадре.
    pub content: Rc<Cell<f32>>,
    last_move: f64,
    bar: Spring,
    held: bool,
}

impl Scroll {
    /// Сдвигает содержимое на кадр вперёд и возвращает текущее смещение.
    pub fn step(&mut self, view: f32, look: Look, window: &Window) -> f32 {
        let max = (self.content.get() - view).max(0.0);
        let inside = self.target.clamp(0.0, max);
        let over = self.target - inside;
        let mut moving = false;
        if over != 0.0 {
            let left = rubber_band(over, 46.0) * (-look.dt * 11.0).exp();
            self.target = inside + if left.abs() < 0.4 { 0.0 } else { left };
            moving = true;
        }
        moving |= self.offset.step_within(self.target, Tuning::new(0.17, 1.0), look.dt, POINTS);
        if moving {
            window.request_animation_frame();
        }
        let scale = window.scale_factor();
        (self.offset.value * scale).round() / scale
    }
}

impl Demo {
    pub fn on_wheel(&self, page: usize, cx: &mut Context<Self>) -> impl Fn(&ScrollEvent, &mut Window, &mut gpui::App) + 'static + use<> {
        on(cx, move |this, e: &ScrollEvent, _, cx| {
            // Строка колеса — 56 точек, как в первой демке; Windows шлёт по три на щелчок.
            let by = match e.delta {
                gpui::ScrollDelta::Lines(l) => l.y * 56.0 / 3.0,
                gpui::ScrollDelta::Pixels(p) => p.y.into(),
            };
            this.scrolls[page].target -= by;
            this.scrolls[page].last_move = this.now;
            this.wake(0.95, cx);
            cx.notify();
        })
    }

    /// `insets` — отступы полосы сверху, снизу и справа.
    pub fn scroll_bar(&mut self, page: usize, area: Rect, insets: [f32; 3], look: Look, window: &mut Window, cx: &mut Context<Self>) -> Option<impl IntoElement + use<>> {
        let [top, bottom, inset] = insets;
        let now = self.now;
        let s = &mut self.scrolls[page];
        let content = s.content.get();
        let max = content - area.h;
        let track = area.h - top - bottom;
        if max <= 1.0 || track < 40.0 {
            return None;
        }
        let over = (s.offset.value - s.offset.value.clamp(0.0, max)).abs();
        let len = ((area.h / content * track).clamp(28.0, track) - over * 0.6).max(12.0);
        let start = top + (track - len) * (s.offset.value / max).clamp(0.0, 1.0);
        let recent = (s.last_move > 0.0 && now - s.last_move < 0.9) || s.held;
        let drag = cx.listener(move |this, (at, held): &(f32, bool), _, cx| {
            let s = &mut this.scrolls[page];
            s.held = *held;
            if *held {
                s.target = ((at - top) / (track - len)).clamp(0.0, 1.0) * max;
                s.offset = Spring::new(s.target);
            }
            s.last_move = this.now;
            this.wake(0.95, cx);
            cx.notify();
        });
        let shown = &mut s.bar;
        shown.step(f32::from(recent), Tuning::new(0.3, 1.0), look.dt);
        let alpha = shown.value;
        if alpha > 0.0 && alpha < 1.0 {
            window.request_animation_frame();
        }
        #[derive(Default)]
        struct Bar {
            wide: Spring,
            grab: f32,
        }
        let bar = control(
            ("bar", page),
            window,
            cx,
            move |act, t, r, bar: &mut Bar, window, cx| {
                if act == Act::Down {
                    bar.grab = t.at.1 - r.y;
                }
                if t.held || act == Act::Up {
                    drag(&(t.at.1 - bar.grab - area.y, t.held), window, cx);
                }
            },
            move |pen, r, t, bar| {
                let hot = t.hovered || t.held;
                if bar.wide.step(f32::from(hot), Tuning::SNAP, look.dt) {
                    pen.again();
                }
                let w = 4.0 + 3.0 * bar.wide.value;
                let color = look.scheme.bar;
                pen.capsule(Rect::new(r.right() - inset - w, r.y, w, r.h), color.fade(if hot { 1.0 } else { alpha }));
            },
        );
        Some(place(bar, Rect::new(area.w - 10.0 - inset, start, 10.0 + inset, len)))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn scroll_area(&mut self, page: usize, area: Rect, insets: [f32; 3], content: AnyElement, look: Look, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let shown = self.scrolls[page].step(area.h, look, window);
        let height = self.scrolls[page].content.clone();
        let measure = canvas(
            move |bounds, window, _| {
                let h = f32::from(bounds.size.height);
                if (h - height.replace(h)).abs() > 0.5 {
                    window.request_animation_frame();
                }
            },
            |_, (), _, _| (),
        )
        .absolute()
        .top_0()
        .left_0()
        .size_full();
        place(div(), area)
            .id(("scroll", page))
            .overflow_hidden()
            .on_scroll(self.on_wheel(page, cx))
            .child(div().absolute().left_0().top(px(-shown)).w_full().child(measure).child(content))
            .children(self.scroll_bar(page, area, insets, look, window, cx))
    }
}
