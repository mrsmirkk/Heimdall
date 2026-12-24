//! То, что появляется поверх страницы: меню, карточка процесса, окно с находкой, сообщения.

use std::cell::Cell;
use std::rc::Rc;

use gpui::{Context, FontWeight, IntoElement, MouseButton, Window, div, prelude::*, px};

use crate::controls::{Act, Button, Touch, control, gauge};
use crate::glass::{Corner, Glass, Material};
use crate::icons::Icon;
use crate::motion::{POINTS, Spring, SpringRect, Tuning, lerp, rubber_band, smoothstep};
use crate::pen::{Color, Look, Pen, Rect, shape};
use crate::{Demo, draw, on, place, words};

/// Меню вырастает из кнопки, которая его открыла.
#[derive(Default)]
pub struct Menu {
    open: bool,
    live: bool,
    shape: SpringRect,
    t: Spring,
    /// Где сейчас кнопка: её положение известно только после вёрстки.
    pub anchor: Rc<Cell<Rect>>,
}

impl Menu {
    pub fn show(&mut self) {
        self.open = true;
    }
    /// Насколько видна сама кнопка, пока меню открыто.
    pub fn button_fade(&self) -> f32 {
        if self.live { 1.0 - smoothstep(0.0, 0.4, self.t.value) } else { 1.0 }
    }
}

#[derive(Default)]
pub struct Sheet {
    y: Spring,
    drag: f32,
    live: bool,
}

pub struct Toast {
    text: &'static str,
    born: f64,
    t: Spring,
    y: Spring,
}

/// Содержимое проявляется из размытия, пока стекло принимает форму.
fn forming(rect: Rect, radius: f32, blur: f32, presence: f32) -> Option<impl IntoElement> {
    (blur >= 0.5).then(|| draw(move |pen, _| pen.glass(&Glass::new(rect, Corner::Radius(radius), Material::blur(blur)).presence(presence))))
}

impl Demo {
    pub fn toast(&mut self, text: &'static str, cx: &mut Context<Self>) {
        self.toasts.push(Toast { text, born: self.now, t: Spring::new(0.0), y: Spring::default() });
        self.wake(2.65, cx);
        cx.notify();
    }

    pub fn menu_popup(&mut self, w: f32, h: f32, look: Look, window: &mut Window, cx: &mut Context<Self>) -> Option<impl IntoElement + use<>> {
        const ITEMS: [(Icon, &str); 3] = [(Icon::Flash, "Быстрая проверка"), (Icon::Layers, "Полная проверка"), (Icon::Folder, "Выбрать папку…")];
        let menu = &mut self.menu;
        let anchor = menu.anchor.get();
        if !menu.open && !menu.live {
            return None;
        }
        if !menu.live {
            (menu.live, menu.shape, menu.t) = (true, SpringRect::new(anchor), Spring::new(0.0));
        }
        let (mw, mh) = (230.0_f32.max(anchor.w), 128.0);
        let y = if anchor.bottom() + 6.0 + mh <= h - 8.0 || anchor.y - mh < 8.0 { anchor.y } else { anchor.bottom() - mh };
        let x = if anchor.center().0 > w * 0.5 { anchor.right() - mw } else { anchor.x };
        let full = Rect::new(x.clamp(8.0, w - 8.0 - mw), y.clamp(8.0, h - 8.0 - mh), mw, mh);
        let (center, size, fade) = if menu.open { (Tuning::new(0.36, 0.80), Tuning::new(0.40, 0.72), 0.30) } else { (Tuning::new(0.30, 0.95), Tuning::new(0.30, 0.95), 0.24) };
        let mut moving = menu.shape.step(if menu.open { full } else { anchor }, center, size, look.dt);
        moving |= menu.t.step(f32::from(menu.open), Tuning::new(fade, 1.0), look.dt);
        window.request_animation_frame();
        if !menu.open && (!moving || menu.t.value < 0.01) {
            menu.live = false;
            return None;
        }
        let t = menu.t.value.clamp(0.0, 1.0);
        let shape = menu.shape.rect();
        let presence = smoothstep(0.0, 0.4, t);
        let show = smoothstep(0.30, 0.85, t);
        let radius = lerp(anchor.h * 0.5, 22.0, t).min(shape.h * 0.5);
        let blur = 10.0 * (1.0 - smoothstep(0.30, 0.95, t));
        let clip = shape.expand(-1.0);
        // Строки лежат на своих местах, а окошко меню открывает их по мере роста.
        let shift = ((shape.center().0 - full.center().0) * 0.6, (shape.center().1 - full.center().1) * 0.6);
        let open = menu.open;
        let rows = ITEMS.into_iter().enumerate().map(|(i, (icon, name))| {
            let pick = cx.listener(|this, _: &(), _, cx| {
                this.start_scan();
                this.menu.open = false;
                cx.notify();
            });
            let row = control(
                ("menu", i),
                window,
                cx,
                move |act, t: &Touch, r, _: &mut Spring, window, cx| {
                    if act == Act::Up && open && r.contains(t.at) {
                        pick(&(), window, cx);
                    }
                },
                move |pen, r, t, hover| {
                    if hover.step(f32::from(t.hovered), Tuning::SNAP, look.dt) {
                        pen.again();
                    }
                    pen.fill(r, 14.0, look.fill().fade(hover.value * show));
                    let color = look.text().fade(show);
                    pen.icon((r.x + 21.0, r.center().1), 18.0, icon, color);
                    pen.text((r.x + 42.0, r.center().1), 0.0, name, 14.0, FontWeight::MEDIUM, color);
                },
            );
            place(row, Rect::new(full.x + shift.0 + 8.0 - clip.x, full.y + shift.1 + 8.0 + i as f32 * 38.0 - clip.y, mw - 16.0, 36.0))
        });
        let rows: Vec<_> = rows.collect();
        let away = cx.listener(|this, _: &gpui::MouseDownEvent, _, cx| {
            this.menu.open = false;
            cx.notify();
        });
        Some(
            div()
                .absolute()
                .size_full()
                .when(open, |d| d.occlude().on_mouse_down(MouseButton::Left, away))
                .child(draw(move |pen, _| {
                    let material = Material::regular(&look).lerp(&Material::thick(&look), t);
                    pen.glass(&Glass::new(shape, Corner::Radius(radius), material).presence(presence));
                }))
                .child(place(div(), clip).occlude().overflow_hidden().children(rows))
                .children(forming(clip, (radius - 1.0).max(0.0), blur, presence)),
        )
    }

    pub fn process_sheet(&mut self, w: f32, h: f32, look: Look, window: &mut Window, cx: &mut Context<Self>) -> Option<impl IntoElement + use<>> {
        const SIZE: (f32, f32) = (500.0, 212.0);
        const TRAVEL: f32 = SIZE.1 + 40.0;
        let s = &mut self.sheet;
        if !self.details && !s.live {
            return None;
        }
        if !s.live {
            *s = Sheet { y: Spring::new(1.0), drag: 0.0, live: true };
        }
        let process = self.processes.iter().find(|p| Some(p.pid) == self.chosen)?;
        let target = if self.details { s.drag / TRAVEL } else { 1.0 };
        let tune = if s.drag != 0.0 { Tuning::new(0.08, 1.0) } else { Tuning::new(0.42, 0.82) };
        if s.y.step(target, tune, look.dt) {
            window.request_animation_frame();
        }
        if s.y.value > 0.998 && !self.details {
            *s = Sheet::default();
            return None;
        }
        let k = (1.0 - s.y.value).clamp(0.0, 1.0);
        let r = Rect::new((w - SIZE.0) * 0.5, h - SIZE.1 - 14.0 + s.y.value * TRAVEL, SIZE.0, SIZE.1);
        let body = Rect { h: r.h + (-s.y.value * TRAVEL).max(0.0), ..r };
        let blur = if s.drag == 0.0 { 10.0 * (1.0 - smoothstep(0.5, 1.0, k)) } else { 0.0 };
        let (risk, name) = (process.risk, process.name);
        let text = format!("{} · PID {} · {} МБ памяти", process.publisher, process.pid, process.memory);
        let pull = cx.listener(|this, (by, held): &(f32, bool), _, cx| {
            if *held {
                this.sheet.drag = if *by < 0.0 { rubber_band(*by, 24.0) } else { *by };
            } else {
                if this.sheet.drag > SIZE.1 * 0.28 {
                    this.details = false;
                }
                this.sheet.drag = 0.0;
            }
            cx.notify();
        });
        let grip = control(
            "grip",
            window,
            cx,
            move |act, t, _, _: &mut (), window, cx| {
                if t.held || act == Act::Up {
                    pull(&(t.at.1 - t.origin.1, t.held), window, cx);
                }
            },
            move |pen, r, _, _| pen.capsule(Rect::centered((r.center().0, r.y + 12.0), 40.0, 5.0), look.tertiary()),
        );
        let say = |text: &'static str, cx: &mut Context<Self>| {
            on(cx, move |this, _: &Rect, _, cx| {
                this.details = false;
                this.toast(text, cx);
            })
        };
        let (stop, cut) = (say("Процесс завершён (понарошку)", cx), say("Сеть для программы закрыта (понарошку)", cx));
        let ring = gauge(("risk", self.chosen.unwrap_or_default() as usize), risk, if risk >= 50 { look.alarm() } else { Color::gray(0.55) }, window, cx);
        let stop = Button::new("Завершить").icon(Icon::Close).tint(look.alarm()).on_glass().show("stop", window, cx, move |r, w, cx| stop(&r, w, cx));
        let cut = Button::new("Отключить от сети").icon(Icon::Wifi).on_glass().show("cut", window, cx, move |r, w, cx| cut(&r, w, cx));
        let close = cx.listener(|this, _: &gpui::MouseDownEvent, _, cx| {
            this.details = false;
            cx.notify();
        });
        Some(
            div()
                .absolute()
                .size_full()
                .occlude()
                .bg(gpui::Hsla::from(Color::black(0.22 * k)))
                .on_mouse_down(MouseButton::Left, close)
                .child(draw(move |pen, _| pen.glass(&Glass::new(body, Corner::Radius(34.0), Material::over_page(&look)).presence(k.max(0.4)))))
                .child(
                    place(div(), r)
                        .occlude()
                        .child(place(grip, Rect::new(0.0, 0.0, r.w, 34.0)))
                        .child(
                            place(div(), Rect::new(24.0, 34.0, r.w - 48.0, r.h - 54.0))
                                .flex()
                                .flex_col()
                                .child(
                                    div().flex().items_center().gap(px(18.0)).child(ring).child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap(px(10.0))
                                            .child(words(name, 24.0, FontWeight::BOLD, look.text()))
                                            .child(words(text, 14.0, FontWeight::NORMAL, look.secondary()))
                                            .child(words(if risk >= 50 { "Высокий риск: нет подписи, сжатые секции." } else { "Ничего подозрительного." }, 14.0, FontWeight::NORMAL, look.text())),
                                    ),
                                )
                                .child(div().flex().gap(px(10.0)).mt(px(24.0)).child(stop).child(cut)),
                        ),
                )
                .children(forming(body.expand(-2.0), 32.0, blur, k)),
        )
    }

    pub fn found_alert(&mut self, w: f32, h: f32, look: Look, window: &mut Window, cx: &mut Context<Self>) -> Option<impl IntoElement + use<>> {
        const SIZE: (f32, f32) = (300.0, 180.0);
        if !self.found && self.alert.value == 0.0 {
            return None;
        }
        if self.alert.step(f32::from(self.found), if self.found { Tuning::new(0.42, 0.72) } else { Tuning::new(0.28, 1.0) }, look.dt) {
            window.request_animation_frame();
        }
        let t = self.alert.value;
        if t < 0.004 && !self.found {
            self.alert = Spring::new(0.0);
            return None;
        }
        let k = t.clamp(0.0, 1.0);
        let scale = lerp(1.16, 1.0, t);
        let middle = (w * 0.5, h * 0.5);
        let r = Rect::centered(middle, SIZE.0 * scale, SIZE.1 * scale);
        let answer = |isolate: bool, cx: &mut Context<Self>| {
            on(cx, move |this, _: &Rect, _, cx| {
                if !std::mem::take(&mut this.found) {
                    return;
                }
                if isolate {
                    this.quarantine += 1;
                    this.toast("Файл в карантине (понарошку)", cx);
                }
                cx.notify();
            })
        };
        let (keep, isolate) = (answer(false, cx), answer(true, cx));
        let keep = Button::new("Оставить").width(125.0).on_glass().show("keep", window, cx, move |r, w, cx| keep(&r, w, cx));
        let isolate = Button::new("В карантин").tint(look.accent()).width(125.0).on_glass().show("isolate", window, cx, move |r, w, cx| isolate(&r, w, cx));
        let content = place(div(), Rect::centered(middle, SIZE.0, SIZE.1))
            .p(px(20.0))
            .flex()
            .flex_col()
            .items_center()
            .text_center()
            .opacity(smoothstep(0.35, 1.0, k))
            .child(words("Найдена угроза", 17.0, FontWeight::SEMIBOLD, look.text()))
            .child(words("installer_crack.exe: троян, совпали хеш и два правила. Файл лежит в «Загрузках».", 14.0, FontWeight::NORMAL, look.secondary()).w_full().mt(px(10.0)))
            .child(div().flex().gap(px(10.0)).mt(px(18.0)).child(keep).child(isolate));
        Some(
            div()
                .absolute()
                .size_full()
                .occlude()
                .bg(gpui::Hsla::from(Color::black(0.28 * k)))
                .child(draw(move |pen, _| {
                    let mut material = Material::over_page(&look);
                    material.blur *= 1.4;
                    pen.glass(&Glass::new(r, Corner::Radius(30.0), material).presence(k));
                }))
                .child(content)
                .children(forming(r.expand(-2.0), 28.0, 10.0 * (1.0 - smoothstep(0.35, 1.0, k)), k)),
        )
    }

    pub fn toast_stack(&mut self, w: f32, look: Look, window: &mut Window, _: &mut Context<Self>) -> Option<impl IntoElement + use<>> {
        let (now, n) = (self.now, self.toasts.len());
        let mut y = 24.0;
        let mut faces = Vec::new();
        for (i, toast) in self.toasts.iter_mut().enumerate() {
            let show = now - toast.born < 2.6 && i + 4 > n;
            let mut moving = toast.t.step(f32::from(show), if show { Tuning::new(0.46, 0.70) } else { Tuning::new(0.30, 1.0) }, look.dt);
            moving |= toast.y.step_within(y, Tuning::SMOOTH, look.dt, POINTS);
            if moving {
                window.request_animation_frame();
            }
            let text_w = f32::from(shape(window, toast.text, 14.0, FontWeight::SEMIBOLD, Color::WHITE).width());
            let t = toast.t.value;
            // Начинается каплей у верхнего края окна.
            let size = (lerp(46.0, text_w + 68.0, t).max(8.0), lerp(34.0, 46.0, t.min(1.1)).max(8.0));
            faces.push((Rect::centered((w * 0.5, lerp(-30.0, toast.y.value + 23.0, t)), size.0, size.1), toast.text, text_w, t));
            if show {
                y += 54.0;
            }
        }
        self.toasts.retain(|t| now - t.born < 2.6 || t.t.value > 0.01);
        (!faces.is_empty()).then(|| {
            draw(move |pen: &mut Pen, _| {
                let mut material = Material::over_page(&look);
                (material.shadow_radius, material.blur) = (22.0, 6.0);
                for (r, text, text_w, t) in faces {
                    pen.glass(&Glass::new(r, Corner::Capsule, material));
                    let color = look.text().fade(smoothstep(0.45, 0.95, t));
                    let (cx, cy) = r.center();
                    let x = cx - (text_w + 28.0) * 0.5;
                    pen.icon((x + 9.0, cy), 19.0, Icon::Check, color);
                    pen.text((x + 28.0, cy), 0.0, text, 14.0, FontWeight::SEMIBOLD, color);
                }
            })
        })
    }
}
