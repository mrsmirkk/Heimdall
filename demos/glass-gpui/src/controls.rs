//! Кнопки, переключатели, ползунки. Размеры и движение — как у rust-glass 0.4.0
//! (c) 2026 Mohammad Amara, лицензия MIT.

use gpui::{
    App, Bounds, Canvas, CursorStyle, DispatchPhase, ElementId, FontWeight, Hitbox, HitboxBehavior, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent,
    Pixels, SharedString, Styled as _, Window, canvas, px,
};

use crate::glass::{Corner, Glass, Material, above_default};
use crate::icons::Icon;
use crate::motion::{POINTS, Spring, Tuning, lerp, rubber_band, smoothstep};
use crate::pen::{Color, Look, Pen, Rect, shape};

/// Мышь над элементом. Координаты — в точках окна.
#[derive(Clone, Copy, Default)]
pub struct Touch {
    pub held: bool,
    pub hovered: bool,
    pub origin: (f32, f32),
    pub at: (f32, f32),
}

impl Touch {
    fn moved(&self, by: f32) -> bool {
        (self.at.0 - self.origin.0).abs() > by
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Act {
    Down,
    Move,
    Up,
}

#[derive(Default)]
struct Kept<S> {
    touch: Touch,
    own: S,
}

/// Элемент, который рисует себя сам. Состояние `S` живёт между кадрами, пока элемент на экране.
pub fn control<S: Default + 'static>(
    id: impl Into<ElementId>,
    window: &mut Window,
    cx: &mut App,
    act: impl Fn(Act, &Touch, Rect, &mut S, &mut Window, &mut App) + 'static,
    paint: impl FnOnce(&mut Pen, Rect, &Touch, &mut S) + 'static,
) -> Canvas<Hitbox> {
    let kept = window.use_keyed_state(id, cx, |_, _| Kept::<S>::default());
    canvas(
        |bounds, window, _| window.insert_hitbox(bounds, HitboxBehavior::Normal),
        move |bounds: Bounds<Pixels>, hitbox: Hitbox, window, cx| {
            let rect: Rect = bounds.into();
            let look = *cx.global::<Look>();
            let mut now = kept.update(cx, |k, _| std::mem::take(k));
            now.touch.hovered = hitbox.is_hovered(window);
            let mouse = window.mouse_position();
            now.touch.at = (mouse.x.into(), mouse.y.into());
            paint(&mut Pen { window, cx, look }, rect, &now.touch, &mut now.own);
            kept.update(cx, |k, _| *k = now);
            window.set_cursor_style(CursorStyle::PointingHand, &hitbox);

            let act = std::rc::Rc::new(act);
            let run = {
                let kept = kept.clone();
                move |what: Act, touch: Touch, window: &mut Window, cx: &mut App| {
                    let mut own = kept.update(cx, |k, _| {
                        k.touch = touch;
                        std::mem::take(&mut k.own)
                    });
                    act(what, &touch, rect, &mut own, window, cx);
                    kept.update(cx, |k, _| k.own = own);
                    window.refresh();
                }
            };
            let at = |p: gpui::Point<Pixels>| (f32::from(p.x), f32::from(p.y));
            {
                let (run, hitbox) = (run.clone(), hitbox.clone());
                window.on_mouse_event(move |e: &MouseDownEvent, phase, window, cx| {
                    if phase == DispatchPhase::Bubble && e.button == MouseButton::Left && hitbox.is_hovered(window) {
                        let at = at(e.position);
                        run(Act::Down, Touch { held: true, hovered: true, origin: at, at }, window, cx);
                    }
                });
            }
            {
                let (run, kept) = (run.clone(), kept.clone());
                window.on_mouse_event(move |e: &MouseMoveEvent, phase, window, cx| {
                    if phase != DispatchPhase::Bubble {
                        return;
                    }
                    let (old, hovered) = (kept.read(cx).touch, hitbox.is_hovered(window));
                    if old.held || hovered || old.hovered {
                        run(Act::Move, Touch { hovered, at: at(e.position), ..old }, window, cx);
                    }
                });
            }
            window.on_mouse_event(move |e: &MouseUpEvent, phase, window, cx| {
                let old = kept.read(cx).touch;
                if phase == DispatchPhase::Bubble && e.button == MouseButton::Left && old.held {
                    run(Act::Up, Touch { held: false, at: at(e.position), ..old }, window, cx);
                }
            });
        },
    )
}

/// Отклик на нажатие: поверхность набухает, тянется за указателем и светится под ним.
#[derive(Clone, Copy, Default)]
pub struct Press {
    press: Spring,
    pull: [Spring; 2],
    hover: Spring,
    glow: Spring,
    glow_at: (f32, f32),
}

pub struct Pressed {
    pub rect: Rect,
    pub scale: f32,
    pub amount: f32,
    pub hover: f32,
    bend: f32,
    glow: Option<((f32, f32), f32)>,
}

impl Press {
    pub fn step(&mut self, pen: &Pen, rest: Rect, t: &Touch) -> Pressed {
        let dt = pen.look.dt;
        let limit = (rest.h * 0.42).clamp(8.0, 18.0);
        let pull = if t.held { [rubber_band(t.at.0 - t.origin.0, limit), rubber_band(t.at.1 - t.origin.1, limit)] } else { [0.0; 2] };
        let inside = rest.contains(t.at);
        let goal = match (t.held, inside) {
            (true, true) => 1.0,
            (true, false) => 0.55,
            _ => 0.0,
        };
        let mut shaped = self.press.step(goal, if t.held { Tuning::new(0.24, 0.78) } else { Tuning::new(0.40, 0.80) }, dt);
        for (spring, goal) in self.pull.iter_mut().zip(pull) {
            shaped |= spring.step(goal, Tuning::new(if t.held { 0.16 } else { 0.42 }, 0.62), dt);
        }
        let (cx, cy) = rest.center();
        if t.held {
            let to = ((t.at.0 - cx).clamp(-rest.w * 0.5, rest.w * 0.5), (t.at.1 - cy).clamp(-rest.h * 0.5, rest.h * 0.5));
            let k = if self.glow.value < 0.05 { 1.0 } else { 0.25 };
            self.glow_at = (lerp(self.glow_at.0, to.0, k), lerp(self.glow_at.1, to.1, k));
        }
        let glowing = self.glow.step(f32::from(t.held), Tuning::new(if t.held { 0.16 } else { 0.55 }, 1.0), dt);
        if self.hover.step(f32::from(t.hovered), Tuning::SNAP, dt) | shaped | glowing {
            pen.again();
        }
        let grow = (rest.h * 0.16).min(7.0) * self.press.value;
        let [px, py] = self.pull.map(|s| s.value);
        let stretch = (px.abs() * 0.55 - py.abs() * 0.22, py.abs() * 0.55 - px.abs() * 0.22);
        let rect = Rect::centered((cx + px * 0.5, cy + py * 0.5), (rest.w + grow + stretch.0).max(4.0), (rest.h + grow + stretch.1).max(4.0));
        let rect = if shaped || t.held { rect } else { rest };
        let k = rect.w / rest.w.max(1.0);
        Pressed {
            rect,
            scale: 1.0 + grow.max(0.0) / rest.h.max(1.0) * 0.45,
            amount: self.press.value,
            hover: self.hover.value,
            bend: px * 0.018,
            glow: (self.glow.value > 0.003).then(|| ((rect.center().0 + self.glow_at.0 * k, rect.center().1 + self.glow_at.1 * k), self.glow.value.clamp(0.0, 1.0))),
        }
    }
}

impl Pressed {
    fn glass(&self, material: Material) -> Glass {
        let press = self.amount.max(0.0);
        let mut g = Glass::new(self.rect, Corner::Capsule, material);
        (g.brightness, g.glow, g.bend) = (0.02 * press, self.glow, self.bend);
        g.material.refraction *= 1.0 + 0.25 * press;
        g.material.shadow *= 1.0 + 0.35 * press;
        g
    }
}

#[derive(Clone)]
pub struct Button {
    label: SharedString,
    icon: Option<Icon>,
    tint: Option<Color>,
    large: bool,
    /// Лежит на стекле: тогда кнопка — просто заливка, стекло на стекле мутит оба.
    on_glass: bool,
    chevron: bool,
    fade: f32,
    width: Option<f32>,
}

impl Button {
    pub fn new(label: impl Into<SharedString>) -> Self {
        Self { label: label.into(), icon: None, tint: None, large: false, on_glass: false, chevron: false, fade: 1.0, width: None }
    }
    pub fn icon(mut self, icon: Icon) -> Self {
        self.icon = Some(icon);
        self
    }
    pub fn tint(mut self, color: Color) -> Self {
        self.tint = Some(color);
        self
    }
    pub fn large(mut self) -> Self {
        self.large = true;
        self
    }
    pub fn on_glass(mut self) -> Self {
        self.on_glass = true;
        self
    }
    /// Кнопка меню: стрелки справа, `fade` прячет её, пока меню открыто.
    pub fn menu(mut self, fade: f32) -> Self {
        (self.chevron, self.fade) = (true, fade);
        self
    }
    pub fn width(mut self, width: f32) -> Self {
        self.width = Some(width);
        self
    }

    pub fn show(self, id: impl Into<ElementId>, window: &mut Window, cx: &mut App, click: impl Fn(Rect, &mut Window, &mut App) + 'static) -> Canvas<Hitbox> {
        let (h, font, glyph, pad) = if self.large { (48.96, 16.0, 21.0, 22.0) } else { (36.0, 14.0, 17.0, 15.0) };
        let text_w = f32::from(shape(window, self.label.clone(), font, FontWeight::SEMIBOLD, Color::WHITE).width());
        let (gap, icon_w) = if self.icon.is_some() { (7.0, glyph) } else { (0.0, 0.0) };
        let tail = if self.chevron { 18.0 } else { 0.0 };
        let content = text_w + gap + icon_w + tail;
        let width = self.width.unwrap_or(content + pad * 2.0);
        let act = move |act, t: &Touch, r: Rect, _: &mut Press, window: &mut Window, cx: &mut App| {
            if act == Act::Up && r.contains(t.at) {
                click(r, window, cx);
            }
        };
        let paint = move |pen: &mut Pen, r: Rect, t: &Touch, press: &mut Press| {
            let gel = press.step(pen, r, t);
            let look = pen.look;
            let color = self.tint.map_or(look.text(), |tint| look.scheme.on(tint)).fade(self.fade);
            if self.on_glass {
                pen.capsule(gel.rect, self.tint.unwrap_or(look.fill()));
                pen.capsule(gel.rect, Color::white(0.05 * gel.hover + 0.08 * gel.amount.max(0.0)));
            } else {
                let regular = Material::regular(&look);
                let material = self.tint.map_or(regular, |c| regular.tinted(&look, c));
                pen.glass(&gel.glass(material).presence(self.fade));
            }
            let (cx, cy) = gel.rect.center();
            let k = gel.scale;
            let mut x = cx - content * k * 0.5;
            if let Some(icon) = self.icon {
                pen.icon((x + icon_w * k * 0.5, cy), glyph * k, icon, color);
                x += (icon_w + gap) * k;
            }
            pen.text((x, cy), 0.0, self.label, font * k, FontWeight::SEMIBOLD, color);
            if self.chevron {
                pen.icon((gel.rect.right() - 18.0, cy), 15.0, Icon::ChevronsUpDown, look.secondary().fade(self.fade));
            }
        };
        control(id, window, cx, act, paint).w(px(width)).h(px(h)).flex_shrink_0()
    }
}

/// Бегунок: поднимается в линзу и меняет форму от ускорения, как капля.
#[derive(Clone, Copy, Default)]
struct Thumb {
    pos: Spring,
    lift: Spring,
    chase: Spring,
    /// Где схватили, от середины бегунка.
    grab: f32,
}

struct Droplet {
    size: (f32, f32),
    lift: f32,
    bend: f32,
}

impl Thumb {
    fn step(&mut self, pen: &Pen, target: f32, follow: Tuning, raised: bool, rest: (f32, f32), lifted: (f32, f32)) -> Droplet {
        const AMOUNT: f32 = 0.159;
        const CHASE: Tuning = Tuning::new(0.628, 0.5);
        let dt = pen.look.dt;
        let at = 2.4 * (rest.1 / 24.0).clamp(1.0, 3.0);
        let mut moving = self.pos.step_within(target, follow, dt, POINTS);
        let far = (self.pos.value - target).abs() > rest.0 * 0.18;
        let up = raised || (far && self.lift.value > 0.3);
        moving |= self.lift.step(f32::from(up), if up { Tuning::new(0.27, 0.72) } else { Tuning::new(0.36, 0.76) }, dt);
        let lift = self.lift.value.max(0.0);
        let base = (lerp(rest.0, lifted.0, lift), lerp(rest.1, lifted.1, lift));
        let share = 0.2 + 0.8 * lift.min(1.0);
        let stretch = base.0.max(base.1) * AMOUNT / (at * 1000.0) * share;
        let precision = POINTS / (stretch * std::f32::consts::TAU / CHASE.response).max(1e-6);
        moving |= self.chase.step_within(self.pos.velocity, CHASE, dt, precision);
        if moving {
            pen.again();
        }
        let w = 1.0 + AMOUNT * (self.chase.velocity / 1000.0 / at).tanh() * share;
        Droplet { size: (base.0 * w, base.1 / w), lift, bend: (self.pos.velocity / 1800.0).clamp(-0.35, 0.35) }
    }

    fn dragged(&self, x: f32, lo: f32, hi: f32, limit: f32) -> f32 {
        let x = x - self.grab;
        x.clamp(lo, hi) + rubber_band(x - x.clamp(lo, hi), limit)
    }
}

impl Droplet {
    fn glass(&self, look: &Look, center: (f32, f32), knob: Color) -> Glass {
        let mut g = Glass::new(Rect::centered(center, self.size.0, self.size.1), Corner::Capsule, Material::thumb(look, knob, self.lift));
        g.bend = self.bend;
        g
    }
}

pub fn toggle(id: impl Into<ElementId>, on: bool, tint: Color, window: &mut Window, cx: &mut App, change: impl Fn(&bool, &mut Window, &mut App) + 'static) -> Canvas<Hitbox> {
    const REST: (f32, f32) = (36.0, 23.0);
    let (x0, x1) = (2.0 + REST.0 * 0.5, 60.0 - 2.0 - REST.0 * 0.5);
    let act = move |act, t: &Touch, r: Rect, thumb: &mut Thumb, window: &mut Window, cx: &mut App| match act {
        Act::Down => thumb.grab = t.at.0 - r.x - thumb.pos.value,
        Act::Up => {
            let next = if t.moved(4.0) { thumb.pos.value > (x0 + x1) * 0.5 } else { !on };
            if next != on {
                thumb.lift.value = thumb.lift.value.max(0.31);
                change(&next, window, cx);
            }
        }
        Act::Move => {}
    };
    let paint = move |pen: &mut Pen, r: Rect, t: &Touch, thumb: &mut Thumb| {
        let drag = t.held && t.moved(3.0);
        let target = if drag { thumb.dragged(t.at.0 - r.x, x0, x1, 5.0) } else if on { x1 } else { x0 };
        let follow = if drag { Tuning::new(0.14, 0.9) } else { Tuning::new(0.32, 0.80) };
        let drop = thumb.step(pen, target, follow, t.held, REST, (52.0, 35.0));
        let look = pen.look;
        let share = ((thumb.pos.value - x0) / (x1 - x0)).clamp(0.0, 1.0);
        pen.capsule(r, look.strong_fill());
        pen.capsule(r, tint.fade(share));
        pen.glass(&drop.glass(&look, (r.x + thumb.pos.value, r.center().1), look.thumb()));
    };
    control(id, window, cx, act, paint).w(px(60.0)).h(px(27.0)).flex_shrink_0()
}

#[derive(Default)]
struct SegmentState {
    thumb: Thumb,
}

pub fn segmented(
    id: impl Into<ElementId>,
    width: f32,
    chosen: usize,
    labels: &'static [&'static str],
    window: &mut Window,
    cx: &mut App,
    change: impl Fn(&usize, &mut Window, &mut App) + 'static,
) -> Canvas<Hitbox> {
    const H: f32 = 34.0;
    let n = labels.len();
    let cell = width / n as f32;
    let nearest = move |x: f32| ((x / cell).floor().max(0.0) as usize).min(n - 1);
    let act = move |act, t: &Touch, r: Rect, s: &mut SegmentState, window: &mut Window, cx: &mut App| match act {
        Act::Down => {
            let off = t.at.0 - r.x - s.thumb.pos.value;
            s.thumb.grab = if off.abs() < cell * 0.5 { off } else { 0.0 };
        }
        Act::Up => {
            let next = nearest(if t.moved(4.0) { s.thumb.pos.value } else { t.at.0 - r.x });
            if next != chosen {
                s.thumb.lift.value = s.thumb.lift.value.max(0.31);
                change(&next, window, cx);
            }
        }
        Act::Move => {}
    };
    let paint = move |pen: &mut Pen, r: Rect, t: &Touch, s: &mut SegmentState| {
        let middle = |i: usize| (i as f32 + 0.5) * cell;
        let target = if t.held { s.thumb.dragged(t.at.0 - r.x, middle(0), middle(n - 1), 8.0) } else { middle(chosen) };
        let follow = if t.held { Tuning::new(0.13, 0.9) } else { Tuning::new(0.36, 0.80) };
        let drop = s.thumb.step(pen, target, follow, t.held, (cell, H - 2.0), (cell * 1.07 + 4.0, H * 1.34));
        let look = pen.look;
        let lift = drop.lift.clamp(0.0, 1.0);
        let knob = look.scheme.knob;
        let mut glass = drop.glass(&look, (r.x + s.thumb.pos.value, r.center().1), knob);
        let thumb = glass.rect;
        let m = &mut glass.material;
        m.tint = None;
        m.blur = 0.0;
        m.refraction *= 0.72;
        m.depth *= 0.55;
        m.dispersion *= 0.06;
        m.dark_edge *= 0.10;
        m.inner_glow *= 1.9;
        m.shadow *= 0.48;
        m.shadow_radius *= 1.0 + 0.7 * lift;
        m.shadow_y *= 1.0 + 0.9 * lift;
        m.shadow_tint *= 0.3;
        m.saturation = 1.0;
        m.light_range.0 = 0.0;
        m.dark_range.0 = 0.0;
        let clear = lerp(0.68, 0.92, above_default(&look));

        pen.capsule(r, look.fill());
        // Подписи вне бегунка — приглушённые, под ним — яркие и чуть крупнее.
        let quiet = look.secondary().fade(0.78);
        let loud = look.text();
        let left = Rect::new(r.x, r.y - 10.0, (thumb.x - r.x).max(0.0), H + 20.0);
        let right = Rect::new(thumb.right(), r.y - 10.0, (r.right() - thumb.right()).max(0.0), H + 20.0);
        let labels_in = |pen: &mut Pen, clip: Rect, size: f32, weight: FontWeight, color: Color| {
            let mask = gpui::ContentMask { bounds: clip.into() };
            let look = pen.look;
            let cx = &mut *pen.cx;
            pen.window.with_content_mask(Some(mask), |window| {
                let mut pen = Pen { window, cx, look };
                for (i, label) in labels.iter().enumerate() {
                    pen.text((r.x + middle(i), r.center().1), 0.5, *label, size, weight, color);
                }
            });
        };
        labels_in(pen, left, 12.8, FontWeight::MEDIUM, quiet);
        labels_in(pen, right, 12.8, FontWeight::MEDIUM, quiet);
        pen.capsule(thumb, knob.fade(lerp(1.0, clear, lift)));
        labels_in(pen, thumb, 12.8 * (1.0 + 0.15 * lift), FontWeight::SEMIBOLD, loud);
        pen.glass(&glass);
    };
    control(id, window, cx, act, paint).w(px(width)).h(px(H)).flex_shrink_0()
}

#[allow(clippy::too_many_arguments)]
pub fn slider(id: impl Into<ElementId>, width: f32, value: f32, max: f32, tint: Color, window: &mut Window, cx: &mut App, change: impl Fn(&f32, &mut Window, &mut App) + 'static) -> Canvas<Hitbox> {
    const REST: (f32, f32) = (37.0, 24.0);
    const LIFTED: (f32, f32) = (50.4, 34.6);
    let (x0, x1) = (REST.0 * 0.5, width - REST.0 * 0.5);
    let act = move |act, t: &Touch, r: Rect, thumb: &mut Thumb, window: &mut Window, cx: &mut App| {
        if act == Act::Down {
            let off = t.at.0 - r.x - thumb.pos.value;
            thumb.grab = if off.abs() < LIFTED.0 * 0.6 { off } else { 0.0 };
        }
        if t.held {
            change(&(((t.at.0 - r.x - thumb.grab - x0) / (x1 - x0)).clamp(0.0, 1.0) * max), window, cx);
        }
    };
    let paint = move |pen: &mut Pen, r: Rect, t: &Touch, thumb: &mut Thumb| {
        let target = if t.held { thumb.dragged(t.at.0 - r.x, x0, x1, 10.0) } else { x0 + (x1 - x0) * (value / max).clamp(0.0, 1.0) };
        let gap = (thumb.pos.value - target).abs() / LIFTED.0;
        let follow = if t.held { Tuning::new(0.085 + 0.16 * smoothstep(0.4, 1.6, gap), 0.92) } else { Tuning::new(0.30, 0.82) };
        let drop = thumb.step(pen, target, follow, t.held, REST, LIFTED);
        let look = pen.look;
        let (x, y) = (r.x + thumb.pos.value, r.center().1);
        let track = Rect::centered(r.center(), r.w, 7.2);
        pen.capsule(track, look.strong_fill());
        pen.capsule(Rect { w: (x - r.x).max(7.2), ..track }, tint);
        pen.glass(&drop.glass(&look, (x, y), look.thumb()));
    };
    control(id, window, cx, act, paint).w(px(width)).h(px(32.0)).flex_shrink_0()
}

/// Кольцо с числом: риск процесса.
pub fn gauge(id: impl Into<ElementId>, risk: u32, tint: Color, window: &mut Window, cx: &mut App) -> Canvas<Hitbox> {
    let paint = move |pen: &mut Pen, r: Rect, _: &Touch, value: &mut Spring| {
        if value.step(risk as f32 / 100.0, Tuning::new(0.6, 0.85), pen.look.dt) {
            pen.again();
        }
        let look = pen.look;
        pen.arc(r.center(), r.w * 0.5, 6.0, 0.0, std::f32::consts::TAU, look.fill());
        if value.value > 0.001 {
            pen.arc(r.center(), r.w * 0.5, 6.0, -std::f32::consts::FRAC_PI_2, value.value * std::f32::consts::TAU, tint);
        }
        pen.text(r.center(), 0.5, risk.to_string(), 18.5, FontWeight::SEMIBOLD, look.text());
    };
    control(id, window, cx, |_, _, _, _, _, _| {}, paint).size(px(84.0)).flex_shrink_0()
}
