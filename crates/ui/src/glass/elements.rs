//! Стеклянные части элементов. Каждая — рисунок на всё место родителя (`absolute`), который
//! кладётся первым ребёнком: текст, значки и нажатия остаются у обычных элементов GPUI.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Instant;

use gpui::{
    App, Bounds, DispatchPhase, Hsla, HitboxBehavior, IntoElement, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PathBuilder, Pixels, Styled as _,
    Window, canvas, fill, point, px, quad,
};

use super::color::Color;
use super::material::{Corner, Glass, Material, Rect};
use super::motion::{POINTS, Spring, SpringRect, Tuning, lerp, rubber_band};
use super::{Look, RADIUS};
use crate::theme::Rgba;

pub(super) fn look(cx: &App) -> Option<Look> {
    cx.try_global::<Look>().copied()
}

pub(super) fn cover<T: 'static>(c: gpui::Canvas<T>) -> gpui::Canvas<T> {
    c.absolute().top_0().left_0().size_full()
}

pub(super) fn paint_fill(window: &mut Window, r: Rect, radius: f32, color: Color) {
    if color.a > 0.0 {
        window.paint_quad(fill(r, Hsla::from(color)).corner_radii(px(radius.min(r.w * 0.5).min(r.h * 0.5).max(0.0))));
    }
}

/// Время с прошлого кадра. После долгого покоя — как после обычного кадра.
#[derive(Default)]
pub(super) struct Clock(Option<Instant>);

impl Clock {
    pub(super) fn step(&mut self) -> f32 {
        let now = Instant::now();
        let dt = self.0.map_or(0.0, |t| (now - t).as_secs_f32().min(1.0 / 24.0));
        self.0 = Some(now);
        dt
    }
}

// ───────────── Панели ─────────────

#[derive(Clone, Copy, PartialEq)]
pub enum Pane {
    Card,
    /// Карточка, которую можно нажать: светлеет под указателем.
    Link,
    /// Длинный список: плотнее, чтобы мелкий текст читался.
    Sheet,
    /// Парящая панель с поиском и фильтрами: список прокручивается под ней.
    Bar,
    /// Окно с вопросом.
    Dialog,
    /// Вопрос, выезжающий снизу.
    Question,
    /// Меню, вырастающее из кнопки: доля раскрытия.
    Menu(f32),
}

/// Поле высотой 34 с отступом 12: скругления панели и поля сходятся.
const BAR_RADIUS: f32 = 29.0;

/// Скругление раскрытого меню.
pub const MENU_RADIUS: f32 = 26.0;

pub fn pane(kind: Pane) -> impl IntoElement {
    cover(canvas(
        |bounds, window, _| window.insert_hitbox(bounds, HitboxBehavior::Normal),
        move |bounds, hitbox, window, cx| {
            let Some(look) = look(cx) else { return };
            let material = match kind {
                Pane::Card | Pane::Link => Material::thick(&look),
                Pane::Sheet => Material::sheet(&look),
                Pane::Bar => Material::over_list(&look),
                Pane::Dialog | Pane::Question => Material::dialog(&look),
                Pane::Menu(open) => Material::menu(&look, open),
            };
            let corner = Corner::Radius(match kind {
                Pane::Bar => BAR_RADIUS,
                Pane::Question => 32.0,
                Pane::Menu(open) => lerp(19.0, MENU_RADIUS, open.clamp(0.0, 1.0)),
                _ => RADIUS,
            });
            let mut glass = Glass::new(bounds.into(), corner, material);
            if kind == Pane::Link && hitbox.is_hovered(window) {
                glass.brightness = if look.scheme.dark { 0.035 } else { -0.03 };
            }
            glass.paint(&look, window);
        },
    ))
}

// ───────────── Бегунок выбора ─────────────

thread_local! {
    /// Куда выбранный пункт пишет своё место: бегунок готовится раньше пунктов и рисуется
    /// после того, как их места известны.
    static SPOT: RefCell<Rc<Cell<Option<Rect>>>> = RefCell::default();
}

/// Бегунок под выбранной вкладкой: переезжает к новому, а не прыгает. Кладётся первым в
/// контейнер, пункт отмечает себя [`mark`].
pub fn pill() -> impl IntoElement {
    #[derive(Default)]
    struct State {
        at: Option<SpringRect>,
        clock: Clock,
    }
    cover(canvas(
        |_, _, _| {
            let spot = Rc::new(Cell::new(None));
            SPOT.set(spot.clone());
            spot
        },
        move |bounds, spot: Rc<Cell<Option<Rect>>>, window, cx| {
            let (Some(look), Some(goal)) = (look(cx), spot.get()) else { return };
            // Место считается от контейнера: прокрутка страницы — не движение бегунка.
            let base: Rect = bounds.into();
            let goal = Rect::new(goal.x - base.x, goal.y - base.y, goal.w, goal.h);
            let state = window.use_keyed_state("pill", cx, |_, _| State::default());
            let (r, moving) = state.update(cx, |s, _| {
                let dt = s.clock.step();
                let at = s.at.get_or_insert_with(|| SpringRect::new(goal));
                let moving = at.step(goal, Tuning::new(0.34, 0.80), Tuning::new(0.30, 0.90), dt);
                (at.rect(), moving)
            });
            if moving {
                window.request_animation_frame();
            }
            let r = Rect::new(r.x + base.x, r.y + base.y, r.w, r.h);
            paint_fill(window, r, r.h * 0.5, look.scheme.knob);
            Glass::new(r, Corner::Capsule, Material::tab(&look)).paint(&look, window);
        },
    ))
}

/// Отмечает место выбранного пункта для [`pill`].
pub fn mark() -> impl IntoElement {
    cover(canvas(|bounds, _, _| SPOT.with_borrow(|spot| spot.set(Some(bounds.into()))), |_, (), _, _| {}))
}

// ───────────── Отклик на мышь ─────────────

/// Мышь над элементом, в точках окна.
#[derive(Clone, Copy, Default)]
struct Touch {
    held: bool,
    hovered: bool,
    origin: (f32, f32),
    at: (f32, f32),
}

#[derive(Default)]
struct Kept<S> {
    touch: Touch,
    clock: Clock,
    own: S,
}

/// Рисунок, который видит указатель. Само нажатие обрабатывает родитель (`on_click`).
fn reactive<S: Default + 'static>(paint: impl FnOnce(&Look, Rect, &Touch, &mut S, f32, &mut Window, &mut App) + 'static) -> impl IntoElement {
    cover(canvas(
        |bounds, window, _| window.insert_hitbox(bounds, HitboxBehavior::Normal),
        move |bounds: Bounds<Pixels>, hitbox, window, cx| {
            let Some(look) = look(cx) else { return };
            let kept = window.use_keyed_state("touch", cx, |_, _| Kept::<S>::default());
            let mut now = kept.update(cx, |k, _| std::mem::take(k));
            let mouse = window.mouse_position();
            now.touch.hovered = hitbox.is_hovered(window);
            now.touch.at = (mouse.x.into(), mouse.y.into());
            let dt = now.clock.step();
            paint(&look, bounds.into(), &now.touch, &mut now.own, dt, window, cx);
            kept.update(cx, |k, _| *k = now);

            {
                let (kept, hitbox) = (kept.clone(), hitbox.clone());
                window.on_mouse_event(move |e: &MouseDownEvent, phase, window, cx| {
                    if phase == DispatchPhase::Capture && e.button == MouseButton::Left && hitbox.is_hovered(window) {
                        let at = (e.position.x.into(), e.position.y.into());
                        kept.update(cx, |k, _| k.touch = Touch { held: true, hovered: true, origin: at, at });
                        window.refresh();
                    }
                });
            }
            {
                let kept = kept.clone();
                window.on_mouse_event(move |_: &MouseMoveEvent, phase, window, cx| {
                    let old = kept.read(cx).touch;
                    if phase == DispatchPhase::Capture && (old.held || old.hovered || hitbox.is_hovered(window)) {
                        window.refresh();
                    }
                });
            }
            window.on_mouse_event(move |e: &MouseUpEvent, phase, window, cx| {
                if phase == DispatchPhase::Capture && e.button == MouseButton::Left && kept.read(cx).touch.held {
                    kept.update(cx, |k, _| k.touch.held = false);
                    window.refresh();
                }
            });
        },
    ))
}

/// Отклик на нажатие: поверхность набухает, тянется за указателем и светится под ним.
#[derive(Clone, Copy, Default)]
struct Press {
    press: Spring,
    pull: [Spring; 2],
    hover: Spring,
    glow: Spring,
    glow_at: (f32, f32),
}

/// Кнопка прямо на фоне. `tint` — главное действие экрана.
pub fn push_button(tint: Option<Color>) -> impl IntoElement {
    reactive(move |look, rest, t, s: &mut Press, dt, window, _| {
        let limit = (rest.h * 0.42).clamp(8.0, 18.0);
        let pull = if t.held { [rubber_band(t.at.0 - t.origin.0, limit), rubber_band(t.at.1 - t.origin.1, limit)] } else { [0.0; 2] };
        let goal = match (t.held, rest.contains(t.at)) {
            (true, true) => 1.0,
            (true, false) => 0.55,
            _ => 0.0,
        };
        let mut moving = s.press.step(goal, if t.held { Tuning::new(0.24, 0.78) } else { Tuning::new(0.40, 0.80) }, dt);
        for (spring, goal) in s.pull.iter_mut().zip(pull) {
            moving |= spring.step(goal, Tuning::new(if t.held { 0.16 } else { 0.42 }, 0.62), dt);
        }
        let (cx, cy) = rest.center();
        if t.held {
            let to = ((t.at.0 - cx).clamp(-rest.w * 0.5, rest.w * 0.5), (t.at.1 - cy).clamp(-rest.h * 0.5, rest.h * 0.5));
            let k = if s.glow.value < 0.05 { 1.0 } else { 0.25 };
            s.glow_at = (lerp(s.glow_at.0, to.0, k), lerp(s.glow_at.1, to.1, k));
        }
        moving |= s.glow.step(f32::from(t.held), Tuning::new(if t.held { 0.16 } else { 0.55 }, 1.0), dt);
        moving |= s.hover.step(f32::from(t.hovered), Tuning::SNAP, dt);
        if moving {
            window.request_animation_frame();
        }
        let press = s.press.value.max(0.0);
        let grow = (rest.h * 0.16).min(7.0) * press;
        let [px, py] = s.pull.map(|s| s.value);
        let stretch = (px.abs() * 0.55 - py.abs() * 0.22, py.abs() * 0.55 - px.abs() * 0.22);
        let r = Rect::centered((cx + px * 0.5, cy + py * 0.5), (rest.w + grow + stretch.0).max(4.0), (rest.h + grow + stretch.1).max(4.0));
        let regular = Material::regular(look);
        let mut glass = Glass::new(r, Corner::Capsule, tint.map_or(regular, |c| regular.tinted(look, c)));
        glass.brightness = 0.02 * press + if look.scheme.dark || tint.is_some() { 0.05 } else { -0.04 } * s.hover.value;
        glass.bend = px * 0.018;
        glass.glow = (s.glow.value > 0.003).then(|| ((r.center().0 + s.glow_at.0, r.center().1 + s.glow_at.1), s.glow.value.clamp(0.0, 1.0)));
        glass.material.refraction *= 1.0 + 0.25 * press;
        glass.material.shadow *= 1.0 + 0.35 * press;
        glass.paint(look, window);
    })
}

// ───────────── Выключатель ─────────────

/// Дорожка и бегунок выключателя. Переезжая, бегунок поднимается в прозрачную каплю.
pub fn knob(on: bool, enabled: bool, tint: Color) -> impl IntoElement {
    #[derive(Default)]
    struct State {
        pos: Spring,
        lift: Spring,
        chase: Spring,
        was: Option<bool>,
    }
    reactive(move |look, r, t, s: &mut State, dt, window, _| {
        const GAP: f32 = 2.0;
        let rest = (r.h * 1.36, r.h - GAP * 2.0);
        let lifted = (rest.0 * 1.36, rest.1 * 1.42);
        let (x0, x1) = (GAP + rest.0 * 0.5, r.w - GAP - rest.0 * 0.5);
        let goal = if on { x1 } else { x0 };
        if s.was.replace(on).is_some_and(|was| was != on) {
            s.lift.value = s.lift.value.max(0.31);
        }
        let mut moving = s.pos.step_within(goal, Tuning::new(0.32, 0.80), dt, POINTS);
        let up = (t.held && enabled) || ((s.pos.value - goal).abs() > rest.0 * 0.18 && s.lift.value > 0.3);
        moving |= s.lift.step(f32::from(up), if up { Tuning::new(0.27, 0.72) } else { Tuning::new(0.36, 0.76) }, dt);
        moving |= s.chase.step(s.pos.velocity / 1000.0, Tuning::new(0.628, 0.5), dt);
        if moving {
            window.request_animation_frame();
        }
        let lift = s.lift.value.max(0.0);
        let w = 1.0 + 0.159 * (s.chase.velocity / 2.4).tanh() * (0.2 + 0.8 * lift.min(1.0));
        let size = (lerp(rest.0, lifted.0, lift) * w, lerp(rest.1, lifted.1, lift) / w);
        let share = ((s.pos.value - x0) / (x1 - x0)).clamp(0.0, 1.0);
        paint_fill(window, r, r.h, Color::from(look.scheme.on_card.text_primary).alpha(0.20));
        paint_fill(window, r, r.h, tint.fade(share));
        let at = Rect::centered((r.x + s.pos.value, r.center().1), size.0, size.1);
        let white = Color::gray(if look.scheme.dark { 0.96 } else { 1.0 });
        if lift < 0.01 {
            // В покое хватает обычной заливки: в списке автозагрузки выключателей десятки.
            paint_fill(window, Rect { y: at.y + 1.0, ..at }.expand(0.5), at.h, Color::gray(0.0).alpha(0.14));
            paint_fill(window, at, at.h, white);
        } else {
            let mut glass = Glass::new(at, Corner::Capsule, Material::thumb(look, white, lift));
            glass.bend = (s.pos.velocity / 1800.0).clamp(-0.35, 0.35);
            glass.paint(look, window);
        }
    })
}

// ───────────── Капля в меню ─────────────

/// Капля под строкой, на которую смотрит указатель: перетекает между строками, вытягиваясь по
/// ходу, и набухает от нажатия. `rows` — верх и высота строк, кладётся под них.
pub fn row_drop(rows: Vec<(f32, f32)>, inset: f32, active: bool) -> impl IntoElement {
    #[derive(Default)]
    struct State {
        y: Spring,
        seen: Spring,
        press: Spring,
    }
    reactive(move |look, r, t, s: &mut State, dt, window, _| {
        let row = rows.iter().find(|(y, h)| active && t.hovered && t.at.1 >= r.y + y && t.at.1 < r.y + y + h);
        let height = rows.first().map_or(0.0, |r| r.1);
        let mut moving = s.seen.step(f32::from(row.is_some()), Tuning::SNAP, dt);
        if let Some((y, h)) = row {
            let y = y + h * 0.5;
            if s.seen.value < 0.1 {
                s.y = Spring::new(y);
            }
            moving |= s.y.step_within(y, Tuning::new(0.34, 0.72), dt, POINTS);
        }
        moving |= s.press.step(f32::from(t.held && row.is_some()), Tuning::PRESS, dt);
        if moving {
            window.request_animation_frame();
        }
        let seen = s.seen.value.clamp(0.0, 1.0);
        if seen < 0.01 {
            return;
        }
        let (press, stretch) = (s.press.value, (s.y.velocity.abs() / 2600.0).tanh());
        let w = (r.w - inset * 2.0 + 4.0 * press) * (1.0 - 0.05 * stretch);
        let h = (height + 4.0 * press) * (1.0 + 0.32 * stretch) * (0.92 + 0.08 * seen);
        let at = Rect::centered((r.center().0, r.y + s.y.value), w, h);
        let mut glass = Glass::new(at, Corner::Radius(MENU_RADIUS - inset), Material::menu_drop(look));
        glass.opacity = seen;
        glass.glow = Some((t.at, seen * (0.22 + 0.5 * press.clamp(0.0, 1.0))));
        glass.paint(look, window);
    })
}

// ───────────── Линза проверки ─────────────

/// Большая круглая линза: кольцо показывает ход проверки (`share`) или состояние защиты.
pub fn round_lens(share: Option<f32>, idle: Color, run: Color) -> impl IntoElement {
    #[derive(Default)]
    struct State {
        press: Spring,
        run: Spring,
        share: Spring,
    }
    reactive(move |look, r, t, s: &mut State, dt, window, _| {
        let mut moving = s.press.step(f32::from(t.held), Tuning::PRESS, dt) | s.run.step(f32::from(share.is_some()), Tuning::SMOOTH, dt);
        moving |= s.share.step(share.unwrap_or(1.0), Tuning::new(0.6, 1.0), dt);
        if moving {
            window.request_animation_frame();
        }
        let (press, on) = (s.press.value, s.run.value.clamp(0.0, 1.0));
        let r = Rect::centered(r.center(), r.w * (1.0 - 0.04 * press), r.h * (1.0 - 0.04 * press));
        let mut glass = Glass::new(r, Corner::Capsule, Material::lens(r.w));
        if t.hovered {
            glass.glow = Some((t.at, 0.35 + 0.65 * press.clamp(0.0, 1.0)));
        }
        glass.paint(look, window);
        let ring = r.w * 0.5 - 14.0;
        arc(window, r.center(), ring, 4.0, 1.0, Color::from(look.scheme.on_wall.text_primary).alpha(0.16 * on));
        arc(window, r.center(), ring, 4.0, s.share.value.clamp(0.004, 1.0), idle.lerp(run, on));
    })
}

/// Кольцо с долей `share`: дорожка и дуга поверх неё.
pub fn ring(share: f32, track: Rgba, color: Rgba) -> impl IntoElement {
    cover(canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let r = Rect::from(bounds);
            let radius = r.w.min(r.h) * 0.5 - 1.0;
            arc(window, r.center(), radius, 5.0, 1.0, track.into());
            if share > 0.0 {
                arc(window, r.center(), radius, 5.0, share.clamp(0.01, 1.0), color.into());
            }
        },
    ))
}

/// Дуга от верхней точки по часовой стрелке; `share` — доля круга.
fn arc(window: &mut Window, center: (f32, f32), radius: f32, width: f32, share: f32, color: Color) {
    use std::f32::consts::{FRAC_PI_2, TAU};
    if color.a <= 0.0 {
        return;
    }
    if share >= 0.995 {
        let at = Rect::centered(center, radius * 2.0, radius * 2.0);
        window.paint_quad(quad(at.into(), px(radius), gpui::transparent_black(), px(width), Hsla::from(color), gpui::BorderStyle::Solid));
        return;
    }
    let r = radius - width * 0.5;
    let at = |a: f32| point(px(center.0 + r * a.cos()), px(center.1 + r * a.sin()));
    let (from, to) = (-FRAC_PI_2, share * TAU - FRAC_PI_2);
    let mut path = PathBuilder::stroke(px(width));
    path.move_to(at(from));
    path.arc_to(point(px(r), px(r)), px(0.0), share > 0.5, true, at(to));
    if let Ok(path) = path.build() {
        window.paint_path(path, Hsla::from(color));
    }
    for p in [at(from), at(to)] {
        paint_fill(window, Rect::centered((p.x.into(), p.y.into()), width, width), width, color);
    }
}
