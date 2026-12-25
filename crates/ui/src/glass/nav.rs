//! Выделение в боковом меню: капля стекла под выбранным пунктом. Переезжая, она поднимается
//! над надписями прозрачной линзой, вытягивается по ходу движения и снова ложится под текст.
//! Под указателем за мышью скользит бледное пятно.

use std::cell::RefCell;
use std::rc::Rc;

use gpui::{DispatchPhase, HitboxBehavior, IntoElement, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, Window, canvas};

use super::color::Color;
use super::elements::{Clock, cover, look, paint_fill};
use super::material::{Corner, Glass, Material, Rect};
use super::motion::{POINTS, Spring, Tuning};

#[derive(Default)]
struct State {
    /// Места пунктов в этом кадре.
    spots: Vec<(usize, Rect)>,
    chosen: usize,
    /// Пункт, к которому капля ехала в прошлом кадре, и его середина.
    was: Option<(usize, f32)>,
    y: Spring,
    lift: Spring,
    held: bool,
    hovered: Option<usize>,
    trail: Spring,
    trail_seen: Spring,
    clock: Clock,
}

impl State {
    fn spot(&self, item: usize) -> Option<Rect> {
        self.spots.iter().find(|(i, _)| *i == item).map(|(_, r)| *r)
    }

    fn under(&self, at: (f32, f32)) -> Option<usize> {
        self.spots.iter().find(|(_, r)| r.contains(at)).map(|(i, _)| *i)
    }

    /// Шаг к выбранному пункту; `true`, пока капля движется.
    fn step(&mut self, goal: Rect, dt: f32) -> bool {
        let y = goal.center().1;
        match self.was.replace((self.chosen, y)) {
            Some((item, _)) if item != self.chosen => self.lift.value = self.lift.value.max(0.35),
            // Пункт тот же, сдвинулось само меню (меняют размер окна): капля едет вместе с ним.
            Some((_, old)) => self.y.value += y - old,
            None => {}
        }
        let mut moving = self.y.step_within(y, Tuning::new(0.44, 0.80), dt, POINTS);
        let up = self.held || ((self.y.value - y).abs() > goal.h * 0.22 && self.lift.value > 0.3);
        moving |= self.lift.step(f32::from(up), if up { Tuning::new(0.24, 0.74) } else { Tuning::new(0.42, 0.78) }, dt);
        moving
    }

    /// Капля в этом кадре: чем быстрее едет, тем сильнее вытянута.
    fn drop(&self, goal: Rect) -> Rect {
        let lift = self.lift.value.max(0.0);
        let stretch = (self.y.velocity.abs() / 2400.0).tanh() * lift.min(1.0);
        let w = (goal.w + 7.0 * lift) * (1.0 - 0.09 * stretch);
        Rect::centered((goal.center().0, self.y.value), w, (goal.h + 7.0 * lift) * (1.0 + 0.55 * stretch))
    }
}

#[derive(Clone, Default)]
pub struct Nav(Rc<RefCell<State>>);

impl Nav {
    /// Насколько капля поднята: значок выбранного пункта подрастает вместе с ней.
    pub fn lift(&self) -> f32 {
        self.0.borrow().lift.value.clamp(0.0, 1.2)
    }

    /// Отмечает место пункта. Кладётся внутрь него.
    pub fn spot(&self, item: usize) -> impl IntoElement + use<> {
        let nav = self.0.clone();
        cover(canvas(move |bounds, _, _| nav.borrow_mut().spots.push((item, bounds.into())), |_, (), _, _| {}))
    }

    /// Нижний слой: лежащая капля и пятно под указателем. Кладётся в меню раньше пунктов.
    pub fn below(&self, chosen: usize) -> impl IntoElement + use<> {
        let (before, nav) = (self.0.clone(), self.0.clone());
        cover(canvas(
            move |bounds, window, _| {
                let mut s = before.borrow_mut();
                s.spots.clear();
                s.chosen = chosen;
                window.insert_hitbox(bounds, HitboxBehavior::Normal)
            },
            move |_, hitbox, window, cx| {
                let Some(look) = look(cx) else { return };
                let mut s = nav.borrow_mut();
                let Some(goal) = s.spot(s.chosen) else { return };
                let dt = s.clock.step();
                let mut moving = s.step(goal, dt);

                let mouse = window.mouse_position();
                s.hovered = hitbox.is_hovered(window).then(|| s.under((mouse.x.into(), mouse.y.into()))).flatten();
                let at = s.hovered.filter(|i| *i != s.chosen).and_then(|i| s.spot(i));
                if let Some(at) = at {
                    let y = at.center().1;
                    if s.trail_seen.value < 0.05 {
                        s.trail = Spring::new(y);
                    }
                    moving |= s.trail.step_within(y, Tuning::new(0.26, 0.90), dt, POINTS);
                }
                moving |= s.trail_seen.step(f32::from(at.is_some()), Tuning::SNAP, dt);
                if moving {
                    window.request_animation_frame();
                }

                let seen = s.trail_seen.value.clamp(0.0, 1.0);
                if seen > 0.01 {
                    let r = Rect::centered((goal.center().0, s.trail.value), goal.w, goal.h);
                    paint_fill(window, r, r.h, Color::from(look.scheme.on_card.bg_hover()).fade(seen));
                }
                let lift = s.lift.value.clamp(0.0, 1.0);
                if lift < 0.99 {
                    let mut glass = Glass::new(s.drop(goal), Corner::Capsule, Material::nav(&look));
                    glass.opacity = 1.0 - lift;
                    glass.paint(&look, window);
                }
                drop(s);
                listen(&nav, hitbox, window);
            },
        ))
    }

    /// Верхний слой: поднятая капля увеличивает и преломляет надписи под собой. Кладётся
    /// в меню последним.
    pub fn above(&self) -> impl IntoElement + use<> {
        let nav = self.0.clone();
        cover(canvas(
            |_, _, _| (),
            move |_, (), window, cx| {
                let (Some(look), s) = (look(cx), nav.borrow()) else { return };
                let (Some(goal), lift) = (s.spot(s.chosen), s.lift.value) else { return };
                if lift < 0.01 {
                    return;
                }
                let mut material = Material::thumb(&look, Color::WHITE.alpha(0.0), 1.0);
                let t = lift.clamp(0.0, 1.0);
                material.refraction *= t;
                // Увеличение раздвигает рисунок от середины: значок у края широкой капли не должен
                // заехать на её изогнутую кромку.
                material.magnify = 1.0 + (5.0 / goal.w).min(0.10) * t;
                let mut glass = Glass::new(s.drop(goal), Corner::Capsule, material);
                glass.opacity = (t * 2.5).min(1.0);
                glass.bend = (s.y.velocity / 4000.0).clamp(-0.3, 0.3);
                glass.paint(&look, window);
            },
        ))
    }
}

fn listen(nav: &Rc<RefCell<State>>, hitbox: gpui::Hitbox, window: &mut Window) {
    {
        let (nav, hitbox) = (nav.clone(), hitbox.clone());
        window.on_mouse_event(move |e: &MouseDownEvent, phase, window, _| {
            if phase == DispatchPhase::Capture && e.button == MouseButton::Left && hitbox.is_hovered(window) {
                let mut s = nav.borrow_mut();
                s.held = s.under((e.position.x.into(), e.position.y.into())) == Some(s.chosen);
                if s.held {
                    window.refresh();
                }
            }
        });
    }
    {
        let nav = nav.clone();
        window.on_mouse_event(move |e: &MouseMoveEvent, phase, window, _| {
            if phase == DispatchPhase::Capture {
                let s = nav.borrow();
                let now = hitbox.is_hovered(window).then(|| s.under((e.position.x.into(), e.position.y.into()))).flatten();
                if now != s.hovered {
                    window.refresh();
                }
            }
        });
    }
    let nav = nav.clone();
    window.on_mouse_event(move |e: &MouseUpEvent, phase, window, _| {
        if phase == DispatchPhase::Capture && e.button == MouseButton::Left && std::mem::take(&mut nav.borrow_mut().held) {
            window.refresh();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const DT: f32 = 1.0 / 60.0;

    fn item(i: usize) -> Rect {
        Rect::new(24.0, 80.0 + 42.0 * i as f32, 200.0, 40.0)
    }

    #[test]
    fn drop_rises_travels_and_settles() {
        let mut s = State::default();
        assert!(!s.step(item(0), DT), "первый кадр стоит на месте");
        s.chosen = 5;
        let (mut top, mut tall, mut frames) = (0.0_f32, 0.0_f32, 0);
        while s.step(item(5), DT) {
            top = top.max(s.lift.value);
            tall = tall.max(s.drop(item(5)).h);
            frames += 1;
            assert!(frames < 120, "движение не заканчивается");
        }
        assert!(top > 0.8, "поднялась лишь на {top}");
        assert!(tall > 50.0, "не вытянулась: {tall}");
        assert_eq!(s.drop(item(5)), item(5));
    }

    #[test]
    fn drop_follows_menu_without_rising() {
        let mut s = State::default();
        s.step(item(3), DT);
        let moved = Rect { y: 500.0, ..item(3) };
        assert!(!s.step(moved, DT), "изменение размера окна — не выбор пункта");
        assert_eq!(s.drop(moved), moved);
    }
}
