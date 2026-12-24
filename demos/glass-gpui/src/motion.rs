//! Пружины. По образцу rust-glass 0.4.0 (c) 2026 Mohammad Amara, лицензия MIT.

use crate::pen::Rect;

/// Точность для положений и размеров.
pub const POINTS: f32 = 0.01;

/// `response` — период пружины в секундах, `damping` — затухание: при 1 движение без качания.
#[derive(Clone, Copy)]
pub struct Tuning {
    pub response: f32,
    pub damping: f32,
}

impl Tuning {
    pub const fn new(response: f32, damping: f32) -> Self {
        Self { response, damping }
    }
    pub const SNAP: Self = Self::new(0.22, 1.0);
    pub const SMOOTH: Self = Self::new(0.38, 0.86);
    pub const PRESS: Self = Self::new(0.36, 0.62);
}

#[derive(Clone, Copy, Default)]
pub struct Spring {
    pub value: f32,
    pub velocity: f32,
    started: bool,
}

impl Spring {
    pub fn new(value: f32) -> Self {
        Self { value, velocity: 0.0, started: true }
    }

    /// Шаг к цели; `true`, пока движение не закончилось. Первый шаг сразу встаёт на цель.
    pub fn step(&mut self, target: f32, tuning: Tuning, dt: f32) -> bool {
        self.step_within(target, tuning, dt, 0.002)
    }

    /// Точное решение затухающих колебаний: результат не зависит от частоты кадров.
    pub fn step_within(&mut self, target: f32, tuning: Tuning, dt: f32, precision: f32) -> bool {
        if !self.started {
            *self = Self::new(target);
            return false;
        }
        let w = std::f32::consts::TAU / tuning.response.max(0.01);
        let z = tuning.damping.clamp(0.05, 1.0);
        let (x0, v0) = (self.value - target, self.velocity);
        let (x, v, reach) = if z > 0.999 {
            let c = v0 + w * x0;
            let e = (-w * dt).exp();
            let (x, v) = ((x0 + c * dt) * e, (v0 - w * c * dt) * e);
            (x, v, x.abs() + (v + w * x).abs() / (std::f32::consts::E * w))
        } else {
            let wd = w * (1.0 - z * z).sqrt();
            let e = (-z * w * dt).exp();
            let (s, c) = (wd * dt).sin_cos();
            let b = (v0 + z * w * x0) / wd;
            let (x, v) = (e * (x0 * c + b * s), e * (v0 * c - (z * w * b + wd * x0) * s));
            (x, v, x.hypot((v + z * w * x) / wd))
        };
        (self.value, self.velocity) = (target + x, v);
        if reach < precision {
            *self = Self::new(target);
            return false;
        }
        true
    }
}

/// Прямоугольник, у которого середина и размер движутся отдельно.
#[derive(Clone, Copy, Default)]
pub struct SpringRect([Spring; 4]);

impl SpringRect {
    pub fn new(r: Rect) -> Self {
        let (x, y) = r.center();
        Self([x, y, r.w, r.h].map(Spring::new))
    }

    pub fn step(&mut self, target: Rect, center: Tuning, size: Tuning, dt: f32) -> bool {
        let (x, y) = target.center();
        let mut moving = false;
        for (spring, (goal, tuning)) in self.0.iter_mut().zip([(x, center), (y, center), (target.w, size), (target.h, size)]) {
            moving |= spring.step_within(goal, tuning, dt, POINTS);
        }
        moving
    }

    pub fn rect(&self) -> Rect {
        let [x, y, w, h] = self.0.map(|s| s.value);
        Rect::centered((x, y), w.max(1.0), h.max(1.0))
    }
}

pub fn lerp(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t
}

pub fn smoothstep(a: f32, b: f32, x: f32) -> f32 {
    let t = ((x - a) / (b - a)).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

/// Упругий край: чем дальше тянут, тем слабее поддаётся, но не больше `limit`.
pub fn rubber_band(distance: f32, limit: f32) -> f32 {
    let a = distance.abs() * 0.55;
    distance.signum() * (1.0 - 1.0 / (a / limit + 1.0)) * limit
}
