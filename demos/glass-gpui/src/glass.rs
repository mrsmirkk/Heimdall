//! Материал стекла и его перевод в числа для шейдера. Наборы значений и расчёт — из
//! rust-glass 0.4.0 (c) 2026 Mohammad Amara, лицензия MIT.

use gpui::{GlassParams, Window};

use crate::motion::lerp;
use crate::pen::{Color, Look, Rect};

#[derive(Clone, Copy)]
pub enum Corner {
    Capsule,
    Radius(f32),
}

impl Corner {
    /// Радиусы и степень кривой: углы плавно переходят в стороны, как у Apple.
    fn resolve(self, w: f32, h: f32) -> ([f32; 2], f32) {
        let half = w.min(h) * 0.5;
        match self {
            Corner::Capsule => {
                let r = half * 1.16;
                let k = (w.max(h) / w.min(h).max(0.1) - 1.0).clamp(0.0, 0.3) / 0.3;
                ([lerp(half, r.min(w * 0.5), k), lerp(half, r.min(h * 0.5), k)], lerp(2.0, 2.18, k))
            }
            Corner::Radius(r) => {
                let want = r * 1.35;
                let k = ((half - r).max(0.0) / (want - r).max(0.01)).clamp(0.0, 1.0);
                ([lerp(r.min(half), want, k).max(0.01); 2], lerp(2.0, 2.83, k))
            }
        }
    }
}

/// Свойства стекла. Длины — в точках.
#[derive(Clone, Copy)]
pub struct Material {
    pub refraction: f32,
    pub depth: f32,
    pub outer_refraction: f32,
    pub outer_depth: f32,
    pub dispersion: f32,
    pub blur: f32,
    pub magnify: f32,
    pub light_range: (f32, f32),
    pub dark_range: (f32, f32),
    pub saturation: f32,
    pub rim: f32,
    pub rim_width: f32,
    pub rim_base: f32,
    pub dark_edge: f32,
    pub light_spill: f32,
    pub inner_glow: f32,
    pub inner_shadow: f32,
    pub shadow: f32,
    pub shadow_radius: f32,
    pub shadow_y: f32,
    pub shadow_tint: f32,
    pub tint: Option<Color>,
    /// Цвет темы, к которому приводится стекло над фоном.
    pub tone: Option<Color>,
    /// Средний цвет под стеклом. `None` — складки фона.
    pub back: Option<Color>,
    pub tint_follow: f32,
    /// Насколько на материал действуют настройки плотности.
    pub response: f32,
}

/// Плотность, при которой наборы значений выглядят как задумано.
const DEFAULT_TINT: f32 = 0.35;

impl Material {
    const REGULAR: Self = Self {
        refraction: 17.0,
        depth: 13.0,
        outer_refraction: 3.0,
        outer_depth: 4.0,
        dispersion: 0.10,
        blur: 4.2,
        magnify: 1.0,
        light_range: (0.62, 1.0),
        dark_range: (0.06, 0.52),
        saturation: 1.45,
        rim: 0.75,
        rim_width: 0.8,
        rim_base: 0.34,
        dark_edge: 0.22,
        light_spill: 0.18,
        inner_glow: 0.16,
        inner_shadow: 0.05,
        shadow: 0.16,
        shadow_radius: 16.0,
        shadow_y: 6.0,
        shadow_tint: 0.35,
        tint: None,
        tone: None,
        back: None,
        tint_follow: 1.0,
        response: 1.0,
    };

    pub const CLEAR: Self = Self {
        refraction: 24.0,
        depth: 18.0,
        outer_refraction: 4.0,
        dispersion: 0.20,
        blur: 0.5,
        light_range: (0.10, 1.0),
        dark_range: (0.04, 0.92),
        saturation: 1.25,
        rim: 0.85,
        inner_glow: 0.12,
        inner_shadow: 0.07,
        ..Self::REGULAR
    };

    const THICK: Self = Self {
        refraction: 34.0,
        depth: 26.0,
        outer_refraction: 4.0,
        outer_depth: 5.0,
        blur: 11.0,
        light_range: (0.68, 1.0),
        dark_range: (0.09, 0.44),
        saturation: 1.6,
        shadow: 0.26,
        shadow_radius: 34.0,
        shadow_y: 14.0,
        light_spill: 0.26,
        inner_glow: 0.10,
        ..Self::REGULAR
    };

    const LENS: Self = Self {
        refraction: 20.0,
        depth: 9.4,
        outer_refraction: 6.0,
        outer_depth: 1.6,
        dispersion: 0.17,
        blur: 0.0,
        light_range: (0.15, 1.0),
        dark_range: (0.06, 1.0),
        saturation: 1.06,
        rim: 1.0,
        rim_width: 0.75,
        rim_base: 0.06,
        dark_edge: 0.92,
        light_spill: 0.0,
        inner_glow: 0.20,
        inner_shadow: 0.09,
        shadow: 0.17,
        shadow_radius: 9.0,
        shadow_y: 5.0,
        shadow_tint: 0.95,
        response: 0.0,
        ..Self::REGULAR
    };

    /// Кнопки и полоса поиска.
    pub fn regular(look: &Look) -> Self {
        let [_, _, bend, rainbow] = look.glass;
        Self { refraction: bend * 0.5, dispersion: rainbow, tone: look.scheme.raised, saturation: look.scheme.vivid(Self::REGULAR.saturation), ..Self::REGULAR }
    }

    /// Карточки, меню и окна.
    pub fn thick(look: &Look) -> Self {
        let [_, blur, bend, rainbow] = look.glass;
        Self { blur, refraction: bend, dispersion: rainbow, tone: look.scheme.card, saturation: look.scheme.vivid(Self::THICK.saturation), ..Self::THICK }
    }

    /// То же для окон и панелей, которые лежат поверх страницы.
    pub fn over_page(look: &Look) -> Self {
        Self { back: Some(look.below), ..Self::thick(look) }
    }

    pub fn tinted(self, look: &Look, color: Color) -> Self {
        const COVER: f32 = 0.86;
        let glass = Self { tint: Some(color.alpha(COVER)), inner_glow: 0.15, rim: 0.8, shadow_tint: 0.7, ..self };
        if look.scheme.card.is_none() {
            return glass;
        }
        // Сквозь краску просвечивает фон. Поправка на него — и кнопка в цвет акцента темы.
        let (lo, hi) = if look.scheme.dark { self.dark_range } else { self.light_range };
        let back = look.scheme.wall_mid.vivid(self.saturation);
        let fix = |to: f32, back: f32| ((to - (1.0 - COVER) * lerp(lo, hi, back)) / COVER).clamp(0.0, 1.0);
        let tint = Color { r: fix(color.r, back.r), g: fix(color.g, back.g), b: fix(color.b, back.b), a: COVER };
        Self { tint: Some(tint), tint_follow: 0.0, ..glass }
    }

    /// Только размывает то, что под ним: содержимое меню и окон, пока они открываются.
    pub fn blur(radius: f32) -> Self {
        Self {
            refraction: 0.0,
            depth: 0.1,
            outer_refraction: 0.0,
            outer_depth: 0.1,
            dispersion: 0.0,
            blur: radius,
            light_range: (0.0, 1.0),
            dark_range: (0.0, 1.0),
            saturation: 1.0,
            rim: 0.0,
            rim_base: 0.0,
            dark_edge: 0.0,
            light_spill: 0.0,
            inner_glow: 0.0,
            inner_shadow: 0.0,
            shadow: 0.0,
            shadow_radius: 0.0,
            shadow_y: 0.0,
            shadow_tint: 0.0,
            response: 0.0,
            ..Self::REGULAR
        }
    }

    /// Бегунок: в покое — белая кнопка, поднятый — прозрачная линза.
    pub fn thumb(look: &Look, knob: Color, lift: f32) -> Self {
        let veil = above_default(look) * 0.75;
        let mut lens = Self::LENS;
        lens.light_range.0 = lerp(lens.light_range.0, 0.62, veil);
        lens.dark_range.0 = lerp(lens.dark_range.0, 0.30, veil);
        lens.refraction *= 1.0 - 0.35 * veil;
        lens.dispersion *= 1.0 - 0.6 * veil;
        let rest = Self {
            refraction: 0.0,
            outer_refraction: 0.0,
            dispersion: 0.0,
            blur: 9.0,
            inner_glow: 0.0,
            inner_shadow: 0.0,
            dark_edge: 0.0,
            rim_base: 0.3,
            rim_width: 0.6,
            shadow: 0.15,
            shadow_y: 2.5,
            shadow_tint: 0.0,
            ..lens
        };
        let t = lift.clamp(0.0, 1.0);
        let mut m = rest.lerp(&lens, t);
        m.tint = Some(knob.fade((1.0 - t * 1.35).max(0.0).powf(1.2)));
        m.tint_follow = 0.0;
        m.blur = lerp(9.0, lens.blur, (t * 1.1).min(1.0));
        m
    }

    pub fn lerp(&self, o: &Self, t: f32) -> Self {
        let l = |a: f32, b: f32| lerp(a, b, t);
        let pair = |a: (f32, f32), b: (f32, f32)| (l(a.0, b.0), l(a.1, b.1));
        Self {
            refraction: l(self.refraction, o.refraction),
            depth: l(self.depth, o.depth),
            outer_refraction: l(self.outer_refraction, o.outer_refraction),
            outer_depth: l(self.outer_depth, o.outer_depth),
            dispersion: l(self.dispersion, o.dispersion),
            blur: l(self.blur, o.blur),
            magnify: l(self.magnify, o.magnify),
            light_range: pair(self.light_range, o.light_range),
            dark_range: pair(self.dark_range, o.dark_range),
            saturation: l(self.saturation, o.saturation),
            rim: l(self.rim, o.rim),
            rim_width: l(self.rim_width, o.rim_width),
            rim_base: l(self.rim_base, o.rim_base),
            dark_edge: l(self.dark_edge, o.dark_edge),
            light_spill: l(self.light_spill, o.light_spill),
            inner_glow: l(self.inner_glow, o.inner_glow),
            inner_shadow: l(self.inner_shadow, o.inner_shadow),
            shadow: l(self.shadow, o.shadow),
            shadow_radius: l(self.shadow_radius, o.shadow_radius),
            shadow_y: l(self.shadow_y, o.shadow_y),
            shadow_tint: l(self.shadow_tint, o.shadow_tint),
            tint: self.tint,
            tone: self.tone,
            back: self.back,
            tint_follow: l(self.tint_follow, o.tint_follow),
            response: l(self.response, o.response),
        }
    }
}

/// Насколько стекло плотнее обычного, 0..1.
pub fn above_default(look: &Look) -> f32 {
    if look.solid { 1.0 } else { ((look.glass[0] - DEFAULT_TINT) / (1.0 - DEFAULT_TINT)).clamp(0.0, 1.0) }
}

pub struct Glass {
    pub rect: Rect,
    pub corner: Corner,
    pub material: Material,
    /// Проявленность, 0..1.
    pub presence: f32,
    pub brightness: f32,
    /// Поворот бликов, когда элемент тянут вбок.
    pub bend: f32,
    /// Свет под нажатием: место и сила.
    pub glow: Option<((f32, f32), f32)>,
}

impl Glass {
    pub fn new(rect: Rect, corner: Corner, material: Material) -> Self {
        Self { rect, corner, material, presence: 1.0, brightness: 0.0, bend: 0.0, glow: None }
    }

    pub fn presence(mut self, presence: f32) -> Self {
        self.presence = presence;
        self
    }

    pub fn paint(&self, look: &Look, window: &mut Window) {
        if self.presence <= 0.001 {
            return;
        }
        let (m, s, presence) = (&self.material, window.scale_factor(), self.presence);
        let (w, h) = (self.rect.w.max(0.5), self.rect.h.max(0.5));
        let (radius, power) = self.corner.resolve(w, h);
        let center = self.rect.center();
        // Настройка плотности: от прозрачного через обычное к глухому.
        let setting = look.glass[0].clamp(0.0, 1.0);
        let frost = ((setting - DEFAULT_TINT) / (1.0 - DEFAULT_TINT)).max(0.0) * m.response;
        let clear = ((DEFAULT_TINT - setting) / DEFAULT_TINT).max(0.0) * m.response;
        let solid_ui = if look.solid { m.response } else { 0.0 };
        // Изогнутый край не шире самого элемента.
        let k = (w.min(h) * 0.49 / m.depth.max(0.1)).min(1.0);
        let d = f32::from(look.scheme.dark);
        let mut lo = lerp(m.light_range.0, m.dark_range.0, d);
        let mut hi = lerp(m.light_range.1, m.dark_range.1, d);
        let solid = (solid_ui * 0.9).max(frost * 0.72);
        if m.tint.is_none() {
            lo *= 1.0 - 0.05 * clear;
            hi = lerp(hi, 1.0, 0.25 * clear);
        }
        if m.tint.is_none() || m.tint_follow > 0.5 {
            lo = lerp(lo, lerp(0.97, 0.13, d), solid);
            hi = lerp(hi, lerp(1.0, 0.18, d), solid);
        }
        let blur = m.blur * (1.0 + frost * 1.5) * (1.0 - 0.62 * clear) + 12.0 * solid_ui;
        let (glow_at, glow) = self.glow.unwrap_or((center, 0.0));
        let tint = m.tint.unwrap_or(Color::white(0.0));
        let shift = m.tone.filter(|_| m.tint.is_none()).map_or([0.0; 3], |to| {
            let from = m.back.unwrap_or(look.scheme.wall_mid).vivid(m.saturation);
            [to.r - lerp(lo, hi, from.r), to.g - lerp(lo, hi, from.g), to.b - lerp(lo, hi, from.b)]
        });
        let params = GlassParams {
            center: [center.0 * s, center.1 * s],
            half_size: [w * 0.5 * s, h * 0.5 * s],
            radius: radius.map(|r| r * s),
            power,
            scale: s,
            tint: [tint.r, tint.g, tint.b, tint.a],
            sideways: 0.0,
            corner_dispersion: 0.0,
            darkness: d,
            tint_follow: m.tint_follow,
            inner_amount: m.refraction * k.max(0.35) * presence * s,
            inner_height: m.depth * k * s,
            outer_amount: m.outer_refraction * k * presence * s,
            outer_height: m.outer_depth * k * s,
            dispersion: m.dispersion,
            blur: blur * s * presence.sqrt(),
            magnify: lerp(1.0, m.magnify, presence),
            opacity: presence,
            face_lo: lo,
            face_hi: hi,
            saturation: m.saturation,
            light_bend: self.bend,
            rim: (m.rim * lerp(1.0, 0.72, d)).min(1.0),
            rim_width: m.rim_width * s.max(1.0),
            dark_edge: m.dark_edge.min(0.9),
            light_spill: m.light_spill * presence,
            inner_glow: m.inner_glow * lerp(1.0, 0.6, d),
            inner_shadow: m.inner_shadow,
            brightness: self.brightness,
            rim_base: m.rim_base,
            pinch: 0.0,
            pinch_width: 0.0,
            shadow: m.shadow.min(0.6) * presence,
            shadow_radius: m.shadow_radius.max(0.01) * s,
            shadow_y: m.shadow_y * s,
            shadow_tint: m.shadow_tint,
            glow: glow * presence,
            glow_radius: (w.max(h) * 0.5).clamp(22.0, 70.0) * s,
            glow_pos: [glow_at.0 * s, glow_at.1 * s],
            light: [0.0, -1.0],
            face_shift: shift,
            reserved: 0.0,
        };
        let reach = m.shadow_radius * 2.0 + m.shadow_y.abs() + 3.0;
        window.paint_glass(self.rect.expand(reach).into(), params);
    }
}
