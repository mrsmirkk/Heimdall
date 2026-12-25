//! Материал стекла и его перевод в числа для шейдера. Наборы значений и расчёт — из
//! rust-glass 0.4.0 (c) 2026 Mohammad Amara, лицензия MIT.

use gpui::{Bounds, GlassParams, Pixels, Window, point, px, size};

use super::Look;
use super::color::Color;
use super::motion::lerp;

/// Прямоугольник в точках окна.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl Rect {
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }
    pub fn centered((x, y): (f32, f32), w: f32, h: f32) -> Self {
        Self::new(x - w * 0.5, y - h * 0.5, w, h)
    }
    pub fn center(&self) -> (f32, f32) {
        (self.x + self.w * 0.5, self.y + self.h * 0.5)
    }
    pub fn expand(&self, by: f32) -> Self {
        Self::new(self.x - by, self.y - by, self.w + by * 2.0, self.h + by * 2.0)
    }
    pub fn contains(&self, (x, y): (f32, f32)) -> bool {
        x >= self.x && x < self.x + self.w && y >= self.y && y < self.y + self.h
    }
}

impl From<Bounds<Pixels>> for Rect {
    fn from(b: Bounds<Pixels>) -> Self {
        Self::new(b.origin.x.into(), b.origin.y.into(), b.size.width.into(), b.size.height.into())
    }
}

impl From<Rect> for Bounds<Pixels> {
    fn from(r: Rect) -> Self {
        Bounds::new(point(px(r.x), px(r.y)), size(px(r.w.max(0.0)), px(r.h.max(0.0))))
    }
}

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
    /// Доля, на которую скрадываются перепады фона: 0 — как есть, 1 — ровный цвет.
    pub cover: f32,
    /// Чистая кромка: 0 — матовая, как середина, 1 — прозрачная, и преломление видно чётко.
    pub clear_edge: f32,
}

/// Размытие, преломление и цветная кромка больших поверхностей.
const BLUR: f32 = 10.0;
const BEND: f32 = 34.0;
const RAINBOW: f32 = 0.02;
/// Затемнение страницы под окном с вопросом.
pub const DIM: f32 = 0.34;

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
        cover: 0.0,
        clear_edge: 0.0,
    };

    pub(super) const CLEAR: Self = Self {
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

    /// Кнопки прямо на фоне.
    pub fn regular(look: &Look) -> Self {
        Self { refraction: BEND * 0.5, dispersion: RAINBOW, tone: Some(look.scheme.raised), saturation: look.scheme.vivid, ..Self::REGULAR }
    }

    /// Карточки и боковое меню.
    pub fn thick(look: &Look) -> Self {
        Self { blur: BLUR, refraction: BEND, dispersion: RAINBOW, tone: Some(look.scheme.card), saturation: look.scheme.vivid, ..Self::THICK }
    }

    /// Длинные списки: сквозь подложку почти не видно фона, иначе мелкий текст тяжело читать.
    pub fn sheet(look: &Look) -> Self {
        Self { cover: 0.62, ..Self::thick(look) }
    }

    /// Панель поверх карточки со списком: под ней не складки фона, а строки на цвете карточки.
    pub fn over_list(look: &Look) -> Self {
        Self { back: Some(look.scheme.card), ..Self::thick(look) }
    }

    /// Окно с вопросом поверх затемнённой страницы.
    pub fn dialog(look: &Look) -> Self {
        let page = look.scheme.wall_mid.lerp(look.scheme.card, 0.6).lerp(Color::gray(0.0), DIM);
        Self { back: Some(page), cover: 0.55, shadow: 0.40, ..Self::thick(look) }
    }

    /// Выпадающее меню: прозрачная капля над страницей. Середина едва матовая, чтобы строки
    /// читались, а у чистых краёв всё, что под меню, загибается, как в линзе. `open` — насколько
    /// оно раскрылось из кнопки: в начале это ещё сама кнопка.
    pub fn menu(look: &Look, open: f32) -> Self {
        let (s, t) = (&look.scheme, open.clamp(0.0, 1.0));
        let full = Self {
            refraction: BEND * 2.1,
            depth: 32.0,
            dispersion: 0.11,
            blur: 4.6,
            clear_edge: 1.0,
            light_range: (0.46, 1.0),
            dark_range: (0.06, 0.57),
            rim: 1.0,
            rim_width: 1.1,
            rim_base: 0.46,
            light_spill: 0.34,
            inner_glow: 0.26,
            shadow: 0.42,
            ..Self::thick(look)
        };
        // В тёмной теме меню светлее карточек, иначе над ними его не видно.
        let tone = if s.dark { s.card.lerp(s.on_card.text_primary.into(), 0.08) } else { s.raised.lerp(s.card, 0.7) };
        Self { tone: Some(s.raised.lerp(tone, t)), back: Some(s.wall_mid.lerp(s.card, 0.6 * t)), ..Self::regular(look).lerp(&full, t) }
    }

    /// Капля под строкой меню. Матовее самого меню: сквозь неё не должны проступать буквы страницы.
    pub fn menu_drop(look: &Look) -> Self {
        Self { blur: 9.0, clear_edge: -0.6, refraction: BEND * 0.4, response: 0.0, ..Self::nav(look) }
    }

    /// Прозрачная линза над складками; `w` — её ширина.
    pub fn lens(w: f32) -> Self {
        Self { refraction: BEND * 1.7, depth: w * 0.24, dispersion: RAINBOW * 1.6, blur: 1.2, magnify: 1.12, ..Self::CLEAR }
    }

    /// Кромка и блик поверх заливки выбранной вкладки.
    pub fn tab(look: &Look) -> Self {
        let mut m = Self::thumb(look, Color::WHITE, 0.0);
        m.tint = None;
        m.blur = 0.0;
        m.inner_glow = 0.30;
        m.shadow *= 0.48;
        m.saturation = 1.0;
        (m.light_range, m.dark_range) = ((0.0, 1.0), (0.0, 1.0));
        m
    }

    /// Капля под выбранным пунктом меню: выпуклое стекло поверх стекла самого меню.
    pub fn nav(look: &Look) -> Self {
        Self {
            blur: 3.0,
            refraction: BEND * 0.6,
            dispersion: RAINBOW * 2.0,
            tone: Some(look.scheme.nav()),
            back: Some(look.scheme.card),
            saturation: 1.0,
            rim: 0.9,
            rim_base: 0.28,
            inner_glow: 0.20,
            light_spill: 0.10,
            shadow: 0.12,
            shadow_radius: 9.0,
            shadow_y: 3.0,
            ..Self::REGULAR
        }
    }

    /// Главная кнопка: стекло, окрашенное в `color`.
    pub fn tinted(self, look: &Look, color: Color) -> Self {
        const COVER: f32 = 0.86;
        let glass = Self { tint: Some(color.alpha(COVER)), inner_glow: 0.15, rim: 0.8, shadow_tint: 0.7, ..self };
        // Сквозь краску просвечивает фон. Поправка на него — и кнопка в цвет акцента темы.
        let (lo, hi) = if look.scheme.dark { self.dark_range } else { self.light_range };
        let back = look.scheme.wall_mid.vivid(self.saturation);
        let fix = |to: f32, back: f32| ((to - (1.0 - COVER) * lerp(lo, hi, back)) / COVER).clamp(0.0, 1.0);
        let tint = Color { r: fix(color.r, back.r), g: fix(color.g, back.g), b: fix(color.b, back.b), a: COVER };
        Self { tint: Some(tint), tint_follow: 0.0, ..glass }
    }

    /// Бегунок: в покое — белая кнопка, поднятый — прозрачная линза.
    pub fn thumb(look: &Look, knob: Color, lift: f32) -> Self {
        let veil = if look.dense { 0.75 } else { 0.0 };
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
            cover: l(self.cover, o.cover),
            clear_edge: l(self.clear_edge, o.clear_edge),
        }
    }
}

pub struct Glass {
    pub rect: Rect,
    pub corner: Corner,
    pub material: Material,
    pub brightness: f32,
    pub opacity: f32,
    /// Поворот бликов, когда элемент тянут вбок.
    pub bend: f32,
    /// Свет под нажатием: место и сила.
    pub glow: Option<((f32, f32), f32)>,
}

impl Glass {
    pub fn new(rect: Rect, corner: Corner, material: Material) -> Self {
        Self { rect, corner, material, brightness: 0.0, opacity: 1.0, bend: 0.0, glow: None }
    }

    /// Рисует стекло над всем, что уже нарисовано в окне.
    pub fn paint(&self, look: &Look, window: &mut Window) {
        let (m, s) = (&self.material, window.scale_factor());
        let (w, h) = (self.rect.w.max(0.5), self.rect.h.max(0.5));
        let (radius, power) = self.corner.resolve(w, h);
        let center = self.rect.center();
        let solid_ui = if look.dense { m.response } else { 0.0 };
        // Изогнутый край не шире самого элемента.
        let k = (w.min(h) * 0.49 / m.depth.max(0.1)).min(1.0);
        let d = f32::from(look.scheme.dark);
        let mut lo = lerp(m.light_range.0, m.dark_range.0, d);
        let mut hi = lerp(m.light_range.1, m.dark_range.1, d);
        let solid = solid_ui * 0.9;
        if m.tint.is_none() || m.tint_follow > 0.5 {
            lo = lerp(lo, lerp(0.97, 0.13, d), solid);
            hi = lerp(hi, lerp(1.0, 0.18, d), solid);
        }
        // Цвет задаёт тема, поэтому середина диапазона не важна, важна только его ширина.
        (lo, hi) = (lerp(lo, (lo + hi) * 0.5, m.cover), lerp(hi, (lo + hi) * 0.5, m.cover));
        let blur = m.blur + 12.0 * solid_ui;
        let (glow_at, glow) = self.glow.unwrap_or((center, 0.0));
        let tint = m.tint.unwrap_or(Color::WHITE.alpha(0.0));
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
            inner_amount: m.refraction * k.max(0.35) * s,
            inner_height: m.depth * k * s,
            outer_amount: m.outer_refraction * k * s,
            outer_height: m.outer_depth * k * s,
            dispersion: m.dispersion,
            blur: blur * s,
            magnify: m.magnify,
            opacity: self.opacity,
            face_lo: lo,
            face_hi: hi,
            saturation: m.saturation,
            light_bend: self.bend,
            rim: (m.rim * lerp(1.0, 0.72, d)).min(1.0),
            rim_width: m.rim_width * s.max(1.0),
            dark_edge: m.dark_edge.min(0.9),
            light_spill: m.light_spill,
            inner_glow: m.inner_glow * lerp(1.0, 0.6, d),
            inner_shadow: m.inner_shadow,
            brightness: self.brightness,
            rim_base: m.rim_base,
            pinch: 0.0,
            pinch_width: 0.0,
            shadow: m.shadow.min(0.6),
            shadow_radius: m.shadow_radius.max(0.01) * s,
            shadow_y: m.shadow_y * s,
            shadow_tint: m.shadow_tint,
            glow,
            glow_radius: (w.max(h) * 0.5).clamp(22.0, 70.0) * s,
            glow_pos: [glow_at.0 * s, glow_at.1 * s],
            light: [0.0, -1.0],
            face_shift: shift,
            clear_edge: m.clear_edge,
        };
        let reach = m.shadow_radius * 2.0 + m.shadow_y.abs() + 3.0;
        window.paint_glass(self.rect.expand(reach).into(), params);
    }
}
