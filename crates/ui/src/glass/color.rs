//! Цвет с дробными каналами: для расчётов стекла нужна точность выше, чем у токенов темы.

use gpui::Hsla;

use crate::theme::Rgba;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Color {
    pub r: f32,
    pub g: f32,
    pub b: f32,
    pub a: f32,
}

impl Color {
    pub const WHITE: Self = Self::gray(1.0);

    pub const fn hex(rgb: u32) -> Self {
        let [_, r, g, b] = rgb.to_be_bytes();
        Self { r: r as f32 / 255.0, g: g as f32 / 255.0, b: b as f32 / 255.0, a: 1.0 }
    }
    pub const fn gray(v: f32) -> Self {
        Self { r: v, g: v, b: v, a: 1.0 }
    }
    pub fn alpha(self, a: f32) -> Self {
        Self { a, ..self }
    }
    pub fn fade(self, k: f32) -> Self {
        Self { a: (self.a * k).clamp(0.0, 1.0), ..self }
    }
    pub fn lerp(self, o: Self, t: f32) -> Self {
        let l = |a: f32, b: f32| a + (b - a) * t;
        Self { r: l(self.r, o.r), g: l(self.g, o.g), b: l(self.b, o.b), a: l(self.a, o.a) }
    }

    fn luminance(self) -> f32 {
        let lin = |c: f32| if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) };
        0.2126 * lin(self.r) + 0.7152 * lin(self.g) + 0.0722 * lin(self.b)
    }

    /// Контраст непрозрачных цветов по WCAG.
    pub fn contrast(self, o: Self) -> f32 {
        let (a, b) = (self.luminance(), o.luminance());
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    /// Этот цвет, положенный поверх `back`.
    pub fn over(self, back: Self) -> Self {
        back.lerp(self.alpha(1.0), self.a)
    }

    pub fn luma(self) -> f32 {
        0.299 * self.r + 0.587 * self.g + 0.114 * self.b
    }

    /// Тот же оттенок с заданной яркостью. Чего не хватило яркому каналу, добирается белым.
    pub fn luma_to(self, want: f32) -> Self {
        let k = want / self.luma().max(0.001);
        let c = Self { r: self.r * k, g: self.g * k, b: self.b * k, a: 1.0 }.vivid(1.0);
        let have = c.luma();
        c.lerp(Color::WHITE, ((want - have) / (1.0 - have).max(0.001)).clamp(0.0, 1.0))
    }

    /// Насыщенность, как её меняет шейдер стекла.
    pub fn vivid(self, k: f32) -> Self {
        let luma = self.luma();
        let f = |c: f32| (luma + (c - luma) * k).clamp(0.0, 1.0);
        Self { r: f(self.r), g: f(self.g), b: f(self.b), a: 1.0 }
    }

    /// Уводит цвет от фонов к чёрному или белому, пока он не станет различим на каждом.
    pub fn readable(self, backs: &[Self], least: f32, dark: bool) -> Self {
        let pole = Self::gray(f32::from(dark));
        let good = |c: Self| backs.iter().all(|b| c.over(*b).contrast(*b) >= least);
        (0..=40).map(|i| self.lerp(pole.alpha(self.a), i as f32 / 40.0)).find(|c| good(*c)).unwrap_or(pole)
    }

    /// Текст на цветной заливке: белый, а на светлой — почти чёрный.
    pub fn on(fill: Self) -> Self {
        if Color::WHITE.contrast(fill) >= 3.0 { Color::WHITE } else { Color::gray(0.07) }
    }
}

impl From<Rgba> for Color {
    fn from(c: Rgba) -> Self {
        Self::hex(c.0 >> 8).alpha(f32::from(c.a()) / 255.0)
    }
}

impl From<Color> for Rgba {
    fn from(c: Color) -> Self {
        let [r, g, b, a] = [c.r, c.g, c.b, c.a].map(|v| (v.clamp(0.0, 1.0) * 255.0).round() as u8);
        Self(u32::from_be_bytes([r, g, b, a]))
    }
}

impl From<Color> for Hsla {
    fn from(c: Color) -> Self {
        gpui::Rgba { r: c.r, g: c.g, b: c.b, a: c.a }.into()
    }
}
