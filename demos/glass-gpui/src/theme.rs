//! Цвета демки. Палитры — те же, что в клиенте: файл подключён оттуда, а не скопирован.
//! Здесь они переводятся в цвета фона, стекла и текста.

use std::sync::OnceLock;

use crate::pen::Color;
use crate::wallpaper;

#[path = "../../../crates/ui/src/theme.rs"]
#[allow(dead_code, unused_imports, clippy::all)]
mod client;

use client::{Appearance, BUILTIN_FAMILIES, Rgba, ThemeVariant};

/// «Графит» — собственный вид демки, дальше семейства клиента.
// Последняя тема клиента — «Графит», здесь он уже есть первым.
pub const COUNT: usize = BUILTIN_FAMILIES.len();
/// Насколько карточка пропускает перепады фона: ширина диапазона `Material::THICK`.
const THROUGH: (f32, f32) = (0.32, 0.35);
/// Насыщенность того, что видно сквозь стекло темы.
const VIVID: f32 = 1.15;

impl From<Rgba> for Color {
    fn from(c: Rgba) -> Self {
        Self::hex(c.0 >> 8)
    }
}

/// Характер темы: цвет света на складках и, где палитры разных тем почти совпадают, другой
/// акцент или текст — тоже из официальной палитры этой темы.
struct Mood {
    glow: Color,
    accent: Color,
    text: Color,
}

fn mood(id: &str, accent: Color, text: Color) -> Mood {
    let glow = match id {
        // Default и GitHub — нейтральные, почти графит.
        "default-obsidian" | "default-daylight" => 0x868CA2,
        "github-dark" | "github-light" => 0x7A8CA3,
        // Rosé Pine — пыльная роза, Moon — ирис.
        "rose-pine" => 0xE58A98,
        "rose-pine-moon" => 0xB79AE8,
        "rose-pine-dawn" => 0xD7827E,
        // Catppuccin — холодная лаванда.
        "catppuccin-mocha" => 0x7F8FFF,
        "catppuccin-latte" => 0x7287FD,
        "tokyo-night" => 0x3D7BF0,
        "tokyo-night-storm" => 0x9A70E0,
        "tokyo-night-day" => 0x9854F1,
        "nord-dark" | "nord-snow-storm" => 0x88C0D0,
        "gruvbox-dark" | "gruvbox-light" => 0xD79921,
        "dracula" => 0xD070E8,
        "alucard" => 0xA3A08A,
        "everforest-dark" | "everforest-light" => 0x93B259,
        // Как на гравюре: песочный свет, синий акцент.
        "kanagawa-wave" => 0xC0A36E,
        "kanagawa-lotus" => 0xC9B25E,
        "solarized-dark" => 0x4F9DB8,
        "solarized-light" => 0xD9B65A,
        "one-dark" => 0x56B6C2,
        "one-light" => 0x0184BC,
        // Свои темы и остальные: свет цвета акцента.
        _ => return Mood { glow: accent, accent, text },
    };
    let accent = match id {
        "rose-pine" => Color::hex(0xEBBCBA),
        "rose-pine-moon" => Color::hex(0xEA9A97),
        "rose-pine-dawn" => Color::hex(0xD7827E),
        _ => accent,
    };
    // Основной текст Solarized Dark слишком тусклый для стекла: берём её же кремовый.
    let text = if id == "solarized-dark" { Color::hex(0xEEE8D5) } else { text };
    Mood { glow: Color::hex(glow), accent, text }
}

/// Готовые цвета одного варианта темы.
#[derive(Clone, Copy, Debug)]
pub struct Scheme {
    pub dark: bool,
    pub text: Color,
    /// Заголовки прямо на фоне, без карточки.
    pub title: Color,
    /// Мелкий текст прямо на фоне, без карточки.
    pub about: Color,
    pub secondary: Color,
    pub tertiary: Color,
    pub fill: Color,
    pub strong_fill: Color,
    pub separator: Color,
    pub knob: Color,
    pub bar: Color,
    pub accent: Color,
    /// Значок выбранной страницы.
    pub active: Color,
    pub alarm: Color,
    /// Мелкие красные цифры на красной плашке.
    pub alarm_text: Color,
    /// Подложка длинного списка.
    pub sheet: Color,
    /// Тень и свет складок фона, их среднее.
    pub wall: (Color, Color),
    pub wall_mid: Color,
    /// Цвет карточек и кнопок, к которому приводится стекло. `None` — серое, как есть.
    pub card: Option<Color>,
    pub raised: Option<Color>,
}

impl Color {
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

    fn luma(self) -> f32 {
        0.299 * self.r + 0.587 * self.g + 0.114 * self.b
    }

    /// Тот же оттенок с заданной яркостью. Чего не хватило яркому каналу, добирается белым.
    fn luma_to(self, want: f32) -> Self {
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
    fn readable(self, backs: &[Self], least: f32, dark: bool) -> Self {
        let pole = Self::gray(f32::from(dark));
        let good = |c: Self| backs.iter().all(|b| c.over(*b).contrast(*b) >= least);
        (0..=40).map(|i| self.lerp(pole.alpha(self.a), i as f32 / 40.0)).find(|c| good(*c)).unwrap_or(pole)
    }
}

impl Scheme {
    /// Исходный вид демки: графит, один синий цвет, красный для угроз.
    fn graphite(dark: bool) -> Self {
        let pick = |light: Color, night: Color| if dark { night } else { light };
        let accent = Color::hex(0x0A84FF);
        let wall = if dark {
            (Color { r: 0.045, g: 0.048, b: 0.056, a: 1.0 }, Color { r: 0.44, g: 0.46, b: 0.50, a: 1.0 })
        } else {
            (Color { r: 0.70, g: 0.72, b: 0.75, a: 1.0 }, Color { r: 0.985, g: 0.988, b: 0.995, a: 1.0 })
        };
        Self {
            dark,
            text: pick(Color::gray(0.04), Color::gray(0.99)),
            title: pick(Color::gray(0.04), Color::gray(0.99)),
            about: pick(Color::gray(0.04), Color::gray(0.99)).alpha(0.78),
            secondary: pick(Color::black(0.52), Color::white(0.62)),
            tertiary: pick(Color::black(0.30), Color::white(0.36)),
            fill: pick(Color::black(0.085), Color::white(0.13)),
            strong_fill: pick(Color::black(0.15), Color::white(0.22)),
            separator: pick(Color::black(0.10), Color::white(0.14)),
            knob: pick(Color::WHITE, Color::gray(0.42)),
            bar: pick(Color::black(0.38), Color::white(0.45)),
            accent,
            active: pick(accent, accent.lerp(Color::WHITE, 0.35)),
            alarm: Color::hex(0xFF453A),
            alarm_text: Color::hex(0xFF453A),
            sheet: pick(Color::white(0.88), Color::hex(0x161719).alpha(0.90)),
            wall,
            wall_mid: wall.0.lerp(wall.1, wallpaper::spread(dark).1),
            card: None,
            raised: None,
        }
    }

    fn from_client(v: &ThemeVariant) -> Self {
        let dark = v.appearance == Appearance::Dark;
        let c = v.colors.for_ui();
        let [base, surface, elevated, text, muted, accent, danger] =
            [c.bg_base, c.bg_surface, c.bg_elevated, c.text_primary, c.text_muted, c.accent, c.status_danger].map(Color::from);
        let Mood { glow, accent, text } = mood(v.id, accent, text);
        // Складки одинаково глубокие во всех темах, как у графита; цвет света у каждой свой.
        let wall = if dark {
            (base.lerp(glow, 0.06).luma_to(0.035 + 0.12 * base.luma()), glow.luma_to(0.43).vivid(0.46))
        } else {
            (base.luma_to(0.72).lerp(glow.luma_to(0.72).vivid(0.5), 0.5).vivid(0.8), elevated.lerp(glow, 0.03).luma_to(0.975))
        };
        let (min, mean, max) = *wallpaper::spread(dark);
        let mid = wall.0.lerp(wall.1, mean);
        let ends = [min, max].map(|t| wall.0.lerp(wall.1, t));
        // Бирюзовые карточки Solarized Dark сплошным пятном спорят с фоном: темнее и спокойнее.
        let surface = if v.id == "solarized-dark" { base.lerp(surface, 0.5).vivid(0.72) } else { surface.lerp(glow, 0.05) };
        let through = if dark { THROUGH.1 } else { THROUGH.0 };
        let cards = ends.map(|w| {
            let (w, mid) = (w.vivid(VIVID), mid.vivid(VIVID));
            Color { r: surface.r + (w.r - mid.r) * through, g: surface.g + (w.g - mid.g) * through, b: surface.b + (w.b - mid.b) * through, a: 1.0 }.vivid(1.0)
        });
        let sheet = surface.alpha(if dark { 0.90 } else { 0.88 });
        let (fill, strong) = if dark { (0.10, 0.17) } else { (0.07, 0.13) };
        let text = text.readable(&cards, 4.5, dark);
        let marked = cards.map(|b| text.alpha(strong).over(b));
        let secondary = muted.readable(&cards, 4.5, dark);
        let alarm = danger.readable(&cards, 3.0, dark);
        let back = sheet.over(mid);
        let alarm_text = alarm.readable(&[back, alarm.alpha(0.18).over(back)], 4.5, dark);
        let knob = if dark {
            (0..=10).map(|i| surface.lerp(text, 0.28 - 0.02 * i as f32)).find(|k| text.contrast(*k) >= 4.5).unwrap_or(surface)
        } else {
            elevated.lerp(Color::WHITE, 0.6)
        };
        Self {
            dark,
            text,
            title: text.readable(&ends, 5.5, dark),
            about: text.alpha(0.82).readable(&ends, 4.5, dark),
            secondary,
            tertiary: secondary.alpha(0.7),
            fill: text.alpha(fill),
            strong_fill: text.alpha(strong),
            separator: text.alpha(0.12),
            knob,
            bar: text.alpha(0.42),
            accent: accent.readable(&cards, 3.0, dark),
            active: accent.readable(&marked, 3.0, dark),
            alarm,
            alarm_text,
            sheet,
            wall,
            wall_mid: mid,
            card: Some(surface),
            raised: Some(elevated),
        }
    }

    /// Акцент или красный прямо на складках: кольцо проверки.
    pub fn on_wall(&self, color: Color) -> Color {
        let (min, _, max) = *wallpaper::spread(self.dark);
        color.readable(&[min, max].map(|t| self.wall.0.lerp(self.wall.1, t)), if self.card.is_some() { 2.5 } else { 0.0 }, self.dark)
    }

    /// Насыщенность фона сквозь стекло: у графита — как в наборе, у тем спокойнее.
    pub fn vivid(&self, preset: f32) -> f32 {
        if self.card.is_some() { VIVID } else { preset }
    }

    /// Текст на цветной кнопке: белый, а на светлых акцентах — почти чёрный.
    pub fn on(&self, tint: Color) -> Color {
        if Color::WHITE.contrast(tint) >= 3.0 { Color::WHITE } else { Color::gray(0.07) }
    }
}

fn variant(theme: usize, dark: bool, other: bool) -> ThemeVariant {
    BUILTIN_FAMILIES[theme - 1].variant(if dark { Appearance::Dark } else { Appearance::Light }, other)
}

pub fn name(theme: usize) -> &'static str {
    if theme == 0 { "Графит" } else { BUILTIN_FAMILIES[theme - 1].family.display_name() }
}

/// Второй тёмный вариант семейства: Moon у Rosé Pine, Storm у Tokyo Night.
pub fn other_dark(theme: usize) -> Option<&'static str> {
    BUILTIN_FAMILIES.get(theme.checked_sub(1)?)?.dark_alt.map(|v| v.name)
}

/// Цвета темы: `theme` — номер плитки, `other` — второй тёмный вариант.
pub fn scheme(theme: usize, dark: bool, other: bool) -> &'static Scheme {
    static ALL: OnceLock<Vec<Scheme>> = OnceLock::new();
    let all = ALL.get_or_init(|| {
        let one = |theme, dark, other| if theme == 0 { Scheme::graphite(dark) } else { Scheme::from_client(&variant(theme, dark, other)) };
        (0..COUNT).flat_map(|t| [one(t, false, false), one(t, true, false), one(t, true, true)]).collect()
    });
    &all[theme * 3 + if dark { 1 + usize::from(other) } else { 0 }]
}

/// Цвета для плитки выбора: фон, карточка, акцент и три статуса — прямо из палитры.
pub fn swatch(theme: usize, dark: bool, other: bool) -> [Color; 6] {
    if theme == 0 {
        let s = scheme(0, dark, false);
        let card = if dark { Color::hex(0x2B2C30) } else { Color::WHITE };
        return [s.wall_mid, card, s.accent, Color::gray(0.55), Color::gray(0.55), s.alarm];
    }
    let (s, c) = (scheme(theme, dark, other), variant(theme, dark, other).colors);
    [s.wall.0.lerp(s.wall.1, if dark { 0.35 } else { 0.45 }), s.card.unwrap_or(s.wall_mid), s.accent, c.status_safe.into(), c.status_warn.into(), c.status_danger.into()]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// В каждом варианте каждой темы текст читается на самом светлом и самом тёмном месте
    /// и фона, и стекла, а цвет карточек остаётся цветом палитры.
    #[test]
    fn every_variant_is_readable() {
        let mut bad = Vec::new();
        for theme in 1..COUNT {
            for (dark, other) in [(false, false), (true, false), (true, true)] {
                let s = scheme(theme, dark, other);
                let id = variant(theme, dark, other).id;
                let (min, _, max) = *wallpaper::spread(dark);
                let through = if dark { THROUGH.1 } else { THROUGH.0 };
                let card = s.card.expect("цвет карточек");
                let mut check = |what: &str, front: Color, back: Color, least: f32| {
                    let have = front.over(back).contrast(back);
                    if have < least {
                        bad.push(format!("{id}: {what} {have:.2} < {least}"));
                    }
                };
                for t in [min, max] {
                    let wall = s.wall.0.lerp(s.wall.1, t);
                    let (w, m) = (wall.vivid(VIVID), s.wall_mid.vivid(VIVID));
                    let glass = Color { r: card.r + (w.r - m.r) * through, g: card.g + (w.g - m.g) * through, b: card.b + (w.b - m.b) * through, a: 1.0 }.vivid(1.0);
                    check("заголовок на фоне", s.title, wall, 5.5);
                    check("подпись на фоне", s.about, wall, 4.5);
                    check("текст на карточке", s.text, glass, 4.5);
                    check("подписи на карточке", s.secondary, glass, 4.5);
                    check("угроза на карточке", s.alarm, glass, 3.0);
                    check("акцент на карточке", s.accent, glass, 3.0);
                    check("значок страницы", s.active, s.strong_fill.over(glass), 3.0);
                }
                let back = s.sheet.over(s.wall_mid);
                check("риск в списке", s.alarm_text, s.alarm.alpha(0.18).over(back), 4.5);
                check("бегунок выбора", s.text, s.knob, 4.5);
                check("кнопка", s.on(s.accent), s.accent, 3.0);
                check("красная кнопка", s.on(s.alarm), s.alarm, 3.0);
            }
        }
        assert!(bad.is_empty(), "{}", bad.join("\n"));
    }

    /// Темы разных семейств не путаются: заметно различаются свет складок, карточки и акцент.
    #[test]
    fn themes_are_distinct() {
        let far = |a: Color, b: Color| ((a.r - b.r).powi(2) + (a.g - b.g).powi(2) + (a.b - b.b).powi(2)).sqrt() * 255.0;
        let all: Vec<_> = (1..COUNT)
            .flat_map(|t| [(t, false, false), (t, true, false), (t, true, true)])
            .filter(|(t, _, other)| !other || other_dark(*t).is_some())
            .map(|(t, dark, other)| (variant(t, dark, other).id, scheme(t, dark, other)))
            .collect();
        let mut pairs = Vec::new();
        for (i, (a_id, a)) in all.iter().enumerate() {
            for (b_id, b) in all[..i].iter().filter(|(_, b)| b.dark == a.dark) {
                pairs.push((far(a.wall.1, b.wall.1) + far(a.wall_mid, b.wall_mid) + far(a.accent, b.accent), *a_id, *b_id));
            }
        }
        pairs.sort_by(|a, b| a.0.total_cmp(&b.0));
        assert!(pairs[0].0 >= 50.0, "слишком похожи: {:?}", pairs[0]);
    }
}
