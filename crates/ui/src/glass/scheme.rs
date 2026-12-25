//! Цвета темы для стекла: складки фона, карточки, текст на них и прямо на фоне.
//!
//! Палитра темы рассчитана на ровные поверхности, а под стеклом фон местами светлее, местами
//! темнее. Поэтому каждый цвет текста проверяется на обоих краях и, если надо, подтягивается.

use std::cell::RefCell;

use super::color::Color;
use super::motion::lerp;
use super::wallpaper;
use crate::theme::{Appearance, GLASS_ACTIVE, Rgba, Theme, ThemeColors};

/// Насколько карточка пропускает перепады фона: ширина диапазона `Material::THICK`.
const THROUGH: (f32, f32) = (0.32, 0.35);
/// Насыщенность того, что видно сквозь стекло темы.
const VIVID: f32 = 1.15;
/// То же у «Графита»: своих цветов у него почти нет, фон виден ярче.
const VIVID_GRAPHITE: f32 = 1.6;

/// Цвет света на складках фона. `None` — свет цвета акцента: свои темы и всё, чего здесь нет.
fn glow(id: &str) -> Option<Color> {
    let hex = match id {
        // Default и тёмный GitHub — нейтральные, почти графит.
        "default-obsidian" | "default-daylight" => 0x868CA2,
        "github-dark" => 0x7A8CA3,
        // Светлому GitHub нужен синий свет (и больше, чем другим): с серым он не отличается от «Графита».
        "github-light" => 0x1F6FEB,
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
        _ => return None,
    };
    Some(Color::hex(hex))
}

/// Готовые цвета одного варианта темы.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Scheme {
    pub dark: bool,
    /// Тень и свет складок фона, их среднее.
    pub wall: (Color, Color),
    pub wall_mid: Color,
    /// Цвет карточек и кнопок, к которому приводится стекло.
    pub card: Color,
    pub raised: Color,
    /// Насыщенность фона сквозь стекло.
    pub vivid: f32,
    /// Бегунок выбора (вкладки).
    pub knob: Color,
    /// Цвета содержимого карточек.
    pub on_card: ThemeColors,
    /// Цвета того, что лежит прямо на фоне, без карточки.
    pub on_wall: ThemeColors,
}

impl Scheme {
    /// Цвет капли под выбранным пунктом меню: заметно отличается от меню, но надпись и значок
    /// на ней читаются.
    pub fn nav(&self) -> Color {
        let [text, accent] = [self.on_card.text_primary, self.on_card.accent].map(Color::from);
        let most = if self.dark { 13 } else { 10 };
        (4..=most).rev().map(|i| self.card.lerp(text, 0.01 * i as f32)).find(|k| text.contrast(*k) >= 4.5 && accent.contrast(*k) >= 3.0).unwrap_or(self.card)
    }
}

fn build(theme: &Theme) -> Scheme {
    let dark = theme.appearance == Appearance::Dark;
    let id = theme.id.as_str();
    let c = theme.colors.for_ui();
    let [base, surface, elevated, text, muted, accent] =
        [c.bg_base, c.bg_surface, c.bg_elevated, c.text_primary, c.text_muted, c.accent].map(Color::from);
    let through = if dark { THROUGH.1 } else { THROUGH.0 };
    let (min, mean, max) = *wallpaper::spread(dark);

    let graphite = matches!(id, "graphite" | "graphite-light");
    let glow = glow(id).unwrap_or(accent);
    // Складки одинаково глубокие во всех темах; цвет света у каждой свой.
    let wall = match (graphite, dark) {
        (true, true) => (Color { r: 0.045, g: 0.048, b: 0.056, a: 1.0 }, Color { r: 0.44, g: 0.46, b: 0.50, a: 1.0 }),
        (true, false) => (Color { r: 0.70, g: 0.72, b: 0.75, a: 1.0 }, Color { r: 0.985, g: 0.988, b: 0.995, a: 1.0 }),
        (false, true) => (base.lerp(glow, 0.06).luma_to(0.035 + 0.12 * base.luma()), glow.luma_to(0.43).vivid(0.46)),
        (false, false) => (
            base.luma_to(0.72).lerp(glow.luma_to(0.72).vivid(0.5), if id == "github-light" { 0.9 } else { 0.5 }).vivid(0.8),
            elevated.lerp(glow, 0.03).luma_to(0.975),
        ),
    };
    let wall_mid = wall.0.lerp(wall.1, mean);
    let vivid = if graphite { VIVID_GRAPHITE } else { VIVID };
    let card = if graphite {
        // Стекло как есть, без приведения к цвету палитры.
        let (lo, hi) = if dark { (0.09, 0.44) } else { (0.68, 1.0) };
        let w = wall_mid.vivid(vivid);
        Color { r: lerp(lo, hi, w.r), g: lerp(lo, hi, w.g), b: lerp(lo, hi, w.b), a: 1.0 }
    } else if id == "solarized-dark" {
        // Бирюзовые карточки сплошным пятном спорят с фоном: темнее и спокойнее.
        base.lerp(surface, 0.5).vivid(0.72)
    } else {
        surface.lerp(glow, 0.05)
    };

    // Самое тёмное и самое светлое место фона и карточки над ним.
    let walls = [min, max].map(|t| wall.0.lerp(wall.1, t));
    let mid = wall_mid.vivid(vivid);
    let cards = walls.map(|w| {
        let w = w.vivid(vivid);
        let f = |c: f32, w: f32, m: f32| c + (w - m) * through;
        Color { r: f(card.r, w.r, mid.r), g: f(card.g, w.g, mid.g), b: f(card.b, w.b, mid.b), a: 1.0 }.vivid(1.0)
    });

    let text = text.readable(&cards, 7.0, dark);
    let title = text.readable(&walls, 5.5, dark);
    // Плашки и выбранный пункт меню чуть светлее карточки — цветной текст бывает и на них.
    let marked = cards.map(|b| text.alpha(GLASS_ACTIVE).over(b));
    let all = [cards[0], cards[1], marked[0], marked[1]];
    let tokens = |text: Color, muted: Color, backs: &[Color], status: f32| ThemeColors {
        // Углубления внутри карточки: пути, хеши, вложенные записи.
        bg_base: text.alpha(if dark { 0.055 } else { 0.05 }).into(),
        bg_surface: card.into(),
        bg_elevated: elevated.into(),
        border_subtle: text.alpha(if dark { 0.13 } else { 0.12 }).into(),
        text_primary: text.into(),
        text_muted: muted.into(),
        accent: accent.readable(backs, 3.0, dark).into(),
        status_safe: Color::from(c.status_safe).readable(backs, status, dark).into(),
        status_warn: Color::from(c.status_warn).readable(backs, status, dark).into(),
        status_danger: Color::from(c.status_danger).readable(backs, status, dark).into(),
        status_info: Color::from(c.status_info).readable(backs, status, dark).into(),
        glass: true,
    };
    let knob = if dark {
        (0..=10).map(|i| card.lerp(text, 0.28 - 0.02 * i as f32)).find(|k| text.contrast(*k) >= 4.5).unwrap_or(card)
    } else {
        elevated.lerp(Color::WHITE, 0.6)
    };
    Scheme {
        dark,
        wall,
        wall_mid,
        card,
        raised: if graphite { card } else { elevated },
        vivid,
        knob,
        on_card: tokens(text, muted.readable(&all, 4.5, dark), &all, 4.5),
        // На самом фоне — только крупные значки и заголовки: статусам хватает 3:1.
        on_wall: tokens(title, title.alpha(0.82).readable(&walls, 4.5, dark), &walls, 3.0),
    }
}

/// Цвета темы; уже посчитанные берутся из памяти — плитки в настройках спрашивают все сразу.
pub fn scheme(theme: &Theme) -> Scheme {
    thread_local!(static READY: RefCell<Vec<(Theme, Scheme)>> = const { RefCell::new(Vec::new()) });
    READY.with_borrow_mut(|ready| {
        if let Some((_, s)) = ready.iter().find(|(t, _)| t == theme) {
            return *s;
        }
        let s = build(theme);
        ready.push((theme.clone(), s));
        s
    })
}

/// Подложка плитки темы: цвет фона и карточки.
pub fn swatch(theme: &Theme) -> [Rgba; 3] {
    let s = scheme(theme);
    let at = |t: f32| Rgba::from(s.wall.0.lerp(s.wall.1, t));
    if s.dark { [at(0.12), at(0.62), s.card.into()] } else { [at(0.15), at(0.85), s.card.into()] }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::{BUILTIN_FAMILIES, BuiltinFamily};

    fn all() -> Vec<(String, Scheme)> {
        BUILTIN_FAMILIES.iter().flat_map(BuiltinFamily::variants).map(|v| (v.id.to_owned(), scheme(&v.into()))).collect()
    }

    /// Самое тёмное и самое светлое место: фон и стекло карточки над ним.
    fn ends(s: &Scheme) -> [(Color, Color); 2] {
        let (min, _, max) = *wallpaper::spread(s.dark);
        let through = if s.dark { THROUGH.1 } else { THROUGH.0 };
        [min, max].map(|t| {
            let wall = s.wall.0.lerp(s.wall.1, t);
            let (w, m) = (wall.vivid(s.vivid), s.wall_mid.vivid(s.vivid));
            let f = |c: f32, w: f32, m: f32| (c + (w - m) * through).clamp(0.0, 1.0);
            (wall, Color { r: f(s.card.r, w.r, m.r), g: f(s.card.g, w.g, m.g), b: f(s.card.b, w.b, m.b), a: 1.0 })
        })
    }

    /// В каждом варианте каждой темы текст читается на самом светлом и самом тёмном месте.
    #[test]
    fn every_variant_is_readable_on_glass() {
        let mut bad = Vec::new();
        for (id, s) in all() {
            let mut check = |what: &str, front: Rgba, back: Color, least: f32| {
                let have = Color::from(front).over(back).contrast(back);
                // Запас на округление цвета до восьми бит.
                if have < least - 0.06 {
                    bad.push(format!("{id}: {what} {have:.2} < {least}"));
                }
            };
            for (wall, glass) in ends(&s) {
                let (w, c) = (s.on_wall, s.on_card);
                check("заголовок на фоне", w.text_primary, wall, 5.5);
                check("подпись на фоне", w.text_muted, wall, 4.5);
                for (name, back) in [("карточка", glass), ("плашка", Color::from(c.bg_active()).over(glass))] {
                    check(&format!("{name}: текст"), c.text_primary, back, 4.5);
                    check(&format!("{name}: подписи"), c.text_muted, back, 4.5);
                    check(&format!("{name}: акцент"), c.accent, back, 3.0);
                    for (status, color) in [("защищено", c.status_safe), ("внимание", c.status_warn), ("угроза", c.status_danger), ("сведения", c.status_info)] {
                        check(&format!("{name}: {status}"), color, back, 4.5);
                    }
                }
            }
            check("бегунок выбора", s.on_card.text_primary, s.knob, 4.5);
            check("капля меню: текст", s.on_card.text_primary, s.nav(), 4.5);
            check("капля меню: значок", s.on_card.accent, s.nav(), 3.0);
            for (name, fill) in [("кнопка", s.on_card.accent), ("красная кнопка", s.on_card.status_danger)] {
                check(name, Color::on(fill.into()).into(), fill.into(), 3.0);
            }
            if s.nav().contrast(s.card) < 1.08 {
                bad.push(format!("{id}: капля меню сливается с меню"));
            }
        }
        assert!(bad.is_empty(), "{}", bad.join("\n"));
    }

    /// Темы разных семейств не путаются: заметно различаются свет складок и акцент.
    #[test]
    fn themes_are_distinct_on_glass() {
        let far = |a: Color, b: Color| ((a.r - b.r).powi(2) + (a.g - b.g).powi(2) + (a.b - b.b).powi(2)).sqrt() * 255.0;
        let all = all();
        let mut pairs = Vec::new();
        for (i, (a_id, a)) in all.iter().enumerate() {
            for (b_id, b) in all[..i].iter().filter(|(_, b)| b.dark == a.dark) {
                let d = far(a.wall.1, b.wall.1) + far(a.wall_mid, b.wall_mid) + far(a.on_card.accent.into(), b.on_card.accent.into());
                pairs.push((d, a_id.as_str(), b_id.as_str()));
            }
        }
        pairs.sort_by(|a, b| a.0.total_cmp(&b.0));
        assert!(pairs[0].0 >= 40.0, "слишком похожи: {:?}", &pairs[..5]);
    }
}
