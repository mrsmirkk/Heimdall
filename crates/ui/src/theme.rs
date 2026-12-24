//! Система цветовых тем Heimdall.
//!
//! * [`Theme`] — разрешённая тема: набор семантических токенов [`ThemeColors`].
//!   Компоненты UI берут цвета **только** отсюда, никаких hex-литералов в разметке.
//! * Выбор = семейство ([`ThemeFamily`]) + режим ([`ThemeMode`]: Dark / Light / System)
//!   + флаг альтернативного тёмного варианта (Rosé Pine Moon, Tokyo Night Storm).
//! * Пользовательские темы — `*.toml` / `*.json` в папке тем, читаются при старте
//!   и по кнопке «Перечитать темы», без перекомпиляции. Можно переопределить
//!   лишь часть токенов через `extends = "<id встроенного варианта>"`.
//!
//! Модуль не зависит от GPUI: цвета хранятся как `0xRRGGBBAA`, что напрямую
//! совпадает с `gpui::rgba(u32)`. Конверсия `From<Rgba> for gpui::Hsla`
//! добавляется на шаге 2 вместе с самим GPUI.

use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};

use heimdall_core::config::ThemeSelection;
use heimdall_core::i18n::t;
use heimdall_core::tr;
pub use heimdall_core::theme::{Appearance, ThemeFamily};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

// ───────────────────────────── Цвет ─────────────────────────────

/// Цвет `0xRRGGBBAA`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rgba(pub u32);

impl Rgba {
    /// Непрозрачный цвет из `0xRRGGBB`.
    pub const fn rgb(hex: u32) -> Self {
        Self((hex << 8) | 0xFF)
    }

    pub const fn r(self) -> u8 {
        (self.0 >> 24) as u8
    }
    pub const fn g(self) -> u8 {
        (self.0 >> 16) as u8
    }
    pub const fn b(self) -> u8 {
        (self.0 >> 8) as u8
    }
    pub const fn a(self) -> u8 {
        self.0 as u8
    }

    /// Полупрозрачный вариант (оверлеи, тени баннеров в GPUI).
    #[allow(dead_code)]
    pub fn with_alpha(self, alpha: f32) -> Self {
        let a = (alpha.clamp(0.0, 1.0) * 255.0).round() as u32;
        Self((self.0 & 0xFFFF_FF00) | a)
    }

    /// Тот же цвет в `k` раз прозрачнее.
    pub fn fade(self, k: f32) -> Self {
        self.with_alpha(f32::from(self.a()) / 255.0 * k)
    }

    /// Линейное смешивание в sRGB: `t = 0` → `self`, `t = 1` → `other`.
    /// Удобно для производных состояний (hover, selected) без новых токенов.
    pub fn mix(self, other: Rgba, t: f32) -> Self {
        let t = t.clamp(0.0, 1.0);
        let ch = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * t).round() as u32;
        Self(
            (ch(self.r(), other.r()) << 24)
                | (ch(self.g(), other.g()) << 16)
                | (ch(self.b(), other.b()) << 8)
                | ch(self.a(), other.a()),
        )
    }

    /// Относительная яркость по WCAG 2.x.
    pub fn luminance(self) -> f64 {
        let lin = |c: u8| {
            let c = c as f64 / 255.0;
            if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
        };
        0.2126 * lin(self.r()) + 0.7152 * lin(self.g()) + 0.0722 * lin(self.b())
    }

    /// Контраст по WCAG (1.0 – 21.0).
    pub fn contrast(self, other: Rgba) -> f64 {
        let (a, b) = (self.luminance(), other.luminance());
        let (hi, lo) = if a > b { (a, b) } else { (b, a) };
        (hi + 0.05) / (lo + 0.05)
    }

    /// Разбор `#rgb`, `#rrggbb`, `#rrggbbaa` (решётка необязательна).
    pub fn parse(s: &str) -> Result<Self, String> {
        let hex = s.trim().trim_start_matches('#');
        let expand = |h: &str| h.chars().flat_map(|c| [c, c]).collect::<String>();
        let full = match hex.len() {
            3 => format!("{}ff", expand(hex)),
            6 => format!("{hex}ff"),
            8 => hex.to_owned(),
            _ => return Err(tr!("некорректный цвет {s:?}: ожидается #rrggbb или #rrggbbaa", "invalid color {s:?}: expected #rrggbb or #rrggbbaa")),
        };
        u32::from_str_radix(&full, 16).map(Self).map_err(|_| tr!("некорректный цвет {s:?}", "invalid color {s:?}"))
    }
}

impl fmt::Display for Rgba {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.a() == 0xFF {
            write!(f, "#{:06x}", self.0 >> 8)
        } else {
            write!(f, "#{:08x}", self.0)
        }
    }
}

impl fmt::Debug for Rgba {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Serialize for Rgba {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Rgba {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Rgba::parse(&s).map_err(serde::de::Error::custom)
    }
}

// ───────────────────────────── Токены ─────────────────────────────

/// Семантические токены. Названия описывают *роль*, а не цвет.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeColors {
    /// Фон окна и сайдбара (самый «глубокий» слой).
    pub bg_base: Rgba,
    /// Карточки, таблицы, основная рабочая область.
    pub bg_surface: Rgba,
    /// Всплывающие панели: инспектор процесса, меню, диалоги, баннеры.
    pub bg_elevated: Rgba,
    /// Тонкие разделители и рамки.
    pub border_subtle: Rgba,
    pub text_primary: Rgba,
    /// Подписи, пути, вторичная информация.
    pub text_muted: Rgba,
    /// Акцент: активный пункт навигации, основные кнопки, фокус.
    pub accent: Rgba,
    pub status_safe: Rgba,
    pub status_warn: Rgba,
    pub status_danger: Rgba,
    pub status_info: Rgba,
    /// Цвета рассчитаны на стекло (`crate::glass`), а не на ровные панели.
    #[serde(skip)]
    pub glass: bool,
}

/// Плотность плашек и выбранного пункта на стекле.
pub const GLASS_ACTIVE: f32 = 0.13;

impl ThemeColors {
    /// Фон строки под курсором — производный, чтобы не раздувать набор токенов.
    pub fn bg_hover(&self) -> Rgba {
        if self.glass { self.text_primary.with_alpha(0.06) } else { self.bg_surface.mix(self.text_primary, 0.06) }
    }

    /// Нейтральный фон активного пункта навигации и плашек — без примеси акцента.
    pub fn bg_active(&self) -> Rgba {
        if self.glass { self.text_primary.with_alpha(GLASS_ACTIVE) } else { self.bg_surface.mix(self.text_primary, 0.08) }
    }

    /// Фон выбранной строки/пункта.
    pub fn bg_selected(&self) -> Rgba {
        if self.glass { self.accent.with_alpha(0.20) } else { self.bg_surface.mix(self.accent, 0.16) }
    }

    /// Палитра, подтянутая до минимальной читаемости интерфейса.
    ///
    /// Цвета сторонних палитр подбирались для редакторов кода, а не для мелких
    /// подписей и цветных плашек: пастельный жёлтый на кремовом фоне или серый
    /// вторичный текст там часто ниже 3:1. Здесь каждый цвет, который становится
    /// текстом, затемняется (на светлой теме) или осветляется (на тёмной) до
    /// порога — оттенок сохраняется, меняется только яркость. Сами фоны не трогаем.
    pub fn for_ui(self) -> Self {
        let bgs = [self.bg_surface, self.bg_base, self.bg_elevated];
        let mut c = self;
        c.text_muted = ensure_contrast(c.text_muted, &bgs, MIN_SECONDARY_CONTRAST);
        for status in [&mut c.status_safe, &mut c.status_warn, &mut c.status_danger, &mut c.status_info] {
            *status = ensure_contrast(*status, &[self.bg_surface], MIN_STATUS_CONTRAST);
        }
        c.accent = ensure_contrast(c.accent, &[self.bg_surface], MIN_ACCENT_CONTRAST);
        c.border_subtle = ensure_contrast(c.border_subtle, &[self.bg_surface], MIN_BORDER_CONTRAST);
        c
    }
}

/// Вторичный текст (подписи, пути): WCAG AA для обычного текста.
pub const MIN_SECONDARY_CONTRAST: f64 = 4.5;
/// Цвета статусов — текст плашек и кнопок.
pub const MIN_STATUS_CONTRAST: f64 = 4.5;
/// Акцент — иконки, активные заголовки, рамка фокуса (WCAG для нетекстовых элементов).
pub const MIN_ACCENT_CONTRAST: f64 = 3.0;
/// Рамки карточек и разделители должны быть различимы.
pub const MIN_BORDER_CONTRAST: f64 = 1.3;

/// Сдвигает яркость цвета от фона, пока контраст со всеми `bgs` не станет ≥ `target`.
fn ensure_contrast(color: Rgba, bgs: &[Rgba], target: f64) -> Rgba {
    let worst = |c: Rgba| bgs.iter().map(|b| c.contrast(*b)).fold(f64::INFINITY, f64::min);
    if worst(color) >= target {
        return color;
    }
    let light_bg = bgs[0].luminance() > 0.18;
    let pole = if light_bg { Rgba::rgb(0x000000) } else { Rgba::rgb(0xFFFFFF) };
    let mut out = color;
    for step in 1..=40 {
        out = color.mix(pole, step as f32 * 0.025);
        if worst(out) >= target {
            break;
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
const fn colors(
    bg_base: u32,
    bg_surface: u32,
    bg_elevated: u32,
    border_subtle: u32,
    text_primary: u32,
    text_muted: u32,
    accent: u32,
    status_safe: u32,
    status_warn: u32,
    status_danger: u32,
    status_info: u32,
) -> ThemeColors {
    ThemeColors {
        bg_base: Rgba::rgb(bg_base),
        bg_surface: Rgba::rgb(bg_surface),
        bg_elevated: Rgba::rgb(bg_elevated),
        border_subtle: Rgba::rgb(border_subtle),
        text_primary: Rgba::rgb(text_primary),
        text_muted: Rgba::rgb(text_muted),
        accent: Rgba::rgb(accent),
        status_safe: Rgba::rgb(status_safe),
        status_warn: Rgba::rgb(status_warn),
        status_danger: Rgba::rgb(status_danger),
        status_info: Rgba::rgb(status_info),
        glass: false,
    }
}

// ───────────────────────────── Встроенные темы ─────────────────────────────

/// Статически известный вариант темы.
#[derive(Debug, Clone, Copy)]
pub struct ThemeVariant {
    pub id: &'static str,
    pub name: &'static str,
    pub appearance: Appearance,
    pub colors: ThemeColors,
}

const fn dark(id: &'static str, name: &'static str, colors: ThemeColors) -> ThemeVariant {
    ThemeVariant { id, name, appearance: Appearance::Dark, colors }
}

const fn light(id: &'static str, name: &'static str, colors: ThemeColors) -> ThemeVariant {
    ThemeVariant { id, name, appearance: Appearance::Light, colors }
}

// Порядок аргументов `colors(…)`:
// bg_base, bg_surface, bg_elevated, border_subtle, text_primary, text_muted,
// accent, safe, warn, danger, info.
//
// Цвета взяты из официальных палитр. Там, где палитра не даёт нужной роли
// (например, третий уровень фона у светлых тем или затемнённые статусы для
// контраста на светлом фоне), значение выведено из соседних цветов палитры.

mod palettes {
    use super::*;

    // 1. Default — собственная тема Heimdall в духе Linear.
    pub const OBSIDIAN: ThemeVariant = dark(
        "default-obsidian",
        "Obsidian",
        colors(0x0B0C0E, 0x121316, 0x1A1B1F, 0x26282D, 0xE6E7EA, 0x8B8F98, 0x7C8CFF, 0x4CC38A, 0xE5B454, 0xEF5F67, 0x5AA9E6),
    );
    pub const DAYLIGHT: ThemeVariant = light(
        "default-daylight",
        "Daylight",
        colors(0xF5F6F7, 0xFBFBFC, 0xFFFFFF, 0xE3E5E8, 0x1B1D21, 0x6B7079, 0x5260E8, 0x1F9D63, 0xB7791F, 0xD93D47, 0x2B7BC0),
    );

    // 2. Rosé Pine — https://rosepinetheme.com/palette
    pub const ROSE_PINE: ThemeVariant = dark(
        "rose-pine",
        "Rosé Pine",
        colors(0x191724, 0x1F1D2E, 0x26233A, 0x403D52, 0xE0DEF4, 0x908CAA, 0xEBBCBA, 0x31748F, 0xF6C177, 0xEB6F92, 0x9CCFD8),
    );
    pub const ROSE_PINE_MOON: ThemeVariant = dark(
        "rose-pine-moon",
        "Rosé Pine Moon",
        colors(0x232136, 0x2A273F, 0x393552, 0x44415A, 0xE0DEF4, 0x908CAA, 0xEA9A97, 0x3E8FB0, 0xF6C177, 0xEB6F92, 0x9CCFD8),
    );
    pub const ROSE_PINE_DAWN: ThemeVariant = light(
        "rose-pine-dawn",
        "Rosé Pine Dawn",
        colors(0xF2E9E1, 0xFAF4ED, 0xFFFAF3, 0xDFDAD9, 0x575279, 0x797593, 0xD7827E, 0x286983, 0xEA9D34, 0xB4637A, 0x56949F),
    );

    // Акцент Rosé Pine — роза палитры, а не ирис: с ирисом тема путалась с Catppuccin.

    // 3. Catppuccin — https://catppuccin.com/palette
    pub const CATPPUCCIN_MOCHA: ThemeVariant = dark(
        "catppuccin-mocha",
        "Catppuccin Mocha",
        colors(0x181825, 0x1E1E2E, 0x313244, 0x45475A, 0xCDD6F4, 0x9399B2, 0xCBA6F7, 0xA6E3A1, 0xF9E2AF, 0xF38BA8, 0x89B4FA),
    );
    pub const CATPPUCCIN_LATTE: ThemeVariant = light(
        "catppuccin-latte",
        "Catppuccin Latte",
        colors(0xE6E9EF, 0xEFF1F5, 0xFFFFFF, 0xCCD0DA, 0x4C4F69, 0x6C6F85, 0x8839EF, 0x40A02B, 0xDF8E1D, 0xD20F39, 0x1E66F5),
    );

    // 4. Tokyo Night — folke/tokyonight.nvim
    pub const TOKYO_NIGHT: ThemeVariant = dark(
        "tokyo-night",
        "Tokyo Night",
        colors(0x16161E, 0x1A1B26, 0x24283B, 0x292E42, 0xC0CAF5, 0x737AA2, 0x7AA2F7, 0x9ECE6A, 0xE0AF68, 0xF7768E, 0x7DCFFF),
    );
    pub const TOKYO_NIGHT_STORM: ThemeVariant = dark(
        "tokyo-night-storm",
        "Tokyo Night Storm",
        colors(0x1F2335, 0x24283B, 0x292E42, 0x3B4261, 0xC0CAF5, 0x737AA2, 0x7AA2F7, 0x9ECE6A, 0xE0AF68, 0xF7768E, 0x7DCFFF),
    );
    pub const TOKYO_NIGHT_DAY: ThemeVariant = light(
        "tokyo-night-day",
        "Tokyo Night Day",
        colors(0xE1E2E7, 0xE9E9EC, 0xF2F2F5, 0xC4C8DA, 0x3760BF, 0x6172B0, 0x2E7DE9, 0x587539, 0x8C6C3E, 0xF52A65, 0x007197),
    );

    // 5. Nord — https://www.nordtheme.com/docs/colors-and-palettes
    pub const NORD_DARK: ThemeVariant = dark(
        "nord-dark",
        "Nord",
        colors(0x2E3440, 0x3B4252, 0x434C5E, 0x4C566A, 0xECEFF4, 0xA5ADBB, 0x88C0D0, 0xA3BE8C, 0xEBCB8B, 0xBF616A, 0x81A1C1),
    );
    pub const NORD_SNOW_STORM: ThemeVariant = light(
        "nord-snow-storm",
        "Nord Snow Storm",
        colors(0xE5E9F0, 0xECEFF4, 0xF8F9FB, 0xD8DEE9, 0x2E3440, 0x4C566A, 0x5E81AC, 0x5E8C45, 0xB4852A, 0xBF616A, 0x3E8AA3),
    );

    // 6. Gruvbox — morhetz/gruvbox
    pub const GRUVBOX_DARK: ThemeVariant = dark(
        "gruvbox-dark",
        "Gruvbox Dark",
        colors(0x1D2021, 0x282828, 0x3C3836, 0x504945, 0xEBDBB2, 0xA89984, 0xFE8019, 0xB8BB26, 0xFABD2F, 0xFB4934, 0x83A598),
    );
    pub const GRUVBOX_LIGHT: ThemeVariant = light(
        "gruvbox-light",
        "Gruvbox Light",
        colors(0xF2E5BC, 0xFBF1C7, 0xF9F5D7, 0xD5C4A1, 0x3C3836, 0x7C6F64, 0xAF3A03, 0x79740E, 0xB57614, 0x9D0006, 0x076678),
    );

    // 7. Dracula / Alucard — https://spec.draculatheme.com
    pub const DRACULA: ThemeVariant = dark(
        "dracula",
        "Dracula",
        colors(0x21222C, 0x282A36, 0x343746, 0x44475A, 0xF8F8F2, 0x6272A4, 0xBD93F9, 0x50FA7B, 0xFFB86C, 0xFF5555, 0x8BE9FD),
    );
    pub const ALUCARD: ThemeVariant = light(
        "alucard",
        "Alucard",
        colors(0xF5F1DF, 0xFFFBEB, 0xFFFDF6, 0xCFCFDE, 0x1F1F1F, 0x635D97, 0x644AC9, 0x14710A, 0xA34D14, 0xCB3A2A, 0x036A96),
    );

    // 8. Everforest (medium) — sainnhe/everforest
    pub const EVERFOREST_DARK: ThemeVariant = dark(
        "everforest-dark",
        "Everforest Dark",
        colors(0x232A2E, 0x2D353B, 0x343F44, 0x3D484D, 0xD3C6AA, 0x9DA9A0, 0xA7C080, 0x83C092, 0xDBBC7F, 0xE67E80, 0x7FBBB3),
    );
    pub const EVERFOREST_LIGHT: ThemeVariant = light(
        "everforest-light",
        "Everforest Light",
        colors(0xF4F0D9, 0xFDF6E3, 0xFFFBEF, 0xE6E2CC, 0x5C6A72, 0x829181, 0x8DA101, 0x35A77C, 0xDFA000, 0xF85552, 0x3A94C5),
    );

    // 9. Kanagawa — rebelot/kanagawa.nvim
    pub const KANAGAWA_WAVE: ThemeVariant = dark(
        "kanagawa-wave",
        "Kanagawa Wave",
        colors(0x16161D, 0x1F1F28, 0x2A2A37, 0x363646, 0xDCD7BA, 0x938AA9, 0x7E9CD8, 0x98BB6C, 0xFF9E3B, 0xE82424, 0x7FB4CA),
    );
    pub const KANAGAWA_LOTUS: ThemeVariant = light(
        "kanagawa-lotus",
        "Kanagawa Lotus",
        colors(0xE5DDB0, 0xF2ECBC, 0xF5F0CB, 0xD5CEA3, 0x545464, 0x716E61, 0x4D699B, 0x6F894E, 0xCC6D00, 0xC84053, 0x4E8CA2),
    );

    // 10. Solarized — https://ethanschoonover.com/solarized
    // Текст — кремовый base2: штатный base0 на тёмных панелях слишком тусклый.
    pub const SOLARIZED_DARK: ThemeVariant = dark(
        "solarized-dark",
        "Solarized Dark",
        colors(0x00212B, 0x002B36, 0x073642, 0x0F4352, 0xEEE8D5, 0x93A1A1, 0x268BD2, 0x859900, 0xB58900, 0xDC322F, 0x2AA198),
    );
    pub const SOLARIZED_LIGHT: ThemeVariant = light(
        "solarized-light",
        "Solarized Light",
        colors(0xEEE8D5, 0xFDF6E3, 0xFFFCF4, 0xDDD6C1, 0x073642, 0x657B83, 0x268BD2, 0x859900, 0xB58900, 0xDC322F, 0x2AA198),
    );

    // 11. One — Atom One Dark / One Light
    pub const ONE_DARK: ThemeVariant = dark(
        "one-dark",
        "One Dark",
        colors(0x21252B, 0x282C34, 0x2C313C, 0x3E4451, 0xABB2BF, 0x7F848E, 0x61AFEF, 0x98C379, 0xE5C07B, 0xE06C75, 0x56B6C2),
    );
    pub const ONE_LIGHT: ThemeVariant = light(
        "one-light",
        "One Light",
        colors(0xEAEAEB, 0xFAFAFA, 0xFFFFFF, 0xDBDBDC, 0x383A42, 0x696C77, 0x4078F2, 0x50A14F, 0xC18401, 0xE45649, 0x0184BC),
    );

    // 12. GitHub — Primer primitives (dark default / light default)
    pub const GITHUB_DARK: ThemeVariant = dark(
        "github-dark",
        "GitHub Dark",
        colors(0x010409, 0x0D1117, 0x161B22, 0x30363D, 0xE6EDF3, 0x7D8590, 0x2F81F7, 0x3FB950, 0xD29922, 0xF85149, 0x58A6FF),
    );
    pub const GITHUB_LIGHT: ThemeVariant = light(
        "github-light",
        "GitHub Light",
        colors(0xF6F8FA, 0xFFFFFF, 0xFFFFFF, 0xD0D7DE, 0x1F2328, 0x656D76, 0x0969DA, 0x1A7F37, 0x9A6700, 0xD1242F, 0x0550AE),
    );

    // 13. Graphite — нейтральные серые и один синий.
    pub const GRAPHITE: ThemeVariant = dark(
        "graphite",
        "Graphite",
        colors(0x141518, 0x1D1E22, 0x292A2F, 0x36383E, 0xFAFAFB, 0x9C9CA3, 0x0A84FF, 0x30D158, 0xFF9F0A, 0xFF453A, 0x64D2FF),
    );
    pub const GRAPHITE_LIGHT: ThemeVariant = light(
        "graphite-light",
        "Graphite Light",
        colors(0xF1F1F4, 0xFAFAFB, 0xFFFFFF, 0xDADBE0, 0x141416, 0x66666C, 0x0A7AFF, 0x1F8A3B, 0xB25000, 0xD70015, 0x0071A4),
    );
}

/// Пара тем одного семейства.
#[derive(Debug, Clone, Copy)]
pub struct BuiltinFamily {
    pub family: ThemeFamily,
    pub dark: ThemeVariant,
    pub light: ThemeVariant,
    /// Альтернативный тёмный вариант (Moon, Storm).
    pub dark_alt: Option<ThemeVariant>,
}

impl BuiltinFamily {
    pub fn variant(&self, appearance: Appearance, alternate: bool) -> ThemeVariant {
        match appearance {
            Appearance::Light => self.light,
            Appearance::Dark if alternate => self.dark_alt.unwrap_or(self.dark),
            Appearance::Dark => self.dark,
        }
    }

    pub fn variants(&self) -> impl Iterator<Item = ThemeVariant> {
        [Some(self.dark), self.dark_alt, Some(self.light)].into_iter().flatten()
    }
}

pub const BUILTIN_FAMILIES: [BuiltinFamily; 13] = {
    use palettes::*;
    const fn pair(family: ThemeFamily, dark: ThemeVariant, light: ThemeVariant) -> BuiltinFamily {
        BuiltinFamily { family, dark, light, dark_alt: None }
    }
    [
        pair(ThemeFamily::Default, OBSIDIAN, DAYLIGHT),
        BuiltinFamily { family: ThemeFamily::RosePine, dark: ROSE_PINE, light: ROSE_PINE_DAWN, dark_alt: Some(ROSE_PINE_MOON) },
        pair(ThemeFamily::Catppuccin, CATPPUCCIN_MOCHA, CATPPUCCIN_LATTE),
        BuiltinFamily { family: ThemeFamily::TokyoNight, dark: TOKYO_NIGHT, light: TOKYO_NIGHT_DAY, dark_alt: Some(TOKYO_NIGHT_STORM) },
        pair(ThemeFamily::Nord, NORD_DARK, NORD_SNOW_STORM),
        pair(ThemeFamily::Gruvbox, GRUVBOX_DARK, GRUVBOX_LIGHT),
        pair(ThemeFamily::Dracula, DRACULA, ALUCARD),
        pair(ThemeFamily::Everforest, EVERFOREST_DARK, EVERFOREST_LIGHT),
        pair(ThemeFamily::Kanagawa, KANAGAWA_WAVE, KANAGAWA_LOTUS),
        pair(ThemeFamily::Solarized, SOLARIZED_DARK, SOLARIZED_LIGHT),
        pair(ThemeFamily::One, ONE_DARK, ONE_LIGHT),
        pair(ThemeFamily::Github, GITHUB_DARK, GITHUB_LIGHT),
        pair(ThemeFamily::Graphite, GRAPHITE, GRAPHITE_LIGHT),
    ]
};

pub fn builtin_family(family: ThemeFamily) -> &'static BuiltinFamily {
    BUILTIN_FAMILIES
        .iter()
        .find(|f| f.family == family)
        .expect("каждое семейство ThemeFamily имеет встроенную пару")
}

/// Поиск встроенного варианта по id (`catppuccin-mocha`) — для `extends`.
pub fn builtin_variant(id: &str) -> Option<ThemeVariant> {
    BUILTIN_FAMILIES.iter().flat_map(BuiltinFamily::variants).find(|v| v.id == id)
}

// ───────────────────────────── Разрешённая тема ─────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub struct Theme {
    pub id: String,
    pub name: String,
    pub appearance: Appearance,
    pub colors: ThemeColors,
}

impl From<ThemeVariant> for Theme {
    fn from(v: ThemeVariant) -> Self {
        Self { id: v.id.to_owned(), name: v.name.to_owned(), appearance: v.appearance, colors: v.colors }
    }
}

impl Default for Theme {
    fn default() -> Self {
        palettes::OBSIDIAN.into()
    }
}

// ───────────────────────────── Пользовательские темы ─────────────────────────────

/// Все токены необязательны: недостающие берутся из `extends` или из
/// встроенной темы Default соответствующей яркости.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialVariant {
    extends: Option<String>,
    bg_base: Option<Rgba>,
    bg_surface: Option<Rgba>,
    bg_elevated: Option<Rgba>,
    border_subtle: Option<Rgba>,
    text_primary: Option<Rgba>,
    text_muted: Option<Rgba>,
    accent: Option<Rgba>,
    status_safe: Option<Rgba>,
    status_warn: Option<Rgba>,
    status_danger: Option<Rgba>,
    status_info: Option<Rgba>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CustomThemeFile {
    id: String,
    name: String,
    dark: Option<PartialVariant>,
    light: Option<PartialVariant>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CustomTheme {
    pub id: String,
    pub name: String,
    pub dark: Option<Theme>,
    pub light: Option<Theme>,
    pub source: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum ThemeLoadError {
    #[error("{path}: {message}")]
    Invalid { path: PathBuf, message: String },
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: std::io::Error },
}

impl PartialVariant {
    fn resolve(&self, appearance: Appearance, id: String, name: String) -> Result<Theme, String> {
        let base = match &self.extends {
            Some(parent) => {
                let v = builtin_variant(parent).ok_or_else(|| tr!("неизвестная базовая тема {parent:?}", "unknown base theme {parent:?}"))?;
                if v.appearance != appearance {
                    return Err(tr!("{parent:?} — тема другой яркости", "{parent:?} is a theme of a different brightness"));
                }
                v.colors
            }
            None => builtin_family(ThemeFamily::Default).variant(appearance, false).colors,
        };
        let pick = |o: Option<Rgba>, d: Rgba| o.unwrap_or(d);
        Ok(Theme {
            id,
            name,
            appearance,
            colors: ThemeColors {
                bg_base: pick(self.bg_base, base.bg_base),
                bg_surface: pick(self.bg_surface, base.bg_surface),
                bg_elevated: pick(self.bg_elevated, base.bg_elevated),
                border_subtle: pick(self.border_subtle, base.border_subtle),
                text_primary: pick(self.text_primary, base.text_primary),
                text_muted: pick(self.text_muted, base.text_muted),
                accent: pick(self.accent, base.accent),
                status_safe: pick(self.status_safe, base.status_safe),
                status_warn: pick(self.status_warn, base.status_warn),
                status_danger: pick(self.status_danger, base.status_danger),
                status_info: pick(self.status_info, base.status_info),
                glass: false,
            },
        })
    }
}

impl CustomTheme {
    /// Разбирает файл темы (`.toml` или `.json` — по расширению).
    pub fn parse(path: &Path, text: &str) -> Result<Self, String> {
        let file: CustomThemeFile = match path.extension().and_then(|e| e.to_str()) {
            Some(e) if e.eq_ignore_ascii_case("json") => serde_json::from_str(text).map_err(|e| e.to_string())?,
            _ => toml::from_str(text).map_err(|e| e.to_string())?,
        };
        let id = file.id.trim().to_owned();
        if id.is_empty() || builtin_variant(&id).is_some() {
            return Err(tr!("id {id:?} пуст или совпадает со встроенной темой", "id {id:?} is empty or matches a built-in theme"));
        }
        if file.dark.is_none() && file.light.is_none() {
            return Err(t("нужна хотя бы одна секция [dark] или [light]", "at least one [dark] or [light] section is required").into());
        }
        let make = |v: &Option<PartialVariant>, a: Appearance, suffix: &str| {
            v.as_ref()
                .map(|v| v.resolve(a, format!("{id}-{suffix}"), file.name.clone()))
                .transpose()
        };
        Ok(Self {
            dark: make(&file.dark, Appearance::Dark, "dark")?,
            light: make(&file.light, Appearance::Light, "light")?,
            id,
            name: file.name,
            source: path.to_owned(),
        })
    }

    /// Вариант нужной яркости, а если его нет — единственный имеющийся.
    pub fn variant(&self, appearance: Appearance) -> &Theme {
        let (want, other) = match appearance {
            Appearance::Dark => (&self.dark, &self.light),
            Appearance::Light => (&self.light, &self.dark),
        };
        want.as_ref().or(other.as_ref()).expect("проверено в parse")
    }
}

/// Реестр тем: встроенные + загруженные пользовательские.
#[derive(Debug, Default)]
pub struct ThemeRegistry {
    custom: Vec<CustomTheme>,
    /// Ошибки загрузки — показываются в Настройках, но не мешают запуску.
    pub errors: Vec<ThemeLoadError>,
    /// Тема загружена, но плохо читается (контраст ниже WCAG AA).
    pub warnings: Vec<String>,
}

/// Минимальный контраст основного текста (WCAG AA).
pub const MIN_TEXT_CONTRAST: f64 = 4.5;

impl ThemeRegistry {
    /// Загружает все `*.toml` / `*.json` из каталога. Отсутствие каталога — не ошибка.
    pub fn load_dir(dir: &Path) -> Self {
        let mut reg = Self::default();
        let Ok(entries) = std::fs::read_dir(dir) else { return reg };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("toml") || e.eq_ignore_ascii_case("json"))
            })
            .collect();
        paths.sort();

        let mut seen = HashSet::new();
        for path in paths {
            // Темы — маленькие файлы; лимит защищает от случайно положенного гигабайтного JSON.
            let meta_ok = std::fs::metadata(&path).map(|m| m.len() <= 256 * 1024).unwrap_or(false);
            if !meta_ok {
                reg.errors.push(ThemeLoadError::Invalid { path, message: t("файл больше 256 КБ", "the file is larger than 256 KB").into() });
                continue;
            }
            match std::fs::read_to_string(&path) {
                Err(source) => reg.errors.push(ThemeLoadError::Io { path, source }),
                Ok(text) => match CustomTheme::parse(&path, &text) {
                    Ok(theme) if seen.insert(theme.id.clone()) => {
                        for v in theme.dark.iter().chain(theme.light.iter()) {
                            let ratio = v.colors.text_primary.contrast(v.colors.bg_surface);
                            if ratio < MIN_TEXT_CONTRAST {
                                reg.warnings.push(tr!(
                                    "{}: контраст text_primary/bg_surface {ratio:.2} < {MIN_TEXT_CONTRAST}", "{}: text_primary/bg_surface contrast {ratio:.2} < {MIN_TEXT_CONTRAST}",
                                    v.id
                                ));
                            }
                        }
                        reg.custom.push(theme);
                    }
                    Ok(theme) => reg.errors.push(ThemeLoadError::Invalid {
                        path,
                        message: tr!("повторяющийся id {:?}", "duplicate id {:?}", theme.id),
                    }),
                    Err(message) => reg.errors.push(ThemeLoadError::Invalid { path, message }),
                },
            }
        }
        reg
    }

    pub fn custom_themes(&self) -> &[CustomTheme] {
        &self.custom
    }

    /// Итоговая тема для выбора пользователя.
    /// `system` — текущая яркость ОС (в GPUI: `window.appearance()`).
    pub fn resolve(&self, sel: &ThemeSelection, system: Appearance) -> Theme {
        let appearance = sel.mode.resolve(system);
        if let Some(id) = &sel.custom
            && let Some(custom) = self.custom.iter().find(|c| &c.id == id)
        {
            return custom.variant(appearance).clone();
        }
        builtin_family(sel.family).variant(appearance, sel.dark_alternate).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heimdall_core::theme::ThemeMode;

    fn all_variants() -> Vec<ThemeVariant> {
        BUILTIN_FAMILIES.iter().flat_map(BuiltinFamily::variants).collect()
    }

    #[test]
    fn every_family_has_a_dark_and_light_pair() {
        for family in ThemeFamily::ALL {
            let f = builtin_family(family);
            assert_eq!(f.dark.appearance, Appearance::Dark, "{family:?}");
            assert_eq!(f.light.appearance, Appearance::Light, "{family:?}");
            if let Some(alt) = f.dark_alt {
                assert_eq!(alt.appearance, Appearance::Dark);
            }
        }
        assert_eq!(BUILTIN_FAMILIES.len(), ThemeFamily::ALL.len());
    }

    #[test]
    fn variant_ids_are_unique() {
        let v = all_variants();
        let ids: HashSet<_> = v.iter().map(|v| v.id).collect();
        assert_eq!(ids.len(), v.len());
    }

    /// Читаемость: основной текст ≥ 4.5:1 (WCAG AA) на всех фонах,
    /// вторичный ≥ 3:1 на рабочей поверхности.
    /// После `for_ui` у каждой встроенной темы весь цветной текст читаем.
    #[test]
    fn ui_palette_meets_minimum_contrast() {
        let mut failures = Vec::new();
        for v in all_variants() {
            let c = v.colors.for_ui();
            let check = |name: &str, color: Rgba, bg: Rgba, min: f64, failures: &mut Vec<String>| {
                let r = color.contrast(bg);
                if r < min {
                    failures.push(format!("{}: {name} = {r:.2}", v.id));
                }
            };
            for bg in [c.bg_surface, c.bg_base, c.bg_elevated] {
                check("text_muted", c.text_muted, bg, MIN_SECONDARY_CONTRAST, &mut failures);
            }
            for (name, color) in [("safe", c.status_safe), ("warn", c.status_warn), ("danger", c.status_danger), ("info", c.status_info)] {
                check(name, color, c.bg_surface, MIN_STATUS_CONTRAST, &mut failures);
            }
            check("accent", c.accent, c.bg_surface, MIN_ACCENT_CONTRAST, &mut failures);
            check("border", c.border_subtle, c.bg_surface, MIN_BORDER_CONTRAST, &mut failures);
            // Фоны и основной текст не меняются.
            assert_eq!((c.bg_base, c.bg_surface, c.text_primary), (v.colors.bg_base, v.colors.bg_surface, v.colors.text_primary));
        }
        assert!(failures.is_empty(), "недостаточный контраст после for_ui:\n{}", failures.join("\n"));
    }

    #[test]
    fn builtin_themes_are_readable() {
        let mut failures = Vec::new();
        for v in all_variants() {
            let c = v.colors;
            for (bg_name, bg) in [("bg_base", c.bg_base), ("bg_surface", c.bg_surface), ("bg_elevated", c.bg_elevated)] {
                let ratio = c.text_primary.contrast(bg);
                if ratio < MIN_TEXT_CONTRAST {
                    failures.push(format!("{}: text_primary/{bg_name} = {ratio:.2}", v.id));
                }
            }
            let muted = c.text_muted.contrast(c.bg_surface);
            if muted < 3.0 {
                failures.push(format!("{}: text_muted/bg_surface = {muted:.2}", v.id));
            }
        }
        assert!(failures.is_empty(), "недостаточный контраст:\n{}", failures.join("\n"));
    }

    #[test]
    fn resolve_respects_mode_and_alternate() {
        let reg = ThemeRegistry::default();
        let mut sel = ThemeSelection { family: ThemeFamily::TokyoNight, mode: ThemeMode::System, ..Default::default() };
        assert_eq!(reg.resolve(&sel, Appearance::Light).id, "tokyo-night-day");
        assert_eq!(reg.resolve(&sel, Appearance::Dark).id, "tokyo-night");
        sel.dark_alternate = true;
        assert_eq!(reg.resolve(&sel, Appearance::Dark).id, "tokyo-night-storm");
        sel.family = ThemeFamily::Nord; // у Nord нет альтернативы — тихий откат на основной
        assert_eq!(reg.resolve(&sel, Appearance::Dark).id, "nord-dark");
    }

    #[test]
    fn color_parse_and_format() {
        assert_eq!(Rgba::parse("#1e1e2e").unwrap(), Rgba::rgb(0x1E1E2E));
        assert_eq!(Rgba::parse("fff").unwrap(), Rgba::rgb(0xFFFFFF));
        assert_eq!(Rgba::parse("#11223380").unwrap().to_string(), "#11223380");
        assert_eq!(Rgba::rgb(0x0B0C0E).to_string(), "#0b0c0e");
        assert!(Rgba::parse("#12345").is_err());
        assert!(Rgba::parse("#gggggg").is_err());
        assert!((Rgba::rgb(0x000000).contrast(Rgba::rgb(0xFFFFFF)) - 21.0).abs() < 1e-9);
        assert_eq!(Rgba::rgb(0x112233).with_alpha(0.5).to_string(), "#11223380");
    }

    #[test]
    fn custom_theme_toml_extends_builtin() {
        let toml = r##"
            id = "midnight-sec"
            name = "Midnight SOC"

            [dark]
            extends = "catppuccin-mocha"
            accent = "#ff8800"
        "##;
        let t = CustomTheme::parse(Path::new("midnight.toml"), toml).unwrap();
        let dark = t.dark.as_ref().unwrap();
        assert_eq!(dark.colors.accent, Rgba::rgb(0xFF8800));
        assert_eq!(dark.colors.bg_surface, Rgba::rgb(0x1E1E2E)); // унаследовано
        // Светлого варианта нет — в светлом режиме используется тёмный.
        assert_eq!(t.variant(Appearance::Light).id, "midnight-sec-dark");
    }

    #[test]
    fn custom_theme_json_and_validation() {
        let json = r##"{ "id": "paper", "name": "Paper", "light": { "text_primary": "#111111" } }"##;
        let t = CustomTheme::parse(Path::new("paper.json"), json).unwrap();
        assert_eq!(t.light.as_ref().unwrap().colors.text_primary, Rgba::rgb(0x111111));

        let bad_extends = "id='x'\nname='x'\n[light]\nextends='dracula'\n";
        assert!(CustomTheme::parse(Path::new("x.toml"), bad_extends).unwrap_err().contains("другой яркости"));
        let typo = "id='x'\nname='x'\n[dark]\nacent='#fff'\n";
        assert!(CustomTheme::parse(Path::new("x.toml"), typo).is_err(), "опечатки в токенах не проходят молча");
        let clash = "id='dracula'\nname='x'\n[dark]\n";
        assert!(CustomTheme::parse(Path::new("x.toml"), clash).is_err());
    }
}
