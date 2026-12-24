//! Выбор темы. Палитры живут в `crates/ui/src/theme.rs`; здесь — только то,
//! что сохраняется в конфиг и может понадобиться демону/CLI.

use serde::{Deserialize, Serialize};

/// Семейство темы. У каждого семейства есть тёмный и светлый вариант.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThemeFamily {
    /// Obsidian / Daylight — собственная тема Heimdall.
    #[default]
    Default,
    RosePine,
    Catppuccin,
    TokyoNight,
    Nord,
    Gruvbox,
    Dracula,
    Everforest,
    Kanagawa,
    Solarized,
    One,
    Github,
    /// Нейтральные серые и один синий.
    Graphite,
}

impl ThemeFamily {
    pub const ALL: [ThemeFamily; 13] = [
        Self::Default,
        Self::Graphite,
        Self::RosePine,
        Self::Catppuccin,
        Self::TokyoNight,
        Self::Nord,
        Self::Gruvbox,
        Self::Dracula,
        Self::Everforest,
        Self::Kanagawa,
        Self::Solarized,
        Self::One,
        Self::Github,
    ];

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Default => "Default",
            Self::RosePine => "Rosé Pine",
            Self::Catppuccin => "Catppuccin",
            Self::TokyoNight => "Tokyo Night",
            Self::Nord => "Nord",
            Self::Gruvbox => "Gruvbox",
            Self::Dracula => "Dracula",
            Self::Everforest => "Everforest",
            Self::Kanagawa => "Kanagawa",
            Self::Solarized => "Solarized",
            Self::One => "One",
            Self::Github => "GitHub",
            Self::Graphite => "Graphite",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThemeMode {
    Dark,
    Light,
    /// Следовать системной настройке Windows (Apps use light theme).
    #[default]
    System,
}

/// Фактическая яркость после разрешения `ThemeMode::System`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Appearance {
    Dark,
    Light,
}

impl ThemeMode {
    pub fn resolve(self, system: Appearance) -> Appearance {
        match self {
            Self::Dark => Appearance::Dark,
            Self::Light => Appearance::Light,
            Self::System => system,
        }
    }
}
