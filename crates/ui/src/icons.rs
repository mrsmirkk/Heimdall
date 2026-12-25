//! Встроенные иконки (`assets/icons`, собственный набор): сплошные формы, второй слой
//! полупрозрачный — его плотность задана в самом SVG, и источник
//! ресурсов gpui: SVG вшиты в бинарник, на диск ничего не читается.

use std::borrow::Cow;

use gpui::{px, svg, AssetSource, SharedString, Styled, Svg};

use crate::theme::Rgba;

macro_rules! icons {
    ($($variant:ident => $file:literal,)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Icon { $($variant,)* }

        impl Icon {
            #[cfg(feature = "shots")]
            pub const ALL: &[Icon] = &[$(Icon::$variant,)*];

            pub fn path(self) -> &'static str {
                match self { $(Icon::$variant => concat!("icons/", $file, ".svg"),)* }
            }
        }

        fn load(path: &str) -> Option<&'static [u8]> {
            match path {
                $(concat!("icons/", $file, ".svg") => Some(include_bytes!(concat!("../assets/icons/", $file, ".svg"))),)*
                _ => None,
            }
        }

        const ALL: &[&str] = &[$(concat!("icons/", $file, ".svg"),)*];
    };
}

icons! {
    Activity => "activity",
    AlertTriangle => "alert-triangle",
    Archive => "archive",
    Ban => "ban",
    Battery => "battery",
    Bell => "bell",
    Check => "check",
    CheckCircle => "check-circle",
    ChevronDown => "chevron-down",
    ChevronRight => "chevron-right",
    Cloud => "cloud",
    Cpu => "cpu",
    Database => "database",
    Download => "download",
    Exclaim => "exclaim",
    Eye => "eye",
    File => "file",
    Flask => "flask",
    Folder => "folder",
    Globe => "globe",
    HardDrive => "hard-drive",
    HeartPulse => "heart-pulse",
    Home => "home",
    Info => "info",
    Key => "key",
    List => "list",
    Lock => "lock",
    Menu => "menu",
    Palette => "palette",
    Refresh => "refresh",
    Autorun => "autorun",
    Scan => "scan",
    Search => "search",
    Settings => "settings",
    Shield => "shield",
    ShieldAlert => "shield-alert",
    ShieldCheck => "shield-check",
    ShieldOff => "shield-off",
    Stop => "stop",
    Trash => "trash",
    Undo => "undo",
    X => "x",
    XCircle => "x-circle",
    Zap => "zap",
}

/// Иконка заданного размера; цвет берётся из `text_color`.
pub fn icon(icon: Icon, size: f32, color: Rgba) -> Svg {
    svg().path(icon.path()).size(px(size)).flex_shrink_0().text_color(color)
}

pub struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> gpui::Result<Option<Cow<'static, [u8]>>> {
        Ok(load(path).map(Cow::Borrowed))
    }

    fn list(&self, path: &str) -> gpui::Result<Vec<SharedString>> {
        Ok(ALL.iter().filter(|p| p.starts_with(path)).map(|p| SharedString::from(*p)).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_is_embedded_svg() {
        for p in ALL {
            let data = load(p).unwrap();
            assert!(data.starts_with(b"<svg"), "{p}");
        }
        assert!(load("icons/../../secret").is_none());
    }
}
