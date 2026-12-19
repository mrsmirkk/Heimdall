//! `heimdall` — интерфейс Heimdall (работает без прав администратора).
//!
//! Без аргументов открывает окно и значок в трее. Для диагностики тем:
//!
//! ```text
//! heimdall --list-themes
//! heimdall --show-theme
//! ```

// Окно без консоли в release; в debug консоль оставлена для логов.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod config;
mod format;
mod icons;
mod ipc_client;
#[cfg(all(feature = "sandbox", windows))]
mod sandbox;
#[cfg(windows)]
mod single_instance;
mod theme;
#[cfg(windows)]
mod tray;
mod views;
mod widgets;

use theme::{Appearance, ThemeRegistry, BUILTIN_FAMILIES};

fn main() {
    let (cfg, cfg_error) = config::load();
    if let Some(e) = cfg_error {
        eprintln!("предупреждение: конфиг UI повреждён, используются значения по умолчанию ({e})");
    }
    let themes_dir = config::themes_dir(&cfg);
    let registry = ThemeRegistry::load_dir(&themes_dir);
    for e in &registry.errors {
        eprintln!("тема пропущена: {e}");
    }
    for w in &registry.warnings {
        eprintln!("предупреждение темы: {w}");
    }

    match std::env::args().nth(1).as_deref() {
        Some("--list-themes") => {
            for f in &BUILTIN_FAMILIES {
                let names: Vec<_> = f.variants().map(|v| format!("{} ({})", v.name, v.id)).collect();
                println!("{:<12} {}", f.family.display_name(), names.join(" · "));
            }
            for c in registry.custom_themes() {
                println!("{:<12} {} ({}) — {}", "Custom", c.name, c.id, c.source.display());
            }
            println!("\nПапка пользовательских тем: {}", themes_dir.display());
        }
        Some("--show-theme") => {
            let theme = registry.resolve(&cfg.theme, Appearance::Dark);
            println!("Тема: {} ({}, {:?})", theme.name, theme.id, theme.appearance);
            let c = theme.colors;
            for (name, color) in [
                ("bg_base", c.bg_base),
                ("bg_surface", c.bg_surface),
                ("bg_elevated", c.bg_elevated),
                ("border_subtle", c.border_subtle),
                ("text_primary", c.text_primary),
                ("text_muted", c.text_muted),
                ("accent", c.accent),
                ("status_safe", c.status_safe),
                ("status_warn", c.status_warn),
                ("status_danger", c.status_danger),
                ("status_info", c.status_info),
            ] {
                println!("  {name:<14} {color}");
            }
        }
        Some(other) => {
            eprintln!("неизвестный аргумент: {other}\nиспользование: heimdall [--list-themes | --show-theme]");
            std::process::exit(2);
        }
        None => {
            #[cfg(windows)]
            match single_instance::acquire() {
                Some(instance) => single_instance::keep(instance),
                None => return, // окно покажет уже запущенный экземпляр
            }
            app::run(cfg, registry);
        }
    }
}
