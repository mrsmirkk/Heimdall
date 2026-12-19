//! `heimdall` — клиент Heimdall (без прав администратора).
//!
//! Шаг 1: только система тем и конфиг. GPUI-окно, трей и IPC-клиент — шаг 2.
//! Пока бинарник умеет показать доступные темы и то, какая тема будет выбрана:
//!
//! ```text
//! heimdall --list-themes
//! heimdall --show-theme
//! ```

mod config;
mod theme;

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
        _ => {
            // До GPUI системная яркость неизвестна — считаем тёмной.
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
            println!("  {:<14} {} (производный)", "bg_hover", c.bg_hover());
            println!("  {:<14} {} (производный)", "bg_selected", c.bg_selected());
        }
    }
}
