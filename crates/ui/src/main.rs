//! `heimdall` — интерфейс Heimdall (работает без прав администратора).
//!
//! Без аргументов открывает окно и значок в трее; `--tray` — только значок (автозапуск).
//! Установщик и удаление — тот же файл, см. модуль `setup`. Для диагностики тем:
//!
//! ```text
//! heimdall --list-themes
//! heimdall --show-theme
//! ```

// Окно без консоли в release; в debug консоль оставлена для логов.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod config;
mod firewall;
mod format;
mod glass;
mod icons;
mod ipc_client;
#[cfg(windows)]
mod setup;
#[cfg(feature = "shots")]
mod shots;
#[cfg(all(feature = "sandbox", windows))]
mod sandbox;
#[cfg(windows)]
mod single_instance;
mod sysinfo;
mod theme;
#[cfg(windows)]
mod tray;
mod views;
mod widgets;

use heimdall_core::tr;
use theme::{Appearance, ThemeRegistry, BUILTIN_FAMILIES};

fn main() {
    #[cfg(windows)]
    restrict_dll_search();
    // Повышенный процесс не читает ни конфиг, ни темы: они лежат в папке пользователя.
    #[cfg(windows)]
    {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.first().is_some_and(|a| a == firewall::WORKER_ARG) {
            std::process::exit(firewall::worker(&args[1..]));
        }
    }
    #[cfg(feature = "shots")]
    {
        let mut args = std::env::args().skip_while(|a| a != "--shots").skip(1);
        if let Some(dir) = args.next() {
            let (part, lang) = (args.next(), args.next());
            return shots::take(dir.into(), part, lang.map(|l| heimdall_core::i18n::Lang::from_locale(&l)));
        }
    }
    let (cfg, cfg_error) = config::load();
    heimdall_core::i18n::set(cfg.language.resolve());
    if let Some(e) = cfg_error {
        eprintln!("{}", tr!("предупреждение: конфиг UI повреждён, используются значения по умолчанию ({e})", "warning: the UI config is damaged, using defaults ({e})"));
    }
    let themes_dir = config::themes_dir(&cfg);
    let registry = ThemeRegistry::load_dir(&themes_dir);
    for e in &registry.errors {
        eprintln!("{}", tr!("тема пропущена: {e}", "theme skipped: {e}"));
    }
    for w in &registry.warnings {
        eprintln!("{}", tr!("предупреждение темы: {w}", "theme warning: {w}"));
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(windows)]
    match setup::route(&args) {
        setup::Launch::App => {}
        setup::Launch::Window(mode) => return setup::run_window(mode, cfg, registry),
        setup::Launch::Exit(code) => std::process::exit(code),
    }

    match args.first().map(String::as_str) {
        Some("--list-themes") => {
            for f in &BUILTIN_FAMILIES {
                let names: Vec<_> = f.variants().map(|v| format!("{} ({})", v.name, v.id)).collect();
                println!("{:<12} {}", f.family.display_name(), names.join(" · "));
            }
            for c in registry.custom_themes() {
                println!("{:<12} {} ({}) — {}", "Custom", c.name, c.id, c.source.display());
            }
            println!("\n{}", tr!("Папка пользовательских тем: {}", "Custom themes folder: {}", themes_dir.display()));
        }
        Some("--show-theme") => {
            let theme = registry.resolve(&cfg.theme, Appearance::Dark);
            println!("{}", tr!("Тема: {} ({}, {:?})", "Theme: {} ({}, {:?})", theme.name, theme.id, theme.appearance));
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
        Some(other) if other != "--tray" => {
            eprintln!(
                "{}",
                tr!(
                    "неизвестный аргумент: {other}\nиспользование: heimdall [--tray | --uninstall | --list-themes | --show-theme]",
                    "unknown argument: {other}\nusage: heimdall [--tray | --uninstall | --list-themes | --show-theme]"
                )
            );
            std::process::exit(2);
        }
        // Здесь остались только «без аргументов» и `--tray`.
        start => {
            #[cfg(windows)]
            match single_instance::acquire() {
                Some(instance) => single_instance::keep(instance),
                None => return, // окно покажет уже запущенный экземпляр
            }
            app::run(cfg, registry, start.is_some());
        }
    }
}

/// DLL, загружаемые во время работы, — только из System32. Тот же файл служит
/// установщиком и запускается с правами администратора из «Загрузок»: без этого
/// подложенная туда DLL загрузилась бы в повышенный процесс. Для статического
/// импорта то же делает флаг компоновщика в `build.rs`.
#[cfg(windows)]
fn restrict_dll_search() {
    use windows_sys::Win32::System::LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32};
    // SAFETY: только меняет порядок поиска DLL для процесса.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
}
