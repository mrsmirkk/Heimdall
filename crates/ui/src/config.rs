//! Личные настройки UI: `%APPDATA%\Heimdall\ui.toml`.
//! Пишутся без прав администратора; демону не передаются.

use std::path::PathBuf;

use heimdall_core::config::UiConfig;

pub fn config_dir() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Heimdall")
}

pub fn config_path() -> PathBuf {
    config_dir().join("ui.toml")
}

pub fn themes_dir(cfg: &UiConfig) -> PathBuf {
    cfg.custom_themes_dir.clone().unwrap_or_else(|| config_dir().join("themes"))
}

/// Битый `ui.toml` не должен мешать запуску: откатываемся на значения по умолчанию.
pub fn load() -> (UiConfig, Option<String>) {
    let path = config_path();
    match std::fs::read_to_string(&path) {
        Ok(text) => match toml::from_str(&text) {
            Ok(cfg) => (cfg, None),
            Err(e) => (UiConfig::default(), Some(format!("{}: {e}", path.display()))),
        },
        Err(_) => (UiConfig::default(), None),
    }
}

/// Сохраняет настройки (живое переключение темы в разделе «Настройки»).
#[allow(dead_code)] // вызывается из экрана настроек на шаге 2
pub fn save(cfg: &UiConfig) -> std::io::Result<()> {
    let path = config_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let text = toml::to_string_pretty(cfg).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(tmp, path)
}
