//! Загрузка/сохранение `daemon.toml`.

use std::path::Path;

use anyhow::Context;
use heimdall_core::config::{DaemonConfig, FeedSource};

/// Читает конфиг; если файла нет — создаёт с настройками по умолчанию.
/// Битый конфиг — ошибка запуска: молча работать на дефолтах опаснее
/// (пользователь мог отключить источник или правило осознанно).
pub fn load_or_create(path: &Path) -> anyhow::Result<DaemonConfig> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let mut cfg: DaemonConfig =
                toml::from_str(&text).with_context(|| format!("разбор {}", path.display()))?;
            merge_builtin_sources(&mut cfg);
            Ok(cfg)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let cfg = DaemonConfig::default();
            save(path, &cfg)?;
            tracing::info!(path = %path.display(), "создан конфиг по умолчанию");
            Ok(cfg)
        }
        Err(e) => Err(e).with_context(|| format!("чтение {}", path.display())),
    }
}

/// Конфиг из UI: встроенные источники остаются под контролем кода,
/// лимиты VirusTotal — не выше лимитов публичного API.
pub fn normalize(cfg: &mut DaemonConfig) {
    merge_builtin_sources(cfg);
    let vt = &mut cfg.virustotal;
    vt.requests_per_minute = vt.requests_per_minute.clamp(1, 4);
    vt.requests_per_day = vt.requests_per_day.clamp(1, 500);
}

/// Атомарная запись: временный файл + rename.
pub fn save(path: &Path, cfg: &DaemonConfig) -> anyhow::Result<()> {
    let text = toml::to_string_pretty(cfg)?;
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Добавляет встроенные источники, появившиеся в новой версии, и обновляет
/// их URL/формат, сохраняя пользовательский флаг `enabled`.
fn merge_builtin_sources(cfg: &mut DaemonConfig) {
    for builtin in FeedSource::builtin_defaults() {
        match cfg.feeds.sources.iter_mut().find(|s| s.id == builtin.id) {
            Some(existing) if existing.builtin => {
                // URL, формат и способ авторизации встроенных источников задаёт код;
                // сам ключ лежит в секретах и здесь не участвует.
                let enabled = existing.enabled;
                *existing = FeedSource { enabled, ..builtin };
            }
            Some(_) => {} // пользователь занял id своим источником — не трогаем
            None => cfg.feeds.sources.push(builtin),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_roundtrips_through_toml() {
        let cfg = DaemonConfig::default();
        let text = toml::to_string_pretty(&cfg).unwrap();
        let back: DaemonConfig = toml::from_str(&text).unwrap();
        assert_eq!(back, cfg);
    }

    #[test]
    fn partial_config_gets_defaults_and_new_builtins() {
        let mut cfg: DaemonConfig = toml::from_str("process_poll_interval_ms = 5000\n[feeds]\nsources = []\n").unwrap();
        assert_eq!(cfg.process_poll_interval_ms, 5000);
        assert!(!cfg.virustotal.enabled, "VirusTotal строго opt-in");
        merge_builtin_sources(&mut cfg);
        assert_eq!(cfg.feeds.sources.len(), FeedSource::builtin_defaults().len());
    }
}
