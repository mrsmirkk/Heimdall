//! Загрузка/сохранение `daemon.toml`.

use std::path::Path;

use anyhow::Context;
use heimdall_core::config::{DaemonConfig, FeedSource};

use heimdall_core::i18n::t;
use heimdall_core::tr;
/// Читает конфиг; если файла нет — создаёт с настройками по умолчанию.
/// Битый конфиг — ошибка запуска: молча работать на дефолтах опаснее
/// (пользователь мог отключить источник или правило осознанно).
pub fn load_or_create(path: &Path) -> anyhow::Result<DaemonConfig> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let mut cfg: DaemonConfig =
                toml::from_str(&text).with_context(|| tr!("разбор {}", "parsing {}", path.display()))?;
            merge_builtin_sources(&mut cfg);
            Ok(cfg)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let cfg = DaemonConfig::default();
            save(path, &cfg)?;
            tracing::info!(path = %path.display(), "создан конфиг по умолчанию");
            Ok(cfg)
        }
        Err(e) => Err(e).with_context(|| tr!("чтение {}", "reading {}", path.display())),
    }
}

/// Конфиг из UI: встроенные источники остаются под контролем кода,
/// пользовательские проходят проверку, лимиты VirusTotal — не выше лимитов
/// публичного API.
pub fn normalize(cfg: &mut DaemonConfig) -> Result<(), String> {
    merge_builtin_sources(cfg);
    check_custom_sources(cfg)?;
    let vt = &mut cfg.virustotal;
    vt.requests_per_minute = vt.requests_per_minute.clamp(1, 4);
    vt.requests_per_day = vt.requests_per_day.clamp(1, 500);
    Ok(())
}

/// Наибольший размер ответа пользовательского источника.
const CUSTOM_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// Пользовательский источник: только HTTPS, понятный id, разумный лимит размера.
/// «Встроенным» его объявить нельзя — встроенные задаёт код.
fn check_custom_sources(cfg: &mut DaemonConfig) -> Result<(), String> {
    let builtin: Vec<String> = FeedSource::builtin_defaults().into_iter().map(|s| s.id).collect();
    let mut seen = std::collections::HashSet::new();
    for s in &mut cfg.feeds.sources {
        if !seen.insert(s.id.clone()) {
            return Err(tr!("источник «{}» указан дважды", "source \"{}\" is listed twice", s.id));
        }
        if builtin.contains(&s.id) {
            continue;
        }
        s.builtin = false;
        if s.id.is_empty() || s.id.len() > 64 || !s.id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err(tr!("недопустимый идентификатор источника «{}»", "invalid source id \"{}\"", s.id));
        }
        let name = s.name.trim();
        if name.is_empty() || name.chars().count() > 80 {
            return Err(t("название источника — от 1 до 80 символов", "source name must be 1 to 80 characters").into());
        }
        s.name = name.to_string();
        let url = reqwest::Url::parse(s.url.trim()).map_err(|_| tr!("«{}»: неверный адрес", "\"{}\": invalid address", s.name))?;
        if url.scheme() != "https" || url.host_str().is_none() {
            return Err(tr!("«{}»: нужен адрес https://", "\"{}\": an https:// address is required", s.name));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(tr!("«{}»: логин и пароль в адресе не допускаются — используйте ключ доступа", "\"{}\": a login and password in the address are not allowed; use an access key", s.name));
        }
        s.url = url.to_string();
        s.max_bytes = s.max_bytes.clamp(1024, CUSTOM_MAX_BYTES);
    }
    Ok(())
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

    #[test]
    fn custom_sources_are_checked() {
        use heimdall_core::config::{FeedFormat, FeedKind, IndicatorCategory};
        let src = |id: &str, url: &str| {
            let kind = FeedKind::NetIndicators { category: IndicatorCategory::Generic };
            FeedSource::custom(id.into(), " Мой список ".into(), url.into(), kind, FeedFormat::PlainLines)
        };
        let with = |s: FeedSource| {
            let mut cfg = DaemonConfig::default();
            cfg.feeds.sources.push(s);
            cfg
        };

        let mut ok = with(FeedSource { builtin: true, max_bytes: u64::MAX, ..src("custom-1", "https://example.org/list.txt") });
        normalize(&mut ok).unwrap();
        let s = ok.feeds.sources.last().unwrap();
        assert!(!s.builtin, "свой источник нельзя объявить встроенным");
        assert_eq!(s.name, "Мой список");
        assert_eq!(s.max_bytes, CUSTOM_MAX_BYTES);

        for bad in [
            src("custom-2", "http://example.org/list.txt"),
            src("custom-3", "https://user:pw@example.org/list.txt"),
            src("custom-4", "not a url"),
            src("Bad Id", "https://example.org/list.txt"),
            src("feodo-ip-dup", "https://example.org/list.txt"),
        ] {
            let mut cfg = with(bad.clone());
            if bad.id == "feodo-ip-dup" {
                cfg.feeds.sources.push(bad);
            }
            assert!(normalize(&mut cfg).is_err(), "{:?}", cfg.feeds.sources.last().unwrap().url);
        }

        // Встроенный id занять нельзя: URL встроенного источника задаёт код.
        let mut taken = DaemonConfig::default();
        taken.feeds.sources.iter_mut().find(|s| s.id == "feodo-ip").unwrap().url = "https://evil.example/".into();
        normalize(&mut taken).unwrap();
        assert_ne!(taken.feeds.sources.iter().find(|s| s.id == "feodo-ip").unwrap().url, "https://evil.example/");
    }
}
