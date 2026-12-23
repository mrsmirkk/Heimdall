//! Язык сообщений службы: события, ошибки, отчёты о состоянии.
//!
//! Служба пишет на языке последнего подключившегося интерфейса и запоминает
//! его в `language` в каталоге данных — чтобы события до запуска интерфейса
//! (при загрузке Windows) были на том же языке. Без сохранённого выбора —
//! язык Windows: русский для ru/uk/be, иначе английский.
//! Уже записанные события остаются на том языке, на котором созданы.

use heimdall_core::i18n::{self, Lang};

use crate::paths::DataPaths;

const FILE: &str = "language";

fn parse(s: &str) -> Option<Lang> {
    match s.trim() {
        "ru" => Some(Lang::Ru),
        "en" => Some(Lang::En),
        _ => None,
    }
}

pub fn init(paths: &DataPaths) {
    let saved = std::fs::read_to_string(paths.root.join(FILE)).ok().and_then(|s| parse(&s));
    i18n::set(saved.unwrap_or_else(|| i18n::detect_system(false)));
}

/// Язык интерфейса: сразу для новых сообщений и на будущие запуски.
pub fn apply(paths: &DataPaths, lang: Lang) {
    if i18n::current() == lang && paths.root.join(FILE).exists() {
        return;
    }
    i18n::set(lang);
    let _ = std::fs::write(paths.root.join(FILE), if lang == Lang::En { "en" } else { "ru" });
    tracing::info!(?lang, "язык сообщений службы");
}

#[cfg(test)]
mod tests {
    #[test]
    fn saved_value_parses() {
        assert_eq!(super::parse("en\n"), Some(super::Lang::En));
        assert_eq!(super::parse("ru"), Some(super::Lang::Ru));
        assert_eq!(super::parse("de"), None);
    }
}
