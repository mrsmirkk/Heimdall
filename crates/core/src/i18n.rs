//! Язык интерфейса и сообщений: русский или английский.
//!
//! Строки пишутся парами прямо в коде — `t("Русский", "English")` и
//! `tr!("Проверено {n}", "Checked {n}")` — так перевод лежит рядом со смыслом
//! и проверяется компилятором (аргументы `format!` у обоих вариантов общие).
//!
//! Язык процесса — глобальный: интерфейс берёт его из своих настроек, служба —
//! от последнего подключившегося интерфейса (до этого — язык системы).
//! По умолчанию (и в тестах) — русский.

use std::sync::atomic::{AtomicU8, Ordering};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Lang {
    #[default]
    Ru,
    En,
}

impl Lang {
    /// Русский — для русского, украинского и белорусского; иначе английский.
    /// Принимает тег BCP 47 (`ru-RU`, `uk`, `be-BY`, `en-US`) или POSIX (`ru_RU.UTF-8`).
    pub fn from_locale(tag: &str) -> Self {
        let primary: String = tag.trim().chars().take_while(|c| c.is_ascii_alphabetic()).collect::<String>().to_ascii_lowercase();
        match primary.as_str() {
            "ru" | "uk" | "be" | "rus" | "ukr" | "bel" => Lang::Ru,
            _ => Lang::En,
        }
    }

    /// По основному языку Windows (младшие 10 бит LANGID).
    pub fn from_langid(langid: u16) -> Self {
        match langid & 0x3ff {
            0x19 /* русский */ | 0x22 /* украинский */ | 0x23 /* белорусский */ => Lang::Ru,
            _ => Lang::En,
        }
    }

    /// Название языка на нём самом.
    pub fn native_name(self) -> &'static str {
        match self {
            Lang::Ru => "Русский",
            Lang::En => "English",
        }
    }
}

/// Выбор языка в настройках интерфейса.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum LanguagePref {
    /// По языку Windows: русский для ru/uk/be, иначе английский.
    #[default]
    System,
    Russian,
    English,
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

thread_local! {
    /// Язык только для этого потока (тесты идут параллельно и не должны мешать друг другу).
    static THREAD: std::cell::Cell<Option<Lang>> = const { std::cell::Cell::new(None) };
}

/// Выполнить `f` с языком `lang` в текущем потоке.
pub fn with_lang<R>(lang: Lang, f: impl FnOnce() -> R) -> R {
    let prev = THREAD.with(|c| c.replace(Some(lang)));
    let r = f();
    THREAD.with(|c| c.set(prev));
    r
}

pub fn set(lang: Lang) {
    CURRENT.store(matches!(lang, Lang::En) as u8, Ordering::Relaxed);
}

pub fn current() -> Lang {
    if is_en() { Lang::En } else { Lang::Ru }
}

#[inline]
pub fn is_en() -> bool {
    match THREAD.with(|c| c.get()) {
        Some(l) => l == Lang::En,
        None => CURRENT.load(Ordering::Relaxed) == 1,
    }
}

/// Строка на текущем языке.
#[inline]
pub fn t(ru: &'static str, en: &'static str) -> &'static str {
    if is_en() { en } else { ru }
}

/// Форма слова для числа: по-русски три формы (1 запись, 2 записи, 5 записей),
/// по-английски две (`one` для 1, иначе `many`).
pub fn plural_form<'a>(n: u64, one: &'a str, few: &'a str, many: &'a str) -> &'a str {
    if is_en() {
        return if n == 1 { one } else { many };
    }
    let (m10, m100) = (n % 10, n % 100);
    if m10 == 1 && m100 != 11 {
        one
    } else if (2..=4).contains(&m10) && !(12..=14).contains(&m100) {
        few
    } else {
        many
    }
}

/// `format!` на текущем языке: `tr!("Найдено {n}", "Found {n}")`, общие аргументы
/// после двух строк: `tr!("{} из {}", "{} of {}", a, b)`.
#[macro_export]
macro_rules! tr {
    ($ru:literal, $en:literal $(, $($arg:tt)*)?) => {
        if $crate::i18n::is_en() { format!($en $(, $($arg)*)?) } else { format!($ru $(, $($arg)*)?) }
    };
}

/// Разделение разрядов: «1 786» по-русски, «1,786» по-английски.
pub fn group_digits(n: u64) -> String {
    let s = n.to_string();
    let sep = if is_en() { ',' } else { '\u{202f}' };
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(sep);
        }
        out.push(ch);
    }
    out
}

/// Язык Windows для текущего пользователя (интерфейс) или системы (служба).
#[cfg(windows)]
pub fn detect_windows(user: bool) -> Lang {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetUserDefaultUILanguage() -> u16;
        fn GetSystemDefaultUILanguage() -> u16;
    }
    // SAFETY: функции без аргументов.
    let id = unsafe { if user { GetUserDefaultUILanguage() } else { GetSystemDefaultUILanguage() } };
    Lang::from_langid(id)
}

/// Язык системы: на Windows — язык интерфейса, иначе `LC_ALL`/`LC_MESSAGES`/`LANG`.
pub fn detect_system(user: bool) -> Lang {
    #[cfg(windows)]
    {
        detect_windows(user)
    }
    #[cfg(not(windows))]
    {
        let _ = user;
        ["LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .find_map(|v| std::env::var(v).ok().filter(|s| !s.is_empty()))
            .map(|s| Lang::from_locale(&s))
            .unwrap_or(Lang::En)
    }
}

impl LanguagePref {
    pub fn resolve(self) -> Lang {
        match self {
            LanguagePref::System => detect_system(true),
            LanguagePref::Russian => Lang::Ru,
            LanguagePref::English => Lang::En,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn russian_for_ru_uk_be_and_english_otherwise() {
        for tag in ["ru-RU", "ru", "uk-UA", "be-BY", "ru_RU.UTF-8", "UK"] {
            assert_eq!(Lang::from_locale(tag), Lang::Ru, "{tag}");
        }
        for tag in ["en-US", "de-DE", "kk-KZ", "pl", "", "C.UTF-8"] {
            assert_eq!(Lang::from_locale(tag), Lang::En, "{tag}");
        }
        assert_eq!(Lang::from_langid(0x0419), Lang::Ru); // ru-RU
        assert_eq!(Lang::from_langid(0x0422), Lang::Ru); // uk-UA
        assert_eq!(Lang::from_langid(0x0423), Lang::Ru); // be-BY
        assert_eq!(Lang::from_langid(0x0409), Lang::En); // en-US
        assert_eq!(Lang::from_langid(0x043f), Lang::En); // kk-KZ
    }

    #[test]
    fn plurals_and_digits_follow_the_language() {
        let words = |n| plural_form(n, "запись", "записи", "записей");
        assert_eq!([words(1), words(3), words(5), words(21), words(12)], ["запись", "записи", "записей", "запись", "записей"]);
        assert_eq!(group_digits(1786), "1\u{202f}786");
        let (r, g, s) = with_lang(Lang::En, || {
            let en = |n| plural_form(n, "record", "records", "records");
            ([en(1), en(3), en(21), t("да", "yes")], group_digits(1_234_567), tr!("найдено {}", "found {}", 2))
        });
        assert_eq!(current(), Lang::Ru);
        assert_eq!(r, ["record", "records", "records", "yes"]);
        assert_eq!(g, "1,234,567");
        assert_eq!(s, "found 2");
    }
}
