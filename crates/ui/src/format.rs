//! Форматирование значений для экранов: байты, время, подписи, адреса.

use std::time::Duration;

use heimdall_core::alert::{AlertKind, Severity};
use heimdall_core::baseline::AutorunLocation;
use heimdall_core::config::ScoringConfig;
use heimdall_core::network::{ConnectionState, Protocol};
use heimdall_core::process::SignatureStatus;
use heimdall_core::scoring::RiskLevel;
use heimdall_core::time::Timestamp;

use heimdall_core::i18n::t;
use heimdall_core::tr;
fn units() -> [&'static str; 5] {
    if heimdall_core::i18n::is_en() { ["B", "KB", "MB", "GB", "TB"] } else { ["Б", "КБ", "МБ", "ГБ", "ТБ"] }
}

pub fn bytes(n: u64) -> String {
    let units = units();
    let mut v = n as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < units.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    if unit == 0 { format!("{n} {}", units[0]) } else { format!("{v:.1} {}", units[unit]) }
}

/// Объём носителя в десятичных единицах, как на коробке: «1 ТБ», «512 ГБ», «18.2 ТБ».
pub fn disk_size(n: u64) -> String {
    let units = units();
    let mut v = n as f64;
    let mut unit = 0;
    while v >= 1000.0 && unit < units.len() - 1 {
        v /= 1000.0;
        unit += 1;
    }
    if unit == 0 || v >= 100.0 || (v - v.round()).abs() < 0.05 {
        format!("{:.0} {}", v, units[unit])
    } else {
        format!("{v:.1} {}", units[unit])
    }
}

/// Скорость: «0 КБ/с», «850 Б/с», «12 КБ/с», «1.4 МБ/с».
pub fn rate(bps: u64) -> String {
    match bps {
        0 => t("0 КБ/с", "0 KB/s").into(),
        1..1024 => tr!("{bps} Б/с", "{bps} B/s"),
        1024..1_048_576 => tr!("{} КБ/с", "{} KB/s", bps / 1024),
        _ => tr!("{:.1} МБ/с", "{:.1} MB/s", bps as f64 / 1_048_576.0),
    }
}

/// Целое с разделением разрядов: «12 431» (неразрывный пробел), по-английски «12,431».
pub fn count(n: u64) -> String {
    let digits = n.to_string();
    let sep = if heimdall_core::i18n::is_en() { ',' } else { '\u{00A0}' };
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 * 2);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(sep);
        }
        out.push(ch);
    }
    out
}

pub fn duration(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..60 => tr!("{s} с", "{s} s"),
        60..3600 => tr!("{} мин", "{} min", s / 60),
        3600..86400 => tr!("{} ч {} мин", "{} h {} min", s / 3600, s % 3600 / 60),
        _ => tr!("{} д {} ч", "{} d {} h", s / 86400, s % 86400 / 3600),
    }
}

/// Точная длительность для отчётов: «45 с», «1 мин 15 с», «2 ч 5 мин».
pub fn duration_full(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..60 => tr!("{s} с", "{s} s"),
        60..3600 if s.is_multiple_of(60) => tr!("{} мин", "{} min", s / 60),
        60..3600 => tr!("{} мин {} с", "{} min {} s", s / 60, s % 60),
        _ => duration(d),
    }
}

/// «5 мин назад» относительно `now`; будущее время (сбитые часы) — «только что».
pub fn ago(t: Timestamp, now: Timestamp) -> String {
    match now.duration_since(t) {
        Some(d) if d.as_secs() >= 5 => tr!("{} назад", "{} ago", duration(d)),
        _ => heimdall_core::i18n::t("только что", "just now").into(),
    }
}

/// Местные дата и время: «20.12.2026 13:15», по-английски «2026-12-20 13:15»
/// (порядок «месяц/день» у разных стран свой, ISO читается однозначно).
pub fn datetime(t: Timestamp) -> String {
    let (y, mo, d, h, mi) = local_parts(t);
    tr!("{d:02}.{mo:02}.{y} {h:02}:{mi:02}", "{y}-{mo:02}-{d:02} {h:02}:{mi:02}")
}

/// «13:15» сегодня, «вчера 13:15», иначе дата и время.
pub fn when(t: Timestamp, now: Timestamp) -> String {
    let (y, mo, d, h, mi) = local_parts(t);
    let today = local_parts(now);
    let yesterday = local_parts(Timestamp(now.0 - 86_400_000));
    if (y, mo, d) == (today.0, today.1, today.2) {
        tr!("сегодня {h:02}:{mi:02}", "today {h:02}:{mi:02}")
    } else if (y, mo, d) == (yesterday.0, yesterday.1, yesterday.2) {
        tr!("вчера {h:02}:{mi:02}", "yesterday {h:02}:{mi:02}")
    } else {
        datetime(t)
    }
}

/// Год, месяц, день, час, минута в местном часовом поясе (вне Windows — UTC).
fn local_parts(t: Timestamp) -> (i64, u32, u32, u32, u32) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
        use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
        // Миллисекунды Unix → интервалы по 100 нс от 1601 года.
        let ticks = (t.0.max(0) as u64 + 11_644_473_600_000) * 10_000;
        let ft = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
        // SAFETY: SYSTEMTIME — простая структура из u16, нули допустимы.
        let mut utc: SYSTEMTIME = unsafe { std::mem::zeroed() };
        let mut local = utc;
        // SAFETY: указатели на живые локальные структуры; null — текущий часовой пояс.
        let ok = unsafe {
            FileTimeToSystemTime(&ft, &mut utc) != 0 && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) != 0
        };
        if ok {
            return (
                i64::from(local.wYear),
                u32::from(local.wMonth),
                u32::from(local.wDay),
                u32::from(local.wHour),
                u32::from(local.wMinute),
            );
        }
    }
    utc_parts(t)
}

/// Разбор времени UTC без внешних зависимостей (алгоритм civil_from_days).
fn utc_parts(t: Timestamp) -> (i64, u32, u32, u32, u32) {
    let secs = t.0.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, (rem / 3600) as u32, (rem % 3600 / 60) as u32)
}

/// Имя задания планировщика без папок: `\\SoftLanding\\S-1-5-…\\Task` → `Task`.
/// Имена не из планировщика (без ведущей `\\`) возвращаются как есть.
pub fn task_leaf(name: &str) -> &str {
    if !name.starts_with('\\') {
        return name;
    }
    name.trim_end_matches('\\').rsplit('\\').next().filter(|s| !s.is_empty()).unwrap_or(name)
}

/// Папка задания планировщика: `\\SoftLanding\\S-1-5-…\\`; `None` — задание в корне или не задание.
pub fn task_folder(name: &str) -> Option<&str> {
    let leaf = task_leaf(name);
    if leaf.len() == name.len() {
        return None;
    }
    let folder = &name[..name.trim_end_matches('\\').len() - leaf.len()];
    (folder != "\\").then_some(folder)
}

/// Заголовок события для списка: путь задания планировщика в конце сокращается до имени.
pub fn compact_title(title: &str) -> String {
    match title.split_once(": \\") {
        // Хвост берётся вместе с ведущей «\», как у имени задания.
        Some((head, _)) => format!("{head}: {}", task_leaf(&title[head.len() + 2..])),
        None => title.to_owned(),
    }
}

pub fn signature(s: &SignatureStatus) -> String {
    let text = s.to_string();
    let mut chars = text.chars();
    chars.next().map(|first| first.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

pub fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Info => t("Инфо", "Info"),
        Severity::Warning => t("Внимание", "Warning"),
        Severity::Critical => t("Критично", "Critical"),
    }
}

/// Уровень по порогам демона (те же правила, что в `scoring`).
pub fn risk_level(score: u32, cfg: &ScoringConfig) -> RiskLevel {
    if score >= cfg.critical_threshold {
        RiskLevel::Critical
    } else if score >= cfg.dangerous_threshold {
        RiskLevel::Dangerous
    } else if score >= cfg.suspicious_threshold {
        RiskLevel::Suspicious
    } else {
        RiskLevel::Clean
    }
}

pub fn risk_label(level: RiskLevel) -> &'static str {
    match level {
        RiskLevel::Clean => t("Чисто", "Clean"),
        RiskLevel::Suspicious => t("Подозрительно", "Suspicious"),
        RiskLevel::Dangerous => t("Опасно", "Dangerous"),
        RiskLevel::Critical => t("Критично", "Critical"),
    }
}

pub fn alert_kind(k: AlertKind) -> &'static str {
    match k {
        AlertKind::SuspiciousProcess => t("Подозрительный процесс", "Suspicious process"),
        AlertKind::PotentialMiner => t("Возможный майнер", "Possible miner"),
        AlertKind::KnownMalwareHash => t("Известный вредонос", "Known malware"),
        AlertKind::YaraMatch => t("Совпадение YARA", "YARA match"),
        AlertKind::MaliciousConnection => t("Вредоносное соединение", "Malicious connection"),
        AlertKind::AutorunChanged => t("Автозагрузка", "Autorun"),
        AlertKind::QuarantineEvent => t("Карантин", "Quarantine"),
        AlertKind::FeedUpdate => t("Фиды", "Feeds"),
        AlertKind::VirusTotalVerdict => "VirusTotal",
        AlertKind::DeviceHealth => t("Здоровье устройства", "Device health"),
        AlertKind::SelfProtection => t("Самозащита", "Self-protection"),
        AlertKind::Firewall => t("Брандмауэр Windows", "Windows Firewall"),
        AlertKind::Other => t("Прочее", "Other"),
    }
}

pub fn protocol(p: Protocol) -> &'static str {
    match p {
        Protocol::Tcp => "TCP",
        Protocol::Udp => "UDP",
    }
}

pub fn conn_state(s: ConnectionState) -> &'static str {
    match s {
        ConnectionState::Listen => t("Ожидание", "Listening"),
        ConnectionState::SynSent => t("Соединение", "Connecting"),
        ConnectionState::Established => t("Установлено", "Established"),
        ConnectionState::CloseWait => t("Закрытие", "Closing"),
        ConnectionState::TimeWait => "TIME_WAIT",
        ConnectionState::Closed => t("Закрыто", "Closed"),
        ConnectionState::Stateless | ConnectionState::Other => "—",
    }
}

pub fn autorun_location(l: &AutorunLocation) -> String {
    match l {
        AutorunLocation::Registry { key } => tr!("Реестр: {key}", "Registry: {key}"),
        AutorunLocation::StartupFolder { path } => tr!("Папка автозагрузки: {path}", "Startup folder: {path}"),
        AutorunLocation::ScheduledTask => t("Планировщик заданий", "Task Scheduler").into(),
        AutorunLocation::Service => t("Служба", "Service").into(),
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn counts_are_grouped() {
        assert_eq!(count(7), "7");
        assert_eq!(count(1786), "1\u{a0}786");
        assert_eq!(count(1234567), "1\u{a0}234\u{a0}567");
    }

    use super::*;

    #[test]
    fn english_units_digits_and_labels() {
        use heimdall_core::i18n::{with_lang, Lang};
        with_lang(Lang::En, || {
            assert_eq!(count(12_431), "12,431");
            assert_eq!(bytes(2048), "2.0 KB");
            assert_eq!(duration_full(Duration::from_secs(75)), "1 min 15 s");
            assert_eq!(severity(Severity::Critical), "Critical");
            assert_eq!(heimdall_core::i18n::plural_form(1, "file", "files", "files"), "file");
            assert_eq!(heimdall_core::i18n::plural_form(3, "file", "files", "files"), "files");
        });
        assert_eq!(count(12_431), "12\u{00A0}431");
        assert_eq!(bytes(2048), "2.0 КБ");
    }

    #[test]
    fn full_durations() {
        use std::time::Duration;
        assert_eq!(duration_full(Duration::from_secs(45)), "45 с");
        assert_eq!(duration_full(Duration::from_secs(75)), "1 мин 15 с");
        assert_eq!(duration_full(Duration::from_secs(120)), "2 мин");
    }

    #[test]
    fn formats_bytes() {
        assert_eq!(bytes(512), "512 Б");
        assert_eq!(bytes(1536), "1.5 КБ");
        assert_eq!(bytes(3 * 1024 * 1024 * 1024), "3.0 ГБ");
        assert_eq!(disk_size(1_024_209_543_168), "1 ТБ");
        assert_eq!(disk_size(2_000_398_934_016), "2 ТБ");
        assert_eq!(disk_size(18_225_744_384_000), "18.2 ТБ");
        assert_eq!(disk_size(512_110_190_592), "512 ГБ");
    }

    #[test]
    fn formats_relative_time() {
        let now = Timestamp::from_millis(10_000_000);
        assert_eq!(ago(Timestamp::from_millis(9_999_000), now), "только что");
        assert_eq!(ago(Timestamp::from_millis(now.0 - 120_000), now), "2 мин назад");
        assert_eq!(ago(Timestamp::from_millis(now.0 + 60_000), now), "только что");
        assert_eq!(duration(Duration::from_secs(3 * 3600 + 5 * 60)), "3 ч 5 мин");
    }

    #[test]
    fn signature_is_human_readable() {
        assert_eq!(signature(&SignatureStatus::Valid { signer: "Microsoft Windows".into() }), "Подписан: Microsoft Windows");
        assert_eq!(signature(&SignatureStatus::Unsigned), "Без подписи");
    }

    #[test]
    fn risk_thresholds() {
        let cfg = ScoringConfig::default();
        assert_eq!(risk_level(0, &cfg), RiskLevel::Clean);
        assert_eq!(risk_level(cfg.suspicious_threshold, &cfg), RiskLevel::Suspicious);
        assert_eq!(risk_level(cfg.dangerous_threshold, &cfg), RiskLevel::Dangerous);
        assert_eq!(risk_level(cfg.critical_threshold + 50, &cfg), RiskLevel::Critical);
    }
}
