//! Форматирование значений для экранов: байты, время, подписи, адреса.

use std::time::Duration;

use heimdall_core::alert::{AlertKind, Severity};
use heimdall_core::baseline::AutorunLocation;
use heimdall_core::config::ScoringConfig;
use heimdall_core::network::{ConnectionState, Protocol};
use heimdall_core::process::SignatureStatus;
use heimdall_core::scoring::RiskLevel;
use heimdall_core::time::Timestamp;

pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
    let mut v = n as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    if unit == 0 { format!("{n} {}", UNITS[0]) } else { format!("{v:.1} {}", UNITS[unit]) }
}

/// Целое с неразрывными пробелами между разрядами: «12 431».
pub fn count(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 * 2);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push('\u{00A0}');
        }
        out.push(ch);
    }
    out
}

pub fn duration(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..60 => format!("{s} с"),
        60..3600 => format!("{} мин", s / 60),
        3600..86400 => format!("{} ч {} мин", s / 3600, s % 3600 / 60),
        _ => format!("{} д {} ч", s / 86400, s % 86400 / 3600),
    }
}

/// «5 мин назад» относительно `now`; будущее время (сбитые часы) — «только что».
pub fn ago(t: Timestamp, now: Timestamp) -> String {
    match now.duration_since(t) {
        Some(d) if d.as_secs() >= 5 => format!("{} назад", duration(d)),
        _ => "только что".into(),
    }
}

pub fn signature(s: &SignatureStatus) -> String {
    let text = s.to_string();
    let mut chars = text.chars();
    chars.next().map(|first| first.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

pub fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Info => "Инфо",
        Severity::Warning => "Внимание",
        Severity::Critical => "Критично",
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
        RiskLevel::Clean => "Чисто",
        RiskLevel::Suspicious => "Подозрительно",
        RiskLevel::Dangerous => "Опасно",
        RiskLevel::Critical => "Критично",
    }
}

pub fn alert_kind(k: AlertKind) -> &'static str {
    match k {
        AlertKind::SuspiciousProcess => "Подозрительный процесс",
        AlertKind::PotentialMiner => "Возможный майнер",
        AlertKind::KnownMalwareHash => "Известный вредонос",
        AlertKind::YaraMatch => "Совпадение YARA",
        AlertKind::MaliciousConnection => "Вредоносное соединение",
        AlertKind::AutorunChanged => "Автозагрузка",
        AlertKind::QuarantineEvent => "Карантин",
        AlertKind::FeedUpdate => "Фиды",
        AlertKind::VirusTotalVerdict => "VirusTotal",
        AlertKind::Other => "Прочее",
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
        ConnectionState::Listen => "Ожидание",
        ConnectionState::SynSent => "Соединение",
        ConnectionState::Established => "Установлено",
        ConnectionState::CloseWait => "Закрытие",
        ConnectionState::TimeWait => "TIME_WAIT",
        ConnectionState::Closed => "Закрыто",
        ConnectionState::Stateless | ConnectionState::Other => "—",
    }
}

pub fn autorun_location(l: &AutorunLocation) -> String {
    match l {
        AutorunLocation::Registry { key } => format!("Реестр: {key}"),
        AutorunLocation::StartupFolder { path } => format!("Папка автозагрузки: {path}"),
        AutorunLocation::ScheduledTask => "Планировщик заданий".into(),
        AutorunLocation::Service => "Служба".into(),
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
    fn formats_bytes() {
        assert_eq!(bytes(512), "512 Б");
        assert_eq!(bytes(1536), "1.5 КБ");
        assert_eq!(bytes(3 * 1024 * 1024 * 1024), "3.0 ГБ");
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
