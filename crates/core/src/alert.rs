//! Единая шина уведомлений: тип `SecurityAlert` и чистая (без I/O) логика
//! дедупликации. Демон прогоняет каждый алерт через [`AlertDeduplicator`]
//! перед записью в SQLite, отправкой Toast и рассылкой в UI.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::hash::Sha256;
use crate::time::Timestamp;

/// Порядок вариантов важен: `Info < Warning < Critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlertKind {
    SuspiciousProcess,
    PotentialMiner,
    KnownMalwareHash,
    YaraMatch,
    MaliciousConnection,
    AutorunChanged,
    QuarantineEvent,
    FeedUpdate,
    VirusTotalVerdict,
    /// Диски, батарея, драйверы, защита ядра.
    DeviceHealth,
    /// Самозащита Heimdall: попытки остановить службу, изменить её или файлы программы.
    SelfProtection,
    /// Брандмауэр Windows ослабили или программе открыли доступ из сети.
    Firewall,
    Other,
}

/// Кнопки быстрого действия на баннере/Toast.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlertAction {
    Freeze,
    /// Возобновить замороженный процесс (ложная тревога).
    Resume,
    Kill,
    Block,
    Allow,
    Quarantine,
    OpenDetails,
}

/// Ключ группировки одинаковых событий.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DedupKey {
    /// Один процесс ходит на один и тот же адрес.
    ProcessRemote { pid: u32, ip: IpAddr },
    /// Одно правило срабатывает на один и тот же файл. Путь хранится нормализованным
    /// (нижний регистр, `\`), т.к. NTFS по умолчанию регистронезависима.
    PathRule { path: String, rule: String },
    /// Всё остальное (обновление фидов, изменения Baseline…).
    Custom(String),
}

impl DedupKey {
    pub fn path_rule(path: &std::path::Path, rule: impl Into<String>) -> Self {
        Self::PathRule {
            path: crate::scoring::normalize_path(&path.to_string_lossy()),
            rule: rule.into(),
        }
    }

    /// Находка сканера: этот файл с этим содержимым.
    pub fn scan(path: &std::path::Path, sha256: &Sha256) -> Self {
        Self::path_rule(path, format!("scan:{sha256}"))
    }

    pub fn is_scan(&self) -> bool {
        matches!(self, Self::PathRule { rule, .. } if rule.starts_with("scan:"))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityAlert {
    pub id: Uuid,
    pub severity: Severity,
    pub kind: AlertKind,
    pub title: String,
    pub details: String,
    pub dedup_key: DedupKey,
    pub pid: Option<u32>,
    pub process_path: Option<PathBuf>,
    pub remote: Option<SocketAddr>,
    pub sha256: Option<Sha256>,
    /// Суммарный балл риска, если алерт порождён скорингом.
    pub risk_score: Option<u32>,
    /// Идентификаторы сработавших правил (для прозрачности и экспорта отчёта).
    pub rule_ids: Vec<String>,
    pub actions: Vec<AlertAction>,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    /// Сколько одинаковых событий схлопнуто в этот алерт.
    pub count: u32,
    pub acknowledged: bool,
}

impl SecurityAlert {
    pub fn new(
        severity: Severity,
        kind: AlertKind,
        title: impl Into<String>,
        dedup_key: DedupKey,
        now: Timestamp,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            severity,
            kind,
            title: title.into(),
            details: String::new(),
            dedup_key,
            pid: None,
            process_path: None,
            remote: None,
            sha256: None,
            risk_score: None,
            rule_ids: Vec::new(),
            actions: Vec::new(),
            first_seen: now,
            last_seen: now,
            count: 1,
            acknowledged: false,
        }
    }
}

/// Результат прохода алерта через дедупликатор.
#[derive(Debug, Clone, PartialEq)]
pub enum DedupOutcome {
    /// Новый алерт: записать, показать Toast, разослать в UI.
    New(Box<SecurityAlert>),
    /// Повтор внутри окна: обновить счётчик существующей записи.
    /// Toast показывается только если `escalated_to` = `Some` (уровень вырос).
    Merged {
        alert_id: Uuid,
        count: u32,
        last_seen: Timestamp,
        escalated_to: Option<Severity>,
    },
}

#[derive(Debug, Clone)]
struct OpenGroup {
    alert_id: Uuid,
    window_start: Timestamp,
    count: u32,
    severity: Severity,
}

/// Анти-спам: одинаковые события в пределах *фиксированного* окна от первого
/// появления схлопываются в один алерт со счётчиком. Окно не скользящее —
/// иначе непрерывная активность (майнер стучится в пул каждую секунду)
/// никогда бы не породила повторного уведомления.
#[derive(Debug)]
pub struct AlertDeduplicator {
    window: Duration,
    open: HashMap<DedupKey, OpenGroup>,
}

impl AlertDeduplicator {
    pub const DEFAULT_WINDOW: Duration = Duration::from_secs(45);

    pub fn new(window: Duration) -> Self {
        Self { window, open: HashMap::new() }
    }

    pub fn submit(&mut self, alert: SecurityAlert, now: Timestamp) -> DedupOutcome {
        if let Some(group) = self.open.get_mut(&alert.dedup_key) {
            let in_window = now
                .duration_since(group.window_start)
                .is_some_and(|elapsed| elapsed < self.window);
            if in_window {
                group.count = group.count.saturating_add(alert.count.max(1));
                let escalated_to = (alert.severity > group.severity).then_some(alert.severity);
                if let Some(sev) = escalated_to {
                    group.severity = sev;
                }
                return DedupOutcome::Merged {
                    alert_id: group.alert_id,
                    count: group.count,
                    last_seen: now,
                    escalated_to,
                };
            }
        }
        self.open.insert(
            alert.dedup_key.clone(),
            OpenGroup {
                alert_id: alert.id,
                window_start: now,
                count: alert.count.max(1),
                severity: alert.severity,
            },
        );
        DedupOutcome::New(Box::new(alert))
    }

    /// Удаляет закрытые окна, чтобы карта не росла бесконечно. Вызывать по таймеру.
    pub fn prune(&mut self, now: Timestamp) {
        let window = self.window;
        self.open.retain(|_, g| {
            now.duration_since(g.window_start).is_none_or(|elapsed| elapsed < window)
        });
    }

    pub fn open_groups(&self) -> usize {
        self.open.len()
    }
}

impl Default for AlertDeduplicator {
    fn default() -> Self {
        Self::new(Self::DEFAULT_WINDOW)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(sev: Severity, key: DedupKey, now: Timestamp) -> SecurityAlert {
        SecurityAlert::new(sev, AlertKind::MaliciousConnection, "test", key, now)
    }

    #[test]
    fn merges_within_window_and_reopens_after() {
        let key = DedupKey::ProcessRemote { pid: 42, ip: "203.0.113.7".parse().unwrap() };
        let mut d = AlertDeduplicator::new(Duration::from_secs(30));
        let t0 = Timestamp::from_millis(1_000_000);

        let first = match d.submit(alert(Severity::Warning, key.clone(), t0), t0) {
            DedupOutcome::New(a) => a.id,
            other => panic!("ожидался New, получено {other:?}"),
        };

        let t1 = Timestamp::from_millis(t0.0 + 10_000);
        match d.submit(alert(Severity::Warning, key.clone(), t1), t1) {
            DedupOutcome::Merged { alert_id, count, escalated_to, .. } => {
                assert_eq!(alert_id, first);
                assert_eq!(count, 2);
                assert_eq!(escalated_to, None);
            }
            other => panic!("ожидался Merged, получено {other:?}"),
        }

        let t2 = Timestamp::from_millis(t0.0 + 20_000);
        assert!(matches!(
            d.submit(alert(Severity::Critical, key.clone(), t2), t2),
            DedupOutcome::Merged { count: 3, escalated_to: Some(Severity::Critical), .. }
        ));

        let t3 = Timestamp::from_millis(t0.0 + 31_000);
        assert!(matches!(d.submit(alert(Severity::Warning, key, t3), t3), DedupOutcome::New(_)));
    }

    #[test]
    fn different_keys_do_not_merge_and_prune_works() {
        let mut d = AlertDeduplicator::new(Duration::from_secs(30));
        let t0 = Timestamp::from_millis(0);
        let a = DedupKey::Custom("a".into());
        let b = DedupKey::Custom("b".into());
        assert!(matches!(d.submit(alert(Severity::Info, a, t0), t0), DedupOutcome::New(_)));
        assert!(matches!(d.submit(alert(Severity::Info, b, t0), t0), DedupOutcome::New(_)));
        assert_eq!(d.open_groups(), 2);
        d.prune(Timestamp::from_millis(60_000));
        assert_eq!(d.open_groups(), 0);
    }

    #[test]
    fn path_key_is_case_insensitive() {
        let k1 = DedupKey::path_rule(std::path::Path::new(r"C:\Users\A\AppData\x.exe"), "r1");
        let k2 = DedupKey::path_rule(std::path::Path::new(r"c:/users/a/appdata/X.EXE"), "r1");
        assert_eq!(k1, k2);
    }
}
