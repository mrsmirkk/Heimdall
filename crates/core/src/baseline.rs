//! Baseline автозагрузки: снимок «чистого» состояния и вычисление разницы.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::hash::Sha256;
use crate::process::SignatureStatus;
use crate::time::Timestamp;

/// Где живёт точка автозапуска.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AutorunLocation {
    /// Ключ реестра, например `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`.
    Registry { key: String },
    /// Папка Startup (общая или пользовательская).
    StartupFolder { path: String },
    /// Задача Планировщика заданий (полный путь задачи, `\Microsoft\...`).
    ScheduledTask,
    /// Служба Windows (на перспективу).
    Service,
}

/// Класс точки автозапуска — единица полноты снимка: без прав администратора
/// задачи Планировщика не читаются, и это не значит, что их «удалили».
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AutorunClass {
    Registry,
    StartupFolder,
    ScheduledTask,
    Service,
}

impl AutorunClass {
    pub const ALL: [AutorunClass; 4] = [Self::Registry, Self::StartupFolder, Self::ScheduledTask, Self::Service];
}

impl AutorunLocation {
    pub fn class(&self) -> AutorunClass {
        match self {
            Self::Registry { .. } => AutorunClass::Registry,
            Self::StartupFolder { .. } => AutorunClass::StartupFolder,
            Self::ScheduledTask => AutorunClass::ScheduledTask,
            Self::Service => AutorunClass::Service,
        }
    }
}

/// Результат обхода точек автозапуска.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutorunSnapshot {
    pub entries: Vec<AutorunEntry>,
    /// Классы, которые не удалось прочитать целиком (нет прав, ошибка доступа).
    pub unavailable: Vec<AutorunClass>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutorunEntry {
    pub location: AutorunLocation,
    /// Имя значения реестра / имя файла / путь задачи / имя службы.
    pub name: String,
    /// Командная строка, как она записана в точке автозапуска.
    pub command: String,
    /// Разрешённый путь к исполняемому файлу, если удалось выделить его из `command`.
    pub image_path: Option<String>,
    pub sha256: Option<Sha256>,
    pub signature: SignatureStatus,
}

impl AutorunEntry {
    /// Уникальный ключ записи внутри снимка.
    pub fn key(&self) -> (AutorunLocation, String) {
        (self.location.clone(), self.name.to_lowercase())
    }
}

/// Изменение относительно эталона — показывается как «было → стало».
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BaselineDiff {
    Added { entry: AutorunEntry, detected_at: Timestamp },
    Removed { entry: AutorunEntry, detected_at: Timestamp },
    Modified { before: AutorunEntry, after: AutorunEntry, detected_at: Timestamp },
}

impl BaselineDiff {
    /// Сравнивает эталонный и текущий снимки. Порядок результата детерминирован.
    pub fn compute(baseline: &[AutorunEntry], current: &[AutorunEntry], now: Timestamp) -> Vec<Self> {
        let old: BTreeMap<_, _> = baseline.iter().map(|e| (e.key(), e)).collect();
        let new: BTreeMap<_, _> = current.iter().map(|e| (e.key(), e)).collect();
        let mut out = Vec::new();

        for (key, before) in &old {
            match new.get(key) {
                None => out.push(Self::Removed { entry: (*before).clone(), detected_at: now }),
                // Хеш, появившийся там, где раньше файл не читался (другие права), —
                // не изменение: сравниваем хеши, только если известны оба.
                Some(after)
                    if after.command != before.command
                        || (before.sha256.is_some() && after.sha256.is_some() && after.sha256 != before.sha256) =>
                {
                    out.push(Self::Modified {
                        before: (*before).clone(),
                        after: (*after).clone(),
                        detected_at: now,
                    })
                }
                Some(_) => {}
            }
        }
        for (key, after) in &new {
            if !old.contains_key(key) {
                out.push(Self::Added { entry: (*after).clone(), detected_at: now });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, cmd: &str) -> AutorunEntry {
        AutorunEntry {
            location: AutorunLocation::Registry {
                key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            },
            name: name.into(),
            command: cmd.into(),
            image_path: None,
            sha256: None,
            signature: SignatureStatus::Unknown,
        }
    }

    #[test]
    fn detects_added_removed_modified() {
        let now = Timestamp::from_millis(1);
        let base = vec![entry("OneDrive", "onedrive.exe /background"), entry("Old", "old.exe")];
        let cur = vec![
            entry("onedrive", r"C:\Users\x\AppData\Roaming\evil.exe"),
            entry("Updater", "upd.exe"),
        ];
        let diff = BaselineDiff::compute(&base, &cur, now);
        assert_eq!(diff.len(), 3);
        assert!(diff.iter().any(|d| matches!(d, BaselineDiff::Modified { .. })));
        assert!(diff.iter().any(|d| matches!(d, BaselineDiff::Removed { entry, .. } if entry.name == "Old")));
        assert!(diff.iter().any(|d| matches!(d, BaselineDiff::Added { entry, .. } if entry.name == "Updater")));
    }

    #[test]
    fn hash_becoming_known_is_not_a_change() {
        let mut after = entry("Svc", "svc.exe");
        after.sha256 = Some(Sha256([1; 32]));
        let before = entry("Svc", "svc.exe");
        assert!(BaselineDiff::compute(&[before], &[after.clone()], Timestamp(1)).is_empty());

        let mut replaced = after.clone();
        replaced.sha256 = Some(Sha256([2; 32]));
        assert_eq!(BaselineDiff::compute(&[after], &[replaced], Timestamp(1)).len(), 1);
    }
}
