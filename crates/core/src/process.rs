use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::hash::Sha256;
use crate::time::Timestamp;

use crate::i18n::t;
use crate::tr;
/// Результат проверки цифровой подписи (Authenticode на Windows).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureStatus {
    /// Подпись валидна, цепочка доверена.
    Valid { signer: String },
    /// Подпись есть, но не прошла проверку (подделка, отозванный/просроченный сертификат).
    Invalid { reason: String },
    /// Файл не подписан.
    Unsigned,
    /// Проверка ещё не выполнялась или файл недоступен.
    Unknown,
}

/// Человекочитаемый вид для UI и текстов тревог.
impl std::fmt::Display for SignatureStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Valid { signer } => write!(f, "{}", tr!("подписан: {signer}", "signed: {signer}")),
            Self::Invalid { reason } => write!(f, "{}", tr!("подпись недействительна: {reason}", "invalid signature: {reason}")),
            Self::Unsigned => f.write_str(t("без подписи", "unsigned")),
            Self::Unknown => f.write_str(t("подпись не проверена", "signature not checked")),
        }
    }
}

impl SignatureStatus {
    pub fn is_trusted(&self) -> bool {
        matches!(self, Self::Valid { .. })
    }
}

/// Снимок процесса. Собирается демоном периодически; поля, вычисление которых
/// дорого (хеш, подпись), заполняются лениво и кешируются по `(путь, размер, mtime)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    /// Имя образа, например `svchost.exe`.
    pub name: String,
    /// Полный путь к бинарнику. `None` для защищённых процессов (PPL), куда даже
    /// `SYSTEM` не получает `PROCESS_QUERY_LIMITED_INFORMATION`.
    pub exe_path: Option<PathBuf>,
    pub cmdline: Option<String>,
    /// Учётная запись владельца (`DOMAIN\user`).
    pub user: Option<String>,
    pub started_at: Option<Timestamp>,
    /// Загрузка CPU в процентах от *всей* машины (0–100).
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub thread_count: u32,
    pub signature: SignatureStatus,
    pub sha256: Option<Sha256>,
    /// Есть ли у процесса видимое окно верхнего уровня (для эвристики майнеров).
    pub has_visible_window: Option<bool>,
    /// Сеть: принято и отправлено, байт в секунду за последний интервал опроса.
    /// Ноль — трафика нет или счётчики недоступны (служба без прав на ETW).
    #[serde(default)]
    pub net_rx_bps: u64,
    #[serde(default)]
    pub net_tx_bps: u64,
}

impl ProcessInfo {
    /// Минимальный конструктор для тестов и для процессов, о которых известны только PID и имя.
    pub fn new(pid: u32, name: impl Into<String>) -> Self {
        Self {
            pid,
            parent_pid: None,
            name: name.into(),
            exe_path: None,
            cmdline: None,
            user: None,
            started_at: None,
            cpu_percent: 0.0,
            memory_bytes: 0,
            thread_count: 0,
            signature: SignatureStatus::Unknown,
            sha256: None,
            has_visible_window: None,
            net_rx_bps: 0,
            net_tx_bps: 0,
        }
    }
}
