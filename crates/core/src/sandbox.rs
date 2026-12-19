//! Контракт песочницы. Реализация для Windows Sandbox (`.wsb`) живёт в демоне
//! под фичей `sandbox`; под Linux можно будет подставить bubblewrap/firejail.
//!
//! Трейт синхронный и dyn-совместимый: запуск песочницы — редкая и долгая операция,
//! демон вызывает его через `tokio::task::spawn_blocking`.

use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::hash::Sha256;
use crate::time::Timestamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxNetwork {
    /// Сеть полностью отключена (по умолчанию).
    Disabled,
    /// Сеть включена — только по явному выбору пользователя.
    Enabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxRequest {
    /// Анализируемый файл. Демон копирует его в отдельную папку, которая
    /// монтируется в песочницу **только для чтения**.
    pub sample: PathBuf,
    pub sha256: Sha256,
    pub network: SandboxNetwork,
    /// Жёсткий лимит времени жизни песочницы.
    pub timeout: Duration,
    pub arguments: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxReport {
    pub sha256: Sha256,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
    pub timed_out: bool,
    /// Краткие наблюдения (созданные файлы, процессы, попытки сети), если их удалось собрать.
    pub observations: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("песочница недоступна: {0}")]
    Unavailable(String),
    #[error("ошибка подготовки окружения: {0}")]
    Setup(String),
    #[error("ошибка запуска: {0}")]
    Launch(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub trait SandboxRunner: Send + Sync {
    /// Человекочитаемое имя бэкенда («Windows Sandbox»).
    fn name(&self) -> &'static str;

    /// Доступна ли песочница на этой машине (компонент ОС включён, редакция Pro/Enterprise…).
    fn is_available(&self) -> Result<(), SandboxError>;

    /// Запускает образец и блокируется до завершения или таймаута.
    fn run(&self, request: &SandboxRequest) -> Result<SandboxReport, SandboxError>;
}
