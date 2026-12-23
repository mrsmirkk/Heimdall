//! Контракт песочницы. Реализация для Windows Sandbox (`.wsb`) живёт в UI
//! под фичей `sandbox`: песочница — приложение сессии пользователя, и запускать
//! её от его имени проще и безопаснее, чем из службы через чужой токен.
//! Под Linux можно будет подставить bubblewrap/firejail.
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
    /// Анализируемый файл. Runner копирует его в отдельную папку под нейтральным
    /// именем (без исполняемого расширения), которая монтируется в песочницу
    /// **только для чтения**. Аргументов командной строки нет намеренно:
    /// строка запуска собирается только из проверенных частей.
    pub sample: PathBuf,
    /// Ожидаемый хеш: если файл успел измениться, запуск отменяется.
    pub sha256: Sha256,
    pub network: SandboxNetwork,
    /// Жёсткий лимит времени жизни песочницы.
    pub timeout: Duration,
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
    #[error("{p}{0}", p = crate::i18n::t("песочница недоступна: ", "sandbox unavailable: "))]
    Unavailable(String),
    #[error("{p}{0}", p = crate::i18n::t("ошибка подготовки окружения: ", "environment setup failed: "))]
    Setup(String),
    #[error("{p}{0}", p = crate::i18n::t("ошибка запуска: ", "launch failed: "))]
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
