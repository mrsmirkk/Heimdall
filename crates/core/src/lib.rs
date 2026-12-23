//! `heimdall-core` — платформенно-независимое ядро Heimdall.
//!
//! Здесь нет ни одного системного вызова: только типы данных, IPC-протокол,
//! конфигурация, чистая логика (скоринг, дедупликация алертов) и контракты
//! (`SandboxRunner`, `ThreatIntel`), которые реализуют платформенные крейты.
//! Благодаря этому ядро тестируется на любой ОС и без прав администратора,
//! а при портировании под Linux меняется только демон.

pub mod alert;
pub mod baseline;
pub mod config;
pub mod hash;
pub mod health;
pub mod i18n;
pub mod inspect;
pub mod intel;
pub mod ipc;
pub mod network;
pub mod platform;
pub mod process;
pub mod quarantine;
pub mod report;
pub mod sandbox;
pub mod scan;
pub mod scoring;
pub mod theme;
pub mod time;

pub use alert::{AlertAction, AlertKind, DedupKey, SecurityAlert, Severity};
pub use baseline::{AutorunAction, AutorunCaps, AutorunItem, AutorunClass, AutorunEntry, AutorunLocation, AutorunSnapshot, BaselineDiff, DEFAULT_VALUE_NAME, SERVICE_DLL_MARK, SHORTCUT_TARGET_MARK};
pub use hash::{HashParseError, Md5, Sha256};
pub use network::{ConnectionState, NetworkEvent, Protocol};
pub use process::{ProcessInfo, SignatureStatus};
pub use quarantine::QuarantineEntry;
pub use sandbox::SandboxRunner;
pub use theme::{ThemeFamily, ThemeMode};
pub use time::Timestamp;

/// Версия ядра; демон и UI сверяют её вместе с `ipc::PROTOCOL_VERSION`.
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");
