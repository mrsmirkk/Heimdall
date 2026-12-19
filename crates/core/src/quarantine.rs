use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::hash::Sha256;
use crate::time::Timestamp;

/// Запись карантина. Сам файл лежит в защищённой директории демона
/// (DACL: только `SYSTEM` и `Administrators`) под именем `<id>.quar`,
/// зашифрованный ChaCha20 ключом записи: его не запустить двойным кликом,
/// и другие антивирусы не находят в нём исходные сигнатуры.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: Uuid,
    pub original_path: PathBuf,
    pub sha256: Sha256,
    pub size: u64,
    pub quarantined_at: Timestamp,
    /// Почему файл помещён в карантин (правило, вердикт хеш-базы, решение пользователя).
    pub reason: String,
    /// Алерт, из которого было выполнено действие.
    pub alert_id: Option<Uuid>,
    /// Учётная запись, от имени которой файл помещён в карантин.
    pub quarantined_by: Option<String>,
    pub restored_at: Option<Timestamp>,
}

impl QuarantineEntry {
    /// Имя файла внутри карантина. Исходное имя туда не попадает намеренно:
    /// никакого расширения `.exe`, которое Проводник мог бы запустить двойным кликом.
    pub fn stored_file_name(&self) -> String {
        format!("{}.quar", self.id)
    }

    pub fn is_active(&self) -> bool {
        self.restored_at.is_none()
    }
}
