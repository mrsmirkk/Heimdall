//! Хранилище карантина: записи о файлах и ключи шифрования.

use std::path::PathBuf;

use heimdall_core::quarantine::QuarantineEntry;
use heimdall_core::{Sha256, Timestamp};
use rusqlite::{params, OptionalExtension, Row};
use uuid::Uuid;

use super::Storage;

use heimdall_core::i18n::t;
/// Запись карантина вместе с тем, что клиенту не отдаётся.
#[derive(Debug, Clone)]
pub struct QuarantineRow {
    pub entry: QuarantineEntry,
    pub owner_sid: Option<String>,
    pub cipher_key: Vec<u8>,
    pub deleted_at: Option<Timestamp>,
}

const COLUMNS: &str = "id, original_path, sha256, size, quarantined_at, reason, alert_id, owner_account,
                       restored_at, owner_sid, cipher_key, deleted_at";

fn uuid(bytes: Vec<u8>) -> rusqlite::Result<Uuid> {
    Uuid::from_slice(&bytes).map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, Box::new(e)))
}

fn row(r: &Row<'_>) -> rusqlite::Result<QuarantineRow> {
    let sha: Vec<u8> = r.get(2)?;
    let sha256 = Sha256(sha.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Blob, t("sha256: не 32 байта", "sha256: not 32 bytes").into())
    })?);
    Ok(QuarantineRow {
        entry: QuarantineEntry {
            id: uuid(r.get(0)?)?,
            original_path: PathBuf::from(r.get::<_, String>(1)?),
            sha256,
            size: r.get::<_, i64>(3)? as u64,
            quarantined_at: Timestamp(r.get(4)?),
            reason: r.get(5)?,
            alert_id: r.get::<_, Option<Vec<u8>>>(6)?.map(uuid).transpose()?,
            quarantined_by: r.get(7)?,
            restored_at: r.get::<_, Option<i64>>(8)?.map(Timestamp),
        },
        owner_sid: r.get(9)?,
        cipher_key: r.get::<_, Option<Vec<u8>>>(10)?.unwrap_or_default(),
        deleted_at: r.get::<_, Option<i64>>(11)?.map(Timestamp),
    })
}

impl Storage {
    pub async fn quarantine_insert(&self, row: QuarantineRow) -> anyhow::Result<()> {
        self.call(move |c| {
            let e = &row.entry;
            c.execute(
                "INSERT INTO quarantine (id, original_path, sha256, size, quarantined_at, reason, alert_id,
                                         owner_account, owner_sid, cipher_key)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    &e.id.as_bytes()[..],
                    e.original_path.to_string_lossy(),
                    &e.sha256.0[..],
                    e.size as i64,
                    e.quarantined_at.0,
                    e.reason,
                    e.alert_id.map(|a| a.as_bytes().to_vec()),
                    e.quarantined_by,
                    row.owner_sid,
                    row.cipher_key,
                ],
            )?;
            Ok(())
        })
        .await
    }

    /// Записи, кроме удалённых навсегда; новые сверху.
    pub async fn quarantine_list(&self) -> anyhow::Result<Vec<QuarantineEntry>> {
        self.call(|c| {
            let mut stmt = c.prepare(&format!(
                "SELECT {COLUMNS} FROM quarantine WHERE deleted_at IS NULL ORDER BY quarantined_at DESC LIMIT 1000"
            ))?;
            let rows = stmt.query_map([], row)?.map(|r| r.map(|r| r.entry)).collect::<Result<_, _>>()?;
            Ok(rows)
        })
        .await
    }

    pub async fn quarantine_get(&self, id: Uuid) -> anyhow::Result<Option<QuarantineRow>> {
        self.call(move |c| {
            Ok(c.query_row(&format!("SELECT {COLUMNS} FROM quarantine WHERE id = ?1"), [&id.as_bytes()[..]], row)
                .optional()?)
        })
        .await
    }

    pub async fn quarantine_mark_restored(&self, id: Uuid, at: Timestamp) -> anyhow::Result<()> {
        self.call(move |c| {
            c.execute(
                "UPDATE quarantine SET restored_at = ?2, cipher_key = NULL WHERE id = ?1",
                params![&id.as_bytes()[..], at.0],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn quarantine_mark_deleted(&self, id: Uuid, at: Timestamp) -> anyhow::Result<()> {
        self.call(move |c| {
            c.execute(
                "UPDATE quarantine SET deleted_at = ?2, cipher_key = NULL WHERE id = ?1",
                params![&id.as_bytes()[..], at.0],
            )?;
            Ok(())
        })
        .await
    }

    /// Заголовок тревоги — причина помещения в карантин.
    pub async fn alert_title(&self, id: Uuid) -> anyhow::Result<Option<String>> {
        self.call(move |c| {
            Ok(c.query_row("SELECT title FROM alerts WHERE id = ?1", [&id.as_bytes()[..]], |r| r.get(0)).optional()?)
        })
        .await
    }

    /// Файлов сейчас в карантине (не восстановлены и не удалены).
    pub async fn quarantine_active_count(&self) -> anyhow::Result<u32> {
        self.call(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM quarantine WHERE restored_at IS NULL AND deleted_at IS NULL",
                [],
                |r| r.get::<_, i64>(0),
            )? as u32)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn quarantine_rows_roundtrip() {
        let storage = Storage::open_in_memory().unwrap();
        let entry = QuarantineEntry {
            id: Uuid::new_v4(),
            original_path: r"C:\Users\u\Downloads\x.exe".into(),
            sha256: Sha256([7; 32]),
            size: 42,
            quarantined_at: Timestamp(1_000),
            reason: "YARA: test".into(),
            alert_id: Some(Uuid::new_v4()),
            quarantined_by: Some(r"PC\u".into()),
            restored_at: None,
        };
        let id = entry.id;
        storage
            .quarantine_insert(QuarantineRow {
                entry: entry.clone(),
                owner_sid: Some("S-1-5-21-1".into()),
                cipher_key: vec![1; 32],
                deleted_at: None,
            })
            .await
            .unwrap();
        assert_eq!(storage.quarantine_list().await.unwrap(), vec![entry.clone()]);
        assert_eq!(storage.quarantine_active_count().await.unwrap(), 1);
        let got = storage.quarantine_get(id).await.unwrap().unwrap();
        assert_eq!((got.owner_sid.as_deref(), got.cipher_key.len()), (Some("S-1-5-21-1"), 32));

        storage.quarantine_mark_restored(id, Timestamp(2_000)).await.unwrap();
        assert_eq!(storage.quarantine_active_count().await.unwrap(), 0);
        let got = storage.quarantine_get(id).await.unwrap().unwrap();
        assert_eq!(got.entry.restored_at, Some(Timestamp(2_000)));
        assert!(got.cipher_key.is_empty(), "ключ после восстановления не хранится");

        storage.quarantine_mark_deleted(id, Timestamp(3_000)).await.unwrap();
        assert!(storage.quarantine_list().await.unwrap().is_empty());
    }
}
