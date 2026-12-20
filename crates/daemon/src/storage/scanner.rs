//! Хранилище сканера: наборы YARA, хеш-база, результаты проверок.

use heimdall_core::scan::{MultiScanReport, ScanJobStatus};
use heimdall_core::{Md5, Sha256, Timestamp};
use rusqlite::{params, Connection, OptionalExtension};

use super::Storage;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraRulesetRow {
    pub source_id: String,
    pub compiled_path: String,
    pub rule_count: u64,
    pub skipped_files: u64,
    pub applied_at: Timestamp,
}

/// Совпадение SHA-256 или MD5 с хеш-фидами: имя семейства или источника.
pub fn known_hash_any(c: &Connection, sha256: &Sha256, md5: &Md5) -> rusqlite::Result<Option<String>> {
    c.query_row(
        "SELECT COALESCE(family, source_id) FROM known_hashes
         WHERE (hash = ?1 AND algo = 0) OR (hash = ?2 AND algo = 1) LIMIT 1",
        params![&sha256.0[..], &md5.0[..]],
        |r| r.get(0),
    )
    .optional()
}

pub fn known_hash_count(c: &Connection) -> rusqlite::Result<u64> {
    c.query_row("SELECT COUNT(*) FROM known_hashes", [], |r| r.get::<_, i64>(0)).map(|n| n as u64)
}

pub fn save_scan_result(c: &Connection, report: &MultiScanReport, generation: i64) -> anyhow::Result<()> {
    let (detected, participated) = report.detection_ratio();
    c.execute(
        "INSERT INTO scan_results (sha256, report, detections, participated, db_generation, scanned_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (sha256) DO UPDATE SET report = excluded.report, detections = excluded.detections,
            participated = excluded.participated, db_generation = excluded.db_generation,
            scanned_at = excluded.scanned_at",
        params![
            &report.sha256.0[..],
            rmp_serde::to_vec_named(report)?,
            detected as i64,
            participated as i64,
            generation,
            report.scanned_at.0
        ],
    )?;
    Ok(())
}

impl Storage {
    pub async fn yara_rulesets(&self) -> anyhow::Result<Vec<YaraRulesetRow>> {
        self.call(|c| {
            let mut stmt = c.prepare(
                "SELECT source_id, compiled_path, rule_count, skipped_files, applied_at FROM yara_rulesets ORDER BY source_id",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(YaraRulesetRow {
                        source_id: r.get(0)?,
                        compiled_path: r.get(1)?,
                        rule_count: r.get::<_, i64>(2)? as u64,
                        skipped_files: r.get::<_, i64>(3)? as u64,
                        applied_at: Timestamp(r.get(4)?),
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
    }

    /// Применяет скомпилированный набор: строка `yara_rulesets` и состояние фида — одной транзакцией.
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_yara(
        &self,
        row: YaraRulesetRow,
        content_sha256: Sha256,
        etag: Option<String>,
        last_modified: Option<String>,
        next_check_at: Timestamp,
    ) -> anyhow::Result<()> {
        self.call(move |c| {
            let tx = c.transaction()?;
            tx.execute(
                "INSERT INTO yara_rulesets (source_id, content_sha256, compiled_path, rule_count, skipped_files, applied_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (source_id) DO UPDATE SET content_sha256 = excluded.content_sha256,
                    compiled_path = excluded.compiled_path, rule_count = excluded.rule_count,
                    skipped_files = excluded.skipped_files, applied_at = excluded.applied_at",
                params![
                    row.source_id,
                    &content_sha256.0[..],
                    row.compiled_path,
                    row.rule_count as i64,
                    row.skipped_files as i64,
                    row.applied_at.0
                ],
            )?;
            super::record_feed_success(
                &tx,
                &row.source_id,
                etag.as_deref(),
                last_modified.as_deref(),
                row.applied_at,
                next_check_at,
                row.rule_count,
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// Скомпилированный набор не читается (обновился yara-x): забываем его и
    /// просим фид скачать архив заново при следующей проверке.
    pub async fn drop_yara_ruleset(&self, source_id: String) -> anyhow::Result<()> {
        self.call(move |c| {
            let tx = c.transaction()?;
            tx.execute("DELETE FROM yara_rulesets WHERE source_id = ?1", [&source_id])?;
            tx.execute(
                "UPDATE feed_state SET etag = NULL, last_modified = NULL, item_count = 0, next_check_at = 0
                 WHERE source_id = ?1",
                [&source_id],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn scan_result(&self, sha256: Sha256) -> anyhow::Result<Option<MultiScanReport>> {
        self.call(move |c| {
            let blob: Option<Vec<u8>> = c
                .query_row("SELECT report FROM scan_results WHERE sha256 = ?1", [&sha256.0[..]], |r| r.get(0))
                .optional()?;
            Ok(blob.and_then(|b| rmp_serde::from_slice(&b).ok()))
        })
        .await
    }

    /// Сохраняет итог проверки; хранятся последние [`SCAN_HISTORY_KEEP`].
    pub async fn save_scan_job(&self, job: &ScanJobStatus) -> anyhow::Result<()> {
        let id = job.id.to_string();
        let finished = job.finished_at.unwrap_or(job.started_at).0;
        let blob = rmp_serde::to_vec_named(job)?;
        self.call(move |c| {
            let tx = c.transaction()?;
            tx.execute(
                "INSERT OR REPLACE INTO scan_history (id, finished_at, job) VALUES (?1, ?2, ?3)",
                params![id, finished, blob],
            )?;
            tx.execute(
                "DELETE FROM scan_history WHERE id NOT IN
                    (SELECT id FROM scan_history ORDER BY finished_at DESC LIMIT ?1)",
                [SCAN_HISTORY_KEEP],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// Журнал проверок, новые сначала; нечитаемые записи пропускаются.
    pub async fn scan_history(&self) -> anyhow::Result<Vec<ScanJobStatus>> {
        self.call(|c| {
            let mut stmt = c.prepare("SELECT job FROM scan_history ORDER BY finished_at DESC LIMIT ?1")?;
            let blobs = stmt.query_map([SCAN_HISTORY_KEEP], |r| r.get::<_, Vec<u8>>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(blobs.iter().filter_map(|b| rmp_serde::from_slice(b).ok()).collect())
        })
        .await
    }

    /// Очищает журнал проверок; возвращает, сколько записей удалено.
    pub async fn clear_scan_history(&self) -> anyhow::Result<u64> {
        self.call(|c| Ok(c.execute("DELETE FROM scan_history", [])? as u64)).await
    }

    /// Последняя сохранённая проверка (нечитаемая запись — как отсутствующая).
    pub async fn last_scan_job(&self) -> anyhow::Result<Option<ScanJobStatus>> {
        self.call(|c| {
            let blob: Option<Vec<u8>> = c
                .query_row("SELECT job FROM scan_history ORDER BY finished_at DESC LIMIT 1", [], |r| r.get(0))
                .optional()?;
            Ok(blob.and_then(|b| rmp_serde::from_slice(&b).ok()))
        })
        .await
    }
}

/// Сколько последних проверок хранить.
const SCAN_HISTORY_KEEP: i64 = 20;

#[cfg(test)]
mod tests {
    use super::*;
    use heimdall_core::scan::{ModuleResult, ModuleVerdict, ScanJobState, ScanModule, ScanTarget};

    #[tokio::test]
    async fn scan_history_keeps_latest() {
        let storage = Storage::open_in_memory().unwrap();
        assert_eq!(storage.last_scan_job().await.unwrap(), None);
        let job = |finished: i64| ScanJobStatus {
            id: uuid::Uuid::new_v4(),
            target: ScanTarget::Quick,
            state: ScanJobState::Completed,
            started_at: Timestamp(finished - 10),
            finished_at: Some(Timestamp(finished)),
            scanned: finished as u64,
            total: Some(finished as u64),
            skipped: 0,
            current: None,
            findings: vec![],
            findings_total: 0,
        };
        for t in (100..100 + SCAN_HISTORY_KEEP + 5).rev() {
            storage.save_scan_job(&job(t)).await.unwrap();
        }
        let last = storage.last_scan_job().await.unwrap().unwrap();
        assert_eq!(last.finished_at, Some(Timestamp(100 + SCAN_HISTORY_KEEP + 4)));
        let rows: i64 = storage.call(|c| Ok(c.query_row("SELECT COUNT(*) FROM scan_history", [], |r| r.get(0))?)).await.unwrap();
        assert_eq!(rows, SCAN_HISTORY_KEEP);

        let history = storage.scan_history().await.unwrap();
        assert_eq!(history.len() as i64, SCAN_HISTORY_KEEP);
        assert!(history.windows(2).all(|w| w[0].finished_at > w[1].finished_at), "новые сначала");
        assert_eq!(storage.clear_scan_history().await.unwrap() as i64, SCAN_HISTORY_KEEP);
        assert!(storage.scan_history().await.unwrap().is_empty());
        assert_eq!(storage.last_scan_job().await.unwrap(), None);
    }

    #[tokio::test]
    async fn yara_rows_and_scan_results_roundtrip() {
        let storage = Storage::open_in_memory().unwrap();
        let row = YaraRulesetRow {
            source_id: "yara-test".into(),
            compiled_path: r"C:\x\yara-test.yarc".into(),
            rule_count: 12,
            skipped_files: 1,
            applied_at: Timestamp(5),
        };
        storage.apply_yara(row.clone(), Sha256([1; 32]), Some("etag".into()), None, Timestamp(10)).await.unwrap();
        assert_eq!(storage.yara_rulesets().await.unwrap(), vec![row]);
        assert_eq!(storage.feed_state("yara-test".into()).await.unwrap().item_count, 12);

        storage.drop_yara_ruleset("yara-test".into()).await.unwrap();
        assert!(storage.yara_rulesets().await.unwrap().is_empty());
        assert_eq!(storage.feed_state("yara-test".into()).await.unwrap().etag, None);

        let report = MultiScanReport {
            sha256: Sha256([2; 32]),
            size: 3,
            scanned_at: Timestamp(7),
            results: vec![ModuleResult {
                module: ScanModule::Yara,
                verdict: ModuleVerdict::Detected { name: "r".into(), details: vec![] },
                db_version: None,
            }],
            entropy: Some(1.0),
        };
        storage.call({
            let r = report.clone();
            move |c| save_scan_result(c, &r, 1)
        })
        .await
        .unwrap();
        assert_eq!(storage.scan_result(Sha256([2; 32])).await.unwrap(), Some(report));
    }

    #[tokio::test]
    async fn hash_lookup_by_sha256_or_md5() {
        let storage = Storage::open_in_memory().unwrap();
        storage
            .call(|c| {
                c.execute(
                    "INSERT INTO known_hashes (hash, algo, source_id, family, first_seen, last_seen) VALUES (?1, 1, 'mb', 'AgentTesla', 0, 0)",
                    [&[7u8; 16][..]],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        let hit = storage.call(|c| Ok(known_hash_any(c, &Sha256([0; 32]), &Md5([7; 16]))?)).await.unwrap();
        assert_eq!(hit.as_deref(), Some("AgentTesla"));
        assert_eq!(storage.call(|c| Ok(known_hash_count(c)?)).await.unwrap(), 1);
    }
}
