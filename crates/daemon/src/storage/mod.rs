//! Локальное хранилище на SQLite.
//!
//! Одно соединение под `Mutex`, все вызовы — через `spawn_blocking`: SQLite
//! всё равно сериализует запись, а демону не нужны сотни запросов в секунду.
//! Если чтение начнёт мешать записи, добавим отдельный пул read-only соединений (WAL это позволяет).

use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use heimdall_core::alert::{SecurityAlert, Severity};
use heimdall_core::config::{HashAlgo, IndicatorCategory};
use heimdall_core::ipc::FeedStatus;
use heimdall_core::Timestamp;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use uuid::Uuid;

use crate::feed_updater::parse::NetIndicator;

use heimdall_core::i18n::t;
use heimdall_core::tr;
mod platform;
mod quarantine;
mod scanner;
mod vt;
pub use platform::{hash_cache_get, hash_cache_put, known_hash};
pub use quarantine::QuarantineRow;
pub use vt::{utc_day, VtQueueItem};
pub use scanner::{known_hash_any, known_hash_count, has_md5_hashes, remembered_archive, remembered_file, remembered_member, known_hash_generation, save_scan_result, YaraRulesetRow};

/// Миграции по порядку; индекс + 1 = `PRAGMA user_version` после применения.
const MIGRATIONS: &[&str] = &[
    include_str!("schema_v1.sql"),
    include_str!("schema_v2.sql"),
    include_str!("schema_v3.sql"),
    include_str!("schema_v4.sql"),
    include_str!("schema_v5.sql"),
    include_str!("schema_v6.sql"),
    include_str!("schema_v7.sql"),
];

#[derive(Clone)]
pub struct Storage {
    conn: Arc<Mutex<Connection>>,
}

/// Состояние источника фида.
#[derive(Debug, Clone, Default)]
pub struct FeedState {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub next_check_at: Timestamp,
    pub consecutive_failures: u32,
    pub item_count: u64,
}

/// Строка индикатора для загрузки в память.
#[derive(Debug, Clone)]
pub struct NetIndicatorRow {
    pub value: String,
    pub category: String,
}

impl Storage {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let mut conn =
            Connection::open(path).with_context(|| tr!("не удалось открыть БД {}", "failed to open the database {}", path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA cache_size = -16384;
             PRAGMA trusted_schema = OFF;",
        )?;
        migrate(&mut conn)?;
        Ok(Self { conn: Arc::new(Mutex::new(conn)) })
    }

    #[cfg(test)]
    pub fn open_in_memory() -> anyhow::Result<Self> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        migrate(&mut conn)?;
        Ok(Self { conn: Arc::new(Mutex::new(conn)) })
    }

    /// Выполняет замыкание над соединением в blocking-пуле tokio.
    pub async fn call<F, R>(&self, f: F) -> anyhow::Result<R>
    where
        F: FnOnce(&mut Connection) -> anyhow::Result<R> + Send + 'static,
        R: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            // Отравленный мьютекс означает панику посреди транзакции; SQLite её
            // откатил сам, так что соединение можно использовать дальше.
            let mut guard = conn.lock().unwrap_or_else(|p| p.into_inner());
            f(&mut guard)
        })
        .await
        .context(t("задача SQLite прервана", "SQLite task interrupted"))?
    }

    // ───────────── Фиды ─────────────

    pub async fn feed_state(&self, source_id: String) -> anyhow::Result<FeedState> {
        self.call(move |c| {
            let row = c
                .query_row(
                    "SELECT etag, last_modified, next_check_at, consecutive_failures, item_count
                     FROM feed_state WHERE source_id = ?1",
                    [&source_id],
                    |r| {
                        Ok(FeedState {
                            etag: r.get(0)?,
                            last_modified: r.get(1)?,
                            next_check_at: Timestamp(r.get(2)?),
                            consecutive_failures: r.get(3)?,
                            item_count: r.get::<_, i64>(4)? as u64,
                        })
                    },
                )
                .optional()?;
            Ok(row.unwrap_or_default())
        })
        .await
    }

    /// Удаляет всё, что загрузил источник (он выключен или удалён): хеши,
    /// индикаторы, набор YARA и состояние обновления. Возвращает путь
    /// скомпилированного набора YARA, если он был, — файл удаляет вызывающий.
    pub async fn purge_feed_source(&self, source_id: String) -> anyhow::Result<Option<String>> {
        self.call(move |c| {
            let tx = c.transaction()?;
            let yara: Option<String> = tx
                .query_row("SELECT compiled_path FROM yara_rulesets WHERE source_id = ?1", [&source_id], |r| r.get(0))
                .optional()?;
            for table in ["known_hashes", "net_indicators", "yara_rulesets", "feed_state"] {
                tx.execute(&format!("DELETE FROM {table} WHERE source_id = ?1"), [&source_id])?;
            }
            tx.commit()?;
            Ok(yara)
        })
        .await
    }

    /// Фиксирует неудачную или пустую (304) проверку без изменения данных.
    /// Источник надо скачать заново, даже если на сервере ничего не изменилось.
    pub async fn forget_feed_version(&self, source_id: String) -> anyhow::Result<()> {
        self.call(move |c| {
            c.execute("UPDATE feed_state SET etag = NULL, last_modified = NULL, next_check_at = 0 WHERE source_id = ?1", [&source_id])?;
            Ok(())
        })
        .await
    }

    pub async fn record_feed_check(
        &self,
        source_id: String,
        now: Timestamp,
        next_check_at: Timestamp,
        error: Option<String>,
    ) -> anyhow::Result<()> {
        self.call(move |c| {
            let failed = error.is_some();
            c.execute(
                "INSERT INTO feed_state (source_id, last_checked_at, next_check_at, consecutive_failures, last_error)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (source_id) DO UPDATE SET
                    last_checked_at = excluded.last_checked_at,
                    next_check_at = excluded.next_check_at,
                    consecutive_failures = CASE WHEN ?6 THEN feed_state.consecutive_failures + 1 ELSE 0 END,
                    last_error = excluded.last_error,
                    last_success_at = CASE WHEN ?6 THEN feed_state.last_success_at ELSE excluded.last_checked_at END",
                params![source_id, now.0, next_check_at.0, i64::from(failed), error, failed],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn feed_statuses(&self) -> anyhow::Result<Vec<FeedStatus>> {
        self.call(|c| {
            let mut stmt = c.prepare(
                "SELECT source_id, last_success_at, last_checked_at, item_count, last_error FROM feed_state ORDER BY source_id",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(FeedStatus {
                        source_id: r.get(0)?,
                        last_success: r.get::<_, Option<i64>>(1)?.map(Timestamp),
                        last_checked: r.get::<_, Option<i64>>(2)?.map(Timestamp),
                        item_count: r.get::<_, i64>(3)? as u64,
                        last_error: r.get(4)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
    }

    pub async fn load_net_indicators(&self) -> anyhow::Result<Vec<NetIndicatorRow>> {
        self.call(|c| {
            let mut stmt = c.prepare("SELECT DISTINCT value, category FROM net_indicators")?;
            let rows = stmt
                .query_map([], |r| Ok(NetIndicatorRow { value: r.get(0)?, category: r.get(1)? }))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
    }

    // ───────────── Алерты ─────────────

    pub async fn insert_alert(&self, alert: SecurityAlert) -> anyhow::Result<()> {
        self.call(move |c| {
            let payload = rmp_serde_named(&alert)?;
            c.execute(
                "INSERT INTO alerts (id, severity, kind, title, dedup_key, pid, process_path, sha256,
                                     risk_score, count, first_seen, last_seen, acknowledged, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    &alert.id.as_bytes()[..],
                    severity_code(alert.severity),
                    format!("{:?}", alert.kind),
                    alert.title,
                    format!("{:?}", alert.dedup_key),
                    alert.pid,
                    alert.process_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
                    alert.sha256.as_ref().map(|h| h.0.to_vec()),
                    alert.risk_score,
                    alert.count,
                    alert.first_seen.0,
                    alert.last_seen.0,
                    alert.acknowledged,
                    payload,
                ],
            )?;
            Ok(())
        })
        .await
    }

    /// Записывает находку сканера вместо прежней о том же файле с тем же содержимым:
    /// каждая новая проверка не должна добавлять строку. Возвращает её со счётчиком.
    pub async fn replace_alert(&self, mut alert: SecurityAlert) -> anyhow::Result<SecurityAlert> {
        let key = format!("{:?}", alert.dedup_key);
        let old = self
            .call(move |c| {
                let old: (Option<i64>, u32) = c.query_row(
                    "SELECT MIN(first_seen), COALESCE(SUM(count), 0) FROM alerts WHERE dedup_key = ?1",
                    [&key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                c.execute("DELETE FROM alerts WHERE dedup_key = ?1", [&key])?;
                Ok(old)
            })
            .await?;
        if let (Some(first_seen), count) = old {
            alert.first_seen = Timestamp(first_seen);
            alert.count = alert.count.saturating_add(count);
        }
        self.insert_alert(alert.clone()).await?;
        Ok(alert)
    }

    pub async fn update_alert_count(
        &self,
        id: Uuid,
        count: u32,
        last_seen: Timestamp,
        escalated_to: Option<Severity>,
    ) -> anyhow::Result<()> {
        self.call(move |c| {
            c.execute(
                "UPDATE alerts SET count = MAX(count, ?2), last_seen = ?3,
                        severity = MAX(severity, COALESCE(?4, severity))
                 WHERE id = ?1",
                params![&id.as_bytes()[..], count, last_seen.0, escalated_to.map(severity_code)],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn list_alerts(&self, since: Option<Timestamp>, limit: u32) -> anyhow::Result<Vec<SecurityAlert>> {
        self.call(move |c| {
            let mut stmt = c.prepare(
                "SELECT payload, count, last_seen, severity, acknowledged FROM alerts
                 WHERE last_seen >= ?1 ORDER BY last_seen DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![since.map_or(0, |t| t.0), limit.min(1000)], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, u32>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?, r.get::<_, bool>(4)?))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (payload, count, last_seen, severity, ack) = row?;
                let mut alert: SecurityAlert = rmp_serde::from_slice(&payload)?;
                // Изменяемые поля храним в колонках — они главнее снимка в payload.
                alert.count = count;
                alert.last_seen = Timestamp(last_seen);
                alert.severity = severity_from_code(severity);
                alert.acknowledged = ack;
                out.push(alert);
            }
            Ok(out)
        })
        .await
    }

    pub async fn acknowledge_alert(&self, id: Uuid) -> anyhow::Result<bool> {
        self.call(move |c| Ok(c.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?1", [&id.as_bytes()[..]])? > 0))
            .await
    }

    /// Удаляет все события; возвращает, сколько удалено.
    pub async fn clear_alerts(&self) -> anyhow::Result<u64> {
        self.call(|c| Ok(c.execute("DELETE FROM alerts", [])? as u64)).await
    }

    pub async fn unacknowledged_alerts(&self) -> anyhow::Result<u32> {
        self.call(|c| Ok(c.query_row("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0", [], |r| r.get(0))?))
            .await
    }
}

/// Ключи тревог, которые новая проверка может снять: только правила YARA. Совпадение по
/// хешу и ответ ClamAV так не снимаются: базы может не быть сейчас.
pub fn refutable_alerts(c: &Connection) -> anyhow::Result<std::collections::HashSet<String>> {
    let mut stmt = c.prepare("SELECT dedup_key FROM alerts WHERE kind = 'YaraMatch' AND instr(dedup_key, 'rule: \"scan:') > 0")?;
    let keys = stmt.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    Ok(keys)
}

pub fn withdraw_alerts(c: &Connection, keys: &[String]) -> anyhow::Result<()> {
    let mut stmt = c.prepare("DELETE FROM alerts WHERE dedup_key = ?1 AND kind = 'YaraMatch'")?;
    for key in keys {
        stmt.execute([key])?;
    }
    Ok(())
}

// ───────────── Применение фидов (вызывается внутри транзакции) ─────────────

pub enum FeedPayload {
    Hashes { algo: HashAlgo, items: Vec<Vec<u8>> },
    Net { category: IndicatorCategory, items: Vec<NetIndicator> },
}

/// Атомарно применяет распарсенный фид и сохраняет метки `ETag`/`Last-Modified`.
/// Метки пишутся в той же транзакции: если применение упало, следующая проверка
/// снова скачает фид, а не получит ложный `304`.
#[allow(clippy::too_many_arguments)]
pub fn apply_feed(
    tx: &Transaction<'_>,
    source_id: &str,
    payload: &FeedPayload,
    replace: bool,
    retention_cutoff: Option<Timestamp>,
    etag: Option<&str>,
    last_modified: Option<&str>,
    now: Timestamp,
    next_check_at: Timestamp,
) -> anyhow::Result<u64> {
    match payload {
        FeedPayload::Hashes { algo, items } => {
            if replace {
                tx.execute("DELETE FROM known_hashes WHERE source_id = ?1", [source_id])?;
            }
            let algo_code = match algo {
                HashAlgo::Sha256 => 0,
                HashAlgo::Md5 => 1,
            };
            let mut stmt = tx.prepare_cached(
                "INSERT INTO known_hashes (hash, algo, source_id, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?4)
                 ON CONFLICT (hash, algo, source_id) DO UPDATE SET last_seen = excluded.last_seen",
            )?;
            for h in items {
                stmt.execute(params![h, algo_code, source_id, now.0])?;
            }
            if let Some(cutoff) = retention_cutoff {
                tx.execute(
                    "DELETE FROM known_hashes WHERE source_id = ?1 AND last_seen < ?2",
                    params![source_id, cutoff.0],
                )?;
            }
        }
        FeedPayload::Net { category, items } => {
            if replace {
                tx.execute("DELETE FROM net_indicators WHERE source_id = ?1", [source_id])?;
            }
            let category = category_code(*category);
            let mut stmt = tx.prepare_cached(
                "INSERT INTO net_indicators (source_id, value, kind, category, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)
                 ON CONFLICT (source_id, value) DO UPDATE SET last_seen = excluded.last_seen",
            )?;
            for ind in items {
                stmt.execute(params![source_id, ind.to_string(), ind.kind_code(), category, now.0])?;
            }
            if let Some(cutoff) = retention_cutoff {
                tx.execute(
                    "DELETE FROM net_indicators WHERE source_id = ?1 AND last_seen < ?2",
                    params![source_id, cutoff.0],
                )?;
            }
        }
    }

    let table = match payload {
        FeedPayload::Hashes { .. } => "known_hashes",
        FeedPayload::Net { .. } => "net_indicators",
    };
    let count: i64 =
        tx.query_row(&format!("SELECT COUNT(*) FROM {table} WHERE source_id = ?1"), [source_id], |r| r.get(0))?;
    record_feed_success(tx, source_id, etag, last_modified, now, next_check_at, count as u64)?;
    Ok(count as u64)
}

/// Отмечает успешное применение фида (в той же транзакции, что и данные).
pub fn record_feed_success(
    tx: &Transaction<'_>,
    source_id: &str,
    etag: Option<&str>,
    last_modified: Option<&str>,
    now: Timestamp,
    next_check_at: Timestamp,
    count: u64,
) -> anyhow::Result<()> {
    tx.execute(
        "INSERT INTO feed_state (source_id, etag, last_modified, last_checked_at, last_success_at,
                                 next_check_at, consecutive_failures, last_error, item_count)
         VALUES (?1, ?2, ?3, ?4, ?4, ?5, 0, NULL, ?6)
         ON CONFLICT (source_id) DO UPDATE SET
            etag = excluded.etag, last_modified = excluded.last_modified,
            last_checked_at = excluded.last_checked_at, last_success_at = excluded.last_success_at,
            next_check_at = excluded.next_check_at, consecutive_failures = 0,
            last_error = NULL, item_count = excluded.item_count",
        params![source_id, etag, last_modified, now.0, next_check_at.0, count as i64],
    )?;
    Ok(())
}

pub fn category_code(c: IndicatorCategory) -> &'static str {
    match c {
        IndicatorCategory::C2 => "c2",
        IndicatorCategory::MalwareDistribution => "malware-distribution",
        IndicatorCategory::Generic => "generic",
        IndicatorCategory::MiningPool => "mining-pool",
    }
}

fn severity_code(s: Severity) -> i64 {
    match s {
        Severity::Info => 0,
        Severity::Warning => 1,
        Severity::Critical => 2,
    }
}

fn severity_from_code(c: i64) -> Severity {
    match c {
        2 => Severity::Critical,
        1 => Severity::Warning,
        _ => Severity::Info,
    }
}

fn rmp_serde_named<T: serde::Serialize>(v: &T) -> anyhow::Result<Vec<u8>> {
    Ok(rmp_serde::to_vec_named(v)?)
}

fn migrate(conn: &mut Connection) -> anyhow::Result<()> {
    let current: usize = conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? as usize;
    if current > MIGRATIONS.len() {
        anyhow::bail!(
            "{}", tr!("схема БД (v{current}) новее, чем поддерживает эта версия демона (v{}); откатите обновление или удалите БД", "the database schema (v{current}) is newer than this daemon version supports (v{}); roll back the update or delete the database",
            MIGRATIONS.len()
        ));
    }
    for (idx, sql) in MIGRATIONS.iter().enumerate().skip(current) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql).with_context(|| tr!("миграция v{}", "migration v{}", idx + 1))?;
        tx.pragma_update(None, "user_version", (idx + 1) as i64)?;
        tx.commit()?;
        tracing::info!(version = idx + 1, "схема SQLite обновлена");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use heimdall_core::alert::{AlertKind, DedupKey};

    #[tokio::test]
    async fn migrations_apply_and_alerts_roundtrip() {
        let s = Storage::open_in_memory().unwrap();
        let now = Timestamp::from_millis(1_000);
        let alert = SecurityAlert::new(
            Severity::Warning,
            AlertKind::PotentialMiner,
            "Потенциальный майнер",
            DedupKey::Custom("x".into()),
            now,
        );
        let id = alert.id;
        s.insert_alert(alert).await.unwrap();
        s.update_alert_count(id, 5, Timestamp::from_millis(2_000), Some(Severity::Critical)).await.unwrap();

        let list = s.list_alerts(None, 10).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].count, 5);
        assert_eq!(list[0].severity, Severity::Critical);
        assert_eq!(s.unacknowledged_alerts().await.unwrap(), 1);

        assert_eq!(s.clear_alerts().await.unwrap(), 1);
        assert!(s.list_alerts(None, 10).await.unwrap().is_empty());
        assert_eq!(s.unacknowledged_alerts().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn feed_apply_is_atomic_and_replaces() {
        let s = Storage::open_in_memory().unwrap();
        let now = Timestamp::from_millis(10);
        let ind = |v: &str| NetIndicator::parse(v).unwrap();
        let count = s
            .call(move |c| {
                let tx = c.transaction()?;
                let payload = FeedPayload::Net {
                    category: IndicatorCategory::C2,
                    items: vec![ind("203.0.113.1"), ind("198.51.100.0/24")],
                };
                let n = apply_feed(&tx, "feodo", &payload, true, None, Some("\"abc\""), None, now, now)?;
                tx.commit()?;
                Ok(n)
            })
            .await
            .unwrap();
        assert_eq!(count, 2);
        let st = s.feed_state("feodo".into()).await.unwrap();
        assert_eq!(st.etag.as_deref(), Some("\"abc\""));
        assert_eq!(st.item_count, 2);
        assert_eq!(s.load_net_indicators().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn merge_mode_keeps_old_hashes_and_lookup_works() {
        let s = Storage::open_in_memory().unwrap();
        let h1: heimdall_core::Sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".parse().unwrap();
        let h2: heimdall_core::Sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".parse().unwrap();
        for (batch, ts) in [(vec![h1], 1_000), (vec![h2], 2_000)] {
            s.call(move |c| {
                let tx = c.transaction()?;
                let payload = FeedPayload::Hashes { algo: HashAlgo::Sha256, items: batch.iter().map(|h| h.0.to_vec()).collect() };
                let now = Timestamp::from_millis(ts);
                apply_feed(&tx, "mb-recent", &payload, false, Some(Timestamp(0)), None, None, now, now)?;
                tx.commit()?;
                Ok(())
            })
            .await
            .unwrap();
        }
        assert_eq!(s.blocking(|c| known_hash(c, &h1)).unwrap().as_deref(), Some("mb-recent"));
        assert_eq!(s.blocking(|c| known_hash(c, &h2)).unwrap().as_deref(), Some("mb-recent"));
        assert_eq!(s.feed_state("mb-recent".into()).await.unwrap().item_count, 2);
    }
}
