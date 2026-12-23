//! Хранилище VirusTotal: кеш вердиктов, отложенная очередь и суточный счётчик.

use heimdall_core::ipc::VtVerdict;
use heimdall_core::{Sha256, Timestamp};
use rusqlite::{params, OptionalExtension};

use super::Storage;

use heimdall_core::i18n::t;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtQueueItem {
    pub sha256: Sha256,
    pub path: Option<String>,
    pub submitted: bool,
    pub attempts: u32,
    pub requested_at: Timestamp,
}

fn sha(bytes: Vec<u8>) -> rusqlite::Result<Sha256> {
    bytes.try_into().map(Sha256).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, t("sha256: не 32 байта", "sha256: not 32 bytes").into())
    })
}

/// День UTC для суточного лимита.
pub fn utc_day(t: Timestamp) -> i64 {
    t.0.div_euclid(86_400_000)
}

impl Storage {
    pub async fn vt_cache_get(&self, sha256: Sha256) -> anyhow::Result<Option<VtVerdict>> {
        self.call(move |c| {
            Ok(c.query_row(
                "SELECT malicious, suspicious, undetected, harmless, analysis_date, fetched_at, not_found
                 FROM vt_cache WHERE sha256 = ?1",
                [&sha256.0[..]],
                |r| {
                    Ok(VtVerdict {
                        sha256,
                        found: r.get::<_, i64>(6)? == 0,
                        malicious: r.get::<_, i64>(0)? as u32,
                        suspicious: r.get::<_, i64>(1)? as u32,
                        undetected: r.get::<_, i64>(2)? as u32,
                        harmless: r.get::<_, i64>(3)? as u32,
                        analysis_date: r.get::<_, Option<i64>>(4)?.map(Timestamp),
                        fetched_at: Timestamp(r.get(5)?),
                        from_cache: true,
                    })
                },
            )
            .optional()?)
        })
        .await
    }

    pub async fn vt_cache_put(&self, v: VtVerdict) -> anyhow::Result<()> {
        self.call(move |c| {
            c.execute(
                "INSERT INTO vt_cache (sha256, malicious, suspicious, undetected, harmless, analysis_date, fetched_at, not_found)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT (sha256) DO UPDATE SET malicious = excluded.malicious, suspicious = excluded.suspicious,
                    undetected = excluded.undetected, harmless = excluded.harmless,
                    analysis_date = excluded.analysis_date, fetched_at = excluded.fetched_at, not_found = excluded.not_found",
                params![
                    &v.sha256.0[..],
                    v.malicious as i64,
                    v.suspicious as i64,
                    v.undetected as i64,
                    v.harmless as i64,
                    v.analysis_date.map(|t| t.0),
                    v.fetched_at.0,
                    !v.found as i64
                ],
            )?;
            Ok(())
        })
        .await
    }

    /// Ставит хеш в очередь; повторная постановка не сбрасывает попытки,
    /// но запоминает путь и признак отправки файла.
    pub async fn vt_queue_add(&self, sha256: Sha256, path: Option<String>, submitted: bool, now: Timestamp) -> anyhow::Result<()> {
        self.call(move |c| {
            c.execute(
                "INSERT INTO vt_queue (sha256, requested_at, attempts, last_attempt_at, path, submitted)
                 VALUES (?1, ?2, 0, ?3, ?4, ?5)
                 ON CONFLICT (sha256) DO UPDATE SET path = COALESCE(excluded.path, vt_queue.path),
                    submitted = MAX(vt_queue.submitted, excluded.submitted),
                    last_attempt_at = COALESCE(excluded.last_attempt_at, vt_queue.last_attempt_at)",
                params![
                    &sha256.0[..],
                    now.0,
                    // Только что отправленный файл VT ещё считает: первую проверку откладываем.
                    submitted.then_some(now.0),
                    path,
                    submitted as i64
                ],
            )?;
            Ok(())
        })
        .await
    }

    /// Элементы очереди, которым пора повторить попытку: задержка растёт
    /// с числом попыток (1, 2, 4… минут, не больше часа).
    pub async fn vt_queue_due(&self, now: Timestamp, limit: u32) -> anyhow::Result<Vec<VtQueueItem>> {
        self.call(move |c| {
            let mut stmt = c.prepare(
                "SELECT sha256, path, submitted, attempts, requested_at, last_attempt_at FROM vt_queue
                 ORDER BY requested_at",
            )?;
            let mut out = Vec::new();
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let attempts = r.get::<_, i64>(3)? as u32;
                let last: Option<i64> = r.get(5)?;
                let delay_ms = (60_000i64 << attempts.min(6)).min(3_600_000);
                if last.is_some_and(|l| now.0 - l < delay_ms) {
                    continue;
                }
                out.push(VtQueueItem {
                    sha256: sha(r.get(0)?)?,
                    path: r.get(1)?,
                    submitted: r.get::<_, i64>(2)? != 0,
                    attempts,
                    requested_at: Timestamp(r.get(4)?),
                });
                if out.len() >= limit as usize {
                    break;
                }
            }
            Ok(out)
        })
        .await
    }

    pub async fn vt_queue_remove(&self, sha256: Sha256) -> anyhow::Result<()> {
        self.call(move |c| {
            c.execute("DELETE FROM vt_queue WHERE sha256 = ?1", [&sha256.0[..]])?;
            Ok(())
        })
        .await
    }

    pub async fn vt_queue_attempt(&self, sha256: Sha256, now: Timestamp, error: Option<String>) -> anyhow::Result<()> {
        self.call(move |c| {
            c.execute(
                "UPDATE vt_queue SET attempts = attempts + 1, last_attempt_at = ?2, last_error = ?3 WHERE sha256 = ?1",
                params![&sha256.0[..], now.0, error],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn vt_queue_len(&self) -> anyhow::Result<u32> {
        self.call(|c| Ok(c.query_row("SELECT COUNT(*) FROM vt_queue", [], |r| r.get::<_, i64>(0))? as u32)).await
    }

    pub async fn vt_usage(&self, day: i64) -> anyhow::Result<u32> {
        self.call(move |c| {
            Ok(c.query_row("SELECT requests FROM vt_usage WHERE day = ?1", [day], |r| r.get::<_, i64>(0))
                .optional()?
                .unwrap_or(0) as u32)
        })
        .await
    }

    pub async fn vt_usage_inc(&self, day: i64) -> anyhow::Result<()> {
        self.call(move |c| {
            c.execute(
                "INSERT INTO vt_usage (day, requests) VALUES (?1, 1)
                 ON CONFLICT (day) DO UPDATE SET requests = requests + 1",
                [day],
            )?;
            c.execute("DELETE FROM vt_usage WHERE day < ?1", [day - 7])?;
            Ok(())
        })
        .await
    }

    pub async fn has_secret(&self, key: String) -> anyhow::Result<bool> {
        self.call(move |c| Ok(c.query_row("SELECT 1 FROM secrets WHERE key = ?1", [key], |_| Ok(())).optional()?.is_some()))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict(found: bool) -> VtVerdict {
        VtVerdict {
            sha256: Sha256([3; 32]),
            found,
            malicious: 5,
            suspicious: 1,
            undetected: 60,
            harmless: 0,
            analysis_date: Some(Timestamp(500)),
            fetched_at: Timestamp(1_000),
            from_cache: false,
        }
    }

    #[tokio::test]
    async fn cache_queue_and_usage() {
        let s = Storage::open_in_memory().unwrap();
        s.vt_cache_put(verdict(true)).await.unwrap();
        let got = s.vt_cache_get(Sha256([3; 32])).await.unwrap().unwrap();
        assert_eq!(got, VtVerdict { from_cache: true, ..verdict(true) });

        let now = Timestamp(10_000_000);
        s.vt_queue_add(Sha256([1; 32]), Some("a.exe".into()), false, now).await.unwrap();
        s.vt_queue_add(Sha256([2; 32]), None, true, now).await.unwrap();
        // Отправленный файл ждёт минуту, обычный хеш — сразу.
        let due = s.vt_queue_due(now, 10).await.unwrap();
        assert_eq!(due.iter().map(|i| i.sha256).collect::<Vec<_>>(), vec![Sha256([1; 32])]);
        s.vt_queue_attempt(Sha256([1; 32]), now, Some("offline".into())).await.unwrap();
        assert!(s.vt_queue_due(Timestamp(now.0 + 60_000), 10).await.unwrap().iter().all(|i| i.sha256 != Sha256([1; 32])));
        assert_eq!(s.vt_queue_due(Timestamp(now.0 + 120_000), 10).await.unwrap().len(), 2);
        s.vt_queue_remove(Sha256([1; 32])).await.unwrap();
        assert_eq!(s.vt_queue_len().await.unwrap(), 1);

        let day = utc_day(now);
        s.vt_usage_inc(day).await.unwrap();
        s.vt_usage_inc(day).await.unwrap();
        assert_eq!((s.vt_usage(day).await.unwrap(), s.vt_usage(day + 1).await.unwrap()), (2, 0));
    }
}
