//! Хранилище для платформенного слоя: секреты, кеш хешей, фаервол, Baseline.

use heimdall_core::{AutorunClass, AutorunEntry, Sha256, Timestamp};
use rusqlite::{params, Connection, OptionalExtension};

use super::Storage;

#[derive(Debug, Clone)]
pub struct FirewallRow {
    /// `ip` или `ip/prefix`.
    pub remote: String,
    /// `user` | `feed:<source_id>`.
    pub origin: String,
    pub created_at: Timestamp,
}

pub struct StoredBaseline {
    #[allow(dead_code)] // покажем в UI «эталон от …»
    pub created_at: Timestamp,
    pub entries: Vec<AutorunEntry>,
    pub unavailable: Vec<AutorunClass>,
}

fn encode_classes(c: &[AutorunClass]) -> String {
    c.iter().map(|c| format!("{c:?}")).collect::<Vec<_>>().join(",")
}

fn decode_classes(s: &str) -> Vec<AutorunClass> {
    AutorunClass::ALL.into_iter().filter(|c| s.split(',').any(|p| p == format!("{c:?}"))).collect()
}

impl Storage {
    // ───────────── Секреты (уже зашифрованные блобы) ─────────────

    pub async fn put_secret(&self, key: String, blob: Vec<u8>) -> anyhow::Result<()> {
        self.call(move |c| {
            c.execute(
                "INSERT INTO secrets (key, blob, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT (key) DO UPDATE SET blob = excluded.blob, updated_at = excluded.updated_at",
                params![key, blob, Timestamp::now().0],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn get_secret(&self, key: String) -> anyhow::Result<Option<Vec<u8>>> {
        self.call(move |c| Ok(c.query_row("SELECT blob FROM secrets WHERE key = ?1", [key], |r| r.get(0)).optional()?))
            .await
    }

    pub async fn delete_secret(&self, key: String) -> anyhow::Result<()> {
        self.call(move |c| {
            c.execute("DELETE FROM secrets WHERE key = ?1", [key])?;
            Ok(())
        })
        .await
    }

    // ───────────── Фаервол ─────────────

    pub async fn firewall_rules(&self) -> anyhow::Result<Vec<FirewallRow>> {
        self.call(|c| {
            let mut stmt = c.prepare(
                "SELECT remote, origin, created_at FROM firewall_rules
                 WHERE enabled = 1 AND action = 'block' AND remote IS NOT NULL ORDER BY id",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(FirewallRow { remote: r.get(0)?, origin: r.get(1)?, created_at: Timestamp(r.get(2)?) })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
    }

    /// Возвращает `false`, если такое правило уже было.
    pub async fn insert_firewall_rule(&self, remote: String, origin: String) -> anyhow::Result<bool> {
        self.call(move |c| {
            let n = c.execute(
                "INSERT OR IGNORE INTO firewall_rules (direction, action, remote, origin, created_at)
                 VALUES ('both', 'block', ?1, ?2, ?3)",
                params![remote, origin, Timestamp::now().0],
            )?;
            Ok(n > 0)
        })
        .await
    }

    pub async fn delete_firewall_rule(&self, remote: String, origin: String) -> anyhow::Result<bool> {
        self.call(move |c| Ok(c.execute("DELETE FROM firewall_rules WHERE remote = ?1 AND origin = ?2", params![remote, origin])? > 0))
            .await
    }

    /// Заменяет набор автоблокировок из фидов одной транзакцией.
    pub async fn replace_feed_rules(&self, rules: Vec<(String, String)>) -> anyhow::Result<()> {
        self.call(move |c| {
            let tx = c.transaction()?;
            tx.execute("DELETE FROM firewall_rules WHERE origin LIKE 'feed:%'", [])?;
            {
                let mut stmt = tx.prepare(
                    "INSERT OR IGNORE INTO firewall_rules (direction, action, remote, origin, created_at)
                     VALUES ('both', 'block', ?1, ?2, ?3)",
                )?;
                let now = Timestamp::now().0;
                for (remote, origin) in &rules {
                    stmt.execute(params![remote, origin, now])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// Последнее состояние брандмауэра Windows (MessagePack).
    pub async fn firewall_watch(&self) -> anyhow::Result<Option<Vec<u8>>> {
        self.call(|c| Ok(c.query_row("SELECT state FROM firewall_watch WHERE id = 1", [], |r| r.get(0)).optional()?)).await
    }

    pub async fn set_firewall_watch(&self, state: Vec<u8>) -> anyhow::Result<()> {
        self.call(move |c| {
            c.execute("INSERT OR REPLACE INTO firewall_watch (id, state) VALUES (1, ?1)", [state])?;
            Ok(())
        })
        .await
    }

    // ───────────── Baseline ─────────────

    pub async fn active_baseline(&self) -> anyhow::Result<Option<StoredBaseline>> {
        self.call(|c| {
            let Some((id, created, unavailable)) = c
                .query_row("SELECT id, created_at, unavailable FROM baseline_snapshots WHERE is_active = 1", [], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?))
                })
                .optional()?
            else {
                return Ok(None);
            };
            let mut stmt = c.prepare("SELECT payload FROM baseline_entries WHERE snapshot_id = ?1")?;
            let mut entries = Vec::new();
            for blob in stmt.query_map([id], |r| r.get::<_, Vec<u8>>(0))? {
                entries.push(rmp_serde::from_slice(&blob?)?);
            }
            Ok(Some(StoredBaseline { created_at: Timestamp(created), entries, unavailable: decode_classes(&unavailable) }))
        })
        .await
    }

    /// Новый эталон: старый снимок остаётся в истории неактивным.
    /// `reset_reported` — сбросить список уже сообщённых изменений (при «Принять»).
    pub async fn save_baseline(
        &self,
        entries: Vec<AutorunEntry>,
        unavailable: Vec<AutorunClass>,
        note: Option<String>,
        reset_reported: bool,
    ) -> anyhow::Result<()> {
        self.call(move |c| {
            let tx = c.transaction()?;
            tx.execute("UPDATE baseline_snapshots SET is_active = 0 WHERE is_active = 1", [])?;
            tx.execute(
                "INSERT INTO baseline_snapshots (created_at, is_active, note, unavailable) VALUES (?1, 1, ?2, ?3)",
                params![Timestamp::now().0, note, encode_classes(&unavailable)],
            )?;
            let id = tx.last_insert_rowid();
            {
                let mut stmt = tx.prepare(
                    "INSERT OR IGNORE INTO baseline_entries (snapshot_id, location, name, payload) VALUES (?1, ?2, ?3, ?4)",
                )?;
                for e in &entries {
                    stmt.execute(params![id, format!("{:?}", e.location), e.name, rmp_serde::to_vec_named(e)?])?;
                }
            }
            if reset_reported {
                tx.execute("DELETE FROM baseline_reported", [])?;
                tx.execute("DELETE FROM baseline_dismissed", [])?;
            }
            // Храним последние 10 снимков.
            tx.execute(
                "DELETE FROM baseline_snapshots WHERE id NOT IN (SELECT id FROM baseline_snapshots ORDER BY id DESC LIMIT 10)",
                [],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn baseline_reported(&self) -> anyhow::Result<std::collections::HashMap<String, Timestamp>> {
        self.call(|c| {
            let mut stmt = c.prepare("SELECT fingerprint, detected_at FROM baseline_reported")?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, Timestamp(r.get(1)?))))?
                .collect::<Result<_, _>>()?;
            Ok(rows)
        })
        .await
    }

    /// Изменения, скрытые кнопкой «Очистить историю».
    pub async fn baseline_dismissed(&self) -> anyhow::Result<std::collections::HashSet<String>> {
        self.call(|c| {
            let mut stmt = c.prepare("SELECT fingerprint FROM baseline_dismissed")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<_, _>>()?;
            Ok(rows)
        })
        .await
    }

    pub async fn add_baseline_dismissed(&self, fingerprints: Vec<String>) -> anyhow::Result<u64> {
        self.call(move |c| {
            let tx = c.transaction()?;
            let mut n = 0;
            {
                let mut stmt = tx.prepare("INSERT OR IGNORE INTO baseline_dismissed (fingerprint) VALUES (?1)")?;
                for fp in &fingerprints {
                    n += stmt.execute(params![fp])? as u64;
                }
            }
            tx.commit()?;
            Ok(n)
        })
        .await
    }

    /// Запоминает текущий набор изменений (исчезнувшие отпечатки удаляются).
    pub async fn set_baseline_reported(&self, items: Vec<(String, Timestamp)>) -> anyhow::Result<()> {
        self.call(move |c| {
            let tx = c.transaction()?;
            tx.execute("DELETE FROM baseline_reported", [])?;
            {
                let mut stmt = tx.prepare("INSERT OR IGNORE INTO baseline_reported (fingerprint, detected_at) VALUES (?1, ?2)")?;
                for (fp, at) in &items {
                    stmt.execute(params![fp, at.0])?;
                }
            }
            // Скрытое помнится, пока помнится само изменение.
            tx.execute("DELETE FROM baseline_dismissed WHERE fingerprint NOT IN (SELECT fingerprint FROM baseline_reported)", [])?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
}

impl Storage {
    // ───────────── Allowlist ─────────────

    pub async fn allowlist_add(&self, sha256: Sha256, path_hint: Option<String>) -> anyhow::Result<()> {
        self.call(move |c| {
            c.execute(
                "INSERT INTO allowlist (sha256, path_hint, added_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT (sha256) DO UPDATE SET path_hint = excluded.path_hint",
                params![&sha256.0[..], path_hint, Timestamp::now().0],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn allowlist(&self) -> anyhow::Result<std::collections::HashSet<Sha256>> {
        self.call(|c| {
            let mut stmt = c.prepare("SELECT sha256 FROM allowlist")?;
            let set = stmt
                .query_map([], |r| r.get::<_, Vec<u8>>(0))?
                .filter_map(|b| b.ok().and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok()).map(Sha256))
                .collect();
            Ok(set)
        })
        .await
    }

    /// IP/CIDR указанных категорий для автоблокировки: `(source_id, value)`.
    pub async fn block_indicators(&self, categories: Vec<String>) -> anyhow::Result<Vec<(String, String)>> {
        self.call(move |c| {
            let mut stmt = c.prepare("SELECT source_id, value FROM net_indicators WHERE kind IN (0, 1) AND category = ?1")?;
            let mut out = Vec::new();
            for cat in &categories {
                for row in stmt.query_map([cat], |r| Ok((r.get(0)?, r.get(1)?)))? {
                    out.push(row?);
                }
            }
            Ok(out)
        })
        .await
    }
}

/// Совпадение SHA-256 с хеш-фидами: имя семейства или источника.
pub fn known_hash(c: &Connection, sha256: &Sha256) -> rusqlite::Result<Option<String>> {
    c.query_row(
        "SELECT COALESCE(family, source_id) FROM known_hashes WHERE hash = ?1 AND algo = 0 LIMIT 1",
        [&sha256.0[..]],
        |r| r.get(0),
    )
    .optional()
}

// ───────────── Кеш хешей (синхронно: вызывается из blocking-кода) ─────────────

pub fn hash_cache_get(c: &Connection, path: &str, size: u64, mtime: i64) -> rusqlite::Result<Option<Sha256>> {
    c.query_row(
        "SELECT sha256 FROM file_hash_cache WHERE path = ?1 AND size = ?2 AND mtime = ?3",
        params![path, size as i64, mtime],
        |r| r.get::<_, Vec<u8>>(0),
    )
    .optional()
    .map(|o| o.and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok().map(Sha256)))
}

pub fn hash_cache_put(c: &Connection, path: &str, size: u64, mtime: i64, sha: &Sha256) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO file_hash_cache (path, size, mtime, sha256, hashed_at) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (path) DO UPDATE SET size = excluded.size, mtime = excluded.mtime,
                                          sha256 = excluded.sha256, hashed_at = excluded.hashed_at",
        params![path, size as i64, mtime, &sha.0[..], Timestamp::now().0],
    )?;
    Ok(())
}

impl Storage {
    /// Синхронный доступ для кода, который уже выполняется в blocking-пуле.
    pub fn blocking<R>(&self, f: impl FnOnce(&mut Connection) -> R) -> R {
        let mut guard = self.conn.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut guard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heimdall_core::{AutorunLocation, SignatureStatus};

    #[tokio::test]
    async fn baseline_roundtrip_and_reported_reset() {
        let s = Storage::open_in_memory().unwrap();
        assert!(s.active_baseline().await.unwrap().is_none());
        let e = AutorunEntry {
            location: AutorunLocation::Service,
            name: "Svc".into(),
            command: "c:\\x.exe".into(),
            image_path: Some("c:\\x.exe".into()),
            sha256: Some(Sha256([7; 32])),
            signature: SignatureStatus::Unsigned,
            disabled: false,
        };
        s.set_baseline_reported(vec![("fp".into(), Timestamp(5))]).await.unwrap();
        s.save_baseline(vec![e.clone()], vec![], None, false).await.unwrap();
        assert_eq!(s.baseline_reported().await.unwrap().len(), 1, "без сброса отпечатки сохраняются");
        s.save_baseline(vec![e.clone()], vec![AutorunClass::ScheduledTask], None, true).await.unwrap();
        let got = s.active_baseline().await.unwrap().unwrap();
        assert_eq!(got.entries, vec![e]);
        assert_eq!(got.unavailable, vec![AutorunClass::ScheduledTask]);
        assert!(s.baseline_reported().await.unwrap().is_empty());
        s.save_baseline(vec![], vec![], Some("второй".into()), true).await.unwrap();
        assert!(s.active_baseline().await.unwrap().unwrap().entries.is_empty());
    }

    #[tokio::test]
    async fn dismissed_follow_reported() {
        let s = Storage::open_in_memory().unwrap();
        s.set_baseline_reported(vec![("a".into(), Timestamp(1)), ("b".into(), Timestamp(1))]).await.unwrap();
        assert_eq!(s.add_baseline_dismissed(vec!["a".into(), "b".into()]).await.unwrap(), 2);
        // Отпечаток «b» забыт — забыто и его скрытие.
        s.set_baseline_reported(vec![("a".into(), Timestamp(1))]).await.unwrap();
        assert_eq!(s.baseline_dismissed().await.unwrap(), ["a".to_string()].into_iter().collect());
        s.save_baseline(vec![], vec![], None, true).await.unwrap();
        assert!(s.baseline_dismissed().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn firewall_rules_unique_and_feed_replace() {
        let s = Storage::open_in_memory().unwrap();
        assert!(s.insert_firewall_rule("203.0.113.5".into(), "user".into()).await.unwrap());
        assert!(!s.insert_firewall_rule("203.0.113.5".into(), "user".into()).await.unwrap());
        s.replace_feed_rules(vec![("198.51.100.0/24".into(), "feed:feodo-ip".into())]).await.unwrap();
        s.replace_feed_rules(vec![("198.51.100.9".into(), "feed:feodo-ip".into())]).await.unwrap();
        let rules: Vec<_> = s.firewall_rules().await.unwrap().into_iter().map(|r| r.remote).collect();
        assert_eq!(rules, ["203.0.113.5", "198.51.100.9"]);
    }

    #[test]
    fn hash_cache_invalidates_on_change() {
        let s = Storage::open_in_memory().unwrap();
        s.blocking(|c| {
            hash_cache_put(c, "C:\\a.exe", 10, 100, &Sha256([1; 32])).unwrap();
            assert_eq!(hash_cache_get(c, "c:\\A.EXE", 10, 100).unwrap(), Some(Sha256([1; 32])));
            assert_eq!(hash_cache_get(c, "C:\\a.exe", 11, 100).unwrap(), None);
        });
    }
}
