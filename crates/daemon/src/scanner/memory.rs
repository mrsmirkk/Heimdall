//! Память сканера: что уже проверено.
//!
//! О каждом файле запоминаются хеши, срабатывания и отметка журнала изменений NTFS
//! ([`crate::win::usn`]). Отметка прежняя — файл не менялся, и читать его незачем; дате и
//! размеру, которые легко подделать, сканер не верит. Где журнала нет, файл читается и
//! сверяется по SHA-256. Поиск по базе хешей в обоих случаях выполняется заново.
//!
//! Для архива запоминаются итог и хеши всех файлов внутри: когда обновляется база хешей,
//! с ней сверяются они, без новой распаковки. Обновление правил или самой службы
//! сбрасывает всё.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use heimdall_core::scan::{ArchiveScan, ArchiveStop, ModuleResult};
use heimdall_core::scoring::normalize_path;
use heimdall_core::{Md5, Sha256, Timestamp};
use serde::{Deserialize, Serialize};
use sha2::Digest;

use super::lock;
use crate::storage::{self, Storage};

pub type Key = [u8; 16];
pub type Epoch = [u8; 8];

/// Проверенный файл.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileRecord {
    pub sha256: Sha256,
    pub md5: Md5,
    /// Отметка журнала изменений, снятая до чтения.
    pub mark: Option<Vec<u8>>,
    /// Внутри есть архив.
    pub container: bool,
    /// Срабатывания правил и эвристики; остальные модули промолчали.
    pub hits: Vec<ModuleResult>,
    /// Нетронутый файл Microsoft.
    pub genuine: bool,
}

/// Проверенное содержимое архива, в котором ничего не нашлось.
#[derive(Debug, Clone, PartialEq)]
pub struct Contents {
    pub outcome: ArchiveScan,
    /// SHA-256 и MD5 каждого файла подряд.
    pub members: Vec<u8>,
    /// База хешей, с которой они сверены.
    pub hash_generation: i64,
}

const MEMBER_BYTES: usize = 48;

pub fn member_hashes(sha256: &Sha256, md5: &Md5) -> [u8; MEMBER_BYTES] {
    let mut out = [0; MEMBER_BYTES];
    out[..32].copy_from_slice(&sha256.0);
    out[32..].copy_from_slice(&md5.0);
    out
}

impl Contents {
    pub fn hashes(&self) -> impl Iterator<Item = (Sha256, Md5)> {
        self.members.as_chunks::<MEMBER_BYTES>().0.iter().map(|m| {
            (Sha256(*m.first_chunk().expect("32 <= 48")), Md5(*m.last_chunk().expect("16 <= 48")))
        })
    }

    /// Повторная проверка дала бы то же самое: распаковка упёрлась не во время.
    pub fn repeatable(outcome: &ArchiveScan) -> bool {
        outcome.hits_total == 0 && outcome.stopped != Some(ArchiveStop::Time)
    }
}

/// Новое, ещё не записанное в базу. По порядку ключей запись в неё в разы быстрее.
#[derive(Debug, Default, PartialEq)]
pub struct Fresh {
    /// Файлы из архивов, на которых правила промолчали.
    pub members: BTreeSet<Key>,
    pub files: BTreeMap<Key, Arc<FileRecord>>,
    pub archives: BTreeMap<Key, Arc<Contents>>,
}

impl Fresh {
    fn len(&self) -> usize {
        self.members.len() + self.files.len() + self.archives.len()
    }
}

/// Записи берутся из базы по одной, а новые уходят туда порциями: на полной проверке
/// файлов больше миллиона, и держать всё в памяти незачем.
pub struct Memory {
    epoch: [u8; 32],
    storage: Storage,
    /// В базе нет ни одной записи — не искать.
    empty: bool,
    /// Давно не нужные записи переписываются с новой датой, чтобы не забыться.
    renew_before: i64,
    fresh: Mutex<Fresh>,
    /// Имена и содержимое чистых файлов этой проверки: их копии в других папках правилами
    /// не проверяются. В базу не пишется — там уже есть запись о каждом файле.
    copies: Mutex<HashSet<Key>>,
}

const BATCH: usize = 50_000;
const RENEW_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// Отпечаток всего, от чего зависит вердикт: наборы правил и сама программа.
pub fn epoch(rules: &[(String, i64)]) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    for (source, applied) in rules {
        h.update((source.len() as u64).to_le_bytes());
        h.update(source);
        h.update(applied.to_le_bytes());
    }
    // Новая версия службы может находить то, чего не находила прежняя.
    if let Ok(meta) = std::env::current_exe().and_then(std::fs::metadata) {
        h.update(meta.len().to_le_bytes());
        if let Some(t) = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()) {
            h.update(t.as_nanos().to_le_bytes());
        }
    }
    h.finalize().into()
}

pub fn short(epoch: &[u8; 32]) -> Epoch {
    *epoch.first_chunk().expect("32 >= 8")
}

impl Memory {
    pub fn open(epoch: [u8; 32], storage: Storage) -> Self {
        let empty = storage.start_scan_memory(short(&epoch)).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "память сканера не прочитана — проверяем всё заново");
            true
        });
        Self { epoch, storage, empty, renew_before: Timestamp::now().0 - RENEW_MS, fresh: Mutex::default(), copies: Mutex::default() }
    }

    /// Помнить ещё нечего: прошлой проверки не было или правила с тех пор обновились.
    pub fn is_empty(&self) -> bool {
        self.empty
    }

    fn key(&self, kind: u8, about: impl FnOnce(&mut sha2::Sha256)) -> Key {
        let mut h = sha2::Sha256::new();
        h.update(self.epoch);
        h.update([kind]);
        about(&mut h);
        *<[u8; 32]>::from(h.finalize()).first_chunk().expect("32 >= 16")
    }

    /// Имя входит в ключ: его видят правила YARA.
    fn file_key(&self, path: &Path) -> Key {
        self.key(1, |h| h.update(normalize_path(&path.to_string_lossy())))
    }

    /// Для файла в архиве правила получают только его имя, без пути.
    fn member_key(&self, name: &str, sha256: &Sha256) -> Key {
        self.key(2, |h| {
            h.update(sha256.0);
            h.update(name);
        })
    }

    /// Пределы распаковки — часть условия: с другими и итог был бы другим.
    fn archive_key(&self, sha256: &Sha256, max_member: u64, max_total: u64) -> Key {
        self.key(3, |h| {
            h.update(sha256.0);
            h.update(max_member.to_le_bytes());
            h.update(max_total.to_le_bytes());
        })
    }

    fn add(&self, put: impl FnOnce(&mut Fresh)) {
        let batch = {
            let mut fresh = lock(&self.fresh);
            put(&mut fresh);
            if fresh.len() < BATCH {
                return;
            }
            // Пока порция пишется, её не видно: такой файл просто проверится ещё раз.
            std::mem::take(&mut *fresh)
        };
        self.write(&batch);
    }

    fn write(&self, batch: &Fresh) {
        if let Err(e) = self.storage.save_scan_memory(short(&self.epoch), batch, Timestamp::now()) {
            tracing::warn!(error = %e, "память сканера не сохранена");
        }
    }

    /// Записывает оставшееся и забывает давно не нужное.
    pub fn finish(&self) {
        self.write(&std::mem::take(&mut *lock(&self.fresh)));
        if let Err(e) = self.storage.forget_scan_memory(Timestamp::now()) {
            tracing::warn!(error = %e, "старые записи памяти сканера не удалены");
        }
    }

    /// Ищет в базе; пригодившуюся старую запись продлевает.
    fn stored<T>(&self, get: impl FnOnce(&rusqlite::Connection) -> anyhow::Result<Option<(T, i64)>>, renew: impl FnOnce(&mut Fresh, &T)) -> Option<T> {
        if self.empty {
            return None;
        }
        let (value, used_at) = self.storage.blocking(|c| get(c)).unwrap_or_else(|e| {
            tracing::debug!(error = %e, "запись памяти сканера не прочитана");
            None
        })?;
        if used_at < self.renew_before {
            self.add(|f| renew(f, &value));
        }
        Some(value)
    }

    pub fn file(&self, path: &Path) -> Option<Arc<FileRecord>> {
        let key = self.file_key(path);
        let fresh = lock(&self.fresh).files.get(&key).cloned();
        fresh.or_else(|| self.stored(|c| storage::remembered_file(c, &key), |f, r| _ = f.files.insert(key, Arc::clone(r))))
    }

    pub fn remember_file(&self, path: &Path, record: FileRecord) {
        let key = self.file_key(path);
        self.add(|f| _ = f.files.insert(key, Arc::new(record)));
    }

    pub fn is_clean_member(&self, name: &str, sha256: &Sha256) -> bool {
        let key = self.member_key(name, sha256);
        let fresh = lock(&self.fresh).members.contains(&key);
        fresh || self.stored(|c| storage::remembered_member(c, &key), |f, ()| _ = f.members.insert(key)).is_some()
    }

    pub fn remember_member(&self, name: &str, sha256: &Sha256) {
        let key = self.member_key(name, sha256);
        self.add(|f| _ = f.members.insert(key));
    }

    pub fn is_copy(&self, name: &str, sha256: &Sha256) -> bool {
        lock(&self.copies).contains(&self.member_key(name, sha256))
    }

    pub fn remember_copy(&self, name: &str, sha256: &Sha256) {
        lock(&self.copies).insert(self.member_key(name, sha256));
    }

    pub fn archive(&self, sha256: &Sha256, max_member: u64, max_total: u64) -> Option<Arc<Contents>> {
        let key = self.archive_key(sha256, max_member, max_total);
        let fresh = lock(&self.fresh).archives.get(&key).cloned();
        fresh.or_else(|| self.stored(|c| storage::remembered_archive(c, &key), |f, a| _ = f.archives.insert(key, Arc::clone(a))))
    }

    pub fn remember_archive(&self, sha256: &Sha256, max_member: u64, max_total: u64, contents: Contents) {
        let key = self.archive_key(sha256, max_member, max_total);
        self.add(|f| _ = f.archives.insert(key, Arc::new(contents)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembered_only_for_the_same_name_content_and_rules() {
        let rules = [("a".to_owned(), 1)];
        let storage = Storage::open_in_memory().unwrap();
        let m = Memory::open(epoch(&rules), storage.clone());
        assert!(m.empty);
        let (one, two) = (Sha256([1; 32]), Sha256([2; 32]));
        let record = FileRecord { sha256: one, md5: Md5([0; 16]), mark: None, container: false, hits: vec![], genuine: false };
        m.remember_file(Path::new(r"C:\A\x.exe"), record.clone());
        assert_eq!(m.file(Path::new(r"c:\a\X.EXE")).as_deref(), Some(&record));
        assert!(m.file(Path::new(r"C:\A\svchost.exe")).is_none());
        m.remember_member("x.exe", &one);
        assert!(m.is_clean_member("x.exe", &one));
        assert!(!m.is_clean_member("x.exe", &two), "содержимое другое");
        assert!(!m.is_clean_member("svchost.exe", &one), "имя другое");

        let hashes = (Sha256([3; 32]), Md5([4; 16]));
        let contents = Contents {
            outcome: ArchiveScan { checked: 1, ..Default::default() },
            members: member_hashes(&hashes.0, &hashes.1).to_vec(),
            hash_generation: 5,
        };
        assert_eq!(contents.hashes().collect::<Vec<_>>(), [hashes]);
        m.remember_archive(&one, 10, 20, contents.clone());
        assert_eq!(m.archive(&one, 10, 20).as_deref(), Some(&contents));
        m.finish();

        let later = Memory::open(epoch(&rules), storage.clone());
        assert_eq!(later.archive(&one, 10, 20).as_deref(), Some(&contents));
        assert!(later.archive(&one, 11, 20).is_none(), "пределы другие");
        assert_eq!(later.file(Path::new(r"C:\A\x.exe")).as_deref(), Some(&record));
        assert!(later.is_clean_member("x.exe", &one) && !later.is_clean_member("x.exe", &two));
        assert_eq!(lock(&later.fresh).len(), 0, "свежие записи не переписываются");

        // Запись старше недели продлевается, раз пригодилась.
        let old = Memory { renew_before: i64::MAX, ..later };
        assert!(old.is_clean_member("x.exe", &one));
        assert_eq!(lock(&old.fresh).members.len(), 1);

        // Обновились правила: всё заново.
        assert!(Memory::open(epoch(&[("a".to_owned(), 2)]), storage).empty);
    }

    #[test]
    fn time_limit_and_hits_are_not_remembered() {
        let scan = |stopped, hits_total| ArchiveScan { stopped, hits_total, ..Default::default() };
        assert!(Contents::repeatable(&scan(None, 0)));
        assert!(Contents::repeatable(&scan(Some(ArchiveStop::MemberCount), 0)));
        assert!(!Contents::repeatable(&scan(Some(ArchiveStop::Time), 0)));
        assert!(!Contents::repeatable(&scan(None, 1)));
    }
}
