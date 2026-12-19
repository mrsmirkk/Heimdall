//! Статический анализ исполняемых файлов: SHA-256, энтропия, секции PE, подпись.
//!
//! Один проход по файлу даёт и хеш, и гистограмму байтов. Результаты кешируются
//! в памяти по `(путь, размер, mtime)`, SHA-256 — ещё и в SQLite (`file_hash_cache`),
//! чтобы после перезапуска демона не перечитывать сотни мегабайт.

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use heimdall_core::scan::shannon_entropy;
use heimdall_core::scoring::{FileFacts, SectionFacts};
use heimdall_core::{Sha256, SignatureStatus};
use sha2::Digest;

use crate::storage::{self, Storage};

/// Файлы крупнее не хешируются в фоне (дистрибутивы игр, образы ВМ).
const MAX_HASH_BYTES: u64 = 512 * 1024 * 1024;
/// До этого размера файл читается целиком и разбирается goblin'ом.
const MAX_PE_PARSE_BYTES: u64 = 64 * 1024 * 1024;
const MEMORY_CACHE_LIMIT: usize = 20_000;

#[derive(Debug, Clone, PartialEq)]
pub struct FileReport {
    pub sha256: Sha256,
    pub size: u64,
    pub facts: FileFacts,
    pub signature: SignatureStatus,
}

type Key = (String, u64, i64);

pub struct FileAnalyzer {
    storage: Storage,
    by_path: HashMap<Key, Arc<FileReport>>,
    /// Подпись зависит только от содержимого — кешируем по хешу.
    signatures: HashMap<Sha256, SignatureStatus>,
}

fn file_key(path: &Path) -> Option<Key> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_millis() as i64;
    Some((heimdall_core::scoring::normalize_path(&path.to_string_lossy()), meta.len(), mtime))
}

impl FileAnalyzer {
    pub fn new(storage: Storage) -> Self {
        Self { storage, by_path: HashMap::new(), signatures: HashMap::new() }
    }

    /// Только кеш, без чтения файла.
    pub fn cached(&self, path: &Path) -> Option<Arc<FileReport>> {
        self.by_path.get(&file_key(path)?).cloned()
    }

    /// Полный анализ (дорого: чтение файла + WinVerifyTrust). Вызывать из blocking-кода.
    pub fn analyze(&mut self, path: &Path) -> Option<Arc<FileReport>> {
        let key = file_key(path)?;
        if let Some(r) = self.by_path.get(&key) {
            return Some(Arc::clone(r));
        }
        if key.1 > MAX_HASH_BYTES {
            return None;
        }
        let report = Arc::new(self.compute(path, &key)?);
        if self.by_path.len() >= MEMORY_CACHE_LIMIT {
            self.by_path.clear();
        }
        self.by_path.insert(key, Arc::clone(&report));
        Some(report)
    }

    fn compute(&mut self, path: &Path, key: &Key) -> Option<FileReport> {
        let (path_s, size, mtime) = (key.0.as_str(), key.1, key.2);
        let cached_hash = self.storage.blocking(|c| storage::hash_cache_get(c, path_s, size, mtime).ok().flatten());

        let (sha256, facts) = if size <= MAX_PE_PARSE_BYTES {
            let data = std::fs::read(path).ok()?;
            let sha = cached_hash.unwrap_or_else(|| Sha256(sha2::Sha256::digest(&data).into()));
            (sha, file_facts(&data))
        } else {
            // Большой файл: потоково хеш + энтропия, без разбора секций.
            let mut f = std::fs::File::open(path).ok()?;
            let mut hasher = sha2::Sha256::new();
            let mut hist = [0u64; 256];
            let mut buf = vec![0u8; 1024 * 1024];
            loop {
                let n = f.read(&mut buf).ok()?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                for &b in &buf[..n] {
                    hist[b as usize] += 1;
                }
            }
            let sha = cached_hash.unwrap_or_else(|| Sha256(hasher.finalize().into()));
            (sha, FileFacts { entropy: Some(entropy_from_hist(&hist)), sections: Vec::new() })
        };
        if cached_hash.is_none() {
            let _ = self.storage.blocking(|c| storage::hash_cache_put(c, path_s, size, mtime, &sha256));
        }

        let signature = match self.signatures.get(&sha256) {
            Some(s) => s.clone(),
            None => {
                let s = verify_signature(path);
                self.signatures.insert(sha256, s.clone());
                s
            }
        };
        Some(FileReport { sha256, size, facts, signature })
    }
}

fn entropy_from_hist(hist: &[u64; 256]) -> f64 {
    let total: u64 = hist.iter().sum();
    if total == 0 {
        return 0.0;
    }
    hist.iter().filter(|&&c| c > 0).fold(0.0, |acc, &c| {
        let p = c as f64 / total as f64;
        acc - p * p.log2()
    })
}

/// Энтропия файла и секций PE. Не-PE файл — только общая энтропия.
pub fn file_facts(data: &[u8]) -> FileFacts {
    let mut facts = FileFacts { entropy: Some(shannon_entropy(data)), sections: Vec::new() };
    if let Ok(pe) = goblin::pe::PE::parse(data) {
        for s in &pe.sections {
            let start = s.pointer_to_raw_data as usize;
            let len = s.size_of_raw_data as usize;
            let Some(raw) = data.get(start..start.saturating_add(len)) else { continue };
            if raw.is_empty() {
                continue;
            }
            facts.sections.push(SectionFacts {
                name: String::from_utf8_lossy(&s.name).trim_end_matches('\0').to_string(),
                entropy: shannon_entropy(raw),
                // IMAGE_SCN_MEM_EXECUTE
                executable: s.characteristics & 0x2000_0000 != 0,
            });
        }
    }
    facts
}

#[cfg(windows)]
fn verify_signature(path: &Path) -> SignatureStatus {
    crate::win::signature::verify(path)
}

#[cfg(not(windows))]
fn verify_signature(_: &Path) -> SignatureStatus {
    SignatureStatus::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzes_own_binary_and_caches() {
        let storage = Storage::open_in_memory().unwrap();
        let mut a = FileAnalyzer::new(storage.clone());
        let exe = std::env::current_exe().unwrap();
        let r = a.analyze(&exe).unwrap();
        assert!(r.size > 0);
        assert!(!r.facts.sections.is_empty(), "тестовый бинарник — PE с секциями");
        assert!(r.facts.sections.iter().any(|s| s.executable));
        assert_eq!(a.cached(&exe).unwrap().sha256, r.sha256);

        // Хеш попал в SQLite и переживает «перезапуск» анализатора.
        let mut b = FileAnalyzer::new(storage);
        assert_eq!(b.analyze(&exe).unwrap().sha256, r.sha256);
    }

    #[test]
    fn histogram_entropy_matches_direct() {
        let data: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        let mut hist = [0u64; 256];
        for &b in &data {
            hist[b as usize] += 1;
        }
        assert!((entropy_from_hist(&hist) - shannon_entropy(&data)).abs() < 1e-9);
    }
}
