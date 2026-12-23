//! Секреты демона (ключ VirusTotal, ключи фидов): DPAPI-блобы в SQLite.
//! Значения не попадают ни в конфиг, ни в логи, ни в ответы IPC.

use heimdall_core::ipc::SecretString;

use crate::storage::Storage;

#[cfg(not(windows))]
use heimdall_core::tr;
pub const VT_API_KEY: &str = "vt-api-key";

pub fn feed_key(source_id: &str) -> String {
    format!("feed-auth:{source_id}")
}

#[derive(Clone)]
pub struct Secrets {
    storage: Storage,
}

impl Secrets {
    pub fn new(storage: Storage) -> Self {
        Self { storage }
    }

    /// Пустое значение удаляет секрет.
    pub async fn set(&self, key: String, value: SecretString) -> anyhow::Result<()> {
        if value.expose().trim().is_empty() {
            return self.storage.delete_secret(key).await;
        }
        let blob = tokio::task::spawn_blocking(move || protect(value.expose().trim().as_bytes())).await??;
        self.storage.put_secret(key, blob).await
    }

    pub async fn get(&self, key: String) -> anyhow::Result<Option<SecretString>> {
        let Some(blob) = self.storage.get_secret(key).await? else { return Ok(None) };
        let plain = tokio::task::spawn_blocking(move || unprotect(&blob)).await??;
        Ok(Some(SecretString::new(String::from_utf8(plain)?)))
    }
}

#[cfg(windows)]
fn protect(data: &[u8]) -> anyhow::Result<Vec<u8>> {
    Ok(crate::win::security::dpapi_protect(data)?)
}

#[cfg(windows)]
fn unprotect(data: &[u8]) -> anyhow::Result<Vec<u8>> {
    Ok(crate::win::security::dpapi_unprotect(data)?)
}

// Linux-порт: ключ в файле 0600 под root или systemd-creds.
#[cfg(not(windows))]
fn protect(_: &[u8]) -> anyhow::Result<Vec<u8>> {
    anyhow::bail!("{}", tr!("хранилище секретов для этой платформы ещё не реализовано", "secret storage is not implemented for this platform yet"))
}

#[cfg(not(windows))]
fn unprotect(_: &[u8]) -> anyhow::Result<Vec<u8>> {
    anyhow::bail!("{}", tr!("хранилище секретов для этой платформы ещё не реализовано", "secret storage is not implemented for this platform yet"))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn roundtrip_and_delete() {
        let s = Secrets::new(Storage::open_in_memory().unwrap());
        s.set(feed_key("x"), SecretString::new(" abc ")).await.unwrap();
        assert_eq!(s.get(feed_key("x")).await.unwrap().unwrap().expose(), "abc");
        s.set(feed_key("x"), SecretString::new("")).await.unwrap();
        assert!(s.get(feed_key("x")).await.unwrap().is_none());
    }
}
