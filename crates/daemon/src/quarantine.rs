//! Карантин: перемещение файла в защищённый каталог службы и обратно.
//!
//! Права проверяет сама Windows: файл открывается **от имени клиента** с правом
//! `DELETE`. Обычный пользователь может убрать в карантин только то, что и сам
//! мог бы удалить; служба (SYSTEM) свои права для этого не одалживает.
//! Содержимое шифруется ChaCha20 ключом записи (ключ — в БД службы): файл
//! в карантине не запустить, и другие антивирусы не находят в нём сигнатур.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use heimdall_core::alert::{AlertKind, DedupKey, SecurityAlert, Severity};
use heimdall_core::ipc::{IpcError, Privilege};
use heimdall_core::quarantine::QuarantineEntry;
use heimdall_core::scoring::normalize_path;
use heimdall_core::{Sha256, Timestamp};
use sha2::Digest;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::ipc::{ClientIdentity, ClientToken};
use crate::monitor::MonitorView;
use crate::storage::{QuarantineRow, Storage};

use heimdall_core::i18n::t;
use heimdall_core::tr;
/// Сигнатура файла карантина, версия формата 1: `MAGIC | nonce(12) | шифртекст`.
const MAGIC: &[u8; 8] = b"HMDLQ\x01\0\0";
const NONCE_LEN: usize = 12;
const CHUNK: usize = 1 << 20;
/// Больше — скорее образ диска, чем вредонос; такой файл удаляют руками.
const MAX_SIZE: u64 = 4 << 30;

pub struct QuarantineService {
    storage: Storage,
    dir: PathBuf,
    /// Каталоги, которые нельзя трогать: данные службы и её исполняемые файлы.
    protected: Vec<String>,
    alerts: mpsc::Sender<SecurityAlert>,
    monitor: Arc<ArcSwap<MonitorView>>,
}

impl QuarantineService {
    pub fn new(
        storage: Storage,
        dir: PathBuf,
        protected: Vec<PathBuf>,
        alerts: mpsc::Sender<SecurityAlert>,
        monitor: Arc<ArcSwap<MonitorView>>,
    ) -> Self {
        let protected = protected.iter().map(|p| with_separator(&normalize_path(&p.to_string_lossy()))).collect();
        Self { storage, dir, protected, alerts, monitor }
    }

    pub async fn list(&self) -> anyhow::Result<Vec<QuarantineEntry>> {
        self.storage.quarantine_list().await
    }

    pub async fn active_count(&self) -> anyhow::Result<u32> {
        self.storage.quarantine_active_count().await
    }

    pub async fn quarantine(
        &self,
        client: &ClientIdentity,
        path: PathBuf,
        alert_id: Option<Uuid>,
    ) -> Result<QuarantineEntry, IpcError> {
        crate::scanner::check_path(&path)?;
        let norm = normalize_path(&path.to_string_lossy());
        if self.protected.iter().any(|p| norm.starts_with(p.as_str())) {
            return Err(IpcError::BadRequest(t("это файл самого Heimdall", "this is a Heimdall file").into()));
        }
        let token = token(client)?;
        let reason = match alert_id {
            Some(id) => self.storage.alert_title(id).await.map_err(internal)?.unwrap_or_else(|| t("по тревоге", "from an alert").into()),
            None => t("решение пользователя", "user decision").into(),
        };

        let id = Uuid::new_v4();
        let key = random::<32>()?;
        let stored = self.dir.join(format!("{id}.quar"));

        // 1. Открыть от имени клиента и зашифрованно скопировать.
        let (src, sha256, size) = {
            let (path, stored) = (path.clone(), stored.clone());
            blocking(move || -> Result<_, IpcError> {
                let src = token
                    .run_as(|| open_for_quarantine(&path))
                    .map_err(internal_io)?
                    .map_err(|e| open_error(e, &path))?;
                let (sha, size) = store_encrypted(&src, &stored, &key).map_err(|e| match e.kind() {
                    io::ErrorKind::FileTooLarge => IpcError::BadRequest(tr!("файл больше {} ГБ", "the file is larger than {} GB", MAX_SIZE >> 30)),
                    _ => IpcError::Internal(tr!("не удалось сохранить файл в карантин: {e}", "failed to save the file to quarantine: {e}")),
                })?;
                Ok((src, sha, size))
            })
            .await??
        };

        let entry = QuarantineEntry {
            id,
            original_path: path.clone(),
            sha256,
            size,
            quarantined_at: Timestamp::now(),
            reason,
            alert_id,
            quarantined_by: client.account.clone(),
            restored_at: None,
        };
        // 2. Запись в БД — до удаления оригинала: файл не должен потеряться ни при каком сбое.
        let row = QuarantineRow { entry: entry.clone(), owner_sid: client.sid.clone(), cipher_key: key.to_vec(), deleted_at: None };
        if let Err(e) = self.storage.quarantine_insert(row).await {
            let _ = std::fs::remove_file(&stored);
            return Err(internal(e));
        }

        // 3. Удалить оригинал через тот же дескриптор (право DELETE проверено при открытии).
        let deleted = blocking(move || {
            let r = delete_by_handle(&src);
            drop(src);
            r
        })
        .await?;
        if let Err(e) = deleted {
            let _ = std::fs::remove_file(&stored);
            let _ = self.storage.quarantine_mark_deleted(id, Timestamp::now()).await;
            return Err(self.in_use_error(e, &path));
        }

        tracing::info!(%id, path = %path.display(), %sha256, account = ?client.account, "файл помещён в карантин");
        if let Some(alert) = alert_id {
            let _ = self.storage.acknowledge_alert(alert).await;
        }
        self.notify(&entry, t("Файл помещён в карантин", "File quarantined")).await;
        Ok(entry)
    }

    pub async fn restore(&self, client: &ClientIdentity, id: Uuid) -> Result<QuarantineEntry, IpcError> {
        let row = self.active_row(client, id).await?;
        let token = token(client)?;
        let stored = self.dir.join(row.entry.stored_file_name());
        let entry = row.entry.clone();
        let key = row.cipher_key.clone();
        blocking(move || restore_file(&token, &stored, &entry, &key)).await??;

        let now = Timestamp::now();
        self.storage.quarantine_mark_restored(id, now).await.map_err(internal)?;
        let _ = std::fs::remove_file(self.dir.join(row.entry.stored_file_name()));
        let entry = QuarantineEntry { restored_at: Some(now), ..row.entry };
        tracing::info!(%id, path = %entry.original_path.display(), account = ?client.account, "файл восстановлен из карантина");
        self.notify(&entry, t("Файл восстановлен из карантина", "File restored from quarantine")).await;
        Ok(entry)
    }

    pub async fn delete(&self, client: &ClientIdentity, id: Uuid) -> Result<(), IpcError> {
        let row = self.storage.quarantine_get(id).await.map_err(internal)?.ok_or(IpcError::NotFound)?;
        if row.deleted_at.is_some() {
            return Err(IpcError::NotFound);
        }
        check_owner(client, &row)?;
        match std::fs::remove_file(self.dir.join(row.entry.stored_file_name())) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(IpcError::Internal(tr!("не удалось удалить файл карантина: {e}", "failed to delete the quarantine file: {e}"))),
        }
        self.storage.quarantine_mark_deleted(id, Timestamp::now()).await.map_err(internal)?;
        tracing::info!(%id, path = %row.entry.original_path.display(), account = ?client.account, "файл удалён из карантина навсегда");
        Ok(())
    }

    async fn active_row(&self, client: &ClientIdentity, id: Uuid) -> Result<QuarantineRow, IpcError> {
        let row = self.storage.quarantine_get(id).await.map_err(internal)?.ok_or(IpcError::NotFound)?;
        if row.deleted_at.is_some() || row.entry.restored_at.is_some() {
            return Err(IpcError::BadRequest(t("файла уже нет в карантине", "the file is no longer in quarantine").into()));
        }
        check_owner(client, &row)?;
        Ok(row)
    }

    /// Запущенный файл Windows удалить не даёт: подсказываем, какой процесс его держит.
    fn in_use_error(&self, e: io::Error, path: &Path) -> IpcError {
        let norm = normalize_path(&path.to_string_lossy());
        let users: Vec<String> = self
            .monitor
            .load()
            .rows
            .iter()
            .filter(|r| r.info.exe_path.as_ref().is_some_and(|p| normalize_path(&p.to_string_lossy()) == norm))
            .map(|r| format!("{} (PID {})", r.info.name, r.info.pid))
            .collect();
        if !users.is_empty() {
            return IpcError::BadRequest(tr!(
                "файл запущен: {}. Завершите процесс и повторите", "the file is running: {}. End the process and try again",
                users.join(", ")
            ));
        }
        open_error(e, path)
    }

    async fn notify(&self, entry: &QuarantineEntry, title: &str) {
        let name = entry.original_path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let mut a = SecurityAlert::new(
            Severity::Info,
            AlertKind::QuarantineEvent,
            format!("{title}: {name}"),
            DedupKey::Custom(format!("quarantine:{}:{}", entry.id, entry.restored_at.is_some())),
            Timestamp::now(),
        );
        a.details = tr!("{}\nПричина: {}", "{}\nReason: {}", entry.original_path.display(), entry.reason);
        a.sha256 = Some(entry.sha256);
        let _ = self.alerts.send(a).await;
    }
}

fn token(client: &ClientIdentity) -> Result<Arc<ClientToken>, IpcError> {
    client.token.clone().ok_or(IpcError::PermissionDenied { required: Privilege::User })
}

/// Свою запись восстановить или удалить может её автор, чужую — администратор.
fn check_owner(client: &ClientIdentity, row: &QuarantineRow) -> Result<(), IpcError> {
    if client.privilege >= Privilege::Admin || (client.sid.is_some() && client.sid == row.owner_sid) {
        Ok(())
    } else {
        Err(IpcError::PermissionDenied { required: Privilege::Admin })
    }
}

fn with_separator(p: &str) -> String {
    if p.ends_with('\\') { p.to_owned() } else { format!("{p}\\") }
}

fn internal(e: anyhow::Error) -> IpcError {
    IpcError::Internal(format!("{e:#}"))
}

fn internal_io(e: io::Error) -> IpcError {
    IpcError::Internal(e.to_string())
}

async fn blocking<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> Result<R, IpcError> {
    tokio::task::spawn_blocking(f).await.map_err(|e| IpcError::Internal(e.to_string()))
}

fn random<const N: usize>() -> Result<[u8; N], IpcError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| IpcError::Internal(tr!("ГСЧ: {e}", "RNG: {e}")))?;
    Ok(buf)
}

fn open_error(e: io::Error, path: &Path) -> IpcError {
    match (e.kind(), e.raw_os_error()) {
        (io::ErrorKind::NotFound, _) => IpcError::NotFound,
        (_, Some(32 | 33)) => IpcError::BadRequest(tr!("файл занят другой программой: {}", "the file is in use by another program: {}", path.display())),
        (io::ErrorKind::PermissionDenied, _) => IpcError::AccessDenied(tr!(
            "у вашей учётной записи нет прав на удаление {}. Для системных файлов запустите Heimdall от имени администратора", "your account has no permission to delete {}. For system files, run Heimdall as administrator",
            path.display()
        )),
        (io::ErrorKind::InvalidInput, _) => IpcError::BadRequest(e.to_string()),
        _ => IpcError::BadRequest(format!("{}: {e}", path.display())),
    }
}

/// Шифрует `src` в `dst` (через `.part` и переименование). Возвращает SHA-256 и размер исходника.
fn store_encrypted(mut src: &File, dst: &Path, key: &[u8; 32]) -> io::Result<(Sha256, u64)> {
    let meta = src.metadata()?;
    if meta.len() > MAX_SIZE {
        return Err(io::Error::from(io::ErrorKind::FileTooLarge));
    }
    let nonce = random::<NONCE_LEN>().map_err(|e| io::Error::other(e.to_string()))?;
    let mut cipher = ChaCha20::new_from_slices(key, &nonce).map_err(|e| io::Error::other(e.to_string()))?;
    let part = dst.with_extension("quar.part");
    let result = (|| {
        let mut out = File::create(&part)?;
        out.write_all(MAGIC)?;
        out.write_all(&nonce)?;
        let mut hasher = sha2::Sha256::new();
        let mut buf = vec![0u8; CHUNK];
        let mut size = 0u64;
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            size += n as u64;
            hasher.update(&buf[..n]);
            cipher.apply_keystream(&mut buf[..n]);
            out.write_all(&buf[..n])?;
        }
        out.sync_all()?;
        drop(out);
        std::fs::rename(&part, dst)?;
        Ok((Sha256(hasher.finalize().into()), size))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    result
}

/// Расшифровывает файл карантина на исходное место от имени клиента.
fn restore_file(token: &ClientToken, stored: &Path, entry: &QuarantineEntry, key: &[u8]) -> Result<(), IpcError> {
    let mut src = File::open(stored).map_err(|e| IpcError::Internal(tr!("файл карантина недоступен: {e}", "the quarantine file is unavailable: {e}")))?;
    let mut header = [0u8; MAGIC.len() + NONCE_LEN];
    src.read_exact(&mut header).map_err(internal_io)?;
    if &header[..MAGIC.len()] != MAGIC {
        return Err(IpcError::Internal(t("файл карантина повреждён", "the quarantine file is corrupted").into()));
    }
    let mut cipher =
        ChaCha20::new_from_slices(key, &header[MAGIC.len()..]).map_err(|_| IpcError::Internal(t("нет ключа записи", "no entry key").into()))?;

    let target = &entry.original_path;
    let mut out = token
        .run_as(|| {
            if let Some((host, _)) = crate::streams::split(target) {
                // Иначе Windows создала бы пустой файл-хозяин.
                std::fs::metadata(host)?;
            } else if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            create_restored(target)
        })
        .map_err(internal_io)?
        .map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => IpcError::BadRequest(tr!(
                "по пути {} уже есть файл: переименуйте или удалите его и повторите", "a file already exists at {}: rename or delete it and try again",
                target.display()
            )),
            io::ErrorKind::NotFound if crate::streams::split(target).is_some() => IpcError::BadRequest(
                t("файла, в котором был скрытый поток, больше нет", "the file that held the hidden stream no longer exists").into(),
            ),
            io::ErrorKind::PermissionDenied => {
                IpcError::AccessDenied(tr!("у вашей учётной записи нет прав на запись в {}", "your account has no permission to write to {}", target.display()))
            }
            _ => IpcError::BadRequest(format!("{}: {e}", target.display())),
        })?;

    let result = (|| -> io::Result<Sha256> {
        let mut hasher = sha2::Sha256::new();
        let mut buf = vec![0u8; CHUNK];
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            cipher.apply_keystream(&mut buf[..n]);
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])?;
        }
        out.sync_all()?;
        Ok(Sha256(hasher.finalize().into()))
    })();
    match result {
        Ok(sha) if sha == entry.sha256 => Ok(()),
        other => {
            // Недописанный или не тот файл на месте оригинала не оставляем.
            let _ = delete_by_handle(&out);
            Err(match other {
                Ok(_) => IpcError::Internal(t("файл карантина повреждён: хеш не совпал", "the quarantine file is corrupted: hash mismatch").into()),
                Err(e) => IpcError::Internal(tr!("не удалось записать файл: {e}", "failed to write the file: {e}")),
            })
        }
    }
}

#[cfg(windows)]
fn open_for_quarantine(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
    };
    // Каталог без FILE_FLAG_BACKUP_SEMANTICS не откроется вовсе — с ложным «отказано в доступе».
    let stream = crate::streams::split(path).is_some();
    if !stream && std::fs::symlink_metadata(path)?.is_dir() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, t("в карантин помещаются только файлы", "only files can be quarantined")));
    }
    // Запись другим запрещена, пока идёт копирование: в карантин попадёт ровно то, что удаляется.
    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_GENERIC_READ | DELETE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if meta.file_attributes() & 0x400 != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, t("это ссылка (reparse point), а не файл", "this is a link (reparse point), not a file")));
    }
    if !stream && !meta.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, t("в карантин помещаются только файлы", "only files can be quarantined")));
    }
    Ok(file)
}

#[cfg(windows)]
fn create_restored(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_WRITE};
    std::fs::OpenOptions::new().write(true).create_new(true).access_mode(FILE_GENERIC_WRITE | DELETE).open(path)
}

/// Удаляет файл по открытому дескриптору: POSIX-семантика убирает имя сразу,
/// даже если файл ещё кем-то открыт; атрибут «только чтение» не мешает.
#[cfg(windows)]
fn delete_by_handle(file: &File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FileDispositionInfo, FileDispositionInfoEx, SetFileInformationByHandle, FILE_DISPOSITION_FLAG_DELETE,
        FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO,
        FILE_DISPOSITION_INFO_EX,
    };
    let handle = file.as_raw_handle();
    let ex = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: дескриптор открыт и жив на время вызова; структура и её размер совпадают с классом.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfoEx,
            (&raw const ex).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    // FAT, сетевые диски: расширенного класса нет — классическое удаление при закрытии.
    if !matches!(err.raw_os_error(), Some(1 | 50 | 87)) {
        return Err(err);
    }
    let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: как выше.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            (&raw const info).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok != 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

// Linux-порт: open(O_NOFOLLOW) + unlinkat; права проверяются через setfsuid клиента.
#[cfg(not(windows))]
fn open_for_quarantine(_: &Path) -> io::Result<File> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[cfg(not(windows))]
fn create_restored(_: &Path) -> io::Result<File> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[cfg(not(windows))]
fn delete_by_handle(_: &File) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("heimdall-q-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn encrypt_delete_and_restore_roundtrip() {
        let dir = tmp("roundtrip");
        let original = dir.join("sample.exe");
        let data: Vec<u8> = (0..3 * CHUNK + 17).map(|i| (i % 251) as u8).collect();
        std::fs::write(&original, &data).unwrap();
        // «Только чтение» не мешает убрать файл.
        let mut perms = std::fs::metadata(&original).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&original, perms).unwrap();

        let key = [9u8; 32];
        let stored = dir.join("x.quar");
        let src = open_for_quarantine(&original).unwrap();
        let (sha, size) = store_encrypted(&src, &stored, &key).unwrap();
        delete_by_handle(&src).unwrap();
        drop(src);
        assert!(!original.exists(), "оригинал удалён");
        assert_eq!(size, data.len() as u64);
        assert_eq!(sha, Sha256(sha2::Sha256::digest(&data).into()));

        let raw = std::fs::read(&stored).unwrap();
        assert_eq!(&raw[..8], MAGIC);
        assert!(!raw.windows(64).any(|w| w == &data[..64]), "содержимое зашифровано");

        // Восстановление под токеном текущего потока (как у клиента-владельца).
        let token = ClientToken::current_for_tests().unwrap();
        let entry = QuarantineEntry {
            id: Uuid::new_v4(),
            original_path: original.clone(),
            sha256: sha,
            size,
            quarantined_at: Timestamp(0),
            reason: String::new(),
            alert_id: None,
            quarantined_by: None,
            restored_at: None,
        };
        restore_file(&token, &stored, &entry, &key).unwrap();
        assert_eq!(std::fs::read(&original).unwrap(), data);

        // Поверх существующего файла не восстанавливаем.
        let err = restore_file(&token, &stored, &entry, &key).unwrap_err();
        assert!(matches!(err, IpcError::BadRequest(m) if m.contains(t("уже есть файл", "a file already exists"))));
        // Неверный ключ → хеш не совпал, недописанный файл не остаётся.
        std::fs::remove_file(&original).unwrap();
        let err = restore_file(&token, &stored, &entry, &[1u8; 32]).unwrap_err();
        assert!(matches!(err, IpcError::Internal(m) if m.contains(t("хеш", "hash"))));
        assert!(!original.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Из файла убирается только скрытый поток; сам файл остаётся как был.
    #[test]
    fn hidden_stream_is_quarantined_without_its_file() {
        let dir = tmp("stream");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let host = dir.join("a.txt");
        std::fs::write(&host, "host").unwrap();
        let token = ClientToken::current_for_tests().unwrap();
        for hidden in [dir.join("a.txt:evil.exe"), dir.join("sub:evil.exe")] {
            std::fs::write(&hidden, b"MZ hidden").unwrap();
            let (stored, key) = (dir.join("s.quar"), [7u8; 32]);
            let src = open_for_quarantine(&hidden).unwrap();
            let (sha256, size) = store_encrypted(&src, &stored, &key).unwrap();
            delete_by_handle(&src).unwrap();
            drop(src);
            assert!(std::fs::read(&hidden).is_err(), "{hidden:?}");
            assert_eq!(std::fs::read(&host).unwrap(), b"host");
            assert!(dir.join("sub").is_dir());

            let entry = QuarantineEntry {
                id: Uuid::new_v4(),
                original_path: hidden.clone(),
                sha256,
                size,
                quarantined_at: Timestamp(0),
                reason: String::new(),
                alert_id: None,
                quarantined_by: None,
                restored_at: None,
            };
            restore_file(&token, &stored, &entry, &key).unwrap();
            assert_eq!(std::fs::read(&hidden).unwrap(), b"MZ hidden");
            std::fs::remove_file(&stored).unwrap();
            let gone = QuarantineEntry { original_path: dir.join("gone.txt:evil.exe"), ..entry };
            assert!(restore_file(&token, &stored, &gone, &key).is_err());
            assert!(!dir.join("gone.txt").exists());
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn links_and_directories_are_refused() {
        let dir = tmp("refuse");
        assert_eq!(open_for_quarantine(&dir).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_dir_all(dir);
    }
}
