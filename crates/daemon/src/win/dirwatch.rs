//! Наблюдение за папкой: `ReadDirectoryChangesW` в отдельном потоке.
//!
//! Синхронный вызов вместо overlapped: буфер живёт в стеке потока, и при остановке
//! (`CancelIoEx` → поток выходит → хэндл закрывается) ядру некуда писать в уже
//! освобождённую память.

use std::io;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use tokio::sync::mpsc::UnboundedSender;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadDirectoryChangesW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_RENAMED_NEW_NAME,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
    FILE_NOTIFY_CHANGE_SIZE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::CancelIoEx;

use super::{last_error, owned, wide_path};

/// 64 КиБ — предел для сетевых путей и с запасом для локальных.
const BUFFER_BYTES: usize = 64 * 1024;

pub struct FolderWatch {
    handle: Arc<OwnedHandle>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl FolderWatch {
    /// Следит за `root` и всеми вложенными папками; в `tx` уходят полные пути
    /// созданных, изменённых и переименованных файлов.
    pub fn start(root: &Path, tx: UnboundedSender<PathBuf>) -> io::Result<Self> {
        let w = wide_path(root);
        // SAFETY: путь NUL-терминирован; хэндл сразу оборачивается.
        let handle = unsafe {
            owned(CreateFileW(
                w.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            ))
        }
        .ok_or_else(last_error)?;
        let handle = Arc::new(handle);
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (handle, stop, root) = (Arc::clone(&handle), Arc::clone(&stop), root.to_path_buf());
            std::thread::Builder::new().name("dirwatch".into()).spawn(move || watch(&handle, &root, &stop, &tx))?
        };
        Ok(Self { handle, stop, thread: Some(thread) })
    }
}

impl Drop for FolderWatch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // SAFETY: хэндл жив (его держит и поток); отменяем ожидающее чтение.
        unsafe { CancelIoEx(self.handle.as_raw_handle(), std::ptr::null()) };
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn watch(handle: &OwnedHandle, root: &Path, stop: &AtomicBool, tx: &UnboundedSender<PathBuf>) {
    let mut buf = vec![0u64; BUFFER_BYTES / 8];
    let h: HANDLE = handle.as_raw_handle();
    while !stop.load(Ordering::SeqCst) {
        let mut bytes = 0u32;
        // SAFETY: буфер выровнен по 8 (DWORD-выравнивание записей) и живёт до конца вызова.
        let ok = unsafe {
            ReadDirectoryChangesW(
                h,
                buf.as_mut_ptr().cast(),
                BUFFER_BYTES as u32,
                1,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
                &mut bytes,
                std::ptr::null_mut(),
                None,
            )
        };
        if ok == 0 {
            if !stop.load(Ordering::SeqCst) {
                tracing::warn!(root = %root.display(), error = %last_error(), "наблюдение за папкой прекращено");
            }
            return;
        }
        // 0 байт — буфер переполнился (массовые изменения): отдельные файлы потеряны,
        // их увидит быстрая проверка или запуск.
        // SAFETY: ядро записало `bytes` байт в начало буфера.
        let data = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), bytes as usize) };
        for name in parse(data) {
            if tx.send(root.join(name)).is_err() {
                return;
            }
        }
    }
}

/// Разбор цепочки `FILE_NOTIFY_INFORMATION`: имена добавленных, изменённых
/// и переименованных (новое имя) файлов.
fn parse(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    let u32_at = |o: usize| data.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    while let (Some(next), Some(action), Some(len)) = (u32_at(offset), u32_at(offset + 4), u32_at(offset + 8)) {
        let start = offset + 12;
        if let Some(name) = data.get(start..start + len as usize)
            && matches!(action, FILE_ACTION_ADDED | FILE_ACTION_MODIFIED | FILE_ACTION_RENAMED_NEW_NAME)
        {
            let units: Vec<u16> = name.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
            out.push(String::from_utf16_lossy(&units));
        }
        if next == 0 {
            break;
        }
        offset += next as usize;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(next: u32, action: u32, name: &str) -> Vec<u8> {
        let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut v = Vec::new();
        v.extend_from_slice(&next.to_le_bytes());
        v.extend_from_slice(&action.to_le_bytes());
        v.extend_from_slice(&(units.len() as u32).to_le_bytes());
        v.extend_from_slice(&units);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    #[test]
    fn notify_records_are_parsed() {
        let first = entry(0, FILE_ACTION_ADDED, r"sub\new.exe");
        let mut data = entry(0, 2 /* REMOVED */, "gone.txt");
        let next = data.len() as u32;
        data[0..4].copy_from_slice(&next.to_le_bytes());
        data.extend(first);
        assert_eq!(parse(&data), vec![r"sub\new.exe".to_string()]);
        assert!(parse(&[]).is_empty());
    }

    #[test]
    fn watcher_reports_new_files() {
        let dir = std::env::temp_dir().join(format!("heimdall-dirwatch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let watch = FolderWatch::start(&dir, tx).unwrap();
        // Изменения копятся только после первого вызова ReadDirectoryChangesW.
        std::thread::sleep(std::time::Duration::from_millis(200));
        std::fs::write(dir.join("sample.exe"), b"MZ").unwrap();
        let got = (0..50).find_map(|_| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            rx.try_recv().ok()
        });
        drop(watch);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got, Some(dir.join("sample.exe")));
    }
}
