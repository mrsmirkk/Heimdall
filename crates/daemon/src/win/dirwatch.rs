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
use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadDirectoryChangesW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_RENAMED_NEW_NAME,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
    FILE_NOTIFY_CHANGE_SIZE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::CancelIoEx;

use super::{last_error, owned, wide_path};

/// Появление потока NTFS: в windows-sys этих значений нет (ntifs.h).
///
/// Событий об изменении потока (0x400, 0x800) не просим: Windows присылает их на
/// каждое открытие потока, даже для чтения, и проверка будила бы сама себя без конца.
/// Запись в поток видна как изменение его файла.
const FILE_NOTIFY_CHANGE_STREAM_NAME: u32 = 0x200;
const FILE_ACTION_ADDED_STREAM: u32 = 6;

/// 64 КиБ — предел для сетевых путей и с запасом для локальных.
const BUFFER_BYTES: usize = 64 * 1024;

pub struct FolderWatch {
    handle: Arc<OwnedHandle>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl FolderWatch {
    /// Следит за `root` и всеми вложенными папками; в `tx` уходят полные пути
    /// созданных, изменённых и переименованных файлов и потоков NTFS (`файл:поток`).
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
    let mut streams = FILE_NOTIFY_CHANGE_STREAM_NAME;
    while !stop.load(Ordering::SeqCst) {
        let mut bytes = 0u32;
        // SAFETY: буфер выровнен по 8 (DWORD-выравнивание записей) и живёт до конца вызова.
        let ok = unsafe {
            ReadDirectoryChangesW(
                h,
                buf.as_mut_ptr().cast(),
                BUFFER_BYTES as u32,
                1,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE | streams,
                &mut bytes,
                std::ptr::null_mut(),
                None,
            )
        };
        if ok == 0 {
            let error = last_error();
            // Файловая система не знает потоков — следим за одними файлами.
            if streams != 0 && error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
                streams = 0;
                continue;
            }
            if !stop.load(Ordering::SeqCst) {
                tracing::warn!(root = %root.display(), %error, "наблюдение за папкой прекращено");
            }
            return;
        }
        // 0 байт — буфер переполнился (массовые изменения): отдельные файлы потеряны,
        // их увидит быстрая проверка или запуск.
        // SAFETY: ядро записало `bytes` байт в начало буфера.
        let data = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), bytes as usize) };
        let mut names = parse(data);
        // Одна запись в файл — несколько одинаковых событий подряд.
        names.dedup();
        for name in names {
            let path = root.join(name);
            // О записи в поток и о потоках файла, перенесённого в папку целиком,
            // говорит только событие самого файла.
            for p in crate::streams::list(&path).into_iter().chain([path]) {
                if tx.send(p).is_err() {
                    return;
                }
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
            && matches!(
                action,
                FILE_ACTION_ADDED
                    | FILE_ACTION_MODIFIED
                    | FILE_ACTION_RENAMED_NEW_NAME
                    | FILE_ACTION_ADDED_STREAM
            )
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
        let mut wait = |wanted: PathBuf| {
            (0..100).any(|_| {
                std::thread::sleep(std::time::Duration::from_millis(10));
                std::iter::from_fn(|| rx.try_recv().ok()).any(|p| p == wanted)
            })
        };
        assert!(wait(dir.join("sample.exe")));
        // Поток, дописанный к файлу, и файл с потоком, перенесённый в папку.
        std::fs::write(dir.join("sample.exe:hidden"), b"MZ").unwrap();
        assert!(wait(dir.join("sample.exe:hidden")));
        std::thread::sleep(std::time::Duration::from_millis(300));
        wait(PathBuf::new());
        // Чтение потока само событий не порождает, а перезапись видна.
        for _ in 0..5 {
            assert_eq!(std::fs::read(dir.join("sample.exe:hidden")).unwrap(), b"MZ");
        }
        assert!(!wait(dir.join("sample.exe:hidden")), "проверка потока будит сама себя");
        std::fs::write(dir.join("sample.exe:hidden"), b"MX").unwrap();
        assert!(wait(dir.join("sample.exe:hidden")));
        let outside = std::env::temp_dir().join(format!("heimdall-dirwatch-{}.txt", std::process::id()));
        std::fs::write(&outside, b"x").unwrap();
        std::fs::write(format!("{}:evil", outside.display()), b"MZ").unwrap();
        std::fs::rename(&outside, dir.join("moved.txt")).unwrap();
        assert!(wait(dir.join("moved.txt:evil")));
        drop(watch);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
