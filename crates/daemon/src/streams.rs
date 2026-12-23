//! Дополнительные потоки данных NTFS (`отчёт.txt:evil.exe`).
//!
//! К любому файлу и папке можно прицепить ещё один файл, которого не видно ни в
//! Проводнике, ни в размере. Windows хранит так безобидные пометки («скачано из
//! интернета»), а вредоносные программы прячут себя. Путь с потоком — обычный путь:
//! он открывается, проверяется и убирается в карантин отдельно от своего файла.

use std::path::{Path, PathBuf};

/// Пометка о происхождении файла занимает сотни байт; крупнее — уже не пометка.
const MARK_BYTES: u64 = 4096;
/// Больше потоков у одного файла не перебираем.
#[cfg(windows)]
const MAX_STREAMS: usize = 256;

/// Файл-хозяин и имя потока. `None` — обычный путь.
pub fn split(path: &Path) -> Option<(PathBuf, String)> {
    if !cfg!(windows) {
        // В других системах двоеточие — обычный символ имени.
        return None;
    }
    let name = path.file_name()?.to_str()?;
    let (host, stream) = name.split_once(':')?;
    (!host.is_empty() && !stream.is_empty()).then(|| (path.with_file_name(host), stream.to_owned()))
}

/// Служебная пометка Windows, которую незачем проверять. Одного имени мало: под ним
/// можно спрятать что угодно.
pub fn is_mark(stream: &str, size: u64) -> bool {
    stream.eq_ignore_ascii_case("Zone.Identifier") && size <= MARK_BYTES
}

/// Пути потоков файла или папки, кроме основного содержимого и пометок Windows.
#[cfg(windows)]
pub fn list(host: &Path) -> Vec<PathBuf> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard, WIN32_FIND_STREAM_DATA,
    };
    let mut out = Vec::new();
    if host.file_name().is_none() || split(host).is_some() {
        return out;
    }
    let wide = crate::win::wide_path(host);
    // SAFETY: структура из чисел, нулевое значение допустимо.
    let mut found: WIN32_FIND_STREAM_DATA = unsafe { std::mem::zeroed() };
    // SAFETY: путь NUL-терминирован, структура соответствует запрошенному уровню.
    let handle = unsafe { FindFirstStreamW(wide.as_ptr(), FindStreamInfoStandard, (&raw mut found).cast(), 0) };
    if handle == INVALID_HANDLE_VALUE {
        // Потоков нет, файловая система их не знает или нет прав.
        return out;
    }
    loop {
        // `:имя:$DATA`; у основного содержимого имя пустое.
        let full = crate::win::from_wide(&found.cStreamName);
        if let Some(name) = full.strip_prefix(':').and_then(|n| n.strip_suffix(":$DATA"))
            && !name.is_empty()
            && found.StreamSize > 0
            && !is_mark(name, found.StreamSize as u64)
        {
            // Не через `join`: `a:поток` он принял бы за путь на диске A.
            let mut path = host.as_os_str().to_os_string();
            path.push(":");
            path.push(name);
            out.push(path.into());
        }
        // SAFETY: дескриптор поиска жив, структура та же.
        if out.len() >= MAX_STREAMS || unsafe { FindNextStreamW(handle, (&raw mut found).cast()) } == 0 {
            break;
        }
    }
    // SAFETY: дескриптор получен от FindFirstStreamW и закрывается один раз.
    unsafe { FindClose(handle) };
    out
}

#[cfg(not(windows))]
pub fn list(_: &Path) -> Vec<PathBuf> {
    Vec::new()
}

/// Сведения о файле или потоке, если его можно прочитать как файл. У потока папки
/// атрибуты папки, поэтому одного `is_file` мало.
pub fn readable(path: &Path) -> std::io::Result<Option<std::fs::Metadata>> {
    let meta = std::fs::metadata(path)?;
    Ok((meta.is_file() || split(path).is_some()).then_some(meta))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn streams_of_files_and_folders_are_listed() {
        let dir = std::env::temp_dir().join(format!("heimdall-ads-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let host = dir.join("отчёт.txt");
        std::fs::write(&host, "host").unwrap();
        assert!(list(&host).is_empty());
        let hidden = dir.join("отчёт.txt:evil.exe");
        std::fs::write(&hidden, b"MZ hidden").unwrap();
        std::fs::write(dir.join("отчёт.txt:Zone.Identifier"), "[ZoneTransfer]\r\nZoneId=3").unwrap();
        assert_eq!(list(&host), std::slice::from_ref(&hidden));
        assert_eq!(split(&hidden), Some((host.clone(), "evil.exe".into())));
        assert!(split(&host).is_none() && split(Path::new(r"C:\")).is_none());
        // Под именем пометки спрятано что-то крупное.
        std::fs::write(dir.join("отчёт.txt:Zone.Identifier"), vec![0; 5000]).unwrap();
        assert_eq!(list(&host).len(), 2);

        let of_folder = dir.join("sub:payload");
        std::fs::write(&of_folder, b"MZ").unwrap();
        assert_eq!(list(&dir.join("sub")), std::slice::from_ref(&of_folder));
        for (path, len) in [(&hidden, 9), (&of_folder, 2)] {
            assert_eq!(readable(path).unwrap().unwrap().len(), len);
            assert_eq!(std::fs::read(path).unwrap().len() as u64, len);
        }
        assert!(readable(&dir).unwrap().is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
