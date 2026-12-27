//! Точки автозапуска: реестр, папки Startup, Планировщик заданий, службы.
//!
//! Хеш и подпись здесь не считаются — этим занимается `baseline` с кешем,
//! чтобы не хешировать сотни неизменных файлов каждые 30 секунд.
//!
//! Ограничения (осознанные):
//! * HKU содержит только загруженные кусты — пользователи, которые сейчас в системе;
//! * ярлык `.lnk`, цель которого не файл (приложение Магазина, «рекламируемый» ярлык
//!   MSI), показывается как сам ярлык — его изменение всё равно попадёт в diff;
//! * задачи читаются из XML в `System32\Tasks` (нужен SYSTEM/админ), без COM Task Scheduler.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use heimdall_core::platform::AutorunSource;
use heimdall_core::{AutorunAction, AutorunClass, AutorunEntry, AutorunLocation, AutorunSnapshot, DEFAULT_VALUE_NAME, SERVICE_DLL_MARK, SHORTCUT_TARGET_MARK, SignatureStatus};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_BINARY, REG_DWORD, REG_EXPAND_SZ,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};

use super::{code_error, from_wide, wide};

use heimdall_core::i18n::t;
use heimdall_core::tr;
// ───────────── Реестр ─────────────

pub(super) struct Key(HKEY);

impl Key {
    pub(super) fn raw_handle(&self) -> HKEY {
        self.0
    }

    pub(super) fn open(root: HKEY, path: &str) -> Option<Key> {
        let w = wide(path);
        let mut h: HKEY = std::ptr::null_mut();
        // SAFETY: путь NUL-терминирован; хэндл закрывается в Drop.
        let rc = unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut h) };
        (rc == ERROR_SUCCESS).then_some(Key(h))
    }

    /// Ключ для записи. `create` — создать, если его нет (ключи `StartupApproved`
    /// появляются только после первого выключения в Диспетчере задач).
    pub(super) fn open_write(root: HKEY, path: &str, create: bool) -> io::Result<Key> {
        let w = wide(path);
        let mut h: HKEY = std::ptr::null_mut();
        let access = KEY_SET_VALUE | KEY_QUERY_VALUE | KEY_WOW64_64KEY;
        // SAFETY: путь NUL-терминирован; хэндл закрывается в Drop.
        let rc = unsafe {
            if create {
                RegCreateKeyExW(root, w.as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE, access, std::ptr::null(), &mut h, std::ptr::null_mut())
            } else {
                RegOpenKeyExW(root, w.as_ptr(), 0, access, &mut h)
            }
        };
        if rc == ERROR_SUCCESS { Ok(Key(h)) } else { Err(code_error(rc)) }
    }

    pub(super) fn set_binary(&self, value: &str, data: &[u8]) -> io::Result<()> {
        let w = wide(value);
        // SAFETY: имя NUL-терминировано, данные и длина передаются явно.
        let rc = unsafe { RegSetValueExW(self.0, w.as_ptr(), 0, REG_BINARY, data.as_ptr(), data.len() as u32) };
        if rc == ERROR_SUCCESS { Ok(()) } else { Err(code_error(rc)) }
    }

    /// Удаляет значение; отсутствующее значение — не ошибка.
    fn delete_value(&self, value: &str) -> io::Result<()> {
        let w = wide(value);
        // SAFETY: имя NUL-терминировано.
        let rc = unsafe { RegDeleteValueW(self.0, w.as_ptr()) };
        if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND { Ok(()) } else { Err(code_error(rc)) }
    }

    fn subkeys(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut name = [0u16; 256];
        for i in 0.. {
            let mut len = name.len() as u32;
            // SAFETY: буфер и длина передаются явно.
            let rc = unsafe {
                RegEnumKeyExW(self.0, i, name.as_mut_ptr(), &mut len, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut())
            };
            if rc != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&name[..len as usize]));
        }
        out
    }

    /// Строковые значения (REG_SZ / REG_EXPAND_SZ) ключа.
    pub(super) fn string_values(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut name = vec![0u16; 16_384];
        let mut data = vec![0u8; 8 * 1024];
        let mut i = 0;
        loop {
            let mut nlen = name.len() as u32;
            let mut dlen = data.len() as u32;
            let mut ty = 0u32;
            // SAFETY: буферы и длины передаются явно.
            let rc = unsafe {
                RegEnumValueW(self.0, i, name.as_mut_ptr(), &mut nlen, std::ptr::null(), &mut ty, data.as_mut_ptr(), &mut dlen)
            };
            if rc == ERROR_MORE_DATA && dlen as usize > data.len() && dlen <= 1024 * 1024 {
                data.resize(dlen as usize, 0);
                continue; // тот же индекс с бо́льшим буфером
            }
            if rc != ERROR_SUCCESS {
                break;
            }
            if ty == REG_SZ || ty == REG_EXPAND_SZ {
                out.push((String::from_utf16_lossy(&name[..nlen as usize]), utf16_bytes(&data[..dlen as usize])));
            }
            i += 1;
        }
        out
    }

    fn raw(&self, value: &str) -> Option<(u32, Vec<u8>)> {
        let w = wide(value);
        let mut ty = 0u32;
        let mut len = 0u32;
        // SAFETY: первый вызов узнаёт размер, второй читает в буфер этого размера.
        unsafe {
            if RegQueryValueExW(self.0, w.as_ptr(), std::ptr::null(), &mut ty, std::ptr::null_mut(), &mut len) != ERROR_SUCCESS
                || len > 1024 * 1024
            {
                return None;
            }
            let mut buf = vec![0u8; len as usize];
            if RegQueryValueExW(self.0, w.as_ptr(), std::ptr::null(), &mut ty, buf.as_mut_ptr(), &mut len) != ERROR_SUCCESS {
                return None;
            }
            buf.truncate(len as usize);
            Some((ty, buf))
        }
    }

    fn string(&self, value: &str) -> Option<String> {
        match self.raw(value)? {
            (ty, buf) if ty == REG_SZ || ty == REG_EXPAND_SZ => Some(utf16_bytes(&buf)),
            _ => None,
        }
    }

    pub(super) fn dword(&self, value: &str) -> Option<u32> {
        match self.raw(value)? {
            (REG_DWORD, buf) if buf.len() >= 4 => Some(u32::from_le_bytes(buf[..4].try_into().ok()?)),
            _ => None,
        }
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: хэндл открыт RegOpenKeyExW.
        unsafe { RegCloseKey(self.0) };
    }
}

fn utf16_bytes(b: &[u8]) -> String {
    let w: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    from_wide(&w)
}

// ───────────── Разбор командной строки ─────────────

/// Переменные окружения для раскрытия `%VAR%`. Служба работает от SYSTEM,
/// поэтому для пользовательских записей подставляем профиль владельца.
#[derive(Default, Clone)]
struct Env {
    overrides: HashMap<String, String>,
}

impl Env {
    fn for_profile(profile: &str) -> Self {
        let mut o = HashMap::new();
        o.insert("USERPROFILE".into(), profile.to_string());
        o.insert("APPDATA".into(), format!(r"{profile}\AppData\Roaming"));
        o.insert("LOCALAPPDATA".into(), format!(r"{profile}\AppData\Local"));
        o.insert("TEMP".into(), format!(r"{profile}\AppData\Local\Temp"));
        o.insert("TMP".into(), format!(r"{profile}\AppData\Local\Temp"));
        Self { overrides: o }
    }

    fn var(&self, name: &str) -> Option<String> {
        let up = name.to_ascii_uppercase();
        self.overrides.get(&up).cloned().or_else(|| std::env::var(name).ok())
    }

    fn expand(&self, s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut rest = s;
        while let Some(start) = rest.find('%') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            match after.find('%') {
                Some(end) if end > 0 => match self.var(&after[..end]) {
                    Some(v) => {
                        out.push_str(&v);
                        rest = &after[end + 1..];
                    }
                    None => {
                        out.push_str(&rest[start..start + end + 2]);
                        rest = &after[end + 1..];
                    }
                },
                _ => {
                    out.push('%');
                    rest = after;
                }
            }
        }
        out.push_str(rest);
        out
    }
}

fn system_root() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
}

/// Выделяет путь к исполняемому файлу из командной строки автозапуска.
fn image_from_command(command: &str, env: &Env) -> Option<String> {
    let mut s = env.expand(command.trim());
    // Нотации путей драйверов и служб.
    if let Some(r) = s.strip_prefix(r"\??\") {
        s = r.to_string();
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with(r"\systemroot\") {
        s = format!("{}{}", system_root(), &s[r"\systemroot".len()..]);
    } else if lower.starts_with(r"system32\") || lower.starts_with(r"syswow64\") {
        s = format!(r"{}\{s}", system_root());
    }

    let (image, args) = if let Some(rest) = s.strip_prefix('"') {
        let end = rest.find('"')?;
        (rest[..end].to_string(), rest[end + 1..].trim_start().to_string())
    } else if Path::new(&s).is_file() {
        (s.clone(), String::new())
    } else {
        // Путь без кавычек с пробелами: режем после первого «.exe».
        let lower = s.to_ascii_lowercase();
        match lower.find(".exe") {
            Some(i) if lower[i + 4..].is_empty() || lower[i + 4..].starts_with(' ') => {
                (s[..i + 4].to_string(), s[i + 4..].trim_start().to_string())
            }
            _ => {
                let mut it = s.splitn(2, ' ');
                (it.next()?.to_string(), it.next().unwrap_or("").to_string())
            }
        }
    };
    if image.is_empty() {
        return None;
    }
    let image = resolve_bare(&image);

    // rundll32 — лишь загрузчик: реальная полезная нагрузка — DLL в аргументе.
    let file = Path::new(&image).file_name()?.to_string_lossy().to_ascii_lowercase();
    if file == "rundll32.exe" && !args.is_empty() {
        let arg = args.trim_start_matches('"');
        let dll = arg.split([',', '"']).next().unwrap_or("").trim();
        if !dll.is_empty() {
            return Some(resolve_bare(&env.expand(dll)));
        }
    }
    Some(image)
}

/// Голое имя (`ctfmon.exe`) — ищем в System32, как сделал бы загрузчик.
fn resolve_bare(image: &str) -> String {
    if image.contains('\\') || image.contains('/') {
        return image.to_string();
    }
    let candidate = PathBuf::from(system_root()).join("System32").join(image);
    if candidate.is_file() {
        return candidate.to_string_lossy().into_owned();
    }
    let with_exe = candidate.with_extension("exe");
    if Path::new(image).extension().is_none() && with_exe.is_file() {
        return with_exe.to_string_lossy().into_owned();
    }
    image.to_string()
}

fn entry(location: AutorunLocation, name: String, command: String, env: &Env) -> AutorunEntry {
    let image_path = image_from_command(&command, env);
    AutorunEntry { location, name, command, image_path, sha256: None, signature: SignatureStatus::Unknown, disabled: false }
}

// ───────────── Источники ─────────────

const RUN_KEYS: &[&str] = &[
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
];

const HKLM_ONLY_RUN_KEYS: &[&str] = &[
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
];

fn registry_run(out: &mut Vec<AutorunEntry>, root: HKEY, root_name: &str, path: &str, env: &Env) {
    let Some(key) = Key::open(root, path) else { return };
    let location = AutorunLocation::Registry { key: format!(r"{root_name}\{path}") };
    for (name, command) in key.string_values() {
        if command.trim().is_empty() {
            continue;
        }
        let name = if name.is_empty() { DEFAULT_VALUE_NAME.into() } else { name };
        out.push(entry(location.clone(), name, command, env));
    }
}

/// Отдельные значения, подмена которых — классическая техника закрепления.
fn registry_values(out: &mut Vec<AutorunEntry>, path: &str, values: &[&str], env: &Env) {
    let Some(key) = Key::open(HKEY_LOCAL_MACHINE, path) else { return };
    let location = AutorunLocation::Registry { key: format!(r"HKLM\{path}") };
    for v in values {
        if let Some(command) = key.string(v).filter(|c| !c.trim().is_empty()) {
            out.push(entry(location.clone(), (*v).to_string(), command, env));
        }
    }
}

/// IFEO `Debugger`: при запуске `target.exe` вместо него стартует «отладчик».
fn ifeo(out: &mut Vec<AutorunEntry>, env: &Env) {
    const IFEO: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    let Some(root) = Key::open(HKEY_LOCAL_MACHINE, IFEO) else { return };
    for exe in root.subkeys() {
        let path = format!(r"{IFEO}\{exe}");
        if let Some(cmd) = Key::open(HKEY_LOCAL_MACHINE, &path).and_then(|k| k.string("Debugger")) {
            let location = AutorunLocation::Registry { key: format!(r"HKLM\{path}") };
            out.push(entry(location, "Debugger".into(), cmd, env));
        }
    }
}

/// Профили пользователей: (SID, путь профиля).
pub(crate) fn user_profiles() -> Vec<(String, String)> {
    const LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let Some(root) = Key::open(HKEY_LOCAL_MACHINE, LIST) else { return Vec::new() };
    root.subkeys()
        .into_iter()
        .filter(|sid| sid.starts_with("S-1-5-21-"))
        .filter_map(|sid| {
            let path = Key::open(HKEY_LOCAL_MACHINE, &format!(r"{LIST}\{sid}"))?.string("ProfileImagePath")?;
            Some((sid, Env::default().expand(&path)))
        })
        .collect()
}

/// Команда и программа, которые на самом деле запускает ярлык.
fn shortcut_command(lnk: &Path, env: &Env) -> Option<(String, Option<String>)> {
    let link = super::shortcut::read(lnk)?;
    let mut targets: Vec<String> = Vec::new();
    for t in link.targets.iter().map(|t| env.expand(t)) {
        // Переменная, которой нет у службы, — путь неизвестен, верим остальным.
        if !t.contains('%') && !targets.iter().any(|x| x.eq_ignore_ascii_case(&t)) {
            targets.push(t);
        }
    }
    let target = targets.first().or(link.targets.first())?;
    let mut command = format!("\"{target}\"");
    if !link.arguments.is_empty() {
        command.push(' ');
        command.push_str(&link.arguments);
    }
    // Файл с чужого сервера служба не открывает: это обращение от имени компьютера.
    let image = image_from_command(&command, env).filter(|i| !i.starts_with(r"\\"));
    for other in targets.iter().skip(1) {
        command.push_str(&format!("{SHORTCUT_TARGET_MARK}{other}]"));
    }
    Some((command, image))
}

fn startup_folder(out: &mut Vec<AutorunEntry>, dir: &Path, env: &Env) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let location = AutorunLocation::StartupFolder { path: dir.to_string_lossy().into_owned() };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.eq_ignore_ascii_case("desktop.ini") || !e.path().is_file() {
            continue;
        }
        let path = e.path().to_string_lossy().into_owned();
        let shortcut = name.to_ascii_lowercase().ends_with(".lnk").then(|| shortcut_command(&e.path(), env)).flatten();
        let (command, image_path) = shortcut.unwrap_or_else(|| (path.clone(), Some(path)));
        out.push(AutorunEntry {
            location: location.clone(),
            name,
            command,
            image_path,
            sha256: None,
            signature: SignatureStatus::Unknown,
            disabled: false,
        });
    }
}

fn services(out: &mut Vec<AutorunEntry>, env: &Env) {
    const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";
    let Some(root) = Key::open(HKEY_LOCAL_MACHINE, SERVICES) else { return };
    for name in root.subkeys() {
        let Some(key) = Key::open(HKEY_LOCAL_MACHINE, &format!(r"{SERVICES}\{name}")) else { continue };
        // 0 boot, 1 system, 2 auto; 3 manual и 4 disabled сами не стартуют.
        if key.dword("Start").is_none_or(|s| s > 2) {
            continue;
        }
        let Some(image) = key.string("ImagePath") else { continue };
        let dll = Key::open(HKEY_LOCAL_MACHINE, &format!(r"{SERVICES}\{name}\Parameters"))
            .and_then(|k| k.string("ServiceDll"))
            .or_else(|| key.string("ServiceDll"));
        let (command, image_path) = match dll {
            // Общий svchost: полезная нагрузка — ServiceDll.
            Some(dll) => (format!("{image}{SERVICE_DLL_MARK}{dll}]"), image_from_command(&dll, env)),
            None => (image.clone(), image_from_command(&image, env)),
        };
        out.push(AutorunEntry {
            location: AutorunLocation::Service,
            name,
            command,
            image_path,
            sha256: None,
            signature: SignatureStatus::Unknown,
            disabled: false,
        });
    }
}

// ───────────── Планировщик заданий ─────────────

fn decode_task_xml(bytes: &[u8]) -> String {
    match bytes {
        [0xFF, 0xFE, rest @ ..] => utf16_bytes(rest),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

fn tags<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(s) = rest.find(&open) {
        let body = &rest[s + open.len()..];
        let Some(e) = body.find(&close) else { break };
        out.push(&body[..e]);
        rest = &body[e + close.len()..];
    }
    out
}

/// Действия задачи: `Exec` (команда + аргументы) и `ComHandler` (CLSID).
fn parse_task(xml: &str) -> Option<(String, Option<String>)> {
    let mut commands = Vec::new();
    let mut first_image = None;
    for exec in tags(xml, "Exec") {
        let cmd = tags(exec, "Command").first().map(|c| xml_unescape(c.trim()))?;
        let args = tags(exec, "Arguments").first().map(|a| xml_unescape(a.trim())).unwrap_or_default();
        if first_image.is_none() {
            first_image = Some(cmd.clone());
        }
        let quoted = if cmd.contains(' ') && !cmd.starts_with('"') { format!("\"{cmd}\"") } else { cmd };
        commands.push(if args.is_empty() { quoted } else { format!("{quoted} {args}") });
    }
    for com in tags(xml, "ComHandler") {
        if let Some(clsid) = tags(com, "ClassId").first() {
            commands.push(format!("ComHandler {}", clsid.trim()));
        }
    }
    if commands.is_empty() {
        return None;
    }
    let image = first_image.map(|c| if c.starts_with('"') { c } else { format!("\"{c}\"") });
    Some((commands.join(" ; "), image))
}

/// Профиль учётной записи, от имени которой запускается задание
/// (`<Principal><UserId>`: SID или `ДОМЕН\имя`). `%LOCALAPPDATA%` в его команде —
/// папка этого пользователя, а не профиль службы.
fn task_profile<'a>(xml: &str, profiles: &'a [(String, String)]) -> Option<&'a str> {
    // У `<Principal id="Author">` есть атрибуты — ищем внутри `<Principals>`.
    let principal = tags(xml, "Principals").into_iter().next()?;
    let user = tags(principal, "UserId").into_iter().next()?.trim().to_string();
    let name = user.rsplit('\\').next().unwrap_or(&user);
    profiles
        .iter()
        .find(|(sid, prof)| sid.eq_ignore_ascii_case(&user) || prof.rsplit('\\').next().is_some_and(|leaf| leaf.eq_ignore_ascii_case(name)))
        .map(|(_, prof)| prof.as_str())
}

fn scheduled_tasks(out: &mut Vec<AutorunEntry>, env: &Env, profiles: &[(String, String)]) -> io::Result<()> {
    let root = PathBuf::from(system_root()).join(r"System32\Tasks");
    let mut stack = vec![root.clone()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if dir == root => return Err(e),
            Err(_) => continue,
        };
        for e in rd.flatten() {
            visited += 1;
            if visited > 20_000 {
                return Ok(()); // защита от аномально большого дерева
            }
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                stack.push(e.path());
            } else if ft.is_file() {
                let Ok(meta) = e.metadata() else { continue };
                if meta.len() > 1024 * 1024 {
                    continue;
                }
                let Ok(bytes) = std::fs::read(e.path()) else { continue };
                let xml = decode_task_xml(&bytes);
                let Some((command, image)) = parse_task(&xml) else { continue };
                let user_env = task_profile(&xml, profiles).map(Env::for_profile);
                let env = user_env.as_ref().unwrap_or(env);
                let rel = e.path().strip_prefix(&root).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
                out.push(AutorunEntry {
                    location: AutorunLocation::ScheduledTask,
                    name: format!(r"\{rel}"),
                    command,
                    image_path: image.and_then(|i| image_from_command(&i, env)),
                    sha256: None,
                    signature: SignatureStatus::Unknown,
                    disabled: task_disabled(&xml),
                });
            }
        }
    }
    Ok(())
}

// ───────────── Сборка ─────────────

/// Задача выключена: `<Settings><Enabled>false</Enabled>` (у триггеров свои `Enabled`).
fn task_disabled(xml: &str) -> bool {
    tags(xml, "Settings").first().and_then(|s| tags(s, "Enabled").first().map(|v| v.trim().eq_ignore_ascii_case("false"))).unwrap_or(false)
}

// ───────────── Редактор ─────────────

/// Где Проводник и Диспетчер задач хранят отметку «выключено».
const APPROVED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

fn split_root(key: &str) -> Option<(HKEY, &str)> {
    if let Some(r) = key.strip_prefix(r"HKLM\") {
        Some((HKEY_LOCAL_MACHINE, r))
    } else {
        key.strip_prefix(r"HKU\").map(|r| (HKEY_USERS, r))
    }
}

/// Безымянное значение реестра показывается как «(по умолчанию)».
fn value_name(name: &str) -> &str {
    if name == DEFAULT_VALUE_NAME { "" } else { name }
}

/// Папка автозагрузки внутри профиля → SID владельца.
fn folder_owner(path: &str, profiles: &[(String, String)]) -> Option<String> {
    let p = path.to_ascii_lowercase();
    profiles
        .iter()
        .find(|(_, prof)| {
            let prof = prof.to_ascii_lowercase();
            p.strip_prefix(prof.as_str()).is_some_and(|rest| rest.starts_with('\\'))
        })
        .map(|(sid, _)| sid.clone())
}

pub fn owner_sid(e: &AutorunEntry, profiles: &[(String, String)]) -> Option<String> {
    match &e.location {
        AutorunLocation::Registry { .. } => e.registry_owner_sid().map(str::to_string),
        AutorunLocation::StartupFolder { path } => folder_owner(path, profiles),
        _ => None,
    }
}

/// Ключ `StartupApproved` для записи `Run` или папки автозагрузки.
fn approved_key(e: &AutorunEntry, profiles: &[(String, String)]) -> Option<(HKEY, String)> {
    match &e.location {
        AutorunLocation::Registry { key } => {
            let (root, rest) = split_root(key)?;
            let lower = rest.to_ascii_lowercase();
            if !lower.ends_with(r"\currentversion\run") {
                return None;
            }
            let sub = if lower.contains(r"\wow6432node\") { "Run32" } else { "Run" };
            if root == HKEY_USERS {
                let sid = rest.split('\\').next()?;
                Some((root, format!(r"{sid}\{APPROVED}\{sub}")))
            } else {
                Some((root, format!(r"{APPROVED}\{sub}")))
            }
        }
        AutorunLocation::StartupFolder { path } => Some(match folder_owner(path, profiles) {
            Some(sid) => (HKEY_USERS, format!(r"{sid}\{APPROVED}\StartupFolder")),
            None => (HKEY_LOCAL_MACHINE, format!(r"{APPROVED}\StartupFolder")),
        }),
        _ => None,
    }
}

/// Отметка `StartupApproved`: первый байт 02 — включено, 03 — выключено,
/// затем FILETIME момента выключения.
fn approved_data(disabled: bool) -> [u8; 12] {
    let mut d = [0u8; 12];
    if disabled {
        d[0] = 3;
        let mut ft = windows_sys::Win32::Foundation::FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        // SAFETY: выходной параметр.
        unsafe { windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime(&mut ft) };
        d[4..8].copy_from_slice(&ft.dwLowDateTime.to_le_bytes());
        d[8..12].copy_from_slice(&ft.dwHighDateTime.to_le_bytes());
    } else {
        d[0] = 2;
    }
    d
}

fn mark_disabled(entries: &mut [AutorunEntry], profiles: &[(String, String)]) {
    let mut keys: HashMap<String, Option<Key>> = HashMap::new();
    for e in entries.iter_mut() {
        let Some((root, path)) = approved_key(e, profiles) else { continue };
        let key = keys.entry(path.clone()).or_insert_with(|| Key::open(root, &path));
        if let Some((REG_BINARY, data)) = key.as_ref().and_then(|k| k.raw(value_name(&e.name))) {
            e.disabled = data.first().is_some_and(|b| b & 1 == 1);
        }
    }
}

/// Выполняет действие редактора. Реестр и файлы IPC-слой вызывает под
/// имперсонацией клиента: служба не даёт прав сверх его собственных.
/// Задачи меняет `schtasks.exe` от имени службы — только для администратора.
pub fn apply(e: &AutorunEntry, action: AutorunAction) -> io::Result<()> {
    let profiles = user_profiles();
    match (&e.location, action) {
        (AutorunLocation::ScheduledTask, a) => schtasks(&e.name, a),
        (_, AutorunAction::Delete) => {
            match &e.location {
                AutorunLocation::Registry { key } => {
                    let (root, rest) = split_root(key).ok_or_else(|| io::Error::other(t("неизвестный раздел реестра", "unknown registry hive")))?;
                    Key::open_write(root, rest, false)?.delete_value(value_name(&e.name))?;
                }
                AutorunLocation::StartupFolder { path } => match std::fs::remove_file(Path::new(path).join(&e.name)) {
                    Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
                    _ => {}
                },
                _ => return Err(io::Error::new(io::ErrorKind::Unsupported, t("эту запись нельзя удалить", "this entry cannot be deleted"))),
            }
            // Отметка «выключено» больше не нужна.
            if let Some((root, path)) = approved_key(e, &profiles) {
                let _ = Key::open_write(root, &path, false).and_then(|k| k.delete_value(value_name(&e.name)));
            }
            Ok(())
        }
        (_, a) => {
            let (root, path) =
                approved_key(e, &profiles).ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, t("эту запись нельзя выключить", "this entry cannot be disabled")))?;
            Key::open_write(root, &path, true)?.set_binary(value_name(&e.name), &approved_data(a == AutorunAction::Disable))
        }
    }
}

fn schtasks(name: &str, action: AutorunAction) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe = PathBuf::from(system_root()).join(r"System32\schtasks.exe");
    let mut cmd = std::process::Command::new(exe);
    match action {
        AutorunAction::Enable => cmd.args(["/Change", "/TN", name, "/ENABLE"]),
        AutorunAction::Disable => cmd.args(["/Change", "/TN", name, "/DISABLE"]),
        AutorunAction::Delete => cmd.args(["/Delete", "/TN", name, "/F"]),
    };
    let out = cmd.creation_flags(CREATE_NO_WINDOW).output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(tr!("Планировщик заданий отказал (код {})", "Task Scheduler refused (code {})", out.status.code().unwrap_or(-1))))
    }
}

#[derive(Default)]
pub struct WinAutorunSource {
    warned_tasks: bool,
    /// Профили из последнего обхода: владелец записей папок автозагрузки.
    profiles: Vec<(String, String)>,
}

impl WinAutorunSource {
    pub fn new() -> Self {
        Self::default()
    }
}

impl AutorunSource for WinAutorunSource {
    fn collect(&mut self) -> io::Result<AutorunSnapshot> {
        let mut out = Vec::with_capacity(512);
        let mut unavailable = Vec::new();
        let sys = Env::default();

        for k in RUN_KEYS.iter().copied().chain(HKLM_ONLY_RUN_KEYS.iter().copied()) {
            registry_run(&mut out, HKEY_LOCAL_MACHINE, "HKLM", k, &sys);
        }
        registry_values(&mut out, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", &["Shell", "Userinit"], &sys);
        registry_values(&mut out, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", &["AppInit_DLLs"], &sys);
        ifeo(&mut out, &sys);

        let profiles = user_profiles();
        let loaded: Vec<String> = Key::open(HKEY_USERS, "").map(|k| k.subkeys()).unwrap_or_default();
        for (sid, profile) in &profiles {
            let env = Env::for_profile(profile);
            if loaded.iter().any(|l| l == sid) {
                for k in RUN_KEYS {
                    registry_run(&mut out, HKEY_USERS, "HKU", &format!(r"{sid}\{k}"), &env);
                }
            }
            startup_folder(&mut out, &Path::new(profile).join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"), &env);
        }
        let program_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        startup_folder(&mut out, &Path::new(&program_data).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"), &sys);

        services(&mut out, &sys);
        if let Err(e) = scheduled_tasks(&mut out, &sys, &profiles) {
            unavailable.push(AutorunClass::ScheduledTask);
            if !self.warned_tasks {
                self.warned_tasks = true;
                tracing::warn!(error = %e, "задачи Планировщика недоступны (нужны права SYSTEM/администратора)");
            }
        }

        // Ключ записи должен быть уникален: при коллизии (одно имя в разных
        // регистрах) оставляем первую.
        let mut seen = std::collections::HashSet::new();
        out.retain(|e| seen.insert(e.key()));
        mark_disabled(&mut out, &profiles);
        self.profiles = profiles;
        Ok(AutorunSnapshot { entries: out, unavailable })
    }

    fn owner_sid(&self, entry: &AutorunEntry) -> Option<String> {
        owner_sid(entry, &self.profiles)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_extraction() {
        let env = Env::default();
        let root = system_root();
        assert_eq!(image_from_command(r#""C:\Program Files\App\app.exe" --tray"#, &env).unwrap(), r"C:\Program Files\App\app.exe");
        assert_eq!(image_from_command(r"C:\Program Files\App\app.exe /min", &env).unwrap(), r"C:\Program Files\App\app.exe");
        assert_eq!(image_from_command(r"\SystemRoot\System32\drivers\x.sys", &env).unwrap(), format!(r"{root}\System32\drivers\x.sys"));
        assert_eq!(image_from_command(r"system32\drivers\y.sys", &env).unwrap(), format!(r"{root}\system32\drivers\y.sys"));
        assert_eq!(image_from_command(r"\??\C:\evil\z.sys", &env).unwrap(), r"C:\evil\z.sys");
        assert_eq!(
            image_from_command(r#"rundll32.exe "C:\Users\u\AppData\x.dll",Start"#, &env).unwrap(),
            r"C:\Users\u\AppData\x.dll"
        );
        let user = Env::for_profile(r"C:\Users\alice");
        assert_eq!(image_from_command(r"%APPDATA%\m.exe", &user).unwrap(), r"C:\Users\alice\AppData\Roaming\m.exe");
        assert_eq!(user.expand("100%% %NOPE_NOT_SET% x"), "100%% %NOPE_NOT_SET% x");
    }

    #[test]
    fn shortcuts_show_the_real_program() {
        let dir = std::env::temp_dir().join(format!("heimdall-lnk-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let put = |name: &str, data: &[u8]| std::fs::write(dir.join(name), data).unwrap();
        let build = crate::win::shortcut::tests::build;
        put("ps.lnk", &build(r"C:\Windows\System32\cmd.exe", None, "/c start x"));
        put("dll.lnk", &build(r"C:\Windows\System32\rundll32.exe", None, r#""C:\Users\u\x.dll",Start"#));
        put("spoof.lnk", &build(r"C:\Users\u\evil.exe", Some(r"%APPDATA%\ok.exe"), ""));
        put("broken.lnk", b"L\0\0\0");
        let mut out = Vec::new();
        startup_folder(&mut out, &dir, &Env::for_profile(r"C:\Users\u"));
        let get = |n: &str| out.iter().find(|e| e.name == n).map(|e| (e.command.as_str(), e.image_path.as_deref().unwrap())).unwrap();
        assert_eq!(get("ps.lnk"), (r#""C:\Windows\System32\cmd.exe" /c start x"#, r"C:\Windows\System32\cmd.exe"));
        assert_eq!(get("dll.lnk").1, r"C:\Users\u\x.dll");
        assert_eq!(
            get("spoof.lnk"),
            (r#""C:\Users\u\AppData\Roaming\ok.exe" [LNK: C:\Users\u\evil.exe]"#, r"C:\Users\u\AppData\Roaming\ok.exe")
        );
        // Нечитаемый ярлык остаётся в списке как файл.
        let broken = dir.join("broken.lnk").to_string_lossy().into_owned();
        assert_eq!(get("broken.lnk"), (broken.as_str(), broken.as_str()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn task_xml_parsing() {
        let xml = r#"<Task><Actions Context="Author"><Exec><Command>C:\Program Files\X\x.exe</Command><Arguments>-a &quot;b&quot;</Arguments></Exec><ComHandler><ClassId>{1234}</ClassId></ComHandler></Actions></Task>"#;
        let (cmd, image) = parse_task(xml).unwrap();
        assert_eq!(cmd, r#""C:\Program Files\X\x.exe" -a "b" ; ComHandler {1234}"#);
        assert_eq!(image_from_command(&image.unwrap(), &Env::default()).unwrap(), r"C:\Program Files\X\x.exe");

        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend("<a>é</a>".encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(decode_task_xml(&utf16), "<a>é</a>");
    }

    #[test]
    fn editor_helpers() {
        let profiles = vec![("S-1-5-21-1-1001".to_string(), r"C:\Users\alice".to_string())];
        let folder = |p: &str| AutorunEntry {
            location: AutorunLocation::StartupFolder { path: p.into() },
            name: "app.lnk".into(),
            command: String::new(),
            image_path: None,
            sha256: None,
            signature: SignatureStatus::Unknown,
            disabled: false,
        };
        let user = folder(r"C:\Users\Alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup");
        assert_eq!(owner_sid(&user, &profiles).as_deref(), Some("S-1-5-21-1-1001"));
        assert_eq!(approved_key(&user, &profiles).unwrap().1, format!(r"S-1-5-21-1-1001\{APPROVED}\StartupFolder"));
        // «C:\Users\alice2» — не профиль alice.
        assert_eq!(owner_sid(&folder(r"C:\Users\alice2\Startup"), &profiles), None);

        let run = |key: &str| AutorunEntry { location: AutorunLocation::Registry { key: key.into() }, ..folder("x") };
        let wow = run(r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run");
        assert_eq!(approved_key(&wow, &profiles).unwrap().1, format!(r"{APPROVED}\Run32"));
        let hku = run(r"HKU\S-1-5-21-1-1001\Software\Microsoft\Windows\CurrentVersion\Run");
        assert_eq!(approved_key(&hku, &profiles).unwrap().1, format!(r"S-1-5-21-1-1001\{APPROVED}\Run"));
        assert!(approved_key(&run(r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce"), &profiles).is_none());

        let xml = r"<Task><Principals><Principal id='Author'><UserId>S-1-5-21-1-1001</UserId></Principal></Principals></Task>";
        assert_eq!(task_profile(xml, &profiles), Some(r"C:\Users\alice"));
        let by_name = "<Task><Principals><Principal><UserId>PC\\Alice</UserId></Principal></Principals></Task>";
        assert_eq!(task_profile(by_name, &profiles), Some(r"C:\Users\alice"));
        assert_eq!(task_profile("<Task><Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals></Task>", &profiles), None);
        assert!(task_disabled("<Task><Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers><Settings><Enabled>false</Enabled></Settings></Task>"));
        assert!(!task_disabled("<Task><Triggers><LogonTrigger><Enabled>false</Enabled></LogonTrigger></Triggers><Settings></Settings></Task>"));
        assert_eq!(approved_data(false)[0], 2);
        assert_eq!(approved_data(true)[0], 3);
    }

    /// Выключенные записи и записи без файла на этой машине:
    /// `cargo test -p heimdall-daemon autorun_state -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn autorun_state_on_this_machine() {
        let mut src = WinAutorunSource::new();
        let snap = src.collect().unwrap();
        for e in snap.entries.iter().filter(|e| e.location.class() != AutorunClass::Service) {
            let missing = e.image_path.as_deref().is_some_and(|p| !Path::new(p).exists());
            if e.disabled || missing {
                println!("{:?} disabled={} missing={} owner={:?} {} -> {:?}", e.location, e.disabled, missing, src.owner_sid(e), e.name, e.image_path);
            }
        }
        println!("всего: {}", snap.entries.len());
    }

    #[test]
    fn collects_machine_entries() {
        let entries = WinAutorunSource::new().collect().unwrap().entries;
        // Userinit есть на любой Windows; службы с Start ≤ 2 — тоже.
        assert!(entries.iter().any(|e| e.name == "Userinit"), "нет Winlogon\\Userinit");
        assert!(entries.iter().any(|e| e.location == AutorunLocation::Service));
    }
}
