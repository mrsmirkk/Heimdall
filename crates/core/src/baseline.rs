//! Baseline автозагрузки: снимок «чистого» состояния и вычисление разницы.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::hash::Sha256;
use crate::process::SignatureStatus;
use crate::time::Timestamp;

/// Где живёт точка автозапуска.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AutorunLocation {
    /// Ключ реестра, например `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`.
    Registry { key: String },
    /// Папка Startup (общая или пользовательская).
    StartupFolder { path: String },
    /// Задача Планировщика заданий (полный путь задачи, `\Microsoft\...`).
    ScheduledTask,
    /// Служба Windows (на перспективу).
    Service,
}

/// Класс точки автозапуска — единица полноты снимка: без прав администратора
/// задачи Планировщика не читаются, и это не значит, что их «удалили».
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AutorunClass {
    Registry,
    StartupFolder,
    ScheduledTask,
    Service,
}

impl AutorunClass {
    pub const ALL: [AutorunClass; 4] = [Self::Registry, Self::StartupFolder, Self::ScheduledTask, Self::Service];
}

impl AutorunLocation {
    pub fn class(&self) -> AutorunClass {
        match self {
            Self::Registry { .. } => AutorunClass::Registry,
            Self::StartupFolder { .. } => AutorunClass::StartupFolder,
            Self::ScheduledTask => AutorunClass::ScheduledTask,
            Self::Service => AutorunClass::Service,
        }
    }
}

/// Результат обхода точек автозапуска.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutorunSnapshot {
    pub entries: Vec<AutorunEntry>,
    /// Классы, которые не удалось прочитать целиком (нет прав, ошибка доступа).
    pub unavailable: Vec<AutorunClass>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutorunEntry {
    pub location: AutorunLocation,
    /// Имя значения реестра / имя файла / путь задачи / имя службы.
    pub name: String,
    /// Командная строка, как она записана в точке автозапуска.
    pub command: String,
    /// Разрешённый путь к исполняемому файлу, если удалось выделить его из `command`.
    pub image_path: Option<String>,
    pub sha256: Option<Sha256>,
    pub signature: SignatureStatus,
    /// Запись выключена, но не удалена: для `Run` и папок автозагрузки — отметка
    /// `StartupApproved`, как в Диспетчере задач; для задач — `<Enabled>false`.
    /// На сравнение с эталоном не влияет.
    #[serde(default)]
    pub disabled: bool,
}

/// Действие редактора автозагрузки.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutorunAction {
    Enable,
    Disable,
    Delete,
}

/// Что редактор может сделать с записью.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutorunCaps {
    pub toggle: bool,
    pub delete: bool,
}

/// Строка редактора автозагрузки.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutorunItem {
    pub entry: AutorunEntry,
    /// Файла программы больше нет: запись осталась после удаления программы.
    pub missing: bool,
    /// SID пользователя, которому принадлежит запись; `None` — запись всей системы
    /// (менять её можно только с правами администратора).
    pub owner_sid: Option<String>,
}

/// Имя, под которым хранится безымянное значение реестра. Это часть ключа записи
/// в эталоне, поэтому не переводится: для показа есть [`AutorunEntry::display_name`].
pub const DEFAULT_VALUE_NAME: &str = "(по умолчанию)";

/// Разделитель, которым к команде службы общего svchost дописывается её ServiceDll.
pub const SERVICE_DLL_MARK: &str = " [ServiceDll: ";

/// Ярлык называет ещё одну программу, кроме основной, — так подменяют видимую цель.
pub const SHORTCUT_TARGET_MARK: &str = " [LNK: ";

impl AutorunEntry {
    /// Имя для показа на текущем языке.
    pub fn display_name(&self) -> &str {
        if self.name == DEFAULT_VALUE_NAME { crate::i18n::t("(по умолчанию)", "(Default)") } else { &self.name }
    }

    /// Уникальный ключ записи внутри снимка.
    pub fn key(&self) -> (AutorunLocation, String) {
        (self.location.clone(), self.name.to_lowercase())
    }

    /// Что можно делать с записью. Системные точки (Winlogon, IFEO, AppInit, службы)
    /// только показываются: их правка ломает вход в систему или драйверы.
    pub fn caps(&self) -> AutorunCaps {
        match &self.location {
            AutorunLocation::Registry { key } => {
                let k = key.to_ascii_lowercase();
                if k.ends_with(r"\explorer\run") || k.ends_with(r"\runonce") {
                    // Политика и одноразовый запуск: выключать нечем, удалить можно.
                    AutorunCaps { toggle: false, delete: true }
                } else if k.ends_with(r"\currentversion\run") {
                    AutorunCaps { toggle: true, delete: true }
                } else {
                    AutorunCaps::default()
                }
            }
            AutorunLocation::StartupFolder { .. } => AutorunCaps { toggle: true, delete: true },
            // Задачи Microsoft можно выключить, но не удалить.
            AutorunLocation::ScheduledTask => {
                AutorunCaps { toggle: true, delete: !self.name.to_ascii_lowercase().starts_with(r"\microsoft\") }
            }
            AutorunLocation::Service => AutorunCaps::default(),
        }
    }

    /// SID из пути `HKU\<SID>\...` для записей пользовательского реестра.
    pub fn registry_owner_sid(&self) -> Option<&str> {
        let AutorunLocation::Registry { key } = &self.location else { return None };
        let rest = key.strip_prefix(r"HKU\")?;
        rest.split('\\').next().filter(|s| s.starts_with("S-1-"))
    }

    /// Имя без части, которую Windows каждый раз придумывает заново; `None` — имя постоянное.
    ///
    /// * Служба пользователя: при каждом входе из шаблона `cbdhsvc` создаётся
    ///   экземпляр `cbdhsvc_1db956a9` (номер сеанса).
    /// * Задание `\SoftLanding\…` (подсказки Windows): в имени новый GUID и номер.
    ///
    /// Само по себе такое имя ничего не доказывает — его может взять кто угодно.
    /// Решает совпадение команды, см. [`BaselineDiff::compute`].
    pub fn stable_name(&self) -> Option<String> {
        let name = self.name.to_lowercase();
        match self.location {
            AutorunLocation::Service => {
                let (stem, id) = name.rsplit_once('_')?;
                let is_id = (4..=16).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit());
                (is_id && !stem.is_empty()).then(|| stem.to_owned())
            }
            AutorunLocation::ScheduledTask if name.starts_with(r"\softlanding\") => {
                let (folder, leaf) = name.rsplit_once('\\')?;
                let (stem, guid) = leaf.strip_suffix('}')?.rsplit_once('{')?;
                if guid.len() != 36 || !guid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
                    return None;
                }
                let parts: Vec<&str> = stem
                    .split('-')
                    .map(|p| if p.len() >= 10 && p.bytes().all(|b| b.is_ascii_digit()) { "*" } else { p })
                    .collect();
                Some(format!("{folder}\\{}", parts.join("-")))
            }
            _ => None,
        }
    }

    /// Команда без суффикса ServiceDll.
    fn command_without_service_dll(&self) -> &str {
        self.command.find(SERVICE_DLL_MARK).map_or(&self.command, |i| &self.command[..i])
    }
}

/// ServiceDll некоторых служб (`nsi`, …) лежит в ключе `Parameters`, закрытом
/// для обычного пользователя. Если с одной стороны она видна, а с другой нет,
/// а в остальном команда та же — изменился охват, а не служба.
fn only_service_dll_visibility(before: &AutorunEntry, after: &AutorunEntry) -> bool {
    before.command.contains(SERVICE_DLL_MARK) != after.command.contains(SERVICE_DLL_MARK)
        && before.command_without_service_dll() == after.command_without_service_dll()
}

/// Что значит появление записи с меняющимся именем (см. [`AutorunEntry::stable_name`]).
enum Renamed<'a> {
    /// То же самое под новым именем.
    Same,
    /// Команда та же, а файл программы другой.
    FileChanged(&'a AutorunEntry),
    /// В эталоне такой команды под этим именем нет.
    Unknown,
}

fn renamed<'a>(entry: &AutorunEntry, baseline: &'a [AutorunEntry]) -> Renamed<'a> {
    let Some(stable) = entry.stable_name() else { return Renamed::Unknown };
    let same_command = |b: &&AutorunEntry| {
        b.location == entry.location && b.command == entry.command && b.stable_name().as_ref() == Some(&stable)
    };
    let mut changed = None;
    for b in baseline.iter().filter(same_command) {
        if b.sha256.is_none() || entry.sha256.is_none() || b.sha256 == entry.sha256 {
            return Renamed::Same;
        }
        changed = Some(b);
    }
    if let Some(b) = changed {
        return Renamed::FileChanged(b);
    }
    // Эталон снят до входа пользователя: есть только шаблон службы. Его ServiceDll
    // экземпляр не повторяет, поэтому хеши (DLL и svchost.exe) не сравниваются.
    let from_template = baseline.iter().any(|b| is_template(b, entry, &stable) && b.command_without_service_dll() == entry.command);
    if from_template { Renamed::Same } else { Renamed::Unknown }
}

fn is_template(template: &AutorunEntry, instance: &AutorunEntry, stable: &str) -> bool {
    instance.location == AutorunLocation::Service && template.location == AutorunLocation::Service && template.name.to_lowercase() == stable
}

/// Исчезновение временной записи Windows: пользователь вышел из системы, подсказка устарела.
fn expired(entry: &AutorunEntry, current: &[AutorunEntry]) -> bool {
    match (entry.stable_name(), &entry.location) {
        (Some(stable), AutorunLocation::Service) => current.iter().any(|c| is_template(c, entry, &stable)),
        (Some(_), _) => true,
        (None, _) => false,
    }
}

/// Часть пути без номеров версий и сами номера: `app-1.2.3` → (`app-*`, `[[1, 2, 3]]`).
/// Версией считаются только числа через точку: одиночное число бывает и частью имени.
fn split_versions(part: &str) -> (String, Vec<Vec<u64>>) {
    let (mut shape, mut versions) = (String::new(), Vec::new());
    let mut rest = part;
    while let Some(start) = rest.find(|c: char| c.is_ascii_digit()) {
        let (text, tail) = rest.split_at(start);
        shape.push_str(text);
        let run = &tail[..tail.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(tail.len())];
        let run = run.trim_end_matches('.');
        match run.split('.').map(|n| n.parse().ok()).collect::<Option<Vec<u64>>>() {
            Some(v) if v.len() > 1 => {
                shape.push('*');
                versions.push(v);
            }
            _ => shape.push_str(run),
        }
        rest = &tail[run.len()..];
    }
    shape.push_str(rest);
    (shape.to_lowercase(), versions)
}

/// Тот же файл на прежнем месте или в соседней папке не более старой версии:
/// `…\OneDrive\26.1.0\OneDrive.exe` → `…\OneDrive\26.2.0\OneDrive.exe`.
pub fn same_or_newer_place(before: &str, after: &str) -> bool {
    let ((old, was), (new, now)) = (split_versions(before), split_versions(after));
    old == new && was.len() == now.len() && now >= was
}

/// Команда без пути к программе: то, что стоит до него и после.
fn around_image<'a>(command: &'a str, image: &str) -> Option<(&'a str, &'a str)> {
    let at = command.to_ascii_lowercase().find(&image.to_ascii_lowercase())?;
    Some((&command[..at], &command[at + image.len()..]))
}

/// Изменение относительно эталона — показывается как «было → стало».
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BaselineDiff {
    Added { entry: AutorunEntry, detected_at: Timestamp },
    Removed { entry: AutorunEntry, detected_at: Timestamp },
    Modified { before: AutorunEntry, after: AutorunEntry, detected_at: Timestamp },
}

impl BaselineDiff {
    /// Обычное обновление программы: запись та же, файл новый, а издатель прежний.
    ///
    /// Подпись должна быть действительной и до, и после. Одного издателя мало: у
    /// Microsoft подписан и `powershell.exe`, поэтому имя файла, место и аргументы
    /// тоже должны совпасть. В пути может вырасти только номер версии — возврат к
    /// старой, уязвимой версии остаётся изменением.
    pub fn is_signed_update(&self) -> bool {
        let Self::Modified { before, after, .. } = self else { return false };
        let (SignatureStatus::Valid { signer: was }, SignatureStatus::Valid { signer: now }) = (&before.signature, &after.signature) else {
            return false;
        };
        let (Some(old), Some(new)) = (&before.image_path, &after.image_path) else { return false };
        // Без хеша неизвестно, к какому файлу относится подпись.
        if was.is_empty() || was != now || before.sha256.is_none() || after.sha256.is_none() || !same_or_newer_place(old, new) {
            return false;
        }
        before.command == after.command
            || matches!((around_image(&before.command, old), around_image(&after.command, new)), (Some(a), Some(b)) if a == b)
    }

    /// Сравнивает эталонный и текущий снимки. Порядок результата детерминирован.
    ///
    /// Записи, которым Windows каждый раз даёт новое имя, сопоставляются по постоянной
    /// его части, но только при той же команде: другая программа под таким именем —
    /// по-прежнему новая запись.
    pub fn compute(baseline: &[AutorunEntry], current: &[AutorunEntry], now: Timestamp) -> Vec<Self> {
        let old: BTreeMap<_, _> = baseline.iter().map(|e| (e.key(), e)).collect();
        let new: BTreeMap<_, _> = current.iter().map(|e| (e.key(), e)).collect();
        let mut out = Vec::new();

        for (key, before) in &old {
            match new.get(key) {
                None if expired(before, current) => {}
                None => out.push(Self::Removed { entry: (*before).clone(), detected_at: now }),
                // Хеш, появившийся там, где раньше файл не читался (другие права), —
                // не изменение: сравниваем хеши, только если известны оба.
                // Хеши при этом тоже разные (svchost.exe против DLL) — не сравниваем.
                Some(after) if only_service_dll_visibility(before, after) => {}
                Some(after)
                    if after.command != before.command
                        || (before.sha256.is_some() && after.sha256.is_some() && after.sha256 != before.sha256) =>
                {
                    out.push(Self::Modified {
                        before: (*before).clone(),
                        after: (*after).clone(),
                        detected_at: now,
                    })
                }
                Some(_) => {}
            }
        }
        for (key, after) in &new {
            if old.contains_key(key) {
                continue;
            }
            match renamed(after, baseline) {
                Renamed::Same => {}
                Renamed::FileChanged(before) => {
                    out.push(Self::Modified { before: before.clone(), after: (*after).clone(), detected_at: now })
                }
                Renamed::Unknown => out.push(Self::Added { entry: (*after).clone(), detected_at: now }),
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, cmd: &str) -> AutorunEntry {
        AutorunEntry {
            location: AutorunLocation::Registry {
                key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            },
            name: name.into(),
            command: cmd.into(),
            image_path: None,
            sha256: None,
            signature: SignatureStatus::Unknown,
            disabled: false,
        }
    }

    #[test]
    fn editor_capabilities() {
        let at = |key: &str, name: &str| AutorunEntry { location: AutorunLocation::Registry { key: key.into() }, ..entry(name, "x.exe") };
        let user_run = at(r"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run", "App");
        assert_eq!(user_run.caps(), AutorunCaps { toggle: true, delete: true });
        assert_eq!(user_run.registry_owner_sid(), Some("S-1-5-21-1-2-3-1001"));
        let wow = at(r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "App");
        assert_eq!((wow.caps().toggle, wow.registry_owner_sid()), (true, None));
        let once = at(r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce", "Setup");
        assert_eq!(once.caps(), AutorunCaps { toggle: false, delete: true });
        let winlogon = at(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit");
        assert_eq!(winlogon.caps(), AutorunCaps::default());
        let ms_task = AutorunEntry { location: AutorunLocation::ScheduledTask, ..entry(r"\Microsoft\Windows\Defrag\ScheduledDefrag", "x") };
        assert_eq!(ms_task.caps(), AutorunCaps { toggle: true, delete: false });
        let svc = AutorunEntry { location: AutorunLocation::Service, ..entry("nsi", "x") };
        assert_eq!(svc.caps(), AutorunCaps::default());
    }

    #[test]
    fn detects_added_removed_modified() {
        let now = Timestamp::from_millis(1);
        let base = vec![entry("OneDrive", "onedrive.exe /background"), entry("Old", "old.exe")];
        let cur = vec![
            entry("onedrive", r"C:\Users\x\AppData\Roaming\evil.exe"),
            entry("Updater", "upd.exe"),
        ];
        let diff = BaselineDiff::compute(&base, &cur, now);
        assert_eq!(diff.len(), 3);
        assert!(diff.iter().any(|d| matches!(d, BaselineDiff::Modified { .. })));
        assert!(diff.iter().any(|d| matches!(d, BaselineDiff::Removed { entry, .. } if entry.name == "Old")));
        assert!(diff.iter().any(|d| matches!(d, BaselineDiff::Added { entry, .. } if entry.name == "Updater")));
    }

    #[test]
    fn signed_update_is_told_from_a_swap() {
        let at = |image: &str, args: &str, hash: u8, signature: SignatureStatus| AutorunEntry {
            image_path: Some(image.into()),
            sha256: Some(Sha256([hash; 32])),
            signature,
            ..entry("App", &format!("\"{image}\"{args}"))
        };
        let by = |signer: &str| SignatureStatus::Valid { signer: signer.into() };
        let update = |before: &AutorunEntry, after: &AutorunEntry| {
            let d = BaselineDiff::compute(std::slice::from_ref(before), std::slice::from_ref(after), Timestamp(1));
            assert_eq!(d.len(), 1, "изменение должно быть видно сравнению");
            d[0].is_signed_update()
        };
        let old = at(r"C:\App\26.9.0\app.exe", " --tray", 1, by("Vendor"));

        // Файл заменён на месте; папка версии выросла (10 больше 9); пакет Магазина.
        assert!(update(&old, &at(r"C:\App\26.9.0\app.exe", " --tray", 2, by("Vendor"))));
        assert!(update(&old, &at(r"c:\app\26.10.0\App.exe", " --tray", 2, by("Vendor"))));
        let store = |v: &str, hash| at(&format!(r"C:\Program Files\WindowsApps\Vendor.App_{v}_x64__2p2nqsd0c76g0\app.exe"), "", hash, by("Vendor"));
        assert!(update(&store("26.1215.5372.0", 1), &store("26.1218.6710.0", 2)));

        // Издатель другой, подписи нет, она недействительна или её не было раньше.
        for signature in [by("Vendor Inc"), by(""), SignatureStatus::Unsigned, SignatureStatus::Unknown, SignatureStatus::Invalid { reason: String::new() }] {
            assert!(!update(&old, &at(r"C:\App\26.9.0\app.exe", " --tray", 2, signature.clone())), "{signature:?}");
            assert!(!update(&at(r"C:\App\26.9.0\app.exe", " --tray", 1, signature), &at(r"C:\App\26.9.0\app.exe", " --tray", 2, by("Vendor"))));
        }
        // Другие аргументы, другая программа того же издателя, другая папка, откат версии.
        assert!(!update(&old, &at(r"C:\App\26.9.0\app.exe", " --tray --load evil.dll", 2, by("Vendor"))));
        assert!(!update(&old, &at(r"C:\App\26.9.0\shell.exe", " --tray", 2, by("Vendor"))));
        assert!(!update(&old, &at(r"C:\Users\u\26.9.0\app.exe", " --tray", 2, by("Vendor"))));
        assert!(!update(&old, &at(r"C:\App\26.8.0\app.exe", " --tray", 2, by("Vendor"))));
        assert!(!update(&at(r"C:\App1\app.exe", "", 1, by("Vendor")), &at(r"C:\App2\app.exe", "", 2, by("Vendor"))));
        // Команда та же, но короткое имя теперь находит файл в другом месте.
        let bare = |image: &str, hash| AutorunEntry { command: "app.exe".into(), ..at(image, "", hash, by("Vendor")) };
        assert!(!update(&bare(r"C:\Windows\app.exe", 1), &bare(r"C:\Users\u\app.exe", 2)));
        // Файл не прочитан — подписи верить не к чему.
        let unread = AutorunEntry { sha256: None, ..at(r"C:\App\26.10.0\app.exe", " --tray", 2, by("Vendor")) };
        assert!(!update(&old, &unread));
        let now = Timestamp(1);
        assert!(!BaselineDiff::Added { entry: old.clone(), detected_at: now }.is_signed_update());
        assert!(!BaselineDiff::Removed { entry: old, detected_at: now }.is_signed_update());
    }

    #[test]
    fn hash_becoming_known_is_not_a_change() {
        let mut after = entry("Svc", "svc.exe");
        after.sha256 = Some(Sha256([1; 32]));
        let before = entry("Svc", "svc.exe");
        assert!(BaselineDiff::compute(&[before], &[after.clone()], Timestamp(1)).is_empty());

        let mut replaced = after.clone();
        replaced.sha256 = Some(Sha256([2; 32]));
        assert_eq!(BaselineDiff::compute(&[after], &[replaced], Timestamp(1)).len(), 1);
    }

    fn service(name: &str, cmd: &str, hash: u8) -> AutorunEntry {
        AutorunEntry { location: AutorunLocation::Service, sha256: Some(Sha256([hash; 32])), ..entry(name, cmd) }
    }

    /// Новый вход в систему меняет номер в имени службы пользователя — и только его.
    #[test]
    fn per_user_services_survive_a_new_logon() {
        let host = r"C:\WINDOWS\system32\svchost.exe -k ClipboardSvcGroup -p";
        let template = service("cbdhsvc", &format!(r"{host}{SERVICE_DLL_MARK}C:\WINDOWS\System32\cbdhsvc.dll]"), 9);
        let diff = |base: &[AutorunEntry], cur: &[AutorunEntry]| BaselineDiff::compute(base, cur, Timestamp(1));
        let old = [template.clone(), service("cbdhsvc_7c516", host, 1)];

        assert!(diff(&old, &[template.clone(), service("cbdhsvc_1db956a9", host, 1)]).is_empty());
        assert!(diff(&old, std::slice::from_ref(&template)).is_empty(), "пользователь вышел");
        assert!(diff(std::slice::from_ref(&template), &old).is_empty(), "эталон снят до входа");

        // Чужая программа или DLL под таким именем — новая запись.
        for cmd in [r"C:\Users\u\evil.exe".to_string(), format!(r"{host}{SERVICE_DLL_MARK}C:\Users\u\evil.dll]")] {
            let d = diff(&old, &[template.clone(), old[1].clone(), service("cbdhsvc_deadbeef", &cmd, 3)]);
            assert!(matches!(&d[..], [BaselineDiff::Added { entry, .. }] if entry.name == "cbdhsvc_deadbeef"), "{d:?}");
        }
        // Подменён сам файл.
        let d = diff(&old, &[template.clone(), service("cbdhsvc_1db956a9", host, 2)]);
        assert!(matches!(&d[..], [BaselineDiff::Modified { .. }]), "{d:?}");
        // Без шаблона имя с номером — обычная служба.
        assert_eq!(diff(&[service("updater_1234", "u.exe", 1)], &[]).len(), 1);
        assert_eq!(diff(&[], &[service("updater_1234", "u.exe", 1)]).len(), 1);
    }

    #[test]
    fn windows_tips_tasks_are_matched_by_command() {
        let task = |name: &str, cmd: &str| AutorunEntry { location: AutorunLocation::ScheduledTask, ..entry(name, cmd) };
        let (a, b) = ("{92c2ef9f-2e19-4c83-901d-3919d7530ff9}", "{aa22d294-7647-4228-a31f-7d735b3a8a54}");
        let com = "ComHandler {F47D8C53-0B74-4A66-959D-367710AB1F84}";
        let tip = |number: &str, guid: &str, cmd: &str| task(&format!(r"\SoftLanding\S-1-5-21-1-2-3-1001\TriggerTask-{number}-render-{guid}"), cmd);
        let base = [tip("128000000001627409", a, com)];
        let now = Timestamp(1);
        assert!(BaselineDiff::compute(&base, &[tip("128000000009999999", b, com)], now).is_empty());
        assert!(BaselineDiff::compute(&base, &[], now).is_empty(), "подсказка устарела");
        let evil = BaselineDiff::compute(&base, &[tip("128000000009999999", b, "evil.exe")], now);
        assert!(matches!(&evil[..], [BaselineDiff::Added { .. }]), "{evil:?}");
        // Такое же имя в другой папке — обычное задание.
        let other = |guid: &str| task(&format!(r"\Vendor\Task-{guid}"), com);
        assert_eq!(BaselineDiff::compute(&[other(a)], &[other(b)], now).len(), 2);
    }

    #[test]
    fn service_dll_becoming_visible_is_not_a_change() {
        let svc = |cmd: &str, hash: u8| AutorunEntry {
            location: AutorunLocation::Service,
            sha256: Some(Sha256([hash; 32])),
            ..entry("nsi", cmd)
        };
        let host = r"%systemroot%\system32\svchost.exe -k LocalService -p";
        let full = format!(r"{host}{SERVICE_DLL_MARK}%systemroot%\system32\nsisvc.dll]");
        // Без прав DLL не видна (хеш svchost.exe), с правами — видна (хеш DLL).
        assert!(BaselineDiff::compute(&[svc(host, 1)], &[svc(&full, 2)], Timestamp(1)).is_empty());
        assert!(BaselineDiff::compute(&[svc(&full, 2)], &[svc(host, 1)], Timestamp(1)).is_empty());

        // Подмена самой DLL — изменение.
        let evil = format!(r"{host}{SERVICE_DLL_MARK}C:\Users\u\evil.dll]");
        assert_eq!(BaselineDiff::compute(&[svc(&full, 2)], &[svc(&evil, 3)], Timestamp(1)).len(), 1);
    }
}
