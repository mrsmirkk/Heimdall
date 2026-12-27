//! Брандмауэр Windows для экрана «Сеть и фаервол» и «Главной» (`INetFwPolicy2`).
//!
//! Читать его может любой, а менять — только администратор. Интерфейс работает без таких
//! прав, поэтому на каждое изменение запускает себя с запросом UAC: `--firewall public off`.
//! Повышенный процесс выполняет одно действие ([`Request`]) и сразу завершается. Служба здесь намеренно не
//! участвует: иначе любая программа пользователя могла бы попросить её выключить защиту.
//!
//! Правила самого Heimdall живут в WFP и от этих настроек не зависят.

pub mod apps;

use heimdall_core::i18n::t;
use heimdall_core::tr;

/// Аргумент, с которым запускается повышенный процесс.
pub const WORKER_ARG: &str = "--firewall";

/// Профиль сети, как его называет Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Profile {
    Domain,
    Private,
    Public,
}

impl Profile {
    pub const ALL: [Profile; 3] = [Profile::Domain, Profile::Private, Profile::Public];

    pub fn title(self) -> &'static str {
        match self {
            Profile::Domain => t("Сеть домена", "Domain network"),
            Profile::Private => t("Частная сеть", "Private network"),
            Profile::Public => t("Общедоступная сеть", "Public network"),
        }
    }

    /// Бит `NET_FW_PROFILE_TYPE2`.
    fn bit(self) -> i32 {
        match self {
            Profile::Domain => 1,
            Profile::Private => 2,
            Profile::Public => 4,
        }
    }

    fn arg(self) -> &'static str {
        match self {
            Profile::Domain => "domain",
            Profile::Private => "private",
            Profile::Public => "public",
        }
    }

    fn from_arg(arg: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.arg() == arg)
    }
}

/// Одно изменение настроек профиля.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Enabled(bool),
    /// Не пускать никакие входящие подключения, даже разрешённым программам.
    BlockInbound(bool),
}

impl Change {
    const ALL: [Change; 4] = [Change::Enabled(true), Change::Enabled(false), Change::BlockInbound(true), Change::BlockInbound(false)];

    fn arg(self) -> &'static str {
        match self {
            Change::Enabled(true) => "on",
            Change::Enabled(false) => "off",
            Change::BlockInbound(true) => "block-inbound",
            Change::BlockInbound(false) => "allow-inbound",
        }
    }

    fn done(self, p: Profile) -> String {
        let title = p.title();
        match self {
            Change::Enabled(true) => tr!("{title}: брандмауэр включён", "{title}: firewall is on"),
            Change::Enabled(false) => tr!("{title}: брандмауэр выключен", "{title}: firewall is off"),
            Change::BlockInbound(true) => tr!("{title}: все входящие подключения блокируются", "{title}: all incoming connections are blocked"),
            Change::BlockInbound(false) => tr!("{title}: входящие подключения — по правилам Windows", "{title}: incoming connections follow the Windows rules"),
        }
    }
}

/// Одно действие с брандмауэром, для которого нужны права администратора.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Profile(Profile, Change),
    /// Открыть или закрыть программе входящие подключения в одной сети.
    App { path: std::path::PathBuf, network: Profile, allow: bool },
    /// Удалить разрешения программ, которых больше нет на диске.
    RemoveMissing,
}

const APP_ARG: &str = "app";
const REMOVE_MISSING_ARG: &str = "remove-missing";

impl Request {
    /// Аргументы повышенного процесса. `None` — путь нельзя передать без искажений.
    fn command_line(&self) -> Option<String> {
        Some(match self {
            Request::Profile(p, c) => format!("{WORKER_ARG} {} {}", p.arg(), c.arg()),
            Request::App { path, network, allow } => {
                let path = path.to_str().filter(|p| !p.contains('"') && !p.ends_with('\\'))?;
                format!("{WORKER_ARG} {APP_ARG} {} {} \"{path}\"", network.arg(), if *allow { "allow" } else { "deny" })
            }
            Request::RemoveMissing => format!("{WORKER_ARG} {REMOVE_MISSING_ARG}"),
        })
    }

    /// Сообщение после удачного изменения.
    pub fn done(&self) -> String {
        match self {
            Request::Profile(p, c) => c.done(*p),
            Request::App { path, network, allow } => {
                let network = network.title();
                let name = path.file_name().unwrap_or(path.as_os_str()).to_string_lossy();
                if *allow {
                    tr!("{network}: программе {name} разрешены входящие подключения", "{network}: {name} may accept incoming connections")
                } else {
                    tr!("{network}: программе {name} закрыты входящие подключения", "{network}: {name} can no longer accept incoming connections")
                }
            }
            Request::RemoveMissing => t("Правила удалённых программ убраны", "Rules of deleted programs are removed").into(),
        }
    }
}

/// Коды возврата повышенного процесса.
mod code {
    pub const OK: i32 = 0;
    pub const FAILED: i32 = 1;
    pub const USAGE: i32 = 2;
    pub const NOT_ELEVATED: i32 = 3;
    /// Записано, но действует групповая политика.
    pub const POLICY: i32 = 4;
    /// Подходящих правил уже нет.
    pub const NOTHING: i32 = 5;
}

fn parse(args: &[String]) -> Option<Request> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        [REMOVE_MISSING_ARG] => Some(Request::RemoveMissing),
        [APP_ARG, network, word @ ("allow" | "deny"), path] if !path.is_empty() => {
            Some(Request::App { path: path.into(), network: Profile::from_arg(network)?, allow: word == "allow" })
        }
        [profile, change] => Some(Request::Profile(Profile::from_arg(profile)?, Change::ALL.into_iter().find(|c| c.arg() == change)?)),
        _ => None,
    }
}

/// Повышенный процесс: `args` — то, что стоит после [`WORKER_ARG`].
#[cfg(windows)]
pub fn worker(args: &[String]) -> i32 {
    let Some(request) = parse(args) else { return code::USAGE };
    if !crate::setup::win::is_elevated() {
        return code::NOT_ELEVATED;
    }
    apply(&request)
}

/// Выполняет действие, при необходимости через запрос UAC. Ждёт ответа пользователя,
/// поэтому вызывается из фонового потока. `Ok(false)` — пользователь отказался.
#[cfg(windows)]
pub fn run(request: &Request) -> Result<bool, String> {
    use crate::setup::win::{Elevated, is_elevated, run_elevated};
    let code = if is_elevated() {
        apply(request)
    } else {
        let args = request.command_line().ok_or_else(|| t("Путь программы содержит недопустимые символы", "The program path contains invalid characters").to_owned())?;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        match run_elevated(&exe, &args) {
            Ok(Elevated::Exited(c)) => c as i32,
            Ok(Elevated::Cancelled) => return Ok(false),
            Err(e) => return Err(tr!("Windows не запустила изменение с правами администратора: {e}", "Windows did not start the change with administrator rights: {e}")),
        }
    };
    match code {
        code::OK => Ok(true),
        code::NOT_ELEVATED => Err(t("Нужны права администратора", "Administrator rights are required").into()),
        code::POLICY => Err(t("Брандмауэром управляет политика организации: изменение не подействует", "The firewall is managed by your organization's policy: the change has no effect").into()),
        code::NOTHING => Err(t("Таких правил уже нет: список обновлён", "Those rules no longer exist: the list has been updated").into()),
        _ => Err(t("Windows не приняла изменение: служба брандмауэра остановлена или его заменяет другой сетевой экран", "Windows did not accept the change: the firewall service is stopped or replaced by another firewall").into()),
    }
}

#[cfg(not(windows))]
pub fn run(_: &Request) -> Result<bool, String> {
    Err(t("Недоступно в этой системе", "Not available on this system").into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FirewallState {
    /// Включён ли брандмауэр: домен, частная, общедоступная.
    enabled: [bool; 3],
    /// Входящие подключения блокируются все, без исключений.
    block_inbound: [bool; 3],
    /// Настройки задаёт групповая политика: местные могут не действовать.
    managed: bool,
    /// Профили подключённых сейчас сетей (биты `NET_FW_PROFILE_TYPE2`).
    active: i32,
}

impl FirewallState {
    #[cfg(feature = "shots")]
    pub fn sample() -> Self {
        Self { enabled: [true; 3], block_inbound: [false, false, true], managed: false, active: Profile::Private.bit() }
    }

    /// Состояние после изменения — для снимков, без самого брандмауэра.
    #[cfg(feature = "shots")]
    pub fn with(mut self, p: Profile, change: Change) -> Self {
        match change {
            Change::Enabled(on) => self.enabled[p as usize] = on,
            Change::BlockInbound(on) => self.block_inbound[p as usize] = on,
        }
        self
    }

    pub fn enabled(&self, p: Profile) -> bool {
        self.enabled[p as usize]
    }

    pub fn blocks_inbound(&self, p: Profile) -> bool {
        self.block_inbound[p as usize]
    }

    pub fn managed(&self) -> bool {
        self.managed
    }

    pub fn is_active(&self, p: Profile) -> bool {
        self.active & p.bit() != 0
    }

    /// Брандмауэр выключен хотя бы для одной подключённой сети (без сети — для любой).
    pub fn active_off(&self) -> bool {
        let relevant: Vec<Profile> = Profile::ALL.into_iter().filter(|p| self.is_active(*p)).collect();
        if relevant.is_empty() {
            Profile::ALL.iter().any(|p| !self.enabled(*p))
        } else {
            relevant.iter().any(|p| !self.enabled(*p))
        }
    }

    /// Самый важный профиль для короткого статуса: подключённый, иначе общедоступный.
    pub fn primary(&self) -> Profile {
        Profile::ALL.into_iter().rev().find(|p| self.is_active(*p)).unwrap_or(Profile::Public)
    }
}

/// Вызывает `f` с политикой брандмауэра.
#[cfg(windows)]
fn with_policy<R>(f: impl FnOnce(&windows::Win32::NetworkManagement::WindowsFirewall::INetFwPolicy2) -> windows::core::Result<R>) -> windows::core::Result<R> {
    use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwPolicy2, NetFwPolicy2};
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize};

    // SAFETY: COM инициализируется для текущего потока и снимается, только если
    // инициализация удалась; объект политики освобождается раньше CoUninitialize.
    unsafe {
        let init = CoInitializeEx(None, COINIT_MULTITHREADED);
        let result = CoCreateInstance::<_, INetFwPolicy2>(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER).and_then(|policy| f(&policy));
        if init.is_ok() {
            CoUninitialize();
        }
        result
    }
}

/// `None` — брандмауэр недоступен (служба остановлена, другой сетевой экран).
#[cfg(windows)]
pub fn query() -> Option<FirewallState> {
    use windows::Win32::NetworkManagement::WindowsFirewall::{NET_FW_MODIFY_STATE_GP_OVERRIDE, NET_FW_PROFILE_TYPE2};
    with_policy(|policy| {
        let (mut enabled, mut block_inbound) = ([false; 3], [false; 3]);
        // SAFETY: вызовы методов живого COM-объекта, указателей не передаём.
        unsafe {
            for p in Profile::ALL {
                enabled[p as usize] = policy.get_FirewallEnabled(NET_FW_PROFILE_TYPE2(p.bit()))?.as_bool();
                block_inbound[p as usize] = policy.get_BlockAllInboundTraffic(NET_FW_PROFILE_TYPE2(p.bit()))?.as_bool();
            }
            let managed = policy.LocalPolicyModifyState().is_ok_and(|s| s == NET_FW_MODIFY_STATE_GP_OVERRIDE);
            Ok(FirewallState { enabled, block_inbound, managed, active: policy.CurrentProfileTypes()? })
        }
    })
    .ok()
}

/// Выполняет действие этим же процессом: код из [`code`].
#[cfg(windows)]
fn apply(request: &Request) -> i32 {
    let changed = match request {
        Request::Profile(p, c) => return apply_profile(*p, *c),
        Request::App { path, network, allow } => with_policy(|policy| apps::allow(policy, &path.to_string_lossy(), *network, *allow)),
        Request::RemoveMissing => with_policy(apps::remove_missing),
    };
    match changed {
        Ok(0) => code::NOTHING,
        Ok(_) => code::OK,
        Err(_) => code::FAILED,
    }
}

/// Меняет настройку профиля и перечитывает её.
#[cfg(windows)]
fn apply_profile(profile: Profile, change: Change) -> i32 {
    use windows::Win32::NetworkManagement::WindowsFirewall::{NET_FW_MODIFY_STATE_GP_OVERRIDE, NET_FW_PROFILE_TYPE2};
    let kind = NET_FW_PROFILE_TYPE2(profile.bit());
    let result = with_policy(|policy| {
        // SAFETY: вызовы методов живого COM-объекта, указателей не передаём.
        unsafe {
            let applied = match change {
                Change::Enabled(on) => {
                    policy.put_FirewallEnabled(kind, on.into())?;
                    policy.get_FirewallEnabled(kind)?.as_bool() == on
                }
                Change::BlockInbound(on) => {
                    policy.put_BlockAllInboundTraffic(kind, on.into())?;
                    policy.get_BlockAllInboundTraffic(kind)?.as_bool() == on
                }
            };
            Ok((applied, policy.LocalPolicyModifyState().is_ok_and(|s| s == NET_FW_MODIFY_STATE_GP_OVERRIDE)))
        }
    });
    match result {
        Ok((_, true)) => code::POLICY,
        Ok((true, false)) => code::OK,
        Ok((false, false)) | Err(_) => code::FAILED,
    }
}

#[cfg(not(windows))]
pub fn query() -> Option<FirewallState> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_takes_only_known_words() {
        let args = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
        for p in Profile::ALL {
            for c in Change::ALL {
                assert_eq!(parse(&args(&format!("{} {}", p.arg(), c.arg()))), Some(Request::Profile(p, c)));
            }
        }
        assert_eq!(parse(&args("remove-missing")), Some(Request::RemoveMissing));
        assert_eq!(parse(&args(r"app public deny C:\x.exe")), Some(Request::App { path: r"C:\x.exe".into(), network: Profile::Public, allow: false }));
        for bad in ["", "public", "public offf", "all off", "public off extra", r"C:\x off", "app", "app deny", r"app deny C:\x.exe", r"app public off C:\x.exe", r"app all deny C:\x.exe", r"app public deny C:\x.exe extra", "remove-missing now"] {
            assert_eq!(parse(&args(bad)), None, "{bad}");
        }
    }

    #[test]
    fn a_path_cannot_add_arguments() {
        let app = |p: &str| Request::App { path: p.into(), network: Profile::Private, allow: true }.command_line();
        assert_eq!(app(r"C:\My Apps\x.exe").unwrap(), r#"--firewall app private allow "C:\My Apps\x.exe""#);
        assert_eq!(app(r#"C:\x.exe" off "#), None);
        assert_eq!(app(r"C:\folder\"), None);
    }

    /// Без прав администратора ничего не меняется. Меняем на то, что и так стоит:
    /// даже с правами тест не тронет настройки компьютера.
    #[cfg(windows)]
    #[test]
    fn unprivileged_worker_refuses() {
        if crate::setup::win::is_elevated() {
            return;
        }
        let Some(before) = query() else { return };
        let same = Change::Enabled(before.enabled(Profile::Domain));
        assert_eq!(worker(&["domain".into(), same.arg().into()]), code::NOT_ELEVATED);
        assert_ne!(apply(&Request::Profile(Profile::Domain, same)), code::OK, "Windows сама не пускает без прав");
        assert_eq!(query(), Some(before));
    }

    #[test]
    fn active_profile_decides() {
        // Подключена общедоступная сеть, брандмауэр выключен только для домена.
        let s = FirewallState { enabled: [false, true, true], active: 4, ..Default::default() };
        assert!(!s.active_off());
        assert_eq!(s.primary(), Profile::Public);
        // Выключен для подключённой частной сети.
        let s = FirewallState { enabled: [true, false, true], active: 2, ..Default::default() };
        assert!(s.active_off());
        assert_eq!(s.primary(), Profile::Private);
        // Сетей нет: важен любой выключенный профиль.
        let s = FirewallState { enabled: [true, true, false], active: 0, ..Default::default() };
        assert!(s.active_off());
    }
}
