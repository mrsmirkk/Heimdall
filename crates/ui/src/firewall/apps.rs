//! Программы, которым правила брандмауэра Windows разрешают входящие подключения.
//!
//! Правил сотни, и на одну программу их обычно несколько (TCP и UDP, разные сети), поэтому
//! здесь они собраны по файлу программы. Правила самой Windows (`System`, службы, приложения
//! магазина) не разбираются: их только считаем.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use heimdall_core::process::SignatureStatus;

use super::Profile;

/// Есть ли файл программы на диске.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    Present,
    /// Диск на месте, а файла нет: программу удалили, правило осталось.
    Missing,
    /// Диск не подключён, нет доступа или путь не на локальном диске.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallApp {
    pub path: PathBuf,
    /// Сети, в которых программа принимает подключения (биты [`Profile`]).
    networks: i32,
    /// Сети, где её закрывает запрещающее правило: разрешение там ничего не изменит.
    denied: i32,
    pub presence: Presence,
    /// Когда файл изменён: вместе с путём — ключ для запомненной подписи.
    pub modified: Option<SystemTime>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallApps {
    /// По имени файла.
    pub apps: Vec<FirewallApp>,
}

impl FirewallApp {
    #[cfg(feature = "shots")]
    pub fn sample(path: &str, networks: &[Profile], presence: Presence) -> Self {
        Self { path: path.into(), networks: networks.iter().map(|p| p.bit()).sum(), denied: 0, presence, modified: None }
    }

    #[cfg(test)]
    pub fn for_tests(path: &str) -> Self {
        Self { path: path.into(), networks: ALL_PROFILES, denied: 0, presence: Presence::Present, modified: None }
    }

    pub fn name(&self) -> String {
        self.path.file_name().map_or_else(|| self.path.display().to_string(), |n| n.to_string_lossy().into_owned())
    }

    pub fn accepts_in(&self, p: Profile) -> bool {
        self.networks & p.bit() != 0
    }

    pub fn denied_in(&self, p: Profile) -> bool {
        self.denied & p.bit() != 0
    }

    /// Программа самой Windows: лежит в её папке и подписана Microsoft. Одной папки мало —
    /// в `C:\Windows\Temp` может писать кто угодно.
    pub fn is_windows(&self, signature: &SignatureStatus) -> bool {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_lowercase();
        self.path.to_string_lossy().to_lowercase().starts_with(&format!(r"{root}\"))
            && matches!(signature, SignatureStatus::Valid { signer } if signer.starts_with("Microsoft"))
    }

    pub fn in_temp(&self) -> bool {
        self.path.to_string_lossy().to_lowercase().contains(r"\temp\")
    }
}

/// Правило брандмауэра на входящие подключения.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    app: String,
    allow: bool,
    enabled: bool,
    profiles: i32,
    protocol: i32,
    /// Без ограничений по портам и адресам.
    any: bool,
}

const ALL_PROFILES: i32 = 7;
const TCP: i32 = 6;
const UDP: i32 = 17;

/// Полный путь программы из правила. `None` — это не программа (`System`, пустая строка).
/// Подставляются только общие для компьютера переменные: переменные пользователя у службы
/// брандмауэра и у администратора означают другие папки.
fn program_path(raw: &str) -> Option<PathBuf> {
    let mut s = raw.trim().trim_matches('"').to_owned();
    if let Some((name, rest)) = s.strip_prefix('%').and_then(|r| r.split_once('%')) {
        const MACHINE: [&str; 7] = ["SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "SystemDrive"];
        if let Some(value) = MACHINE.iter().find(|m| m.eq_ignore_ascii_case(name)).and_then(|m| std::env::var(m).ok()) {
            s = format!("{value}{rest}");
        }
    }
    (s.contains('\\')).then(|| PathBuf::from(s))
}

fn key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

/// Файл на локальном диске: `C:\…` без неподставленных переменных.
fn presence(path: &Path) -> (Presence, Option<SystemTime>) {
    let s = path.to_string_lossy();
    let b = s.as_bytes();
    if b.len() < 4 || !b[0].is_ascii_alphabetic() || &b[1..3] != br":\" || s.contains('%') {
        return (Presence::Unknown, None);
    }
    match std::fs::metadata(path) {
        Ok(m) => (Presence::Present, m.modified().ok()),
        // Отключённый диск тоже даёт «не найдено»: программа на нём не удалена.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && Path::new(&s[..3]).exists() => (Presence::Missing, None),
        Err(_) => (Presence::Unknown, None),
    }
}

/// Собирает правила по программам. Запрещающее правило сильнее разрешающего, поэтому
/// программа, закрытая целиком, в список не попадает.
fn collect(rules: &[Rule], presence: impl Fn(&Path) -> (Presence, Option<SystemTime>)) -> FirewallApps {
    #[derive(Default)]
    struct Group {
        path: PathBuf,
        allowed: bool,
        /// Разрешено и запрещено: TCP, UDP.
        allow: [i32; 2],
        deny: [i32; 2],
    }
    let mut groups: BTreeMap<String, Group> = BTreeMap::new();
    for r in rules {
        let Some(path) = program_path(&r.app) else { continue };
        let g = groups.entry(key(&path)).or_insert_with(|| Group { path, ..Default::default() });
        g.allowed |= r.allow;
        if !r.enabled || !(r.allow || r.any) {
            continue;
        }
        let side = if r.allow { &mut g.allow } else { &mut g.deny };
        // Остальные протоколы (ICMP, IGMP) сами по себе программу не открывают, но и «любой» — это 256.
        for (i, p) in [TCP, UDP].into_iter().enumerate() {
            if r.protocol == p || r.protocol != TCP + UDP - p {
                side[i] |= r.profiles & ALL_PROFILES;
            }
        }
    }
    let mut apps: Vec<FirewallApp> = groups
        .into_values()
        .filter_map(|g| {
            let networks = (g.allow[0] & !g.deny[0]) | (g.allow[1] & !g.deny[1]);
            let denied = g.deny[0] & g.deny[1];
            if !g.allowed || denied == ALL_PROFILES {
                return None;
            }
            let (presence, modified) = presence(&g.path);
            Some(FirewallApp { path: g.path, networks, denied, presence, modified })
        })
        .collect();
    apps.sort_by_cached_key(|a| (a.name().to_lowercase(), key(&a.path)));
    FirewallApps { apps }
}

/// `None` — брандмауэр недоступен. Прав администратора не требует.
#[cfg(windows)]
pub fn query() -> Option<FirewallApps> {
    let rules = super::with_policy(|policy| {
        let mut out = Vec::new();
        com::each(policy, |rule| {
            out.extend(com::read(rule)?);
            Ok(())
        })?;
        Ok(out)
    })
    .ok()?;
    Some(collect(&rules, presence))
}

#[cfg(not(windows))]
pub fn query() -> Option<FirewallApps> {
    None
}

/// Как изменить разрешения одной программы, чтобы открыть или закрыть её только в сети `bit`.
/// На входе и выходе — включено ли правило и его сети; `None` — правило не трогать.
fn plan(rules: &[(bool, i32)], bit: i32, open: bool) -> Vec<Option<(bool, i32)>> {
    let has = |profiles: i32| profiles & bit != 0;
    if !open {
        return rules
            .iter()
            .map(|&(on, profiles)| {
                (on && has(profiles)).then_some(match profiles & ALL_PROFILES & !bit {
                    // Последняя сеть: правило выключается, но помнит её.
                    0 => (false, bit),
                    rest => (true, rest),
                })
            })
            .collect();
    }
    // Выключенное правило этой сети: скорее всего, его мы и выключали. Если его нет, сеть
    // добавляется к действующим правилам, а без них включаются выключенные — только для неё.
    let own = rules.iter().any(|&(on, p)| !on && has(p));
    let live = rules.iter().any(|&(on, _)| on);
    rules
        .iter()
        .map(|&(on, profiles)| match on {
            false if has(profiles) || !(own || live) => Some((true, bit)),
            true if !own && !has(profiles) => Some((true, profiles & ALL_PROFILES | bit)),
            _ => None,
        })
        .collect()
}

/// Открывает или закрывает программе входящие подключения в одной сети. Меняет только её
/// разрешения, новых правил не создаёт. Возвращает число изменённых.
#[cfg(windows)]
pub(super) fn allow(policy: &com::Policy, app: &str, network: Profile, open: bool) -> windows::core::Result<usize> {
    let wanted = key(Path::new(app));
    let (mut found, mut state) = (Vec::new(), Vec::new());
    com::each(policy, |rule| {
        if let Some(r) = com::read(rule)?.filter(|r| r.allow && program_path(&r.app).is_some_and(|p| key(&p) == wanted)) {
            found.push(rule.clone());
            state.push((r.enabled, r.profiles));
        }
        Ok(())
    })?;
    let mut changed = 0;
    for (rule, new) in found.iter().zip(plan(&state, network.bit(), open)) {
        let Some((on, profiles)) = new else { continue };
        // SAFETY: вызовы методов живого COM-объекта. Сети задаются раньше включения, чтобы
        // правило ни на миг не открыло программу там, где не просили.
        unsafe {
            if on {
                rule.SetProfiles(profiles)?;
            }
            rule.SetEnabled(on.into())?;
        }
        changed += 1;
    }
    Ok(changed)
}

/// Удаляет разрешения программ, которых больше нет на диске.
#[cfg(windows)]
pub(super) fn remove_missing(policy: &com::Policy) -> windows::core::Result<usize> {
    remove(policy, |r| r.allow && program_path(&r.app).is_some_and(|p| presence(&p).0 == Presence::Missing))
}

/// Удаляет правила, подходящие под условие. Windows удаляет по имени, а одинаковые имена у
/// правил разных программ — обычное дело, поэтому сначала правило получает своё собственное.
#[cfg(windows)]
fn remove(policy: &com::Policy, wanted: impl Fn(&Rule) -> bool) -> windows::core::Result<usize> {
    let mut found = Vec::new();
    com::each(policy, |rule| {
        if com::read(rule)?.is_some_and(|r| wanted(&r)) {
            found.push(rule.clone());
        }
        Ok(())
    })?;
    // SAFETY: вызовы методов живых COM-объектов.
    unsafe {
        let rules = policy.Rules()?;
        for (i, rule) in found.iter().enumerate() {
            let name = rule.Name()?;
            let own = windows::core::BSTR::from(format!("Heimdall-remove-{}-{i}", uuid::Uuid::new_v4()));
            rule.SetName(&own)?;
            if let Err(e) = rules.Remove(&own) {
                let _ = rule.SetName(&name);
                return Err(e);
            }
        }
    }
    Ok(found.len())
}

#[cfg(windows)]
pub(super) mod com {
    use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwRule, NET_FW_ACTION_ALLOW, NET_FW_RULE_DIR_IN};
    use windows::Win32::System::Com::IDispatch;
    use windows::Win32::System::Ole::IEnumVARIANT;
    use windows::Win32::System::Variant::VARIANT;
    use windows::core::{Interface, Result};

    use super::Rule;

    pub use windows::Win32::NetworkManagement::WindowsFirewall::INetFwPolicy2 as Policy;

    /// Перебирает все правила. Правило, которое не читается, пропускается.
    pub fn each(policy: &Policy, mut f: impl FnMut(&INetFwRule) -> Result<()>) -> Result<()> {
        // SAFETY: вызовы методов живых COM-объектов; буфер и счётчик живут весь вызов.
        unsafe {
            let items: IEnumVARIANT = policy.Rules()?._NewEnum()?.cast()?;
            loop {
                let (mut item, mut got) = ([VARIANT::default()], 0u32);
                items.Next(&mut item, &mut got).ok()?;
                if got == 0 {
                    return Ok(());
                }
                if let Ok(rule) = IDispatch::try_from(&item[0]).and_then(|d| d.cast::<INetFwRule>()) {
                    f(&rule)?;
                }
            }
        }
    }

    /// Правило программы на входящие подключения; `None` — любое другое.
    pub(super) fn read(rule: &INetFwRule) -> Result<Option<Rule>> {
        // SAFETY: чтение свойств живого COM-объекта.
        unsafe {
            if rule.Direction()? != NET_FW_RULE_DIR_IN {
                return Ok(None);
            }
            // Непрочитанное поле (новый вид правила) не должно ронять весь список.
            let Ok(app) = rule.ApplicationName() else { return Ok(None) };
            if app.is_empty() {
                return Ok(None);
            }
            let any = |s: Result<windows::core::BSTR>| s.map_or(true, |s| s.is_empty() || s == "*");
            Ok(Some(Rule {
                app: app.to_string(),
                allow: rule.Action()? == NET_FW_ACTION_ALLOW,
                enabled: rule.Enabled()?.as_bool(),
                profiles: rule.Profiles()?,
                protocol: rule.Protocol()?,
                any: any(rule.LocalPorts()) && any(rule.RemoteAddresses()),
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(app: &str, allow: bool, enabled: bool, profiles: i32, protocol: i32) -> Rule {
        Rule { app: app.into(), allow, enabled, profiles, protocol, any: true }
    }

    fn present(_: &Path) -> (Presence, Option<SystemTime>) {
        (Presence::Present, None)
    }

    #[test]
    fn rules_are_grouped_by_program() {
        let list = collect(
            &[
                rule(r"C:\Apps\Chat.exe", true, true, 2, TCP),
                rule(r"c:\apps\chat.exe", true, true, 4, UDP),
                rule(r"C:\Apps\Off.exe", true, false, i32::MAX, 256),
                rule("System", true, true, 7, TCP),
            ],
            present,
        );
        let names: Vec<_> = list.apps.iter().map(|a| (a.name(), a.networks)).collect();
        assert_eq!(names, [("Chat.exe".to_owned(), 6), ("Off.exe".to_owned(), 0)]);
        let chat = &list.apps[0];
        assert!(!chat.accepts_in(Profile::Domain) && chat.accepts_in(Profile::Private) && chat.accepts_in(Profile::Public));
    }

    #[test]
    fn a_block_rule_wins() {
        let app = r"C:\Apps\Game.exe";
        let both = [rule(app, true, true, 7, 256), rule(app, false, true, 7, TCP), rule(app, false, true, 7, UDP)];
        assert!(collect(&both, present).apps.is_empty());
        // Закрыт только TCP, а UDP остался.
        assert!(collect(&both[..2], present).apps[0].accepts_in(Profile::Public));
        // Запрет для одной сети и запрет отдельного порта программу целиком не закрывают.
        let public = collect(&[rule(app, true, true, 7, TCP), rule(app, false, true, 4, 256)], present);
        assert!(!public.apps[0].accepts_in(Profile::Public) && public.apps[0].accepts_in(Profile::Private));
        assert!(public.apps[0].denied_in(Profile::Public) && !public.apps[0].denied_in(Profile::Private));
        let port = Rule { any: false, ..rule(app, false, true, 7, TCP) };
        assert!(collect(&[rule(app, true, true, 7, TCP), port], present).apps[0].accepts_in(Profile::Public));
    }

    /// Применяет план и возвращает новые правила.
    fn after(rules: &[(bool, i32)], bit: i32, open: bool) -> Vec<(bool, i32)> {
        plan(rules, bit, open).into_iter().zip(rules).map(|(new, old)| new.unwrap_or(*old)).collect()
    }

    fn open_in(rules: &[(bool, i32)]) -> i32 {
        rules.iter().filter(|(on, _)| *on).fold(0, |all, (_, p)| all | p & ALL_PROFILES)
    }

    #[test]
    fn access_is_changed_in_one_network_only() {
        // Одно правило на все сети, свои правила у каждой сети, всё выключено, вперемешку.
        let cases: [&[(bool, i32)]; 5] =
            [&[(true, i32::MAX), (true, i32::MAX)], &[(true, 2), (true, 2), (true, 4), (true, 4)], &[(false, 7)], &[(false, i32::MAX), (true, 1)], &[(true, 2), (false, 6)]];
        for rules in cases {
            for bit in [1, 2, 4] {
                let before = open_in(rules);
                let closed = after(rules, bit, false);
                assert_eq!(open_in(&closed), before & !bit, "{rules:?} закрыть {bit}");
                let opened = after(&closed, bit, true);
                assert_eq!(open_in(&opened), before | bit, "{rules:?} открыть {bit}");
            }
        }
    }

    #[test]
    fn closing_and_opening_brings_the_rules_back() {
        let separate = [(true, 2), (true, 2), (true, 4), (true, 4)];
        assert_eq!(after(&after(&separate, 4, false), 4, true), separate);
        let common = [(true, 7), (true, 7)];
        assert_eq!(after(&after(&common, 2, false), 2, true), common);
        // Все сети по очереди.
        let none = [1, 2, 4].into_iter().fold(common.to_vec(), |r, bit| after(&r, bit, false));
        assert_eq!(open_in(&none), 0);
        assert_eq!([4, 2, 1].into_iter().fold(none, |r, bit| after(&r, bit, true)), common);
    }

    #[test]
    fn only_really_deleted_programs_are_missing() {
        let dir = std::env::temp_dir();
        assert_eq!(presence(&std::env::current_exe().unwrap()).0, Presence::Present);
        assert_eq!(presence(&dir.join("heimdall-no-such-program.exe")).0, Presence::Missing);
        // Диска нет, сетевая папка, переменная пользователя: судить нельзя.
        let free = ('D'..='Z').rev().find(|d| !Path::new(&format!(r"{d}:\")).exists());
        for p in free.map(|d| format!(r"{d}:\app.exe")).into_iter().chain([r"\\server\share\app.exe".into(), r"%LOCALAPPDATA%\app.exe".into()]) {
            assert_eq!(presence(Path::new(&p)).0, Presence::Unknown, "{p}");
        }
    }

    #[test]
    fn windows_programs_need_a_microsoft_signature() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let app = collect(&[rule(&format!(r"{root}\System32\svchost.exe"), true, true, 7, TCP)], present).apps.remove(0);
        assert!(app.is_windows(&SignatureStatus::Valid { signer: "Microsoft Windows".into() }));
        assert!(!app.is_windows(&SignatureStatus::Unsigned));
        assert!(!app.is_windows(&SignatureStatus::Valid { signer: "Vendor Inc".into() }));
    }

    #[cfg(windows)]
    #[test]
    fn machine_variables_are_expanded() {
        let p = program_path(r"%systemroot%\system32\svchost.exe").unwrap();
        assert!(!p.to_string_lossy().contains('%'), "{}", p.display());
        assert_eq!(program_path(r"%USERPROFILE%\x.exe").unwrap(), PathBuf::from(r"%USERPROFILE%\x.exe"));
        assert_eq!(program_path("System"), None);
        assert_eq!(program_path(""), None);
    }

    /// Правила этого компьютера читаются без прав администратора.
    #[cfg(windows)]
    #[test]
    fn rules_of_this_computer_are_readable() {
        if super::super::query().is_none() {
            return;
        }
        let started = std::time::Instant::now();
        let list = query().expect("брандмауэр отвечает");
        let missing = list.apps.iter().filter(|a| a.presence == Presence::Missing).count();
        println!("программ: {}, без файла: {missing}, без доступа: {}, {:?}", list.apps.len(), list.apps.iter().filter(|a| a.networks == 0).count(), started.elapsed());
        assert!(!list.apps.is_empty());
    }

    /// Настоящее изменение на своих правилах; нужны права администратора:
    /// `cargo test -p heimdall-ui -- --ignored firewall_rules_change`.
    #[cfg(windows)]
    #[test]
    #[ignore = "нужны права администратора"]
    fn firewall_rules_change() {
        use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwRule, NET_FW_ACTION_ALLOW, NET_FW_RULE_DIR_IN, NetFwRule};
        use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
        // Одинаковое имя у правил двух программ: удалиться должно только правило удалённой.
        let name = "Heimdall test rule";
        let (gone, live) = (r"C:\heimdall-test\gone.exe", r"C:\heimdall-test\live.exe");
        super::super::with_policy(|policy| {
            let count = |app: &str| {
                let mut n = (0, 0);
                com::each(policy, |r| {
                    if let Some(r) = com::read(r)?.filter(|r| r.app.eq_ignore_ascii_case(app)) {
                        n = (n.0 + 1, if r.enabled { n.1 | r.profiles & ALL_PROFILES } else { n.1 });
                    }
                    Ok(())
                })
                .map(|()| n)
            };
            // SAFETY: вызовы методов живых COM-объектов.
            unsafe {
                for app in [live, gone, gone] {
                    let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
                    rule.SetName(&name.into())?;
                    rule.SetApplicationName(&app.into())?;
                    rule.SetDirection(NET_FW_RULE_DIR_IN)?;
                    rule.SetAction(NET_FW_ACTION_ALLOW)?;
                    rule.SetEnabled(false.into())?;
                    policy.Rules()?.Add(&rule)?;
                }
            }
            let result = (|| {
                let on = (allow(policy, live, Profile::Public, true)?, count(live)?, count(gone)?);
                allow(policy, live, Profile::Private, true)?;
                let off = (allow(policy, live, Profile::Public, false)?, count(live)?);
                let removed = (remove(policy, |r| r.app.eq_ignore_ascii_case(gone))?, count(gone)?, count(live)?);
                Ok::<_, windows::core::Error>((on, off, removed))
            })();
            remove(policy, |r| [gone, live].iter().any(|a| r.app.eq_ignore_ascii_case(a)))?;
            let (on, off, removed) = result?;
            assert_eq!(on, (1, (1, 4), (2, 0)));
            assert_eq!(off, (1, (1, 2)));
            assert_eq!(removed, (2, (0, 0), (1, 2)));
            assert_eq!((count(gone)?, count(live)?), ((0, 0), (0, 0)));
            Ok(())
        })
        .expect("изменение правил");
    }
}
