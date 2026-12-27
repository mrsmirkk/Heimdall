//! Наблюдение за брандмауэром Windows: кто его ослабил и какой программе открыл доступ.
//!
//! * Первое состояние запоминается молча, дальше сообщается только об ослаблении защиты.
//!   Состояние хранится в базе, поэтому видно и то, что изменили при остановленной службе.
//! * Будит уведомление реестра; редкий опрос — на случай, если оно не пришло.
//! * Кто изменил, говорит журнал Windows. Изменения через сам Heimdall — решение
//!   пользователя: выключение остаётся в журнале прочитанной записью, остальное молча.
//! * Молча принимаются программы самой Windows и обновления: новая папка версии, тот же
//!   издатель, те же сети. Программы, которые удаляют свои правила и создают их заново, —
//!   тоже: удалённый доступ помнится неделю. Закрытый (правило выключено) забывается
//!   сразу: если программа вернёт его себе, это новость.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heimdall_core::alert::{AlertAction, AlertKind, DedupKey, SecurityAlert, Severity};
use heimdall_core::baseline::same_or_newer_place;
use heimdall_core::i18n::t;
use heimdall_core::scoring::normalize_path;
use heimdall_core::{SignatureStatus, Timestamp, tr};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

use crate::storage::Storage;

/// Биты сетей, как в `NET_FW_PROFILE_TYPE2`.
pub const DOMAIN: u8 = 1;
pub const PRIVATE: u8 = 2;
pub const PUBLIC: u8 = 4;
pub const ALL: u8 = DOMAIN | PRIVATE | PUBLIC;
/// Порядок сетей в [`Policy::profiles`].
pub const NETWORKS: [u8; 3] = [DOMAIN, PRIVATE, PUBLIC];

const TCP: u16 = 6;
const UDP: u16 = 17;

/// Первая проверка — после старта остальных модулей.
const FIRST_DELAY: Duration = Duration::from_secs(30);
/// Установщик меняет правила пачкой: ждём, пока закончит.
const DEBOUNCE: Duration = Duration::from_secs(2);
const FALLBACK_POLL: Duration = Duration::from_secs(5 * 60);
/// Правило появилось раньше файла: как часто смотреть, не появился ли он.
const WAITING_POLL: Duration = Duration::from_secs(30);
/// Журнал Windows отстаёт от реестра на доли секунды.
const JOURNAL_LAG: Duration = Duration::from_secs(3);
/// Сколько ждать файл программы, прежде чем сообщить о правиле без него.
const FILE_WAIT_MS: i64 = 10 * 60 * 1000;
/// Сколько помнить доступ, правила которого удалены.
const GONE_RETENTION_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// Запас назад при чтении журнала.
const JOURNAL_SLACK_MS: i64 = 10_000;

/// Настройки брандмауэра для одного вида сетей.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub enabled: bool,
    /// Входящие подключения без подходящего правила пропускаются.
    pub open_by_default: bool,
    /// Входящие блокируются все, даже разрешённые правилами.
    pub block_all: bool,
}

impl Default for Profile {
    fn default() -> Self {
        Self { enabled: true, open_by_default: false, block_all: false }
    }
}

/// Насколько сеть закрыта: чем больше, тем строже.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Off,
    OpenByDefault,
    Filtering,
    BlockAll,
}

impl Profile {
    fn level(self) -> Level {
        match self {
            Self { enabled: false, .. } => Level::Off,
            Self { block_all: true, .. } => Level::BlockAll,
            Self { open_by_default: true, .. } => Level::OpenByDefault,
            _ => Level::Filtering,
        }
    }
}

/// Правило на входящие подключения.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    /// Пусто — правило не привязано к программе.
    pub app: String,
    /// Только для службы или приложения магазина.
    pub scoped: bool,
    pub allow: bool,
    pub enabled: bool,
    pub networks: u8,
    /// `None` — любой протокол.
    pub protocol: Option<u16>,
    pub ports: String,
    pub remote: String,
    /// Без ограничений по портам и адресам.
    pub any: bool,
}

/// Разбирает правило из реестра: `v2.33|Action=Allow|Active=TRUE|Dir=In|…|`.
/// `None` — исходящее или непонятное.
pub fn parse_rule(id: &str, text: &str) -> Option<Rule> {
    let mut r = Rule {
        id: id.into(),
        app: String::new(),
        scoped: false,
        allow: false,
        enabled: false,
        networks: 0,
        protocol: None,
        ports: String::new(),
        remote: String::new(),
        any: true,
    };
    let (mut inbound, mut action) = (false, None);
    let add = |list: &mut String, v: &str| {
        if !list.is_empty() {
            list.push_str(", ");
        }
        list.push_str(v);
    };
    for (key, value) in text.split('|').filter_map(|part| part.split_once('=')) {
        match key {
            "Action" => action = Some(value),
            "Active" => r.enabled = value.eq_ignore_ascii_case("TRUE"),
            "Dir" => inbound = value == "In",
            "Protocol" => r.protocol = value.parse().ok().filter(|p| *p != 256),
            "Profile" => {
                r.networks |= match value {
                    "Domain" => DOMAIN,
                    "Private" => PRIVATE,
                    "Public" => PUBLIC,
                    _ => 0,
                }
            }
            "App" => r.app = value.into(),
            "Svc" | "PFN" | "AppPkgId" | "LUOwn" => r.scoped = true,
            k if k.starts_with("LPort") => add(&mut r.ports, value),
            k if k.starts_with("RA4") || k.starts_with("RA6") => add(&mut r.remote, value),
            k if k.starts_with("RPort") => r.any = false,
            _ => {}
        }
    }
    // Правило без сетей действует во всех.
    if r.networks == 0 {
        r.networks = ALL;
    }
    r.any &= r.ports.is_empty() && r.remote.is_empty();
    r.allow = match action? {
        "Allow" => true,
        "Block" => false,
        _ => return None,
    };
    inbound.then_some(r)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    /// Домен, частная, общедоступная.
    pub profiles: [Profile; 3],
    pub rules: Vec<Rule>,
}

/// Запись журнала Windows об изменении брандмауэра.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub what: Changed,
    /// Программа, которая внесла изменение.
    pub by: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Changed {
    Rule { id: String, app: String },
    Setting { networks: u8 },
    /// Сброс к настройкам по умолчанию.
    Reset,
}

/// Откуда берутся настройки, журнал и сведения о файлах.
pub trait PolicySource: Send {
    fn read(&mut self) -> std::io::Result<Policy>;
    /// Изменения за последние `ms` миллисекунд, новые первыми.
    fn journal(&mut self, ms: i64) -> Vec<Change>;
    fn signature(&mut self, path: &Path) -> SignatureStatus;
    /// Диск на месте, а файла нет.
    fn missing(&mut self, path: &Path) -> bool;
}

// ───────────── Что запомнено ─────────────

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Access {
    networks: u8,
    signer: Option<String>,
    /// Когда правила пропали.
    gone: Option<Timestamp>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Known {
    at: Timestamp,
    profiles: [Profile; 3],
    /// Ключ — нормализованный путь программы.
    apps: BTreeMap<String, Access>,
    /// Порты, открытые всем программам: протокол, порты, адреса.
    ports: BTreeMap<String, Access>,
    /// Правила, файла которых ещё нет: с какого времени ждём.
    waiting: BTreeMap<String, Timestamp>,
}

/// Доступ, который дают правила сейчас.
#[derive(Debug, Default)]
struct Granted {
    /// Путь программы или подпись порта — как показать.
    label: String,
    networks: u8,
    /// Действующие разрешения: правило и его сети.
    rules: Vec<(String, u8)>,
}

/// Полный путь программы из правила. Переменные пользователя у службы означают
/// другую папку, поэтому подставляются только общие для компьютера.
fn program_path(raw: &str) -> Option<String> {
    let s = raw.trim().trim_matches('"');
    let expanded = s.strip_prefix('%').and_then(|r| r.split_once('%')).and_then(|(name, rest)| {
        const MACHINE: [&str; 7] = ["SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "SystemDrive"];
        let name = MACHINE.iter().find(|m| m.eq_ignore_ascii_case(name))?;
        Some(format!("{}{rest}", std::env::var(name).ok()?))
    });
    let path = expanded.unwrap_or_else(|| s.to_owned());
    path.contains('\\').then_some(path)
}

/// Кому открыт доступ: запрещающее правило сильнее разрешающего. Программа, чьи разрешения
/// выключены, остаётся в списке без сетей.
fn granted_apps(rules: &[Rule]) -> BTreeMap<String, Granted> {
    #[derive(Default)]
    struct Sides {
        granted: Granted,
        allowed: bool,
        /// Разрешено и запрещено: TCP, UDP.
        allow: [u8; 2],
        deny: [u8; 2],
    }
    let mut apps: BTreeMap<String, Sides> = BTreeMap::new();
    for r in rules.iter().filter(|r| !r.app.is_empty()) {
        let Some(path) = program_path(&r.app) else { continue };
        let a = apps.entry(normalize_path(&path)).or_default();
        a.granted.label = path;
        a.allowed |= r.allow;
        if !r.enabled || !(r.allow || r.any) {
            continue;
        }
        for (i, p) in [TCP, UDP].into_iter().enumerate() {
            if r.protocol.is_none_or(|rp| rp == p) {
                if r.allow { a.allow[i] |= r.networks } else { a.deny[i] |= r.networks }
            }
        }
        if r.allow {
            a.granted.rules.push((r.id.clone(), r.networks));
        }
    }
    apps.into_iter()
        .filter(|(_, a)| a.allowed)
        .map(|(key, mut a)| {
            a.granted.networks = (a.allow[0] & !a.deny[0]) | (a.allow[1] & !a.deny[1]);
            (key, a.granted)
        })
        .collect()
}

/// Порты, открытые любой программе: правило без программы, службы и пакета.
fn granted_ports(rules: &[Rule]) -> BTreeMap<String, Granted> {
    let mut ports: BTreeMap<String, Granted> = BTreeMap::new();
    for r in rules.iter().filter(|r| r.allow && r.app.is_empty() && !r.scoped) {
        let protocol = match r.protocol {
            None => t("любой протокол", "any protocol"),
            Some(TCP) => "TCP",
            Some(UDP) => "UDP",
            // ICMP и прочее служебное портов не открывает.
            Some(_) => continue,
        };
        let key = format!("{:?}|{}|{}", r.protocol, r.ports, r.remote);
        let g = ports.entry(key).or_default();
        g.label = if r.ports.is_empty() { tr!("{protocol}, все порты", "{protocol}, all ports") } else { format!("{protocol} {}", r.ports) };
        if r.enabled {
            g.networks |= r.networks;
            g.rules.push((r.id.clone(), r.networks));
        }
    }
    ports
}

// ───────────── Кто изменил ─────────────

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Actor {
    Heimdall,
    Program(String),
    Unknown,
}

struct Journal {
    changes: Vec<Change>,
    /// Нормализованный путь интерфейса Heimdall рядом со службой.
    own: String,
}

impl Journal {
    fn actor(&self, by: &str) -> Actor {
        if normalize_path(by) == self.own { Actor::Heimdall } else { Actor::Program(by.into()) }
    }

    /// Кто последним менял настройки сети.
    fn of_setting(&self, network: u8) -> Actor {
        self.changes
            .iter()
            .find(|c| matches!(c.what, Changed::Reset) || matches!(c.what, Changed::Setting { networks } if networks & network != 0))
            .map_or(Actor::Unknown, |c| self.actor(&c.by))
    }

    /// Кто открыл доступ в сетях `gained`. Своим изменение считается, только если к
    /// правилам не прикасался никто другой.
    fn of_access(&self, key: &str, g: &Granted, gained: u8) -> Actor {
        let mut seen = BTreeSet::new();
        let mut actor = Actor::Unknown;
        for c in &self.changes {
            let Changed::Rule { id, app } = &c.what else { continue };
            let ours = g.rules.iter().any(|(rule, networks)| rule == id && networks & gained != 0)
                || (!app.is_empty() && program_path(app).is_some_and(|p| normalize_path(&p) == key));
            if !ours || !seen.insert(id) {
                continue;
            }
            match self.actor(&c.by) {
                Actor::Heimdall => actor = Actor::Heimdall,
                other => return other,
            }
        }
        actor
    }
}

// ───────────── Сравнение ─────────────

/// Программы, которые выполняют чужой код: доступ для них — доступ для любого скрипта.
const SCRIPT_HOSTS: [&str; 12] = [
    "powershell.exe",
    "powershell_ise.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "msbuild.exe",
    "installutil.exe",
    "regasm.exe",
];

fn is_script_host(key: &str) -> bool {
    key.rsplit('\\').next().is_some_and(|name| SCRIPT_HOSTS.contains(&name))
}

/// Программа самой Windows. Одной папки мало: в `C:\Windows\Temp` может писать кто угодно.
fn is_windows(key: &str, signature: &SignatureStatus) -> bool {
    let root = normalize_path(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
    key.strip_prefix(&root).is_some_and(|rest| rest.starts_with('\\'))
        && matches!(signature, SignatureStatus::Valid { signer } if signer.starts_with("Microsoft"))
}

fn signer(s: &SignatureStatus) -> Option<String> {
    match s {
        SignatureStatus::Valid { signer } if !signer.is_empty() => Some(signer.clone()),
        _ => None,
    }
}

/// Новая версия программы, у которой доступ в этих сетях уже был.
fn is_update(known: &Known, key: &str, gained: u8, signature: &SignatureStatus) -> bool {
    let Some(now) = signer(signature) else { return false };
    known.apps.iter().any(|(old, a)| {
        old != key && a.signer.as_ref() == Some(&now) && gained & !a.networks == 0 && same_or_newer_place(old, key)
    })
}

/// Программа, которой открыли доступ.
struct Opened {
    path: String,
    networks: u8,
    /// `None` — файла нет на диске.
    signature: Option<SignatureStatus>,
    warn: bool,
}

struct Outcome {
    known: Known,
    alerts: Vec<SecurityAlert>,
}

/// Одна проверка: читает настройки, сравнивает с запомненным и возвращает новое состояние.
fn check(source: &mut dyn PolicySource, known: Option<Known>, own: &str, lag: Duration, now: Timestamp) -> std::io::Result<Outcome> {
    let policy = source.read()?;
    let (apps, ports) = (granted_apps(&policy.rules), granted_ports(&policy.rules));
    let Some(known) = known else {
        let mut next = Known { at: now, profiles: policy.profiles, ..Default::default() };
        for (key, g) in apps {
            let signer = signer(&source.signature(Path::new(&g.label)));
            next.apps.insert(key, Access { networks: g.networks, signer, gone: None });
        }
        next.ports = ports.into_iter().map(|(key, g)| (key, Access { networks: g.networks, ..Default::default() })).collect();
        tracing::info!(programs = next.apps.len(), ports = next.ports.len(), "состояние брандмауэра Windows запомнено");
        return Ok(Outcome { known: next, alerts: Vec::new() });
    };

    let gained = |map: &BTreeMap<String, Access>, key: &str, g: &Granted| g.networks & !map.get(key).map_or(0, |a| a.networks);
    let new_apps: Vec<(&String, &Granted, u8)> =
        apps.iter().map(|(k, g)| (k, g, gained(&known.apps, k, g))).filter(|(.., n)| *n != 0).collect();
    let new_ports: Vec<(&String, &Granted, u8)> =
        ports.iter().map(|(k, g)| (k, g, gained(&known.ports, k, g))).filter(|(.., n)| *n != 0).collect();
    let levels: Vec<(u8, Level, Level)> = (0..3)
        .map(|i| (NETWORKS[i], known.profiles[i].level(), policy.profiles[i].level()))
        .filter(|(_, was, is)| was != is)
        .collect();

    let mut journal = Journal { changes: Vec::new(), own: own.into() };
    if !(new_apps.is_empty() && new_ports.is_empty() && levels.is_empty()) {
        let since = known.waiting.values().map(|w| w.0).fold(known.at.0, i64::min);
        let ms = now.0.saturating_sub(since).max(0) + JOURNAL_SLACK_MS;
        journal.changes = source.journal(ms);
        let unknown = new_apps.iter().any(|(k, g, n)| !known.waiting.contains_key(*k) && journal.of_access(k, g, *n) == Actor::Unknown)
            || new_ports.iter().any(|(k, g, n)| journal.of_access(k, g, *n) == Actor::Unknown)
            || levels.iter().any(|(n, ..)| journal.of_setting(*n) == Actor::Unknown);
        if unknown {
            std::thread::sleep(lag);
            journal.changes = source.journal(ms + lag.as_millis() as i64);
        }
    }

    let mut alerts = setting_alerts(&levels, &journal, now);
    let mut next = Known { at: now, profiles: policy.profiles, ..Default::default() };

    // Один установщик — одно событие, сколько бы программ он ни добавил.
    let mut opened: BTreeMap<(Actor, bool), Vec<Opened>> = BTreeMap::new();
    let mut signers: BTreeMap<&String, Option<String>> = BTreeMap::new();
    let mut waiting: BTreeSet<&String> = BTreeSet::new();
    for (key, g, networks) in new_apps {
        let path = Path::new(&g.label);
        let actor = journal.of_access(key, g, networks);
        let missing = source.missing(path);
        if missing && actor != Actor::Heimdall {
            let since = known.waiting.get(key).copied().unwrap_or(now);
            if now.0.saturating_sub(since.0) < FILE_WAIT_MS {
                next.waiting.insert(key.clone(), since);
                waiting.insert(key);
                continue;
            }
        }
        let signature = (!missing).then(|| source.signature(path));
        signers.insert(key, signature.as_ref().and_then(signer));
        let script_host = is_script_host(key);
        let usual = signature.as_ref().is_some_and(|s| is_windows(key, s) || is_update(&known, key, networks, s));
        let expected = actor == Actor::Heimdall || (usual && !script_host);
        if expected {
            tracing::info!(program = %g.label, networks, ?actor, "доступ программы в брандмауэре принят без события");
            continue;
        }
        // Файла нет — открывать пока нечего.
        let warn = script_host || signature.as_ref().is_some_and(|s| !s.is_trusted());
        opened.entry((actor, warn)).or_default().push(Opened { path: g.label.clone(), networks, signature, warn });
    }
    alerts.extend(opened.iter().map(|((actor, _), list)| opened_alert(actor, list, now)));

    for (key, g, networks) in new_ports {
        let actor = journal.of_access(key, g, networks);
        if actor != Actor::Heimdall {
            alerts.push(port_alert(key, g, networks, &actor, now));
        }
    }

    for (key, g) in &apps {
        let old = known.apps.get(key);
        // Пока файла нет, помним прежний доступ: о новом ещё не сообщали.
        let networks = if waiting.contains(key) { old.map_or(0, |a| a.networks) } else { g.networks };
        let signer = signers.remove(key).unwrap_or_else(|| old.and_then(|a| a.signer.clone()));
        next.apps.insert(key.clone(), Access { networks, signer, gone: None });
    }
    for (key, g) in &ports {
        next.ports.insert(key.clone(), Access { networks: g.networks, ..Default::default() });
    }
    remember_gone(&known.apps, &mut next.apps, now);
    remember_gone(&known.ports, &mut next.ports, now);
    Ok(Outcome { known: next, alerts })
}

/// Доступ, правила которого удалены, забывается не сразу.
fn remember_gone(old: &BTreeMap<String, Access>, new: &mut BTreeMap<String, Access>, now: Timestamp) {
    for (key, a) in old {
        let gone = a.gone.unwrap_or(now);
        if a.networks != 0 && !new.contains_key(key) && now.0.saturating_sub(gone.0) < GONE_RETENTION_MS {
            new.insert(key.clone(), Access { gone: Some(gone), ..a.clone() });
        }
    }
}

// ───────────── Тексты ─────────────

fn network_names(networks: u8) -> String {
    let names = [
        (DOMAIN, t("сеть домена", "domain")),
        (PRIVATE, t("частная", "private")),
        (PUBLIC, t("общедоступная", "public")),
    ];
    if networks & ALL == ALL {
        return t("все", "all").into();
    }
    names.iter().filter(|(bit, _)| networks & bit != 0).map(|(_, n)| *n).collect::<Vec<_>>().join(", ")
}

fn actor_line(actor: &Actor) -> String {
    let system = |path: &str| {
        let root = normalize_path(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
        ["svchost.exe", "dllhost.exe"].iter().any(|n| normalize_path(path) == format!(r"{root}\system32\{n}"))
    };
    match actor {
        // Так выглядят параметры Windows, её запрос «Разрешить доступ?» и установка из магазина.
        Actor::Program(path) if system(path) => tr!("Кто изменил: Windows ({})", "Changed by: Windows ({})", file_name(path)),
        Actor::Heimdall => t("Кто изменил: Heimdall", "Changed by: Heimdall").into(),
        Actor::Program(path) if normalize_path(path).ends_with(r"\wmiprvse.exe") => {
            t("Кто изменил: команда PowerShell или программа управления", "Changed by: a PowerShell command or a management tool").into()
        }
        Actor::Program(path) => tr!("Кто изменил: {path}", "Changed by: {path}"),
        Actor::Unknown => t("Кто изменил: Windows не записала", "Changed by: not recorded by Windows").into(),
    }
}

fn alert(severity: Severity, title: String, key: String, details: Vec<String>, now: Timestamp) -> SecurityAlert {
    let mut a = SecurityAlert::new(severity, AlertKind::Firewall, title, DedupKey::Custom(format!("winfw:{key}")), now);
    a.details = details.join("\n");
    a.actions = vec![AlertAction::OpenDetails];
    a
}

fn setting_alerts(levels: &[(u8, Level, Level)], journal: &Journal, now: Timestamp) -> Vec<SecurityAlert> {
    // Все сети часто меняют одной командой: это одно событие.
    let mut groups: BTreeMap<(Level, bool, Actor), u8> = BTreeMap::new();
    for &(network, was, is) in levels {
        // Было строже — ослабили; включили после выключения — вернули.
        let weaker = is < was;
        if weaker || was < Level::Filtering {
            let shown = if weaker { is } else { Level::Filtering };
            *groups.entry((shown, weaker, journal.of_setting(network))).or_default() |= network;
        }
    }
    groups
        .into_iter()
        .filter_map(|((level, weaker, actor), networks)| {
            let own = actor == Actor::Heimdall;
            let (title, about) = match (weaker, level) {
                (false, _) => (t("Брандмауэр Windows снова проверяет подключения", "Windows Firewall filters connections again"), None),
                (true, Level::Off) => (
                    t("Брандмауэр Windows выключен", "Windows Firewall was turned off"),
                    Some(t("Входящие подключения не проверяются: к программам на этом компьютере можно подключиться из сети.", "Incoming connections are not filtered: programs on this computer can be reached from the network.")),
                ),
                (true, Level::OpenByDefault) => (
                    t("Брандмауэр Windows пропускает все входящие подключения", "Windows Firewall lets all incoming connections through"),
                    Some(t("Он включён, но разрешает всё, что не запрещено отдельным правилом.", "It is on, but allows everything that is not blocked by a separate rule.")),
                ),
                // Своё решение снять полную блокировку событием не считаем.
                (true, _) if own => return None,
                (true, _) => (
                    t("Снята блокировка всех входящих подключений", "The block on all incoming connections was removed"),
                    Some(t("Программы с разрешением снова принимают подключения из сети.", "Allowed programs accept connections from the network again.")),
                ),
            };
            let mut details = vec![tr!("Сети: {}", "Networks: {}", network_names(networks)), actor_line(&actor)];
            details.extend(about.map(String::from));
            let severity = if weaker && !own { Severity::Warning } else { Severity::Info };
            let mut a = alert(severity, title.into(), format!("{level:?}:{weaker}:{networks}"), details, now);
            // Своё и хорошее остаётся в журнале, но внимания не просит.
            a.acknowledged = severity == Severity::Info;
            Some(a)
        })
        .collect()
}

fn file_name(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

fn opened_alert(actor: &Actor, list: &[Opened], now: Timestamp) -> SecurityAlert {
    let severity = if list.iter().any(|o| o.warn) { Severity::Warning } else { Severity::Info };
    let title = match list {
        [one] => tr!("Программе открыт доступ из сети: {}", "A program can now accept incoming connections: {}", file_name(&one.path)),
        many => tr!("Программам открыт доступ из сети: {}", "Programs that can now accept incoming connections: {}", many.len()),
    };
    let mut details = Vec::new();
    for o in list {
        details.push(o.path.clone());
        let file = o.signature.as_ref().map_or_else(|| t("на диске его нет", "not on the disk").into(), ToString::to_string);
        details.push(tr!("Сети: {}. Файл: {file}", "Networks: {}. File: {file}", network_names(o.networks)));
        if is_script_host(&normalize_path(&o.path)) {
            details.push(t("Эта программа выполняет скрипты, поэтому доступ получает любой из них.", "This program runs scripts, so any of them gets the access.").into());
        }
    }
    details.push(actor_line(actor));
    details.push(t("Если вы этого не ожидали, закройте доступ на странице сети.", "If you did not expect this, remove the access on the network page.").into());
    let key: Vec<String> = list.iter().map(|o| format!("{}:{}", o.networks, normalize_path(&o.path))).collect();
    let mut a = alert(severity, title, format!("app:{}", key.join("|")), details, now);
    if let [one] = list {
        a.process_path = Some(PathBuf::from(&one.path));
    }
    a
}

fn port_alert(key: &str, g: &Granted, networks: u8, actor: &Actor, now: Timestamp) -> SecurityAlert {
    let title = tr!("Порт открыт для любой программы: {}", "A port is open to any program: {}", g.label);
    let details = vec![
        tr!("Сети: {}", "Networks: {}", network_names(networks)),
        actor_line(actor),
        t("Подключения на этот порт примет любая программа. Такое правило видно в «Мониторе брандмауэра Защитника Windows».", "Any program can accept connections on this port. The rule is listed in Windows Defender Firewall with Advanced Security.").into(),
    ];
    alert(Severity::Warning, title, format!("port:{networks}:{key}"), details, now)
}

// ───────────── Служба ─────────────

pub struct FirewallWatch {
    source: Arc<Mutex<Box<dyn PolicySource>>>,
    storage: Storage,
    alerts: mpsc::Sender<SecurityAlert>,
    /// Нормализованный путь `heimdall.exe`.
    own: String,
}

impl FirewallWatch {
    pub fn new(source: Box<dyn PolicySource>, storage: Storage, alerts: mpsc::Sender<SecurityAlert>) -> Self {
        let own = std::env::current_exe().map(|e| normalize_path(&e.with_file_name("heimdall.exe").to_string_lossy())).unwrap_or_default();
        Self { source: Arc::new(Mutex::new(source)), storage, alerts, own }
    }

    /// `changed` — уведомления об изменении настроек.
    pub async fn run(self, mut changed: mpsc::Receiver<()>, mut shutdown: watch::Receiver<bool>) {
        let mut wait = FIRST_DELAY;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                Some(()) = changed.recv() => {
                    tokio::select! {
                        _ = tokio::time::sleep(DEBOUNCE) => {}
                        _ = shutdown.changed() => return,
                    }
                    while changed.try_recv().is_ok() {}
                }
                _ = shutdown.changed() => return,
            }
            wait = match self.poll().await {
                Ok(true) => WAITING_POLL,
                Ok(false) => FALLBACK_POLL,
                Err(e) => {
                    tracing::warn!(error = %e, "проверка брандмауэра Windows не удалась");
                    FALLBACK_POLL
                }
            };
        }
    }

    /// `true` — есть правила, файл которых ещё не появился.
    async fn poll(&self) -> anyhow::Result<bool> {
        let known: Option<Known> = match self.storage.firewall_watch().await? {
            // Нечитаемое состояние — как первый запуск: запомним заново.
            Some(blob) => rmp_serde::from_slice(&blob).inspect_err(|e| tracing::warn!(error = %e, "состояние брандмауэра не читается")).ok(),
            None => None,
        };
        let (source, own, before) = (Arc::clone(&self.source), self.own.clone(), known.clone());
        let outcome = tokio::task::spawn_blocking(move || {
            let mut source = source.lock().unwrap_or_else(|e| e.into_inner());
            check(source.as_mut(), before, &own, JOURNAL_LAG, Timestamp::now())
        })
        .await??;
        // Сначала события: лучше повторить их после сбоя, чем потерять.
        for a in outcome.alerts {
            let _ = self.alerts.send(a).await;
        }
        let waiting = !outcome.known.waiting.is_empty();
        self.storage.set_firewall_watch(rmp_serde::to_vec_named(&outcome.known)?).await?;
        Ok(waiting)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: &str = r"c:\program files\heimdall\heimdall.exe";
    const HEIMDALL: &str = r"C:\Program Files\Heimdall\heimdall.exe";
    const SETUP: &str = r"C:\Users\u\Downloads\setup.exe";

    #[derive(Default)]
    struct Fake {
        policy: Policy,
        journal: Vec<Change>,
        /// Подписи по имени файла; остальные — без подписи.
        signed: BTreeMap<String, String>,
        missing: BTreeSet<String>,
        journal_reads: u32,
    }

    impl PolicySource for Fake {
        fn read(&mut self) -> std::io::Result<Policy> {
            Ok(self.policy.clone())
        }
        fn journal(&mut self, _ms: i64) -> Vec<Change> {
            self.journal_reads += 1;
            self.journal.clone()
        }
        fn signature(&mut self, path: &Path) -> SignatureStatus {
            match self.signed.get(file_name(&path.to_string_lossy())) {
                Some(signer) => SignatureStatus::Valid { signer: signer.clone() },
                None => SignatureStatus::Unsigned,
            }
        }
        fn missing(&mut self, path: &Path) -> bool {
            self.missing.contains(path.to_str().unwrap())
        }
    }

    impl Fake {
        fn allow(&mut self, id: &str, app: &str, networks: u8) -> &mut Self {
            let text = format!("v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App={app}|Name=x|");
            self.policy.rules.retain(|r| r.id != id);
            self.policy.rules.push(Rule { networks, ..parse_rule(id, &text).unwrap() });
            self
        }

        fn by(&mut self, id: &str, who: &str) -> &mut Self {
            self.journal.insert(0, Change { what: Changed::Rule { id: id.into(), app: String::new() }, by: who.into() });
            self
        }

        fn check(&mut self, known: &mut Option<Known>, at: i64) -> Vec<SecurityAlert> {
            let out = check(self, known.take(), OWN, Duration::ZERO, Timestamp(at)).unwrap();
            *known = Some(out.known);
            out.alerts
        }
    }

    #[test]
    fn rules_are_parsed_as_windows_writes_them() {
        let r = parse_rule("{1}", r"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|Profile=Public|LPort=80|LPort2_10=90-95|RA4=LocalSubnet|App=C:\a.exe|Name=A=B|Edge=TRUE|").unwrap();
        assert!(r.allow && r.enabled && !r.any && !r.scoped);
        assert_eq!((r.networks, r.protocol, r.ports.as_str(), r.remote.as_str(), r.app.as_str()), (PRIVATE | PUBLIC, Some(TCP), "80, 90-95", "LocalSubnet", r"C:\a.exe"));
        // Без сетей и протокола — везде и любой.
        let r = parse_rule("x", r"v2.10|Action=Block|Active=FALSE|Dir=In|App=C:\a.exe|").unwrap();
        assert_eq!((r.allow, r.enabled, r.networks, r.protocol, r.any), (false, false, ALL, None, true));
        assert!(parse_rule("x", "v2.10|Action=Allow|Active=TRUE|Dir=In|Svc=ssh|").unwrap().scoped);
        for bad in ["", "v2.10|", "v2.10|Action=Allow|Active=TRUE|Dir=Out|", "v2.10|Action=ByPass|Dir=In|", "v2.10|Dir=In|"] {
            assert_eq!(parse_rule("x", bad), None, "{bad}");
        }
    }

    #[test]
    fn first_look_is_silent_and_a_new_program_is_reported_once() {
        let (mut f, mut known) = (Fake::default(), None);
        f.allow("old", r"C:\Apps\old.exe", ALL);
        assert!(f.check(&mut known, 0).is_empty());
        assert_eq!(f.journal_reads, 0, "сравнивать не с чем — журнал не нужен");

        f.allow("new", r"C:\Apps\new.exe", PUBLIC).by("new", SETUP);
        let alerts = f.check(&mut known, 1000);
        assert_eq!(alerts.len(), 1);
        let a = &alerts[0];
        assert_eq!((a.kind, a.severity, a.acknowledged), (AlertKind::Firewall, Severity::Warning, false));
        assert!(a.title.contains("new.exe") && a.details.contains(SETUP), "{a:?}");
        assert!(f.check(&mut known, 2000).is_empty(), "второй раз не сообщаем");
        assert!(f.check(&mut known, 3000).is_empty());

        // Новая сеть для той же программы — новость, закрытая сеть — нет.
        f.allow("new", r"C:\Apps\new.exe", ALL);
        assert_eq!(f.check(&mut known, 4000).len(), 1);
        f.allow("new", r"C:\Apps\new.exe", PRIVATE);
        assert!(f.check(&mut known, 5000).is_empty());
    }

    #[test]
    fn signed_program_is_information_and_one_installer_is_one_event() {
        let (mut f, mut known) = (Fake::default(), None);
        f.check(&mut known, 0);
        for app in ["a.exe", "b.exe"] {
            f.signed.insert(app.into(), "Vendor".into());
            f.allow(app, &format!(r"C:\Apps\{app}"), ALL).by(app, SETUP);
        }
        let alerts = f.check(&mut known, 1000);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, Severity::Info);
        assert!(alerts[0].details.contains("a.exe") && alerts[0].details.contains("b.exe"));
    }

    #[test]
    fn changes_made_in_heimdall_are_silent() {
        let (mut f, mut known) = (Fake::default(), None);
        f.allow("r", r"C:\Apps\x.exe", PRIVATE);
        f.check(&mut known, 0);
        f.allow("r", r"C:\Apps\x.exe", ALL).by("r", HEIMDALL);
        assert!(f.check(&mut known, 1000).is_empty());

        // Программа, назвавшаяся так же, но из другой папки, — не Heimdall.
        f.allow("r2", r"C:\Apps\y.exe", ALL).by("r2", r"C:\Temp\heimdall.exe");
        assert_eq!(f.check(&mut known, 2000).len(), 1);
        // К одному из правил прикоснулся кто-то ещё.
        f.allow("r3", r"C:\Apps\z.exe", ALL).allow("r4", r"C:\Apps\z.exe", ALL).by("r3", SETUP).by("r4", HEIMDALL);
        assert_eq!(f.check(&mut known, 3000).len(), 1);
    }

    #[test]
    fn updates_and_recreated_rules_are_silent() {
        let (mut f, mut known) = (Fake::default(), None);
        f.signed.insert("app.exe".into(), "Vendor".into());
        f.allow("1", r"C:\App\1.9.0\app.exe", PRIVATE);
        f.check(&mut known, 0);

        // Новая версия рядом, старое правило удалено.
        f.policy.rules.clear();
        f.allow("2", r"C:\App\1.10.0\app.exe", PRIVATE).by("2", SETUP);
        assert!(f.check(&mut known, 1000).is_empty());
        // Правило удалено и через день создано снова.
        let rules = std::mem::take(&mut f.policy.rules);
        assert!(f.check(&mut known, 2000).is_empty());
        f.policy.rules = rules;
        assert!(f.check(&mut known, 24 * 3600 * 1000).is_empty());

        // Обновление заодно открыло ещё одну сеть.
        f.allow("3", r"C:\App\1.11.0\app.exe", ALL).by("3", SETUP);
        assert_eq!(f.check(&mut known, 25 * 3600 * 1000).len(), 1);
        // Другой издатель в новой папке версии.
        f.signed.insert("app.exe".into(), "Other".into());
        f.allow("4", r"C:\App\1.12.0\app.exe", PRIVATE).by("4", SETUP);
        assert_eq!(f.check(&mut known, 26 * 3600 * 1000).len(), 1);
    }

    #[test]
    fn a_program_that_takes_closed_access_back_is_reported() {
        let (mut f, mut known) = (Fake::default(), None);
        f.allow("r", r"C:\Apps\x.exe", ALL);
        f.check(&mut known, 0);
        f.policy.rules[0].enabled = false;
        assert!(f.check(&mut known, 1000).is_empty());
        f.policy.rules[0].enabled = true;
        f.by("r", r"C:\Apps\x.exe");
        assert_eq!(f.check(&mut known, 2000).len(), 1);

        // Запрет сильнее; без него доступ открывается снова.
        let deny = Rule { allow: false, protocol: None, ..f.policy.rules[0].clone() };
        f.policy.rules.push(Rule { id: "deny".into(), ..deny });
        assert!(f.check(&mut known, 3000).is_empty());
        f.policy.rules.pop();
        assert_eq!(f.check(&mut known, 4000).len(), 1);
    }

    #[test]
    fn windows_programs_are_silent_but_script_hosts_are_not() {
        let (mut f, mut known) = (Fake::default(), None);
        f.check(&mut known, 0);
        for name in ["sshd.exe", "powershell.exe"] {
            f.signed.insert(name.into(), "Microsoft Windows".into());
        }
        f.allow("1", r"%SystemRoot%\System32\sshd.exe", ALL).by("1", SETUP);
        assert!(f.check(&mut known, 1000).is_empty());
        f.allow("2", r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe", ALL).by("2", SETUP);
        let alerts = f.check(&mut known, 2000);
        assert_eq!((alerts.len(), alerts[0].severity), (1, Severity::Warning));
        // Папка Windows без подписи Microsoft ничего не значит.
        f.allow("3", r"%SystemRoot%\Temp\evil.exe", ALL).by("3", SETUP);
        assert_eq!(f.check(&mut known, 3000).len(), 1);
    }

    #[test]
    fn a_rule_without_its_file_waits_for_it() {
        let (mut f, mut known) = (Fake::default(), None);
        f.check(&mut known, 0);
        let path = r"C:\Apps\later.exe";
        f.missing.insert(path.into());
        f.allow("r", path, ALL).by("r", SETUP);
        assert!(f.check(&mut known, 1000).is_empty());
        assert!(!known.as_ref().unwrap().waiting.is_empty());
        // Файл появился.
        f.missing.clear();
        let alerts = f.check(&mut known, 2000);
        assert_eq!((alerts.len(), alerts[0].severity), (1, Severity::Warning));
        assert!(known.as_ref().unwrap().waiting.is_empty());

        // Не появился за десять минут — говорим как есть и больше не повторяем.
        f.missing.insert(r"C:\Apps\never.exe".into());
        f.allow("n", r"C:\Apps\never.exe", ALL).by("n", SETUP);
        assert!(f.check(&mut known, 3000).is_empty());
        assert_eq!(f.check(&mut known, 3000 + FILE_WAIT_MS)[0].severity, Severity::Info);
        assert!(f.check(&mut known, 4000 + FILE_WAIT_MS).is_empty());
    }

    #[test]
    fn open_port_for_everyone_is_a_warning() {
        let (mut f, mut known) = (Fake::default(), None);
        f.check(&mut known, 0);
        let rule = |id: &str, text: &str| parse_rule(id, &format!("v2.33|Action=Allow|Active=TRUE|Dir=In|{text}")).unwrap();
        f.policy.rules.push(rule("p", "Protocol=6|LPort=4444|Name=x|"));
        f.by("p", r"C:\Windows\System32\netsh.exe");
        let alerts = f.check(&mut known, 1000);
        assert_eq!((alerts.len(), alerts[0].severity), (1, Severity::Warning));
        assert!(alerts[0].title.contains("TCP 4444") && alerts[0].details.contains("netsh.exe"), "{alerts:?}");
        // То же правило под новым именем, служба, приложение магазина и пинг — не новость.
        f.policy.rules.clear();
        f.policy.rules.push(rule("p2", "Protocol=6|LPort=4444|Name=y|"));
        f.policy.rules.push(rule("s", "Protocol=6|LPort=22|Svc=sshd|"));
        f.policy.rules.push(rule("m", "Protocol=6|PFN=App_1|LUOwn=S-1-5|"));
        f.policy.rules.push(rule("i", "Protocol=1|ICMP4=8:*|"));
        f.policy.rules.push(rule("k", "Protocol=6|LPort=80|App=System|"));
        assert!(f.check(&mut known, 2000).is_empty());
    }

    #[test]
    fn switching_the_firewall_off_and_on() {
        let (mut f, mut known) = (Fake::default(), None);
        f.check(&mut known, 0);
        let set = |f: &mut Fake, networks: u8, p: Profile, who: &str| {
            for (i, n) in NETWORKS.into_iter().enumerate() {
                if networks & n != 0 {
                    f.policy.profiles[i] = p;
                }
            }
            f.journal.insert(0, Change { what: Changed::Setting { networks }, by: who.into() });
        };
        let off = Profile { enabled: false, ..Default::default() };

        // Все сети одной командой — одно событие.
        set(&mut f, ALL, off, r"C:\Windows\System32\netsh.exe");
        let alerts = f.check(&mut known, 1000);
        assert_eq!((alerts.len(), alerts[0].severity, alerts[0].acknowledged), (1, Severity::Warning, false));
        assert!(alerts[0].details.contains("netsh.exe"));
        assert!(f.check(&mut known, 1500).is_empty());

        // Вернули — запись без внимания.
        set(&mut f, ALL, Profile::default(), SETUP);
        let alerts = f.check(&mut known, 2000);
        assert_eq!((alerts.len(), alerts[0].severity, alerts[0].acknowledged), (1, Severity::Info, true));

        // Выключил пользователь через Heimdall: только запись в журнале.
        set(&mut f, PUBLIC, off, HEIMDALL);
        let alerts = f.check(&mut known, 3000);
        assert_eq!((alerts.len(), alerts[0].severity, alerts[0].acknowledged), (1, Severity::Info, true));

        // Включён, но пропускает всё подряд.
        set(&mut f, PUBLIC, Profile::default(), HEIMDALL);
        f.check(&mut known, 4000);
        set(&mut f, PUBLIC, Profile { open_by_default: true, ..Default::default() }, SETUP);
        assert_eq!(f.check(&mut known, 5000)[0].severity, Severity::Warning);

        // Полная блокировка: включение — не событие, снятие — событие, если это не вы.
        let strict = Profile { block_all: true, ..Default::default() };
        set(&mut f, PRIVATE, strict, SETUP);
        assert!(f.check(&mut known, 6000).is_empty());
        set(&mut f, PRIVATE, Profile::default(), SETUP);
        assert_eq!(f.check(&mut known, 7000)[0].severity, Severity::Warning);
        set(&mut f, PRIVATE, strict, HEIMDALL);
        set(&mut f, PRIVATE, Profile::default(), HEIMDALL);
        assert!(f.check(&mut known, 8000).is_empty());
    }

    #[test]
    fn without_the_journal_the_change_is_still_reported() {
        let (mut f, mut known) = (Fake::default(), None);
        f.check(&mut known, 0);
        f.policy.profiles[2].enabled = false;
        f.allow("r", r"C:\Apps\x.exe", ALL);
        let alerts = f.check(&mut known, 1000);
        assert_eq!(f.journal_reads, 2, "журнал отстаёт — читаем ещё раз");
        assert_eq!(alerts.len(), 2);
        assert!(alerts.iter().all(|a| a.severity == Severity::Warning));
    }

    /// Состояние переживает перезапуск службы.
    #[tokio::test]
    async fn state_is_kept_in_the_database() {
        let storage = Storage::open_in_memory().unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let mut fake = Fake::default();
        fake.allow("old", r"C:\Apps\old.exe", ALL);
        let mut later = Fake { policy: fake.policy.clone(), ..Default::default() };
        later.allow("new", r"C:\Apps\new.exe", ALL).by("new", SETUP);
        FirewallWatch::new(Box::new(fake), storage.clone(), tx.clone()).poll().await.unwrap();
        assert!(rx.try_recv().is_err());
        FirewallWatch::new(Box::new(later), storage, tx).poll().await.unwrap();
        assert!(rx.try_recv().unwrap().title.contains("new.exe"));
        assert!(rx.try_recv().is_err());
    }
}
