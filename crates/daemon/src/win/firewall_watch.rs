//! Брандмауэр Windows глазами службы: настройки и правила из реестра, уведомление об их
//! изменении и журнал Windows, где записано, кто их изменил. Только чтение.

use std::io;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;

use heimdall_core::SignatureStatus;
use tokio::sync::mpsc::Sender;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, WAIT_OBJECT_0};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender, EvtRenderEventXml,
};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME, RegNotifyChangeKeyValue};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects};

use super::autorun::Key;
use super::{code_error, from_wide, last_error, owned, wide};
use crate::firewall_watch::{ALL, Change, Changed, Policy, PolicySource, Profile, parse_rule};

const LOCAL: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
/// Групповая политика: её настройки сильнее местных.
const GROUP_POLICY: &str = r"SOFTWARE\Policies\Microsoft\WindowsFirewall";
/// Ключ политики брандмауэра появляется, только когда она задана, поэтому следим за папкой выше.
const GROUP_POLICY_ROOT: &str = r"SOFTWARE\Policies\Microsoft";
const CHANNEL: &str = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall";
/// Учётная запись службы брандмауэра (LOCAL SERVICE). Писать в этот журнал может любой
/// вошедший пользователь, а отметку об авторе записи ставит ядро: чужие записи не читаем.
const FIREWALL_SERVICE_SID: &str = "S-1-5-19";
/// Больше не нужно: столько правил не меняет и крупный установщик.
const MAX_RECORDS: usize = 2000;

pub struct WinPolicySource;

fn profile(names: [&str; 2]) -> Profile {
    let value = |name: &str| {
        let group = names.iter().find_map(|n| Key::open(HKEY_LOCAL_MACHINE, &format!(r"{GROUP_POLICY}\{n}"))?.dword(name));
        group.or_else(|| Key::open(HKEY_LOCAL_MACHINE, &format!(r"{LOCAL}\{}", names[0]))?.dword(name))
    };
    Profile {
        enabled: value("EnableFirewall") != Some(0),
        open_by_default: value("DefaultInboundAction") == Some(0),
        block_all: value("DoNotAllowExceptions") == Some(1),
    }
}

impl PolicySource for WinPolicySource {
    fn read(&mut self) -> io::Result<Policy> {
        let local = Key::open(HKEY_LOCAL_MACHINE, &format!(r"{LOCAL}\FirewallRules")).ok_or_else(last_error)?;
        let group = Key::open(HKEY_LOCAL_MACHINE, &format!(r"{GROUP_POLICY}\FirewallRules"));
        let rules = [Some(local), group].into_iter().flatten().flat_map(|k| k.string_values()).filter_map(|(id, text)| parse_rule(&id, &text)).collect();
        // Частная сеть в реестре называется «стандартной», а в групповой политике бывает и так, и так.
        Ok(Policy { profiles: [profile(["DomainProfile"; 2]), profile(["StandardProfile", "PrivateProfile"]), profile(["PublicProfile"; 2])], rules })
    }

    fn journal(&mut self, ms: i64) -> Vec<Change> {
        records(ms).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "журнал брандмауэра Windows не читается: кто изменил настройки, неизвестно");
            Vec::new()
        })
    }

    fn signature(&mut self, path: &Path) -> SignatureStatus {
        // Непрочитанный файл — «не проверено», а не «без подписи».
        match std::fs::File::open(path) {
            Ok(_) => super::signature::verify(path),
            Err(_) => SignatureStatus::Unknown,
        }
    }

    fn missing(&mut self, path: &Path) -> bool {
        let s = path.to_string_lossy();
        let b = s.as_bytes();
        // Отключённый диск тоже даёт «не найдено»: программа на нём не удалена.
        b.len() > 3
            && b[0].is_ascii_alphabetic()
            && &b[1..3] == br":\"
            && Path::new(&s[..3]).exists()
            && matches!(std::fs::metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound)
    }
}

// ───────────── Журнал Windows ─────────────

struct Evt(EVT_HANDLE);

impl Drop for Evt {
    fn drop(&mut self) {
        // SAFETY: хэндл получен от EvtQuery или EvtNext и больше никем не закрывается.
        unsafe { EvtClose(self.0) };
    }
}

/// Записи за последние `ms` миллисекунд, новые первыми.
fn records(ms: i64) -> io::Result<Vec<Change>> {
    // Номера одних и тех же событий в Windows 10 и 11 разные.
    const IDS: [u32; 10] = [2003, 2004, 2005, 2032, 2060, 2071, 2073, 2082, 2097, 2099];
    let ids = IDS.map(|id| format!("EventID={id}")).join(" or ");
    let query = wide(&format!("*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"));
    let channel = wide(CHANNEL);
    // SAFETY: строки NUL-терминированы и живут весь вызов.
    let found = unsafe { EvtQuery(0, channel.as_ptr(), query.as_ptr(), EvtQueryChannelPath | EvtQueryReverseDirection) };
    if found == 0 {
        return Err(last_error());
    }
    let found = Evt(found);
    let mut out = Vec::new();
    let mut seen = 0;
    while seen < MAX_RECORDS {
        let mut batch: [EVT_HANDLE; 64] = [0; 64];
        let mut got = 0u32;
        // SAFETY: буфер на 64 хэндла, его размер передан; полученные хэндлы сразу обёрнуты.
        if unsafe { EvtNext(found.0, batch.len() as u32, batch.as_mut_ptr(), 1000, 0, &mut got) } == 0 {
            break;
        }
        seen += got as usize;
        let batch: Vec<Evt> = batch[..got as usize].iter().map(|h| Evt(*h)).collect();
        out.extend(batch.iter().filter_map(|e| parse_record(&render(e)?)));
    }
    Ok(out)
}

fn render(event: &Evt) -> Option<String> {
    let (mut used, mut count) = (0u32, 0u32);
    let mut buf: Vec<u16> = Vec::new();
    // SAFETY: первый вызов узнаёт размер в байтах, второй пишет в буфер этого размера.
    unsafe {
        EvtRender(0, event.0, EvtRenderEventXml, 0, std::ptr::null_mut(), &mut used, &mut count);
        if used == 0 || used > 1024 * 1024 {
            return None;
        }
        buf.resize(used.div_ceil(2) as usize, 0);
        if EvtRender(0, event.0, EvtRenderEventXml, (buf.len() * 2) as u32, buf.as_mut_ptr().cast(), &mut used, &mut count) == 0 {
            return None;
        }
    }
    Some(from_wide(&buf))
}

fn between<'a>(text: &'a str, from: &str, to: &str) -> Option<&'a str> {
    let rest = &text[text.find(from)? + from.len()..];
    Some(&rest[..rest.find(to)?])
}

fn parse_record(xml: &str) -> Option<Change> {
    let (system, data) = xml.split_once("</System>")?;
    if between(system, "<Security UserID='", "'")? != FIREWALL_SERVICE_SID {
        return None;
    }
    let field = |name: &str| {
        let raw = between(data, &format!("<Data Name='{name}'>"), "</Data>")?;
        Some(raw.replace("&lt;", "<").replace("&gt;", ">").replace("&apos;", "'").replace("&quot;", "\"").replace("&amp;", "&"))
    };
    let what = if let Some(id) = field("RuleId") {
        Changed::Rule { id, app: field("ApplicationPath").unwrap_or_default() }
    } else if let Some(profiles) = field("Profiles") {
        Changed::Setting { networks: (profiles.parse::<u32>().ok()? & u32::from(ALL)) as u8 }
    } else {
        Changed::Reset
    };
    Some(Change { what, by: field("ModifyingApplication")? })
}

// ───────────── Уведомление об изменении ─────────────

/// Поток, который ждёт изменения настроек брандмауэра в реестре.
pub struct PolicyWatch {
    stop: Arc<OwnedHandle>,
    thread: Option<JoinHandle<()>>,
}

fn event() -> io::Result<OwnedHandle> {
    // SAFETY: безымянное событие с автосбросом; хэндл сразу оборачивается.
    unsafe { owned(CreateEventW(std::ptr::null(), 0, 0, std::ptr::null())) }.ok_or_else(last_error)
}

impl PolicyWatch {
    pub fn start(tx: Sender<()>) -> io::Result<Self> {
        Self::on(|path| Key::open(HKEY_LOCAL_MACHINE, path), [LOCAL.into(), GROUP_POLICY_ROOT.into()], tx)
    }

    fn on(open: fn(&str) -> Option<Key>, paths: [String; 2], tx: Sender<()>) -> io::Result<Self> {
        let stop = Arc::new(event()?);
        let [local, group] = paths;
        let events = [(local, event()?), (group, event()?)];
        let thread = {
            let stop = Arc::clone(&stop);
            std::thread::Builder::new().name("firewall-watch".into()).spawn(move || wait(&stop, open, events, &tx))?
        };
        Ok(Self { stop, thread: Some(thread) })
    }
}

impl Drop for PolicyWatch {
    fn drop(&mut self) {
        // SAFETY: событие живо: его держим и мы, и поток.
        unsafe { SetEvent(self.stop.as_raw_handle()) };
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn subscribe(key: &Key, event: &OwnedHandle) -> io::Result<()> {
    // SAFETY: ключ и событие живут, пока идёт ожидание; событие сработает один раз.
    let rc = unsafe { RegNotifyChangeKeyValue(key.raw_handle(), 1, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET, event.as_raw_handle(), 1) };
    if rc == ERROR_SUCCESS { Ok(()) } else { Err(code_error(rc)) }
}

fn wait(stop: &OwnedHandle, open: fn(&str) -> Option<Key>, events: [(String, OwnedHandle); 2], tx: &Sender<()>) {
    let mut keys = events.map(|(path, event)| {
        let key = open(&path);
        (path, event, key)
    });
    let mut handles = vec![stop.as_raw_handle()];
    handles.extend(keys.iter().map(|(_, event, _)| event.as_raw_handle()));
    let arm = |(path, event, key): &mut (String, OwnedHandle, Option<Key>)| {
        if let Some(Err(error)) = key.as_ref().map(|k| subscribe(k, event)) {
            // Останется редкий опрос.
            tracing::warn!(path, %error, "уведомления об изменении брандмауэра недоступны");
            *key = None;
        }
    };
    keys.iter_mut().for_each(arm);
    loop {
        // SAFETY: все хэндлы живы до конца функции.
        let fired = unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, INFINITE) };
        let Some(entry) = fired.checked_sub(WAIT_OBJECT_0 + 1).and_then(|i| keys.get_mut(i as usize)) else { return };
        // Подписка возобновляется раньше сообщения, чтобы не пропустить следующее изменение.
        arm(entry);
        // Очередь полна — о проверке уже попросили.
        if let Err(tokio::sync::mpsc::error::TrySendError::Closed(())) = tx.try_send(()) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_are_trusted_only_from_the_firewall_service() {
        let xml = |sid: &str| {
            format!(
                "<Event><System><EventID>2099</EventID><Security UserID='{sid}'/></System><EventData><Data Name='RuleId'>{{1}}</Data>\
                 <Data Name='ApplicationPath'>C:\\A &amp; B\\x.exe</Data><Data Name='Profiles'>2147483647</Data>\
                 <Data Name='ModifyingApplication'>C:\\setup.exe</Data></EventData></Event>"
            )
        };
        let c = parse_record(&xml("S-1-5-19")).unwrap();
        assert_eq!(c.by, r"C:\setup.exe");
        assert_eq!(c.what, Changed::Rule { id: "{1}".into(), app: r"C:\A & B\x.exe".into() });
        assert_eq!(parse_record(&xml("S-1-5-21-1-2-3-1001")), None);

        let setting = "<Event><System><Security UserID='S-1-5-19'/></System><EventData><Data Name='Profiles'>4</Data><Data Name='ModifyingApplication'>x</Data></EventData></Event>";
        assert_eq!(parse_record(setting).unwrap().what, Changed::Setting { networks: 4 });
        let reset = "<Event><System><Security UserID='S-1-5-19'/></System><EventData><Data Name='ModifyingApplication'>x</Data></EventData></Event>";
        assert_eq!(parse_record(reset).unwrap().what, Changed::Reset);
        assert_eq!(parse_record("<Event>"), None);
    }

    /// Настоящий брандмауэр этого компьютера: правила читаются, запрос к журналу верный.
    #[test]
    fn this_computer_is_readable() {
        let started = std::time::Instant::now();
        let policy = WinPolicySource.read().unwrap();
        assert!(policy.rules.len() > 20, "правил: {}", policy.rules.len());
        assert!(policy.rules.iter().any(|r| r.allow && r.enabled && !r.app.is_empty()));
        println!("правил: {}, {:?}", policy.rules.len(), started.elapsed());
        let started = std::time::Instant::now();
        let changes = records(30 * 24 * 3600 * 1000).unwrap();
        println!("записей журнала: {}, {:?}", changes.len(), started.elapsed());
    }

    #[test]
    fn watch_stops_when_dropped() {
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        drop(PolicyWatch::start(tx).unwrap());
    }

    /// Каждое изменение, в том числе в подразделе, будит службу. Проверяется на своём
    /// временном разделе реестра, настоящий брандмауэр не трогаем.
    #[tokio::test]
    async fn every_change_wakes_the_service() {
        use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RegDeleteTreeW};
        let root = format!(r"Software\HeimdallTest-{}", uuid::Uuid::new_v4());
        let sub = Key::open_write(HKEY_CURRENT_USER, &format!(r"{root}\FirewallRules"), true).unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let watch = PolicyWatch::on(|p| Key::open(HKEY_CURRENT_USER, p), [root.clone(), format!(r"{root}\нет такого")], tx).unwrap();
        // Подписка оформляется в другом потоке.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let mut woken = 0;
        for i in 0..3u8 {
            sub.set_binary("rule", &[i]).unwrap();
            woken += u8::from(tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await.is_ok());
        }
        drop((watch, sub));
        // SAFETY: строка NUL-терминирована; удаляется только созданный здесь раздел.
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide(&root).as_ptr()) };
        assert_eq!(woken, 3);
    }
}
