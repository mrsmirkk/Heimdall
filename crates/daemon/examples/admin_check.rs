//! Живая проверка действий администратора против запущенной службы:
//! свой источник, офлайн-импорт, удаление с очисткой записей и блокировка сети
//! программы. Запускать из повышенной консоли:
//! `cargo run -p heimdall-daemon --example admin_check -- <рабочая папка>`.
//!
//! Всё временное: источник `custom-livecheck` с адресом в зоне `.invalid`
//! (никуда не скачивается), документационные адреса TEST-NET, копия `curl.exe`
//! в рабочей папке. В конце источник и правило удаляются.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use heimdall_core::config::{FeedFormat, FeedKind, FeedSource, IndicatorCategory};
use heimdall_core::ipc::{self, ClientRequest, DaemonMessage, RequestEnvelope, ResponseBody, PROTOCOL_VERSION};

const ID: &str = "custom-livecheck";

struct Client {
    pipe: std::fs::File,
    next: u64,
}

impl Client {
    fn call(&mut self, request: ClientRequest) -> anyhow::Result<Result<ResponseBody, String>> {
        self.next += 1;
        self.pipe.write_all(&ipc::encode_frame(&RequestEnvelope { id: self.next, request })?)?;
        let mut header = [0u8; ipc::FRAME_HEADER_LEN];
        self.pipe.read_exact(&mut header)?;
        let mut body = vec![0u8; ipc::decode_frame_len(header)?];
        self.pipe.read_exact(&mut body)?;
        Ok(match ipc::decode_body(&body)? {
            DaemonMessage::Response { result: Ok(b), .. } => Ok(b),
            DaemonMessage::Response { result: Err(e), .. } => Err(e.to_string()),
            other => Err(format!("{other:?}")),
        })
    }

    fn config(&mut self) -> anyhow::Result<heimdall_core::config::DaemonConfig> {
        match self.call(ClientRequest::GetConfig)? {
            Ok(ResponseBody::Config(c)) => Ok(*c),
            other => anyhow::bail!("GetConfig: {other:?}"),
        }
    }

    fn items(&mut self, id: &str) -> anyhow::Result<Option<u64>> {
        match self.call(ClientRequest::GetStatus)? {
            Ok(ResponseBody::Status(s)) => Ok(s.feeds.iter().find(|f| f.source_id == id).map(|f| f.item_count)),
            other => anyhow::bail!("GetStatus: {other:?}"),
        }
    }
}

fn check(log: &mut String, ok: bool, what: &str) -> bool {
    log.push_str(&format!("{} {what}\n", if ok { "OK  " } else { "FAIL" }));
    ok
}

fn curl(exe: &Path) -> String {
    match Command::new(exe).args(["-sS", "-m", "8", "-o", "NUL", "-w", "%{http_code}", "https://example.com/"]).output() {
        Ok(o) => format!("exit {:?}, код {}, {}", o.status.code(), String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr).trim()),
        Err(e) => format!("не запустился: {e}"),
    }
}

fn run(dir: &Path, log: &mut String) -> anyhow::Result<bool> {
    let pipe = std::fs::OpenOptions::new().read(true).write(true).open(ipc::PIPE_NAME)?;
    let mut c = Client { pipe, next: 0 };
    let hello = c.call(ClientRequest::Hello { protocol_version: PROTOCOL_VERSION, client_version: "admin_check".into(), language: None })?;
    let mut all = check(log, hello.is_ok(), &format!("рукопожатие: {hello:?}"));

    // ── Свой источник ──
    let mut cfg = c.config()?;
    cfg.feeds.sources.retain(|s| s.id != ID);
    let mut bad = cfg.clone();
    let kind = FeedKind::NetIndicators { category: IndicatorCategory::Generic };
    bad.feeds.sources.push(FeedSource::custom(ID.into(), "Live check".into(), "http://example.invalid/list.txt".into(), kind.clone(), FeedFormat::PlainLines));
    let r = c.call(ClientRequest::SetConfig(Box::new(bad)))?;
    all &= check(log, r.as_ref().is_err_and(|e| e.contains("https")), &format!("источник с http:// отклонён: {r:?}"));

    cfg.feeds.sources.push(FeedSource::custom(ID.into(), "Live check".into(), "https://example.invalid/list.txt".into(), kind, FeedFormat::PlainLines));
    let r = c.call(ClientRequest::SetConfig(Box::new(cfg.clone())))?;
    all &= check(log, r.is_ok(), &format!("свой источник добавлен: {r:?}"));
    let stored = c.config()?.feeds.sources.into_iter().find(|s| s.id == ID);
    all &= check(log, stored.as_ref().is_some_and(|s| !s.builtin && s.enabled), "источник сохранён в daemon.toml как пользовательский");

    // ── Офлайн-импорт ──
    let good = dir.join("ips.txt");
    std::fs::write(&good, "# live check\n203.0.113.10\n203.0.113.11\n198.51.100.0/24\n")?;
    let r = c.call(ClientRequest::ImportFeedFile { source_id: ID.into(), path: good })?;
    all &= check(log, matches!(r, Ok(ResponseBody::FeedImported { items: 3 })), &format!("импорт трёх записей: {r:?}"));
    let n = c.items(ID)?;
    all &= check(log, n == Some(3), &format!("в статусе источника записей: {n:?}"));

    let junk = dir.join("junk.txt");
    std::fs::write(&junk, "hello\nnot an address\nworld\n")?;
    let r = c.call(ClientRequest::ImportFeedFile { source_id: ID.into(), path: junk })?;
    all &= check(log, r.is_err(), &format!("мусор отклонён: {r:?}"));
    let n = c.items(ID)?;
    all &= check(log, n == Some(3), &format!("прежние записи остались: {n:?}"));

    let r = c.call(ClientRequest::ImportFeedFile { source_id: ID.into(), path: dir.join("нет такого.txt") })?;
    all &= check(log, r.is_err(), &format!("несуществующий файл: {r:?}"));

    // ── Удаление источника очищает его записи ──
    let mut cfg = c.config()?;
    cfg.feeds.sources.retain(|s| s.id != ID);
    let r = c.call(ClientRequest::SetConfig(Box::new(cfg)))?;
    all &= check(log, r.is_ok(), &format!("источник удалён: {r:?}"));
    let n = c.items(ID)?;
    all &= check(log, n.unwrap_or(0) == 0, &format!("записи удалённого источника очищены: {n:?}"));

    // ── Блокировка сети программы ──
    let r = c.call(ClientRequest::BlockApp { path: r"C:\Windows\System32\curl.exe".into() })?;
    all &= check(log, r.is_err(), &format!("системную программу заблокировать нельзя: {r:?}"));

    let exe = dir.join("curl-livecheck.exe");
    std::fs::copy(r"C:\Windows\System32\curl.exe", &exe)?;
    let before = curl(&exe);
    log.push_str(&format!("     до блокировки: {before}\n"));
    let r = c.call(ClientRequest::BlockApp { path: exe.clone() })?;
    all &= check(log, r.is_ok(), &format!("сеть программы заблокирована: {r:?}"));
    let rule = match c.call(ClientRequest::ListFirewallRules)? {
        Ok(ResponseBody::FirewallRules(rules)) => rules.into_iter().find(|r| r.app.as_deref() == Some(exe.as_path())),
        _ => None,
    };
    all &= check(log, rule.as_ref().is_some_and(|r| r.active), &format!("правило в списке и установлено в WFP: {:?}", rule.map(|r| r.active)));
    let blocked = curl(&exe);
    all &= check(log, !blocked.contains("код 200"), &format!("заблокированная программа не выходит в сеть: {blocked}"));

    let r = c.call(ClientRequest::UnblockApp { path: exe.clone() })?;
    all &= check(log, r.is_ok(), &format!("блокировка снята: {r:?}"));
    let after = curl(&exe);
    all &= check(log, after.contains("код 200") || !before.contains("код 200"), &format!("после снятия сеть снова есть: {after}"));
    let left = match c.call(ClientRequest::ListFirewallRules)? {
        Ok(ResponseBody::FirewallRules(rules)) => rules.iter().any(|r| r.app.is_some()),
        _ => true,
    };
    all &= check(log, !left, "правил для программ не осталось");
    let _ = std::fs::remove_file(&exe);
    Ok(all)
}

fn main() {
    let dir = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| ".".into()));
    let _ = std::fs::create_dir_all(&dir);
    let mut log = String::new();
    let result = run(&dir, &mut log);
    match result {
        Ok(true) => log.push_str("ИТОГ: всё прошло\n"),
        Ok(false) => log.push_str("ИТОГ: есть ошибки\n"),
        Err(e) => log.push_str(&format!("ИТОГ: прервано: {e:#}\n")),
    }
    let _ = std::fs::write(dir.join("admin_check.log"), &log);
    print!("{log}");
}
