//! Сетевой трафик процессов через ETW: провайдер `Microsoft-Windows-Kernel-Network`.
//! События отправки и приёма TCP/UDP несут PID и размер данных — из них
//! складываются счётчики по процессам, которые мониторинг превращает в скорость.
//!
//! Нужны права администратора (служба работает от SYSTEM). Без них сессия не
//! стартует, и колонка «Сеть» показывает только число соединений.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};

use heimdall_core::platform::{Traffic, TrafficSource};
use windows_sys::core::GUID;
use windows_sys::Win32::System::Diagnostics::Etw::EVENT_RECORD;

use super::etw::{same_guid, Provider, Session};

/// Microsoft-Windows-Kernel-Network.
const PROVIDER: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
/// `KERNEL_NETWORK_KEYWORD_IPV4 | KERNEL_NETWORK_KEYWORD_IPV6`.
const KEYWORDS: u64 = 0x10 | 0x20;
#[cfg(not(test))]
const SESSION: &str = "Heimdall-Traffic";
#[cfg(test)]
const SESSION: &str = "Heimdall-Traffic-Test";

/// Направление по номеру события: TCPv4, TCPv6, UDPv4, UDPv6.
fn direction(id: u16) -> Option<Direction> {
    match id {
        10 | 26 | 42 | 58 => Some(Direction::Sent),
        11 | 27 | 43 | 59 => Some(Direction::Received),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Sent,
    Received,
}

type Counters = Arc<Mutex<HashMap<u32, Traffic>>>;

struct Context {
    counters: Counters,
}

/// Счётчики, которые пополняет сессия ETW.
pub struct TrafficTrace {
    counters: Counters,
    _session: Session<Context>,
}

impl TrafficTrace {
    pub fn start() -> io::Result<Self> {
        let counters = Counters::default();
        let provider = Provider { guid: PROVIDER, keywords: KEYWORDS, flush_ms: None };
        let session = Session::start(SESSION, "etw-traffic", provider, Context { counters: Arc::clone(&counters) }, on_event)?;
        Ok(Self { counters, _session: session })
    }
}

impl TrafficSource for TrafficTrace {
    fn take(&mut self) -> HashMap<u32, Traffic> {
        std::mem::take(&mut *self.counters.lock().unwrap_or_else(|p| p.into_inner()))
    }
}

/// Нагрузка всех событий передачи начинается с `PID: u32` и `size: u32`.
fn parse(data: &[u8]) -> Option<(u32, u64)> {
    let pid = u32::from_le_bytes(data.get(0..4)?.try_into().ok()?);
    let size = u32::from_le_bytes(data.get(4..8)?.try_into().ok()?);
    Some((pid, u64::from(size)))
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    // SAFETY: ETW передаёт валидную запись на время вызова.
    let rec = unsafe { &*record };
    let h = &rec.EventHeader;
    if !same_guid(&h.ProviderId, &PROVIDER) || rec.UserContext.is_null() || rec.UserData.is_null() {
        return;
    }
    let Some(dir) = direction(h.EventDescriptor.Id) else { return };
    // SAFETY: UserData длиной UserDataLength принадлежит записи.
    let data = unsafe { std::slice::from_raw_parts(rec.UserData.cast::<u8>(), rec.UserDataLength as usize) };
    let Some((pid, size)) = parse(data) else { return };
    // SAFETY: контекст — `Context`, живущий дольше потока ETW.
    let ctx = unsafe { &*rec.UserContext.cast::<Context>() };
    let mut map = ctx.counters.lock().unwrap_or_else(|p| p.into_inner());
    let t = map.entry(pid).or_default();
    match dir {
        Direction::Sent => t.sent += size,
        Direction::Received => t.received += size,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_and_directions() {
        let mut v = 1234u32.to_le_bytes().to_vec();
        v.extend_from_slice(&1500u32.to_le_bytes());
        v.extend_from_slice(&[0; 16]);
        assert_eq!(parse(&v), Some((1234, 1500)));
        assert_eq!(parse(&v[..6]), None);
        assert_eq!(direction(10), Some(Direction::Sent));
        assert_eq!(direction(59), Some(Direction::Received));
        assert_eq!(direction(12), None);
    }

    /// Живая сессия: нужны права администратора.
    /// `cargo test -p heimdall-daemon live_traffic -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_traffic_counts_own_download() {
        use std::io::{Read, Write};
        let mut trace = TrafficTrace::start().expect("сессия ETW (нужны права администратора)");
        std::thread::sleep(std::time::Duration::from_millis(500));
        // Локальный обмен через loopback: события приходят и для него.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.write_all(&vec![7u8; 256 * 1024]).unwrap();
        });
        let mut c = std::net::TcpStream::connect(addr).unwrap();
        let mut buf = Vec::new();
        c.read_to_end(&mut buf).unwrap();
        server.join().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2500));
        let me = std::process::id();
        let all = trace.take();
        let t = all.get(&me).copied().unwrap_or_default();
        println!("pid={me} sent={} received={} (процессов с трафиком: {})", t.sent, t.received, all.len());
        assert!(t.sent >= 256 * 1024 && t.received >= 256 * 1024, "{t:?}");
    }
}
