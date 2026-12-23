//! Сокеты с PID через IP Helper (`GetExtendedTcpTable` / `GetExtendedUdpTable`).
//! Драйвер не нужен; `first_seen` проставляем сами, сравнивая соседние снимки.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use heimdall_core::platform::SocketSource;
use heimdall_core::{ConnectionState, NetworkEvent, Protocol, Timestamp};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_CLOSED,
    MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_SYN_SENT,
    MIB_TCP_STATE_TIME_WAIT, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use heimdall_core::i18n::t;
type Key = (u32, Protocol, SocketAddr, Option<SocketAddr>);

#[derive(Default)]
pub struct WinSocketSource {
    first_seen: HashMap<Key, Timestamp>,
}

impl WinSocketSource {
    pub fn new() -> Self {
        Self::default()
    }
}

enum Table {
    Tcp,
    Udp,
}

/// Загружает таблицу целиком; повторяет, если она выросла между вызовами.
fn load(kind: Table, family: u16) -> io::Result<Vec<u64>> {
    let mut buf: Vec<u64> = vec![0; 2048];
    for _ in 0..5 {
        let mut size = (buf.len() * 8) as u32;
        // SAFETY: буфер и размер передаются явно; таблица пишется в `buf`.
        let rc = unsafe {
            match kind {
                Table::Tcp => GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut size, 0, family as u32, TCP_TABLE_OWNER_PID_ALL, 0),
                Table::Udp => GetExtendedUdpTable(buf.as_mut_ptr().cast(), &mut size, 0, family as u32, UDP_TABLE_OWNER_PID, 0),
            }
        };
        match rc {
            NO_ERROR => return Ok(buf),
            ERROR_INSUFFICIENT_BUFFER => buf.resize((size as usize).div_ceil(8) + 256, 0),
            other => return Err(super::code_error(other)),
        }
    }
    Err(io::Error::other(t("таблица сокетов меняется слишком быстро", "the socket table changes too fast")))
}

/// Строки таблицы после поля `dwNumEntries` (смещение выровнено по 4 байтам).
///
/// # Safety
/// `buf` должен содержать таблицу с элементами типа `T`.
unsafe fn rows<T: Copy>(buf: &[u64]) -> Vec<T> {
    // SAFETY: см. контракт функции.
    unsafe {
        let base = buf.as_ptr() as *const u8;
        let n = *(base as *const u32) as usize;
        let first = base.add(4) as *const T;
        (0..n).map(|i| std::ptr::read_unaligned(first.add(i))).collect()
    }
}

fn port(p: u32) -> u16 {
    u16::from_be(p as u16)
}

fn v4(addr: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(addr.to_ne_bytes()))
}

fn tcp_state(s: u32) -> ConnectionState {
    match s as i32 {
        x if x == MIB_TCP_STATE_LISTEN => ConnectionState::Listen,
        x if x == MIB_TCP_STATE_SYN_SENT => ConnectionState::SynSent,
        x if x == MIB_TCP_STATE_ESTAB => ConnectionState::Established,
        x if x == MIB_TCP_STATE_CLOSE_WAIT => ConnectionState::CloseWait,
        x if x == MIB_TCP_STATE_TIME_WAIT => ConnectionState::TimeWait,
        x if x == MIB_TCP_STATE_CLOSED => ConnectionState::Closed,
        _ => ConnectionState::Other,
    }
}

impl SocketSource for WinSocketSource {
    fn snapshot(&mut self, now: Timestamp) -> io::Result<Vec<NetworkEvent>> {
        let mut raw: Vec<(u32, Protocol, SocketAddr, Option<SocketAddr>, ConnectionState)> = Vec::new();

        let buf = load(Table::Tcp, AF_INET)?;
        // SAFETY: таблица TCP_TABLE_OWNER_PID_ALL для AF_INET.
        for r in unsafe { rows::<MIB_TCPROW_OWNER_PID>(&buf) } {
            let state = tcp_state(r.dwState);
            let local = SocketAddr::new(v4(r.dwLocalAddr), port(r.dwLocalPort));
            let remote = (state != ConnectionState::Listen).then(|| SocketAddr::new(v4(r.dwRemoteAddr), port(r.dwRemotePort)));
            raw.push((r.dwOwningPid, Protocol::Tcp, local, remote, state));
        }
        let buf = load(Table::Tcp, AF_INET6)?;
        // SAFETY: таблица TCP_TABLE_OWNER_PID_ALL для AF_INET6.
        for r in unsafe { rows::<MIB_TCP6ROW_OWNER_PID>(&buf) } {
            let state = tcp_state(r.dwState);
            let local = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)), port(r.dwLocalPort));
            let remote = (state != ConnectionState::Listen)
                .then(|| SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)), port(r.dwRemotePort)));
            raw.push((r.dwOwningPid, Protocol::Tcp, local, remote, state));
        }
        let buf = load(Table::Udp, AF_INET)?;
        // SAFETY: таблица UDP_TABLE_OWNER_PID для AF_INET.
        for r in unsafe { rows::<MIB_UDPROW_OWNER_PID>(&buf) } {
            let local = SocketAddr::new(v4(r.dwLocalAddr), port(r.dwLocalPort));
            raw.push((r.dwOwningPid, Protocol::Udp, local, None, ConnectionState::Stateless));
        }
        let buf = load(Table::Udp, AF_INET6)?;
        // SAFETY: таблица UDP_TABLE_OWNER_PID для AF_INET6.
        for r in unsafe { rows::<MIB_UDP6ROW_OWNER_PID>(&buf) } {
            let local = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)), port(r.dwLocalPort));
            raw.push((r.dwOwningPid, Protocol::Udp, local, None, ConnectionState::Stateless));
        }

        let mut out = Vec::with_capacity(raw.len());
        let mut live = HashMap::with_capacity(raw.len());
        for (pid, protocol, local, remote, state) in raw {
            // PID 0 — сокеты TIME_WAIT без владельца.
            if pid == 0 {
                continue;
            }
            let key = (pid, protocol, local, remote);
            let first_seen = *self.first_seen.get(&key).unwrap_or(&now);
            live.insert(key, first_seen);
            out.push(NetworkEvent { pid, protocol, local, remote, state, first_seen, remote_host: None });
        }
        self.first_seen = live;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sees_own_listening_socket() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut src = WinSocketSource::new();
        let now = Timestamp::now();
        let socks = src.snapshot(now).unwrap();
        let mine = socks
            .iter()
            .find(|s| s.local == addr && s.protocol == Protocol::Tcp)
            .expect("наш слушающий сокет в таблице");
        assert_eq!(mine.pid, std::process::id());
        assert_eq!(mine.state, ConnectionState::Listen);
        assert!(mine.remote.is_none());

        // first_seen сохраняется между снимками.
        let later = Timestamp(now.0 + 5_000);
        let again = src.snapshot(later).unwrap();
        assert_eq!(again.iter().find(|s| s.local == addr).unwrap().first_seen, now);
    }
}
