use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::time::Timestamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    Tcp,
    Udp,
}

/// Состояние TCP-сокета (для UDP всегда `Stateless`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConnectionState {
    Listen,
    SynSent,
    Established,
    CloseWait,
    TimeWait,
    Closed,
    Other,
    Stateless,
}

/// Сетевое соединение, привязанное к процессу.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEvent {
    pub pid: u32,
    pub protocol: Protocol,
    pub local: SocketAddr,
    /// `None` для слушающих и несвязанных UDP-сокетов.
    pub remote: Option<SocketAddr>,
    pub state: ConnectionState,
    /// Когда демон впервые увидел это соединение (точнее, чем позволяет таблица TCP).
    pub first_seen: Timestamp,
    /// Имя хоста, если оно известно (DNS-кеш / ETW DNS-Client). Обратный DNS не делается.
    pub remote_host: Option<String>,
}

impl NetworkEvent {
    pub fn is_outbound(&self) -> bool {
        self.remote.is_some() && !matches!(self.state, ConnectionState::Listen)
    }

    /// Удалённый адрес публичный (не loopback/частный/link-local).
    pub fn remote_is_public(&self) -> bool {
        let Some(remote) = self.remote else { return false };
        match remote.ip() {
            std::net::IpAddr::V4(ip) => {
                !(ip.is_loopback()
                    || ip.is_private()
                    || ip.is_link_local()
                    || ip.is_unspecified()
                    || ip.is_broadcast()
                    || ip.is_multicast())
            }
            std::net::IpAddr::V6(ip) => {
                let seg0 = ip.segments()[0];
                !(ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || (seg0 & 0xfe00) == 0xfc00 // ULA fc00::/7
                    || (seg0 & 0xffc0) == 0xfe80) // link-local fe80::/10
            }
        }
    }
}
