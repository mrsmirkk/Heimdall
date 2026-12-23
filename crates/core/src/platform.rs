//! Контракты платформенного слоя. Демон под Windows реализует их через Win32
//! (Toolhelp, IP Helper, реестр, WFP); под Linux — через procfs, netlink,
//! systemd/cron и nftables. Модули мониторинга видят только эти трейты.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;

use crate::baseline::AutorunSnapshot;
use crate::health::DeviceHealth;
use crate::network::NetworkEvent;
use crate::process::ProcessInfo;
use crate::time::Timestamp;

use crate::i18n::t;
/// Снимок процессов. Реализация может держать состояние между вызовами
/// (кеш путей, предыдущие счётчики CPU для расчёта процентов).
pub trait ProcessSource: Send {
    fn snapshot(&mut self) -> io::Result<Vec<ProcessInfo>>;
    /// Процесс включил Large Pages (привилегия `SeLockMemoryPrivilege` в токене
    /// включена) — так делают XMRig и другие CPU-майнеры. Опрашивается только
    /// для процессов с устойчивой нагрузкой.
    fn large_pages(&mut self, _pid: u32) -> bool {
        false
    }
}

/// Сетевой трафик процесса, накопленный с прошлого опроса.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Traffic {
    pub sent: u64,
    pub received: u64,
}

/// Счётчики трафика по PID: `take` отдаёт накопленное с прошлого вызова и обнуляет их.
pub trait TrafficSource: Send {
    fn take(&mut self) -> HashMap<u32, Traffic>;
}

/// Снимок сокетов. `first_seen` — момент, когда реализация впервые увидела соединение.
pub trait SocketSource: Send {
    fn snapshot(&mut self, now: Timestamp) -> io::Result<Vec<NetworkEvent>>;
}

/// Все точки автозапуска системы. Недоступные классы перечисляются в
/// `unavailable`, чтобы Baseline не принял их отсутствие за удаление.
pub trait AutorunSource: Send {
    fn collect(&mut self) -> io::Result<AutorunSnapshot>;

    /// SID пользователя, которому принадлежит запись (его реестр или его папка
    /// автозагрузки); `None` — запись всей системы.
    fn owner_sid(&self, entry: &crate::baseline::AutorunEntry) -> Option<String> {
        entry.registry_owner_sid().map(str::to_string)
    }
}

/// Состояние батарей, дисков и драйверов. `previous` — прошлый снимок:
/// спящий жёсткий диск не будят, а берут его прошлые показатели.
pub trait HealthSource: Send {
    fn collect(&mut self, previous: Option<&DeviceHealth>) -> DeviceHealth;
}

/// Идентификатор установленного правила фаервола (может состоять из нескольких фильтров).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FirewallHandle(pub Vec<u64>);

pub trait Firewall: Send {
    /// Блокирует входящие и исходящие соединения с сетью `addr/prefix`.
    fn block(&mut self, addr: IpAddr, prefix: u8) -> io::Result<FirewallHandle>;
    fn remove(&mut self, handle: &FirewallHandle) -> io::Result<()>;
    /// Атомарно добавляет и снимает пачку правил (тысячи адресов из фидов).
    fn apply_batch(
        &mut self,
        add: &[(IpAddr, u8)],
        remove: &[FirewallHandle],
    ) -> io::Result<Vec<FirewallHandle>>;
    /// Блокирует всю сеть программы (входящие и исходящие соединения).
    fn block_app(&mut self, _app: &std::path::Path) -> io::Result<FirewallHandle> {
        Err(io::Error::new(io::ErrorKind::Unsupported, t("блокировка программ не поддерживается", "blocking programs is not supported")))
    }
}
