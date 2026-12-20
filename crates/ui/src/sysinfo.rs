//! Общие ресурсы машины для «Процессов»: объём памяти и скорость сетевого
//! адаптера. Читаются локально — интерфейс работает на той же машине, что и служба.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SystemInfo {
    /// Физическая память, байт.
    pub memory_total: u64,
    /// Занято памяти, % (как «Память» в диспетчере задач).
    pub memory_load: u32,
    /// Скорость подключённого адаптера, бит/с; `0` — неизвестна.
    pub link_bps: u64,
}

#[cfg(windows)]
pub fn query() -> SystemInfo {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    let mut info = SystemInfo { link_bps: link_speed(), ..Default::default() };
    // SAFETY: структура с заполненным dwLength.
    let mut ms: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    ms.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
    // SAFETY: указатель на живую структуру.
    if unsafe { GlobalMemoryStatusEx(&mut ms) } != 0 {
        info.memory_total = ms.ullTotalPhys;
        info.memory_load = ms.dwMemoryLoad;
    }
    info
}

/// Самый быстрый подключённый физический адаптер (виртуальные — если физических нет).
#[cfg(windows)]
fn link_speed() -> u64 {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    const LOOPBACK: u32 = 24;
    const TUNNEL: u32 = 131;
    let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    // SAFETY: таблицу выделяет система, освобождаем FreeMibTable.
    if unsafe { GetIfTable2(&mut table) } != 0 || table.is_null() {
        return 0;
    }
    // SAFETY: NumEntries строк идут сразу за заголовком таблицы.
    let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize) };
    let (mut hardware, mut any) = (0u64, 0u64);
    for r in rows {
        if r.OperStatus != IfOperStatusUp || r.Type == LOOPBACK || r.Type == TUNNEL {
            continue;
        }
        let speed = r.ReceiveLinkSpeed.max(r.TransmitLinkSpeed);
        // Бит 0 флагов — HardwareInterface.
        if r.InterfaceAndOperStatusFlags._bitfield & 1 != 0 {
            hardware = hardware.max(speed);
        }
        any = any.max(speed);
    }
    // SAFETY: таблица получена от GetIfTable2.
    unsafe { FreeMibTable(table.cast()) };
    if hardware > 0 { hardware } else { any }
}

#[cfg(not(windows))]
pub fn query() -> SystemInfo {
    SystemInfo::default()
}
