//! Здоровье устройства под Windows.
//!
//! * батареи — интерфейс `GUID_DEVICE_BATTERY` и `IOCTL_BATTERY_*`;
//! * диски — `\\.\PhysicalDriveN`: описание и тип носителя через
//!   `IOCTL_STORAGE_QUERY_PROPERTY`, журнал здоровья NVMe (log page 02h),
//!   таблица ATA SMART через `IOCTL_ATA_PASS_THROUGH`;
//! * устройства — коды проблем Configuration Manager (как в Диспетчере устройств);
//! * ядро — `NtQuerySystemInformation(SystemCodeIntegrityInformation)`.
//!
//! Спящий диск (`GetDevicePowerState`) не опрашивается: SMART-запрос раскрутил
//! бы жёсткий диск. Серийные номера не читаются.

use std::ffi::c_void;
use std::io;
use std::mem::{offset_of, size_of, zeroed};
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};

use heimdall_core::health::{
    parse_ata_smart, parse_nvme_health_log, BatteryHealth, DeviceHealth, DeviceProblem, DeviceReport, DiskBus, DiskHealth,
    DiskMedia, KernelIntegrity, SmartData, ATA_SMART_LEN, NVME_HEALTH_LOG_LEN,
};
use heimdall_core::platform::HealthSource;
use heimdall_core::Timestamp;
use windows_sys::core::GUID;
use windows_sys::Wdk::System::SystemInformation::{NtQuerySystemInformation, SystemCodeIntegrityInformation};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_DevNode_Status, CM_Get_Device_IDW, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiEnumDeviceInterfaces,
    SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW, SetupDiGetDeviceRegistryPropertyW, CM_PROB_PHANTOM, CR_SUCCESS,
    DIGCF_ALLCLASSES, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, DN_HAS_PROBLEM, HDEVINFO, SPDRP_CLASS, SPDRP_DEVICEDESC,
    SPDRP_FRIENDLYNAME, SP_DEVICE_INTERFACE_DATA, SP_DEVICE_INTERFACE_DETAIL_DATA_W, SP_DEVINFO_DATA,
};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
use windows_sys::Win32::Storage::IscsiDisc::{ATA_FLAGS_DATA_IN, ATA_FLAGS_DRDY_REQUIRED, ATA_PASS_THROUGH_EX, IOCTL_ATA_PASS_THROUGH};
use windows_sys::Win32::System::Ioctl::{
    NVMeDataTypeLogPage, PropertyStandardQuery, ProtocolTypeNvme, StorageDeviceProperty, StorageDeviceProtocolSpecificProperty,
    StorageDeviceSeekPenaltyProperty, DEVICE_SEEK_PENALTY_DESCRIPTOR, DISK_GEOMETRY_EX, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
    IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_ID, STORAGE_PROPERTY_QUERY,
    STORAGE_PROTOCOL_DATA_DESCRIPTOR, STORAGE_PROTOCOL_SPECIFIC_DATA,
};
use windows_sys::Win32::System::Power::{
    BatteryDeviceName, BatteryInformation, BatteryManufactureName, GetDevicePowerState, BATTERY_CAPACITY_RELATIVE,
    BATTERY_INFORMATION, BATTERY_POWER_ON_LINE, BATTERY_QUERY_INFORMATION, BATTERY_QUERY_INFORMATION_LEVEL, BATTERY_STATUS,
    BATTERY_SYSTEM_BATTERY, BATTERY_UNKNOWN_CAPACITY, BATTERY_WAIT_STATUS, GUID_DEVICE_BATTERY, IOCTL_BATTERY_QUERY_INFORMATION,
    IOCTL_BATTERY_QUERY_STATUS, IOCTL_BATTERY_QUERY_TAG,
};

use super::{from_wide, last_error, owned, wide};

use heimdall_core::i18n::t;
use heimdall_core::tr;
const BATTERY_CHARGING: u32 = 0x4;
/// Журнал здоровья NVMe.
const NVME_LOG_PAGE_HEALTH_INFO: u32 = 2;
/// Команды ATA SMART: READ DATA и READ THRESHOLDS.
const SMART_READ_DATA: u8 = 0xD0;
const SMART_READ_THRESHOLDS: u8 = 0xD1;
const MAX_DISKS: u32 = 32;

pub struct WinHealthSource;

impl HealthSource for WinHealthSource {
    fn collect(&mut self, previous: Option<&DeviceHealth>) -> DeviceHealth {
        collect(previous)
    }
}

pub fn collect(previous: Option<&DeviceHealth>) -> DeviceHealth {
    let mut h = DeviceHealth::empty(Timestamp::now());
    match batteries() {
        Ok(b) => h.batteries = b,
        Err(e) => h.problems.push(tr!("батарея: {e}", "battery: {e}")),
    }
    h.disks = disks(previous);
    match devices() {
        Ok(d) => h.devices = Some(d),
        Err(e) => h.problems.push(tr!("устройства: {e}", "devices: {e}")),
    }
    match kernel_integrity() {
        Ok(k) => h.kernel = Some(k),
        Err(e) => h.problems.push(tr!("целостность ядра: {e}", "kernel integrity: {e}")),
    }
    h
}

// ───────────── Общие помощники ─────────────

fn open(path: &[u16], access: u32) -> io::Result<OwnedHandle> {
    // SAFETY: путь NUL-терминирован; хэндл сразу переходит во владение.
    unsafe {
        owned(CreateFileW(
            path.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        ))
    }
    .ok_or_else(last_error)
}

/// `DeviceIoControl` с буферами вызывающего.
///
/// # Safety
/// `input`/`output` указывают на буферы не короче `in_len`/`out_len` байт.
unsafe fn ioctl(h: &OwnedHandle, code: u32, input: *const c_void, in_len: usize, output: *mut c_void, out_len: usize) -> io::Result<u32> {
    let mut returned = 0u32;
    // SAFETY: гарантирует вызывающий.
    let ok = unsafe {
        windows_sys::Win32::System::IO::DeviceIoControl(
            h.as_raw_handle() as HANDLE,
            code,
            input,
            in_len as u32,
            output,
            out_len as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok == 0 {
        Err(last_error())
    } else {
        Ok(returned)
    }
}

/// Набор устройств SetupAPI с освобождением при выходе.
struct DevInfoSet(HDEVINFO);

impl DevInfoSet {
    fn new(class: Option<&GUID>, flags: u32) -> io::Result<Self> {
        // SAFETY: GUID живёт до конца вызова; остальные параметры необязательны.
        let h = unsafe { SetupDiGetClassDevsW(class.map_or(null(), |g| g as *const GUID), null(), null_mut(), flags) };
        if h == -1 {
            Err(last_error())
        } else {
            Ok(Self(h))
        }
    }
}

impl Drop for DevInfoSet {
    fn drop(&mut self) {
        // SAFETY: набор получен из SetupDiGetClassDevsW и освобождается один раз.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

/// Строка из буфера ASCII до NUL, без пробелов по краям.
fn ascii_at(bytes: &[u8], offset: u32) -> Option<String> {
    let off = offset as usize;
    if off == 0 || off >= bytes.len() {
        return None;
    }
    let end = bytes[off..].iter().position(|&b| b == 0).map_or(bytes.len(), |p| off + p);
    let s = String::from_utf8_lossy(&bytes[off..end]).trim().to_string();
    (!s.is_empty()).then_some(s)
}

// ───────────── Батареи ─────────────

fn batteries() -> io::Result<Vec<BatteryHealth>> {
    let set = DevInfoSet::new(Some(&GUID_DEVICE_BATTERY), DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)?;
    let mut out = Vec::new();
    for i in 0..16 {
        // SAFETY: структура заполняется функцией; cbSize задан.
        let mut iface: SP_DEVICE_INTERFACE_DATA = unsafe { zeroed() };
        iface.cbSize = size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;
        if unsafe { SetupDiEnumDeviceInterfaces(set.0, null(), &GUID_DEVICE_BATTERY, i, &mut iface) } == 0 {
            break;
        }
        let Some(path) = interface_path(&set, &iface) else { continue };
        match battery(&path) {
            Ok(Some(b)) => out.push(b),
            Ok(None) => {}
            Err(e) => tracing::debug!(error = %e, "батарея не ответила"),
        }
    }
    Ok(out)
}

fn interface_path(set: &DevInfoSet, iface: &SP_DEVICE_INTERFACE_DATA) -> Option<Vec<u16>> {
    let mut need = 0u32;
    // SAFETY: первый вызов только сообщает размер.
    unsafe { SetupDiGetDeviceInterfaceDetailW(set.0, iface, null_mut(), 0, &mut need, null_mut()) };
    if (need as usize) < size_of::<u32>() + 2 {
        return None;
    }
    let mut buf = vec![0u64; (need as usize).div_ceil(8)];
    let detail = buf.as_mut_ptr() as *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W;
    // SAFETY: буфер выровнен и не короче `need`; cbSize — размер заголовка структуры.
    unsafe {
        (*detail).cbSize = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
        if SetupDiGetDeviceInterfaceDetailW(set.0, iface, detail, need, null_mut(), null_mut()) == 0 {
            return None;
        }
        let start = std::ptr::addr_of!((*detail).DevicePath) as *const u16;
        let len = (need as usize - offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath)) / 2;
        let path = std::slice::from_raw_parts(start, len);
        let end = path.iter().position(|&c| c == 0).unwrap_or(len);
        Some(path[..end].iter().copied().chain(Some(0)).collect())
    }
}

fn battery_query<T>(h: &OwnedHandle, tag: u32, level: BATTERY_QUERY_INFORMATION_LEVEL, out: &mut T) -> io::Result<u32> {
    let q = BATTERY_QUERY_INFORMATION { BatteryTag: tag, InformationLevel: level, AtRate: 0 };
    // SAFETY: размеры буферов совпадают с типами.
    unsafe {
        ioctl(h, IOCTL_BATTERY_QUERY_INFORMATION, &q as *const _ as _, size_of_val(&q), out as *mut T as _, size_of::<T>())
    }
}

fn battery_string(h: &OwnedHandle, tag: u32, level: BATTERY_QUERY_INFORMATION_LEVEL) -> Option<String> {
    let mut buf = [0u16; 128];
    battery_query(h, tag, level, &mut buf).ok()?;
    let s = from_wide(&buf).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn battery(path: &[u16]) -> io::Result<Option<BatteryHealth>> {
    let h = open(path, GENERIC_READ | GENERIC_WRITE)?;
    let (wait, mut tag) = (0u32, 0u32);
    // SAFETY: оба буфера — u32.
    unsafe { ioctl(&h, IOCTL_BATTERY_QUERY_TAG, &wait as *const _ as _, 4, &mut tag as *mut _ as _, 4)? };
    if tag == 0 {
        return Ok(None); // слот без батареи
    }
    // SAFETY: POD-структура, заполняется драйвером.
    let mut info: BATTERY_INFORMATION = unsafe { zeroed() };
    battery_query(&h, tag, BatteryInformation, &mut info)?;
    if info.Capabilities & BATTERY_SYSTEM_BATTERY == 0 {
        return Ok(None); // ИБП и прочие внешние источники
    }
    let known = |v: u32| if v == BATTERY_UNKNOWN_CAPACITY { 0 } else { v };
    let chemistry = String::from_utf8_lossy(&info.Chemistry).trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string();

    let ws = BATTERY_WAIT_STATUS { BatteryTag: tag, Timeout: 0, PowerState: 0, LowCapacity: 0, HighCapacity: 0 };
    // SAFETY: POD.
    let mut st: BATTERY_STATUS = unsafe { zeroed() };
    // SAFETY: размеры буферов совпадают с типами.
    let status = unsafe {
        ioctl(&h, IOCTL_BATTERY_QUERY_STATUS, &ws as *const _ as _, size_of_val(&ws), &mut st as *mut _ as _, size_of_val(&st))
    }
    .ok();
    let full = known(info.FullChargedCapacity);
    let charge = status.and_then(|_| {
        (st.Capacity != BATTERY_UNKNOWN_CAPACITY && full > 0).then(|| ((st.Capacity as u64 * 100 / full as u64).min(100)) as u8)
    });

    Ok(Some(BatteryHealth {
        name: battery_string(&h, tag, BatteryDeviceName).unwrap_or_else(|| t("Батарея", "Battery").into()),
        manufacturer: battery_string(&h, tag, BatteryManufactureName),
        chemistry: (!chemistry.is_empty()).then_some(chemistry),
        designed_capacity: known(info.DesignedCapacity),
        full_capacity: full,
        relative: info.Capabilities & BATTERY_CAPACITY_RELATIVE != 0,
        cycle_count: (info.CycleCount > 0).then_some(info.CycleCount),
        charge_percent: charge,
        on_ac: status.map(|_| st.PowerState & BATTERY_POWER_ON_LINE != 0),
        charging: status.map(|_| st.PowerState & BATTERY_CHARGING != 0),
    }))
}

// ───────────── Диски ─────────────

fn disks(previous: Option<&DeviceHealth>) -> Vec<DiskHealth> {
    let mut out = Vec::new();
    for index in 0..MAX_DISKS {
        let path = wide(&format!(r"\\.\PhysicalDrive{index}"));
        // Чтение и запись нужны для SMART-запросов (есть у SYSTEM); без них —
        // только описание диска.
        let (h, full_access) = match open(&path, GENERIC_READ | GENERIC_WRITE) {
            Ok(h) => (h, true),
            Err(_) => match open(&path, 0) {
                Ok(h) => (h, false),
                Err(_) => continue,
            },
        };
        if let Some(d) = disk(index, &h, full_access, previous) {
            out.push(d);
        }
    }
    out
}

/// `IOCTL_STORAGE_QUERY_PROPERTY` со стандартным запросом; ответ — в буфере 4 КиБ.
fn storage_property(h: &OwnedHandle, id: STORAGE_PROPERTY_ID) -> io::Result<Vec<u8>> {
    let q = STORAGE_PROPERTY_QUERY { PropertyId: id, QueryType: PropertyStandardQuery, AdditionalParameters: [0] };
    let mut buf = vec![0u64; 512];
    // SAFETY: буфер 4096 байт, выровнен под структуры ответа.
    let n = unsafe { ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q as *const _ as _, size_of_val(&q), buf.as_mut_ptr() as _, 4096)? };
    // SAFETY: Vec<u64> → байты той же длины.
    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, 4096) };
    Ok(bytes[..(n as usize).min(4096)].to_vec())
}

fn bus_of(t: i32) -> DiskBus {
    // STORAGE_BUS_TYPE: Scsi 1, Atapi 2, Ata 3, Usb 7, Raid 8, Sas 10, Sata 11,
    // Virtual 14, FileBackedVirtual 15, Spaces 16, Nvme 17.
    match t {
        17 => DiskBus::Nvme,
        3 | 11 => DiskBus::Sata,
        7 => DiskBus::Usb,
        10 => DiskBus::Sas,
        8 => DiskBus::Raid,
        14..=16 => DiskBus::Virtual,
        _ => DiskBus::Other,
    }
}

fn disk(index: u32, h: &OwnedHandle, full_access: bool, previous: Option<&DeviceHealth>) -> Option<DiskHealth> {
    let desc = storage_property(h, StorageDeviceProperty).ok()?;
    if desc.len() < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return None;
    }
    // SAFETY: длина проверена; буфер скопирован из выровненного источника,
    // поэтому читаем без требований к выравниванию.
    let d: STORAGE_DEVICE_DESCRIPTOR = unsafe { std::ptr::read_unaligned(desc.as_ptr() as *const _) };
    let vendor = ascii_at(&desc, d.VendorIdOffset).filter(|v| !matches!(v.as_str(), "ATA" | "NVMe" | "NVME"));
    let product = ascii_at(&desc, d.ProductIdOffset).unwrap_or_else(|| tr!("Диск {index}", "Disk {index}"));
    let model = match vendor {
        Some(v) if !product.starts_with(&v) => format!("{v} {product}"),
        _ => product,
    };
    let bus = bus_of(d.BusType);
    let removable = d.RemovableMedia != 0;

    // Размер; у картридера без карты запрос не проходит — такой диск пропускаем.
    let mut geo = vec![0u64; 32];
    // SAFETY: буфер 256 байт вмещает DISK_GEOMETRY_EX с заголовками разделов.
    let size_bytes = match unsafe { ioctl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, null(), 0, geo.as_mut_ptr() as _, 256) } {
        Ok(_) => unsafe { std::ptr::read_unaligned(geo.as_ptr() as *const DISK_GEOMETRY_EX) }.DiskSize.max(0) as u64,
        Err(_) if removable => return None,
        Err(_) => 0,
    };

    let media = if bus == DiskBus::Nvme {
        DiskMedia::Ssd
    } else {
        match storage_property(h, StorageDeviceSeekPenaltyProperty) {
            Ok(b) if b.len() >= size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() => {
                // SAFETY: длина проверена.
                let p: DEVICE_SEEK_PENALTY_DESCRIPTOR = unsafe { std::ptr::read_unaligned(b.as_ptr() as *const _) };
                if p.IncursSeekPenalty != 0 {
                    DiskMedia::Hdd
                } else {
                    DiskMedia::Ssd
                }
            }
            _ => DiskMedia::Unknown,
        }
    };

    let mut health = DiskHealth { index, model, bus, media, size_bytes, removable, smart: None, smart_note: None, stale: false };

    // Спящий диск не будим: берём прошлые показатели.
    let mut on = 1;
    // SAFETY: хэндл валиден, `on` — BOOL.
    let power_ok = unsafe { GetDevicePowerState(h.as_raw_handle() as HANDLE, &mut on) } != 0;
    if power_ok && on == 0 {
        let prev = previous.and_then(|p| p.disks.iter().find(|o| o.key() == health.key()));
        health.smart = prev.and_then(|p| p.smart.clone());
        health.stale = true;
        health.smart_note = Some(t("диск в спящем режиме — показатели с прошлой проверки", "the disk is asleep: values are from the previous check").into());
        return Some(health);
    }

    let smart: Result<SmartData, String> = match bus {
        DiskBus::Nvme => nvme_health_log(h)
            .map_err(|e| e.to_string())
            .and_then(|log| parse_nvme_health_log(&log).ok_or_else(|| t("журнал здоровья неполный", "the health log is incomplete").into())),
        DiskBus::Sata if full_access => ata_smart(h, SMART_READ_DATA).map_err(|e| e.to_string()).and_then(|data| {
            let th = ata_smart(h, SMART_READ_THRESHOLDS).ok();
            parse_ata_smart(&data, th.as_ref().map(|t| &t[..]), media == DiskMedia::Ssd)
                .ok_or_else(|| t("таблица SMART пустая", "the SMART table is empty").into())
        }),
        DiskBus::Sata => Err(t("нужны права администратора", "administrator rights are required").into()),
        DiskBus::Usb => Err(t("внешний диск: USB-контроллер не передаёт данные о состоянии", "external disk: the USB controller does not pass health data").into()),
        DiskBus::Raid => Err(t("диск за RAID-контроллером", "the disk is behind a RAID controller").into()),
        DiskBus::Virtual => Err(t("виртуальный диск", "virtual disk").into()),
        _ => Err(t("протокол диска не поддерживается", "the disk protocol is not supported").into()),
    };
    match smart {
        Ok(s) => health.smart = Some(s),
        Err(e) => {
            tracing::debug!(index, error = %e, "состояние диска недоступно");
            health.smart_note = Some(e);
        }
    }
    Some(health)
}

/// Журнал здоровья NVMe через протокольный запрос к драйверу хранилища
/// (`StorageDeviceProtocolSpecificProperty`, как в образце Microsoft).
fn nvme_health_log(h: &OwnedHandle) -> io::Result<Vec<u8>> {
    let header = offset_of!(STORAGE_PROPERTY_QUERY, AdditionalParameters);
    let spd = size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>();
    let len = header + spd + NVME_HEALTH_LOG_LEN;
    let mut buf = vec![0u64; len.div_ceil(8)];
    let bytes = buf.as_mut_ptr() as *mut u8;
    // SAFETY: буфер выровнен по 8 и вмещает запрос, параметры протокола и журнал;
    // ответ драйвер пишет в тот же буфер, смещения проверяем перед чтением.
    unsafe {
        let q = bytes as *mut STORAGE_PROPERTY_QUERY;
        (*q).PropertyId = StorageDeviceProtocolSpecificProperty;
        (*q).QueryType = PropertyStandardQuery;
        let p = bytes.add(header) as *mut STORAGE_PROTOCOL_SPECIFIC_DATA;
        (*p).ProtocolType = ProtocolTypeNvme;
        (*p).DataType = NVMeDataTypeLogPage as u32;
        (*p).ProtocolDataRequestValue = NVME_LOG_PAGE_HEALTH_INFO;
        (*p).ProtocolDataRequestSubValue = 0;
        (*p).ProtocolDataOffset = spd as u32;
        (*p).ProtocolDataLength = NVME_HEALTH_LOG_LEN as u32;
        ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, bytes as _, len, bytes as _, len)?;

        let desc = &*(bytes as *const STORAGE_PROTOCOL_DATA_DESCRIPTOR);
        let expected = size_of::<STORAGE_PROTOCOL_DATA_DESCRIPTOR>() as u32;
        if desc.Version != expected || desc.Size != expected {
            return Err(io::Error::new(io::ErrorKind::InvalidData, t("неожиданный ответ драйвера", "unexpected driver response")));
        }
        let data = &desc.ProtocolSpecificData;
        let start = offset_of!(STORAGE_PROTOCOL_DATA_DESCRIPTOR, ProtocolSpecificData) + data.ProtocolDataOffset as usize;
        if (data.ProtocolDataOffset as usize) < spd
            || (data.ProtocolDataLength as usize) < NVME_HEALTH_LOG_LEN
            || start + NVME_HEALTH_LOG_LEN > len
        {
            return Err(io::Error::new(io::ErrorKind::InvalidData, t("журнал здоровья неполный", "the health log is incomplete")));
        }
        Ok(std::slice::from_raw_parts(bytes.add(start), NVME_HEALTH_LOG_LEN).to_vec())
    }
}

#[repr(C)]
struct AtaSmartBuffer {
    apt: ATA_PASS_THROUGH_EX,
    data: [u8; ATA_SMART_LEN],
}

/// Команда SMART (B0h) с подкомандой `feature` и чтением 512 байт.
fn ata_smart(h: &OwnedHandle, feature: u8) -> io::Result<[u8; ATA_SMART_LEN]> {
    // SAFETY: POD.
    let mut b: AtaSmartBuffer = unsafe { zeroed() };
    b.apt.Length = size_of::<ATA_PASS_THROUGH_EX>() as u16;
    b.apt.AtaFlags = (ATA_FLAGS_DATA_IN | ATA_FLAGS_DRDY_REQUIRED) as u16;
    b.apt.DataTransferLength = ATA_SMART_LEN as u32;
    b.apt.TimeOutValue = 5;
    b.apt.DataBufferOffset = offset_of!(AtaSmartBuffer, data);
    // Features, Sector Count, LBA low, LBA mid (4Fh), LBA high (C2h), Device, Command (B0h).
    b.apt.CurrentTaskFile = [feature, 1, 1, 0x4F, 0xC2, 0xA0, 0xB0, 0];
    let size = size_of::<AtaSmartBuffer>();
    // SAFETY: один буфер на вход и выход, размер — вся структура.
    unsafe { ioctl(h, IOCTL_ATA_PASS_THROUGH, &b as *const _ as _, size, &mut b as *mut _ as _, size)? };
    // После команды в CurrentTaskFile[6] — регистр состояния; бит 0 — ошибка.
    if b.apt.CurrentTaskFile[6] & 0x01 != 0 {
        return Err(io::Error::other(t("диск отклонил команду SMART (SMART выключен?)", "the disk rejected the SMART command (SMART disabled?)")));
    }
    Ok(b.data)
}

// ───────────── Устройства ─────────────

fn devices() -> io::Result<DeviceReport> {
    let set = DevInfoSet::new(None, DIGCF_ALLCLASSES | DIGCF_PRESENT)?;
    let mut report = DeviceReport { checked: 0, problems: Vec::new() };
    for i in 0.. {
        // SAFETY: структура заполняется функцией; cbSize задан.
        let mut d: SP_DEVINFO_DATA = unsafe { zeroed() };
        d.cbSize = size_of::<SP_DEVINFO_DATA>() as u32;
        if unsafe { SetupDiEnumDeviceInfo(set.0, i, &mut d) } == 0 {
            break;
        }
        report.checked += 1;
        let (mut status, mut problem) = (0, 0);
        // SAFETY: DevInst получен из набора выше.
        if unsafe { CM_Get_DevNode_Status(&mut status, &mut problem, d.DevInst, 0) } != CR_SUCCESS {
            continue;
        }
        if status & DN_HAS_PROBLEM == 0 || problem == 0 || problem == CM_PROB_PHANTOM {
            continue;
        }
        let name = registry_string(&set, &d, SPDRP_FRIENDLYNAME)
            .or_else(|| registry_string(&set, &d, SPDRP_DEVICEDESC))
            .unwrap_or_else(|| t("Неизвестное устройство", "Unknown device").into());
        let mut id = [0u16; 512];
        // SAFETY: буфер и его длина в символах.
        let instance_id = if unsafe { CM_Get_Device_IDW(d.DevInst, id.as_mut_ptr(), id.len() as u32, 0) } == CR_SUCCESS {
            from_wide(&id)
        } else {
            format!("devinst:{}", d.DevInst)
        };
        report.problems.push(DeviceProblem { name, class: registry_string(&set, &d, SPDRP_CLASS), code: problem, instance_id });
    }
    Ok(report)
}

fn registry_string(set: &DevInfoSet, d: &SP_DEVINFO_DATA, property: u32) -> Option<String> {
    let mut buf = [0u16; 256];
    // SAFETY: буфер и его размер в байтах.
    let ok = unsafe {
        SetupDiGetDeviceRegistryPropertyW(set.0, d, property, null_mut(), buf.as_mut_ptr() as *mut u8, size_of_val(&buf) as u32, null_mut())
    };
    if ok == 0 {
        return None;
    }
    let s = from_wide(&buf).trim().to_string();
    (!s.is_empty()).then_some(s)
}

// ───────────── Целостность ядра ─────────────

fn kernel_integrity() -> io::Result<KernelIntegrity> {
    #[repr(C)]
    struct CodeIntegrityInfo {
        length: u32,
        options: u32,
    }
    let mut ci = CodeIntegrityInfo { length: size_of::<CodeIntegrityInfo>() as u32, options: 0 };
    // SAFETY: буфер — SYSTEM_CODEINTEGRITY_INFORMATION, Length задан.
    let status = unsafe {
        NtQuerySystemInformation(SystemCodeIntegrityInformation, &mut ci as *mut _ as _, size_of_val(&ci) as u32, null_mut())
    };
    if status < 0 {
        return Err(io::Error::other(format!("NTSTATUS {status:#x}")));
    }
    Ok(KernelIntegrity::from_options(ci.options))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Сбор на этой машине: батарея и устройства доступны без прав администратора,
    /// SMART — только от SYSTEM. Запуск: `cargo test -p heimdall-daemon health -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn collect_on_this_machine() {
        let h = collect(None);
        println!("{h:#?}");
        for d in &h.disks {
            println!("{}: {:?}", d.model, d.assess());
        }
        println!("итог: {:?}", h.summary());
    }

    #[test]
    fn ascii_fields() {
        let mut b = vec![0u8; 16];
        b[4..10].copy_from_slice(b" SKC  ");
        assert_eq!(ascii_at(&b, 4).as_deref(), Some("SKC"));
        assert_eq!(ascii_at(&b, 0), None);
        assert_eq!(ascii_at(&b, 99), None);
        assert_eq!(bus_of(17), DiskBus::Nvme);
    }
}
