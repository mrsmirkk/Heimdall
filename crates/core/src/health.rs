//! Здоровье устройства: батареи, диски, драйверы и целостность ядра.
//!
//! Здесь только данные и чистая логика: разбор журналов NVMe и таблиц SMART,
//! оценка состояния и поиск изменений для уведомлений. Сбор — в демоне
//! (под Windows через IOCTL драйверов, под Linux — sysfs и ioctl NVMe/SG_IO).
//! Серийные номера дисков и батарей не собираются: для оценки они не нужны.

use serde::{Deserialize, Serialize};

use crate::alert::Severity;
use crate::time::Timestamp;

use crate::i18n::t;
use crate::tr;
/// Итог проверки. Порядок вариантов — от лучшего к худшему; `Unknown` вне шкалы.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HealthStatus {
    Good,
    Caution,
    Bad,
    /// Данных нет (диск за USB-мостом, RAID, нет прав).
    Unknown,
}

impl HealthStatus {
    fn rank(self) -> u8 {
        match self {
            HealthStatus::Unknown => 0,
            HealthStatus::Good => 1,
            HealthStatus::Caution => 2,
            HealthStatus::Bad => 3,
        }
    }

    /// Худшее из двух; `Unknown` уступает любому известному состоянию.
    pub fn worst(self, other: HealthStatus) -> HealthStatus {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

/// Полный снимок, который служба отдаёт интерфейсу.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceHealth {
    pub collected_at: Timestamp,
    pub batteries: Vec<BatteryHealth>,
    pub disks: Vec<DiskHealth>,
    /// `None` — список устройств получить не удалось.
    pub devices: Option<DeviceReport>,
    pub kernel: Option<KernelIntegrity>,
    /// Что собрать не удалось (для подсказки в интерфейсе).
    pub problems: Vec<String>,
}

impl DeviceHealth {
    pub fn empty(now: Timestamp) -> Self {
        Self { collected_at: now, batteries: Vec::new(), disks: Vec::new(), devices: None, kernel: None, problems: Vec::new() }
    }

    /// Общий итог: худшее из известных состояний.
    pub fn summary(&self) -> HealthStatus {
        let mut s = HealthStatus::Unknown;
        for b in &self.batteries {
            s = s.worst(b.status());
        }
        for d in &self.disks {
            s = s.worst(d.assess().status);
        }
        if let Some(dev) = &self.devices {
            s = s.worst(dev.status());
        }
        if let Some(k) = &self.kernel {
            s = s.worst(k.status());
        }
        s
    }
}

// ───────────────────────────── Батарея ─────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatteryHealth {
    pub name: String,
    pub manufacturer: Option<String>,
    /// Химия элементов («LIon», «LiP»…), как её сообщает драйвер.
    pub chemistry: Option<String>,
    /// Заводская ёмкость, мВт·ч (или условные единицы, если `relative`).
    pub designed_capacity: u32,
    /// Полная ёмкость сейчас — после износа.
    pub full_capacity: u32,
    /// Драйвер сообщает ёмкость в условных единицах, а не в мВт·ч.
    pub relative: bool,
    /// `None` — прошивка счётчик не ведёт (многие сообщают 0).
    pub cycle_count: Option<u32>,
    pub charge_percent: Option<u8>,
    pub on_ac: Option<bool>,
    pub charging: Option<bool>,
}

impl BatteryHealth {
    /// Полная ёмкость относительно заводской, не больше 100 %
    /// (новая батарея иногда держит чуть больше паспортной).
    pub fn health_percent(&self) -> Option<u8> {
        if self.designed_capacity == 0 || self.full_capacity == 0 {
            return None;
        }
        let pct = (self.full_capacity as u64 * 100 + self.designed_capacity as u64 / 2) / self.designed_capacity as u64;
        Some(pct.min(100) as u8)
    }

    /// 80 % и выше — норма, 50–79 % — заметный износ, ниже — батарея изношена.
    pub fn status(&self) -> HealthStatus {
        match self.health_percent() {
            None => HealthStatus::Unknown,
            Some(p) if p >= 80 => HealthStatus::Good,
            Some(p) if p >= 50 => HealthStatus::Caution,
            Some(_) => HealthStatus::Bad,
        }
    }
}

// ───────────────────────────── Диски ─────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DiskBus {
    Nvme,
    Sata,
    Usb,
    Sas,
    Raid,
    Virtual,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DiskMedia {
    Ssd,
    Hdd,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SmartSource {
    /// Журнал здоровья NVMe (log page 02h).
    Nvme,
    /// Таблица атрибутов ATA SMART.
    Ata,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskHealth {
    /// Номер физического диска (`\\.\PhysicalDriveN`).
    pub index: u32,
    pub model: String,
    pub bus: DiskBus,
    pub media: DiskMedia,
    pub size_bytes: u64,
    pub removable: bool,
    pub smart: Option<SmartData>,
    /// Почему нет данных о состоянии.
    pub smart_note: Option<String>,
    /// Диск спал, его не будили: данные с прошлой проверки.
    pub stale: bool,
}

/// Показатели состояния диска. Всё необязательно: набор зависит от протокола
/// и производителя.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SmartData {
    pub source: Option<SmartSource>,
    /// Оставшийся ресурс, %.
    pub life_remaining: Option<u8>,
    /// NVMe Critical Warning (биты 0–5).
    pub critical_warning: Option<u8>,
    pub available_spare: Option<u8>,
    pub spare_threshold: Option<u8>,
    pub temperature_c: Option<i32>,
    pub power_on_hours: Option<u64>,
    pub power_cycles: Option<u64>,
    pub unsafe_shutdowns: Option<u64>,
    pub media_errors: Option<u64>,
    pub reallocated_sectors: Option<u64>,
    pub pending_sectors: Option<u64>,
    pub uncorrectable_sectors: Option<u64>,
    pub bytes_written: Option<u64>,
    pub bytes_read: Option<u64>,
    /// ATA: критичный атрибут опустился до порога производителя.
    pub threshold_exceeded: bool,
}

/// Биты NVMe Critical Warning.
pub mod nvme_warning {
    pub const SPARE_BELOW_THRESHOLD: u8 = 0x01;
    pub const TEMPERATURE: u8 = 0x02;
    pub const RELIABILITY_DEGRADED: u8 = 0x04;
    pub const READ_ONLY: u8 = 0x08;
    pub const BACKUP_FAILED: u8 = 0x10;
    pub const PMR_READ_ONLY: u8 = 0x20;
}

/// Размер журнала здоровья NVMe.
pub const NVME_HEALTH_LOG_LEN: usize = 512;

fn le_u64(b: &[u8]) -> u64 {
    // Счётчики NVMe 128-битные; старшие 8 байт на практике нулевые,
    // при переполнении берём u64::MAX, а не обрезанное значение.
    let low = u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8]));
    if b.len() >= 16 && b[8..16].iter().any(|&x| x != 0) {
        u64::MAX
    } else {
        low
    }
}

/// Разбор журнала здоровья NVMe (SMART / Health Information, log page 02h).
pub fn parse_nvme_health_log(log: &[u8]) -> Option<SmartData> {
    if log.len() < NVME_HEALTH_LOG_LEN {
        return None;
    }
    let kelvin = u16::from_le_bytes([log[1], log[2]]) as i32;
    // Единица «Data Units» — 1000 блоков по 512 байт.
    let units = |off: usize| le_u64(&log[off..off + 16]).saturating_mul(512_000);
    let used = log[5];
    Some(SmartData {
        source: Some(SmartSource::Nvme),
        // Percentage Used может превышать 100 — ресурс по паспорту исчерпан.
        life_remaining: Some(100u8.saturating_sub(used.min(100))),
        critical_warning: Some(log[0]),
        available_spare: Some(log[3]),
        spare_threshold: Some(log[4]),
        temperature_c: (kelvin > 0).then_some(kelvin - 273),
        bytes_read: Some(units(32)),
        bytes_written: Some(units(48)),
        power_cycles: Some(le_u64(&log[112..128])),
        power_on_hours: Some(le_u64(&log[128..144])),
        unsafe_shutdowns: Some(le_u64(&log[144..160])),
        media_errors: Some(le_u64(&log[160..176])),
        ..SmartData::default()
    })
}

/// Длина блока SMART READ DATA / READ THRESHOLDS.
pub const ATA_SMART_LEN: usize = 512;

struct AtaAttribute {
    id: u8,
    prefailure: bool,
    current: u8,
    raw: u64,
}

fn ata_attributes(data: &[u8]) -> Vec<AtaAttribute> {
    (0..30)
        .filter_map(|i| {
            let e = data.get(2 + i * 12..2 + i * 12 + 12)?;
            if e[0] == 0 {
                return None;
            }
            let mut raw = [0u8; 8];
            raw[..6].copy_from_slice(&e[5..11]);
            Some(AtaAttribute { id: e[0], prefailure: e[1] & 1 != 0, current: e[3], raw: u64::from_le_bytes(raw) })
        })
        .collect()
}

/// Разбор таблицы ATA SMART. `thresholds` — блок READ THRESHOLDS, если он есть;
/// `ssd` включает атрибуты ресурса (на жёстких дисках те же номера значат другое).
pub fn parse_ata_smart(data: &[u8], thresholds: Option<&[u8]>, ssd: bool) -> Option<SmartData> {
    if data.len() < ATA_SMART_LEN {
        return None;
    }
    let attrs = ata_attributes(data);
    if attrs.is_empty() {
        return None;
    }
    let get = |id: u8| attrs.iter().find(|a| a.id == id);
    // Многие производители пакуют в старшие байты сырого значения посторонние
    // поля (минимум/максимум, единицы), поэтому счётчики берём из младших 32 бит.
    let raw32 = |id: u8| get(id).map(|a| a.raw & 0xFFFF_FFFF);
    let temperature = get(194).or_else(|| get(190)).map(|a| (a.raw & 0xFF) as i32).filter(|&t| t > 0 && t < 120);
    // Нормализованное «текущее» значение этих атрибутов и есть остаток ресурса, %:
    // 231 SSD Life Left, 169 Remaining Life, 233 Media Wearout (Intel),
    // 177 Wear Leveling Count (Samsung), 202 Percent Lifetime Remain (Micron), 173.
    let life = if ssd {
        [231u8, 169, 233, 177, 202, 173].iter().find_map(|&id| get(id)).map(|a| a.current.min(100))
    } else {
        None
    };
    let threshold_exceeded = thresholds.is_some_and(|t| {
        attrs.iter().any(|a| {
            let th = (0..30).find_map(|i| {
                let e = t.get(2 + i * 12..2 + i * 12 + 2)?;
                (e[0] == a.id).then_some(e[1])
            });
            matches!(th, Some(th) if th != 0 && a.prefailure && a.current != 0 && a.current <= th)
        })
    });
    Some(SmartData {
        source: Some(SmartSource::Ata),
        life_remaining: life,
        temperature_c: temperature,
        power_on_hours: raw32(9),
        power_cycles: raw32(12),
        reallocated_sectors: raw32(5),
        pending_sectors: raw32(197),
        uncorrectable_sectors: raw32(198),
        threshold_exceeded,
        ..SmartData::default()
    })
}

/// Оценка диска с объяснением.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskAssessment {
    pub status: HealthStatus,
    /// Оставшийся ресурс, % (если диск его сообщает).
    pub health_percent: Option<u8>,
    /// Что повлияло на оценку, по-русски.
    pub reasons: Vec<String>,
}

impl DiskHealth {
    /// Правила близки к CrystalDiskInfo: любые переназначенные, нестабильные и
    /// неисправимые сектора — «Внимание»; порог производителя или критичные
    /// флаги NVMe — «Плохо».
    pub fn assess(&self) -> DiskAssessment {
        let Some(s) = &self.smart else {
            return DiskAssessment { status: HealthStatus::Unknown, health_percent: None, reasons: Vec::new() };
        };
        let mut status = HealthStatus::Good;
        let mut reasons = Vec::new();
        let mut flag = |st: HealthStatus, why: String| {
            status = status.worst(st);
            reasons.push(why);
        };
        if let Some(w) = s.critical_warning {
            use nvme_warning::*;
            if w & SPARE_BELOW_THRESHOLD != 0 {
                flag(HealthStatus::Bad, t("резервных блоков меньше допустимого", "spare blocks below the safe level").into());
            }
            if w & RELIABILITY_DEGRADED != 0 {
                flag(HealthStatus::Bad, t("диск сообщает о снижении надёжности", "the drive reports degraded reliability").into());
            }
            if w & (READ_ONLY | PMR_READ_ONLY) != 0 {
                flag(HealthStatus::Bad, t("диск перешёл в режим только для чтения", "the drive switched to read-only mode").into());
            }
            if w & BACKUP_FAILED != 0 {
                flag(HealthStatus::Bad, t("отказ резервного питания кеша", "cache backup power failure").into());
            }
            if w & TEMPERATURE != 0 {
                flag(HealthStatus::Caution, t("температура вне допустимых пределов", "temperature out of the safe range").into());
            }
        }
        if s.threshold_exceeded {
            flag(HealthStatus::Bad, t("показатель SMART достиг порога производителя", "a SMART attribute reached the manufacturer threshold").into());
        }
        match s.life_remaining {
            Some(0) => flag(HealthStatus::Bad, t("ресурс записи исчерпан", "write endurance exhausted").into()),
            Some(p) if p <= 10 => flag(HealthStatus::Caution, tr!("осталось {p}% ресурса записи", "{p}% of write endurance left")),
            _ => {}
        }
        let mut count = |v: Option<u64>, what: &str| {
            if let Some(n) = v.filter(|&n| n > 0) {
                flag(HealthStatus::Caution, format!("{what}: {n}"));
            }
        };
        count(s.reallocated_sectors, t("переназначенные сектора", "reallocated sectors"));
        count(s.pending_sectors, t("нестабильные сектора", "pending sectors"));
        count(s.uncorrectable_sectors, t("неисправимые сектора", "uncorrectable sectors"));
        count(s.media_errors, t("ошибки носителя", "media errors"));
        DiskAssessment { status, health_percent: s.life_remaining, reasons }
    }

    /// Стабильный ключ диска между проверками (номер может смениться при
    /// подключении другого диска, модель — нет).
    pub fn key(&self) -> String {
        format!("{}#{}", self.model, self.index)
    }
}

// ───────────────────────────── Устройства и драйверы ─────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceReport {
    /// Сколько подключённых устройств проверено.
    pub checked: u32,
    /// Устройства с кодом проблемы (жёлтый значок в Диспетчере устройств).
    pub problems: Vec<DeviceProblem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProblem {
    pub name: String,
    /// Класс устройства («Display», «Net»…), если известен.
    pub class: Option<String>,
    /// Код проблемы Диспетчера устройств (CM_PROB_*).
    pub code: u32,
    /// Идентификатор экземпляра — отличает одинаковые устройства.
    pub instance_id: String,
}

/// Устройство отключено пользователем.
pub const CM_PROB_DISABLED: u32 = 22;
/// Драйвер заблокирован: подпись не проверена.
pub const CM_PROB_UNSIGNED_DRIVER: u32 = 52;

impl DeviceProblem {
    /// Отключённое вручную устройство — не неисправность.
    pub fn is_disabled(&self) -> bool {
        self.code == CM_PROB_DISABLED
    }

    pub fn description(&self) -> &'static str {
        problem_text(self.code)
    }
}

impl DeviceReport {
    pub fn faulty(&self) -> impl Iterator<Item = &DeviceProblem> {
        self.problems.iter().filter(|p| !p.is_disabled())
    }

    pub fn disabled(&self) -> impl Iterator<Item = &DeviceProblem> {
        self.problems.iter().filter(|p| p.is_disabled())
    }

    pub fn status(&self) -> HealthStatus {
        if self.faulty().next().is_some() {
            HealthStatus::Caution
        } else {
            HealthStatus::Good
        }
    }
}

/// Текст кода проблемы, как в Диспетчере устройств (кратко).
pub fn problem_text(code: u32) -> &'static str {
    match code {
        1 => t("устройство настроено неправильно", "the device is not configured correctly"),
        3 => t("драйвер повреждён или не хватает памяти", "the driver is corrupted or memory is low"),
        10 => t("устройство не может запуститься", "the device cannot start"),
        12 => t("не хватает свободных ресурсов", "not enough free resources"),
        14 => t("нужна перезагрузка", "a restart is required"),
        16 => t("Windows не может определить все ресурсы устройства", "Windows cannot identify all resources of the device"),
        18 => t("нужно переустановить драйвер", "the driver needs to be reinstalled"),
        19 => t("повреждены сведения о конфигурации в реестре", "registry configuration data is corrupted"),
        21 => t("устройство удаляется", "the device is being removed"),
        22 => t("устройство отключено", "the device is disabled"),
        24 => t("устройство отсутствует или работает неправильно", "the device is missing or not working properly"),
        28 => t("драйвер не установлен", "no driver installed"),
        29 => t("устройство отключено в прошивке", "the device is disabled in firmware"),
        31 => t("устройство работает неправильно: драйвер не загрузился", "the device is not working: the driver failed to load"),
        32 => t("служба драйвера отключена", "the driver service is disabled"),
        33 => t("не удалось определить нужные ресурсы", "required resources could not be determined"),
        34 => t("нужна ручная настройка ресурсов", "resources need manual configuration"),
        35 => t("в прошивке нет сведений о ресурсах", "firmware provides no resource information"),
        37 => t("драйвер вернул ошибку при загрузке", "the driver returned an error while loading"),
        38 => t("предыдущий экземпляр драйвера ещё в памяти", "a previous instance of the driver is still in memory"),
        39 => t("драйвер повреждён или отсутствует", "the driver is corrupted or missing"),
        40 => t("в реестре нет сведений о службе драйвера", "the registry has no information about the driver service"),
        41 => t("драйвер загружен, но устройство не найдено", "the driver loaded but the device was not found"),
        42 => t("в системе уже есть такое же устройство", "a duplicate device already exists"),
        43 => t("устройство остановлено: оно сообщило о неполадке", "the device was stopped: it reported a problem"),
        44 => t("устройство остановлено программой или службой", "the device was stopped by a program or service"),
        46 => t("устройство недоступно: система завершает работу", "the device is unavailable: the system is shutting down"),
        47 => t("устройство подготовлено к безопасному извлечению", "the device is prepared for safe removal"),
        48 => t("драйвер заблокирован: известны проблемы совместимости", "the driver is blocked: known compatibility issues"),
        49 => t("реестр системы превысил допустимый размер", "the system registry exceeded its size limit"),
        50 => t("не удалось применить все свойства устройства", "not all device properties could be applied"),
        51 => t("устройство ждёт запуска другого устройства", "the device is waiting for another device to start"),
        52 => t("драйвер заблокирован: цифровая подпись не проверена", "the driver is blocked: its digital signature could not be verified"),
        53 => t("устройство зарезервировано отладчиком ядра", "the device is reserved by the kernel debugger"),
        54 => t("устройство сбоит и сбрасывается", "the device has failed and is being reset"),
        56 => t("Windows всё ещё настраивает устройство", "Windows is still setting up the device"),
        _ => t("неизвестная неполадка", "unknown problem"),
    }
}

// ───────────────────────────── Целостность ядра ─────────────────────────────

/// Флаги `SYSTEM_CODEINTEGRITY_INFORMATION`.
pub mod ci_option {
    pub const ENABLED: u32 = 0x01;
    pub const TESTSIGN: u32 = 0x02;
    pub const DEBUGMODE: u32 = 0x80;
    pub const HVCI_KMCI: u32 = 0x400;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelIntegrity {
    /// Проверка подписи драйверов ядра включена.
    pub code_integrity: bool,
    /// Тестовый режим: ядро загружает драйверы с тестовой подписью.
    pub test_signing: bool,
    /// Включена отладка ядра.
    pub debug_mode: bool,
    /// «Целостность памяти» (HVCI): уязвимые и неподписанные драйверы не загрузятся.
    pub memory_integrity: bool,
}

impl KernelIntegrity {
    pub fn from_options(o: u32) -> Self {
        use ci_option::*;
        Self {
            code_integrity: o & ENABLED != 0,
            test_signing: o & TESTSIGN != 0,
            debug_mode: o & DEBUGMODE != 0,
            memory_integrity: o & HVCI_KMCI != 0,
        }
    }

    /// Ослабленная проверка драйверов — так работают руткиты. Выключенная
    /// «Целостность памяти» на итог не влияет: она выключена на многих ПК,
    /// интерфейс показывает её как рекомендацию.
    pub fn status(&self) -> HealthStatus {
        if !self.code_integrity || self.test_signing || self.debug_mode {
            HealthStatus::Bad
        } else {
            HealthStatus::Good
        }
    }
}

// ───────────────────────────── Изменения для уведомлений ─────────────────────────────

/// Изменение, о котором стоит сообщить в «Событиях».
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthChange {
    pub severity: Severity,
    pub title: String,
    pub details: String,
    /// Ключ дедупликации.
    pub key: String,
}

/// Что ухудшилось с прошлой проверки. При первой проверке после запуска службы
/// (`prev = None`) сообщаем только о серьёзном: иначе давний «жёлтый» диск
/// напоминал бы о себе при каждой загрузке. Остальное видно в разделе.
pub fn health_changes(prev: Option<&DeviceHealth>, new: &DeviceHealth) -> Vec<HealthChange> {
    let mut out = Vec::new();
    for d in &new.disks {
        if d.stale {
            continue;
        }
        let now = d.assess();
        let before = prev
            .and_then(|p| p.disks.iter().find(|o| o.key() == d.key()))
            .map(|o| o.assess().status)
            .unwrap_or(HealthStatus::Unknown);
        let worse = now.status.rank() > before.rank() && now.status.rank() >= HealthStatus::Caution.rank();
        let report = match prev {
            None => now.status == HealthStatus::Bad,
            Some(_) => worse && before != HealthStatus::Unknown,
        };
        if report {
            let (severity, title) = if now.status == HealthStatus::Bad {
                (Severity::Critical, tr!("Диск неисправен: {}", "Drive failure: {}", d.model))
            } else {
                (Severity::Warning, tr!("Состояние диска ухудшилось: {}", "Drive health degraded: {}", d.model))
            };
            out.push(HealthChange {
                severity,
                title,
                details: tr!("{}. Сделайте резервную копию важных данных.", "{}. Back up your important data.", capitalize(&now.reasons.join("; "))),
                key: format!("health:disk:{}:{:?}", d.key(), now.status),
            });
        }
    }

    if let (Some(p), Some(dev)) = (prev.and_then(|p| p.devices.as_ref()), &new.devices) {
        for f in dev.faulty() {
            if p.problems.iter().any(|o| o.instance_id == f.instance_id && o.code == f.code) {
                continue;
            }
            let severity = if f.code == CM_PROB_UNSIGNED_DRIVER { Severity::Warning } else { Severity::Info };
            out.push(HealthChange {
                severity,
                title: tr!("Неполадка устройства: {}", "Device problem: {}", f.name),
                details: tr!("Код {}: {}.", "Code {}: {}.", f.code, f.description()),
                key: format!("health:device:{}:{}", f.instance_id, f.code),
            });
        }
    }

    if let Some(k) = &new.kernel {
        let was = prev.and_then(|p| p.kernel);
        let weakened = |now: bool, before: Option<bool>| now && before != Some(true);
        let mut why = Vec::new();
        if weakened(k.test_signing, was.map(|w| w.test_signing)) {
            why.push(t("включён тестовый режим подписи драйверов", "driver test signing mode is on"));
        }
        if weakened(k.debug_mode, was.map(|w| w.debug_mode)) {
            why.push(t("включена отладка ядра", "kernel debugging is on"));
        }
        if weakened(!k.code_integrity, was.map(|w| !w.code_integrity)) {
            why.push(t("проверка подписи драйверов выключена", "driver signature enforcement is off"));
        }
        if !why.is_empty() {
            out.push(HealthChange {
                severity: Severity::Warning,
                title: t("Ослаблена защита ядра", "Kernel protection weakened").into(),
                details: tr!(
                    "{}. Так ядро может загрузить драйвер без настоящей подписи — этим пользуются руткиты. \
                     Если вы не включали это сами, проверьте систему.", "{}. This lets the kernel load a driver without a genuine signature, which rootkits exploit. If you did not turn this on yourself, check the system.",
                    capitalize(&why.join("; "))
                ),
                key: format!("health:kernel:{}", why.join(",")),
            });
        }
    }

    if let Some(p) = prev {
        for b in &new.batteries {
            let before = p.batteries.iter().find(|o| o.name == b.name).and_then(BatteryHealth::health_percent);
            if let (Some(was), Some(now)) = (before, b.health_percent()) {
                if was >= 50 && now < 50 {
                    out.push(HealthChange {
                        severity: Severity::Info,
                        title: t("Батарея изношена", "Battery worn out").into(),
                        details: tr!("Батарея «{}» держит {now}% заводской ёмкости.", "Battery \"{}\" holds {now}% of its design capacity.", b.name),
                        key: format!("health:battery:{}", b.name),
                    });
                }
            }
        }
    }
    out
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nvme_log(used: u8, warning: u8, media_errors: u64) -> Vec<u8> {
        let mut log = vec![0u8; NVME_HEALTH_LOG_LEN];
        log[0] = warning;
        log[1..3].copy_from_slice(&(273u16 + 41).to_le_bytes());
        log[3] = 100;
        log[4] = 10;
        log[5] = used;
        log[48..56].copy_from_slice(&20_000_000u64.to_le_bytes());
        log[128..136].copy_from_slice(&1234u64.to_le_bytes());
        log[160..168].copy_from_slice(&media_errors.to_le_bytes());
        log
    }

    fn disk(smart: Option<SmartData>) -> DiskHealth {
        DiskHealth {
            index: 0,
            model: "KINGSTON SKC3000".into(),
            bus: DiskBus::Nvme,
            media: DiskMedia::Ssd,
            size_bytes: 1 << 40,
            removable: false,
            smart,
            smart_note: None,
            stale: false,
        }
    }

    #[test]
    fn nvme_log_is_parsed() {
        let s = parse_nvme_health_log(&nvme_log(3, 0, 0)).unwrap();
        assert_eq!(s.life_remaining, Some(97));
        assert_eq!(s.temperature_c, Some(41));
        assert_eq!(s.power_on_hours, Some(1234));
        assert_eq!(s.bytes_written, Some(20_000_000 * 512_000));
        assert_eq!(disk(Some(s)).assess().status, HealthStatus::Good);
        assert!(parse_nvme_health_log(&[0; 100]).is_none());
        // Ресурс «использован на 140 %» — остаток 0, а не переполнение.
        assert_eq!(parse_nvme_health_log(&nvme_log(140, 0, 0)).unwrap().life_remaining, Some(0));
    }

    #[test]
    fn nvme_warnings_and_errors_lower_status() {
        let a = disk(parse_nvme_health_log(&nvme_log(3, nvme_warning::RELIABILITY_DEGRADED, 0))).assess();
        assert_eq!(a.status, HealthStatus::Bad);
        let a = disk(parse_nvme_health_log(&nvme_log(3, 0, 2))).assess();
        assert_eq!(a.status, HealthStatus::Caution);
        assert_eq!(a.reasons, vec!["ошибки носителя: 2".to_string()]);
        assert_eq!(disk(parse_nvme_health_log(&nvme_log(95, 0, 0))).assess().status, HealthStatus::Caution);
        assert_eq!(disk(None).assess().status, HealthStatus::Unknown);
    }

    fn ata_entry(buf: &mut [u8], slot: usize, id: u8, prefail: bool, current: u8, raw: u64) {
        let e = &mut buf[2 + slot * 12..2 + slot * 12 + 12];
        e[0] = id;
        e[1] = prefail as u8;
        e[3] = current;
        e[4] = current;
        e[5..11].copy_from_slice(&raw.to_le_bytes()[..6]);
    }

    #[test]
    fn ata_smart_is_parsed() {
        let mut data = vec![0u8; ATA_SMART_LEN];
        ata_entry(&mut data, 0, 5, true, 100, 0);
        ata_entry(&mut data, 1, 9, false, 95, 0x0001_0000_2710); // мусор в старших байтах
        ata_entry(&mut data, 2, 194, false, 64, 0x0022_0014_0024);
        ata_entry(&mut data, 3, 231, true, 88, 0);
        ata_entry(&mut data, 4, 197, false, 100, 3);
        let s = parse_ata_smart(&data, None, true).unwrap();
        assert_eq!(s.power_on_hours, Some(10_000));
        assert_eq!(s.temperature_c, Some(0x24));
        assert_eq!(s.life_remaining, Some(88));
        let a = disk(Some(s)).assess();
        assert_eq!((a.status, a.health_percent), (HealthStatus::Caution, Some(88)));
        // На жёстком диске атрибут 231 — не ресурс.
        assert_eq!(parse_ata_smart(&data, None, false).unwrap().life_remaining, None);
    }

    #[test]
    fn ata_threshold_marks_disk_bad() {
        let mut data = vec![0u8; ATA_SMART_LEN];
        ata_entry(&mut data, 0, 5, true, 9, 1500);
        let mut th = vec![0u8; ATA_SMART_LEN];
        th[2] = 5;
        th[3] = 10;
        let s = parse_ata_smart(&data, Some(&th), false).unwrap();
        assert!(s.threshold_exceeded);
        assert_eq!(disk(Some(s)).assess().status, HealthStatus::Bad);
    }

    #[test]
    fn battery_health_percent() {
        let mut b = BatteryHealth {
            name: "A32".into(),
            manufacturer: None,
            chemistry: None,
            designed_capacity: 48_800,
            full_capacity: 41_200,
            relative: false,
            cycle_count: None,
            charge_percent: None,
            on_ac: None,
            charging: None,
        };
        assert_eq!(b.health_percent(), Some(84));
        assert_eq!(b.status(), HealthStatus::Good);
        b.full_capacity = 52_000;
        assert_eq!(b.health_percent(), Some(100));
        b.full_capacity = 20_000;
        assert_eq!(b.status(), HealthStatus::Bad);
        b.designed_capacity = 0;
        assert_eq!(b.status(), HealthStatus::Unknown);
    }

    #[test]
    fn kernel_flags() {
        let k = KernelIntegrity::from_options(ci_option::ENABLED);
        assert_eq!(k.status(), HealthStatus::Good);
        assert!(!k.memory_integrity);
        let k = KernelIntegrity::from_options(ci_option::ENABLED | ci_option::TESTSIGN);
        assert_eq!(k.status(), HealthStatus::Bad);
    }

    #[test]
    fn changes_only_on_worsening() {
        let mut a = DeviceHealth::empty(Timestamp(0));
        a.disks.push(disk(parse_nvme_health_log(&nvme_log(3, 0, 0))));
        a.devices = Some(DeviceReport { checked: 100, problems: Vec::new() });
        a.kernel = Some(KernelIntegrity::from_options(ci_option::ENABLED));
        // Первая проверка, всё в порядке — тишина.
        assert!(health_changes(None, &a).is_empty());

        let mut b = a.clone();
        b.disks[0] = disk(parse_nvme_health_log(&nvme_log(3, 0, 1)));
        b.devices.as_mut().unwrap().problems.push(DeviceProblem {
            name: "Видеоадаптер".into(),
            class: Some("Display".into()),
            code: 43,
            instance_id: "PCI\\X".into(),
        });
        b.devices.as_mut().unwrap().problems.push(DeviceProblem {
            name: "Bluetooth".into(),
            class: None,
            code: CM_PROB_DISABLED,
            instance_id: "USB\\Y".into(),
        });
        let ch = health_changes(Some(&a), &b);
        assert_eq!(ch.len(), 2, "{ch:?}");
        assert_eq!(ch[0].severity, Severity::Warning);
        assert!(ch[1].title.contains("Видеоадаптер"));
        // То же состояние повторно — без новых уведомлений.
        assert!(health_changes(Some(&b), &b).is_empty());

        // Тестовая подпись — сразу, даже при первой проверке.
        let mut c = a.clone();
        c.kernel = Some(KernelIntegrity::from_options(ci_option::ENABLED | ci_option::TESTSIGN));
        assert_eq!(health_changes(None, &c)[0].title, "Ослаблена защита ядра");
        assert_eq!(c.summary(), HealthStatus::Bad);
        assert_eq!(a.summary(), HealthStatus::Good);
    }
}
