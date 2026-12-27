//! IPC-протокол UI ⇄ демон поверх Named Pipe.
//!
//! Кадр: `u32` длина (little-endian) + тело в MessagePack (`rmp-serde`, с именами
//! полей — чтобы UI и демон разных минорных версий переживали добавление полей).
//! Транспорт и асинхронность — забота демона/UI; здесь только типы и кодек.
//!
//! Модель безопасности:
//! * канал создаётся с `PIPE_REJECT_REMOTE_CLIENTS` и `FILE_FLAG_FIRST_PIPE_INSTANCE`
//!   (защита от перехвата имени), DACL — `SYSTEM`/`Administrators` полный доступ,
//!   интерактивные пользователи — чтение/запись;
//! * демон определяет клиента (`GetNamedPipeClientProcessId` + токен) и сверяет
//!   [`ClientRequest::required_privilege`] — по умолчанию запрещено всё, что выше `ReadOnly`;
//! * пути к файлам из запросов демон открывает **под имперсонацией клиента**
//!   (`ImpersonateNamedPipeClient`), иначе UI мог бы руками `SYSTEM` прочитать
//!   или переместить чужой файл (confused deputy).

use std::net::IpAddr;
use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::alert::{SecurityAlert, Severity};
use crate::baseline::BaselineDiff;
use crate::config::DaemonConfig;
use crate::hash::Sha256;
use crate::network::NetworkEvent;
use crate::process::ProcessInfo;
use crate::quarantine::QuarantineEntry;
use crate::scan::{MultiScanReport, ScanJobStatus, ScanTarget, ScannerModuleInfo};
use crate::scoring::RiskAssessment;
use crate::time::Timestamp;

pub const PIPE_NAME: &str = r"\\.\pipe\heimdall.ipc.v1";
/// 2 — сканер по запросу (шаг 4).
pub const PROTOCOL_VERSION: u16 = 13;
/// Верхняя граница кадра: защищает демон от выделения гигабайт памяти по
/// злонамеренному заголовку.
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
pub const FRAME_HEADER_LEN: usize = 4;
/// Сколько файлов принимает один [`ClientRequest::CheckSignatures`].
pub const MAX_SIGNATURE_PATHS: usize = 256;

// ───────────────────────────── Привилегии ─────────────────────────────

/// Уровень, который нужен клиенту для выполнения запроса. `Ord`: `ReadOnly < User < Admin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Privilege {
    /// Чтение состояния.
    ReadOnly,
    /// Действия над собственными процессами клиента, запросы к VT по хешу.
    User,
    /// Всё, что затрагивает систему целиком.
    Admin,
}

// ───────────────────────────── Запросы ─────────────────────────────

/// Строка-секрет: `Debug` не раскрывает значение, поэтому запрос можно
/// безопасно логировать целиком.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretString(***)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessAction {
    /// `NtSuspendProcess` — обратимо.
    Freeze,
    Resume,
    Kill,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ClientRequest {
    /// `language` — язык интерфейса: на нём служба пишет новые события и ошибки.
    Hello {
        protocol_version: u16,
        client_version: String,
        #[serde(default)]
        language: Option<crate::i18n::Lang>,
    },
    /// Пользователь сменил язык интерфейса.
    SetLanguage { lang: crate::i18n::Lang },
    /// Подписаться на поток [`DaemonEvent`].
    Subscribe,
    GetStatus,

    ListProcesses,
    GetProcessDetails { pid: u32 },
    ProcessAction { pid: u32, action: ProcessAction },

    ListConnections,
    /// Заблокировать адрес или сеть (`prefix` = `None` — один адрес).
    BlockRemote { ip: IpAddr, prefix: Option<u8> },
    UnblockRemote { ip: IpAddr, prefix: Option<u8> },
    /// Запретить программе любые сетевые соединения (кнопка «Заблокировать сеть»).
    BlockApp { path: PathBuf },
    UnblockApp { path: PathBuf },
    ListFirewallRules,
    /// Добавить исполняемый файл в список доверенных (кнопка «Разрешить»).
    AllowExecutable { path: PathBuf, sha256: Sha256 },

    ListAlerts { since: Option<Timestamp>, limit: u32 },
    AcknowledgeAlert { id: Uuid },
    /// Удалить все события. Служба оставляет в журнале запись об очистке
    /// с учётной записью клиента, как журнал Windows (событие 1102).
    ClearAlerts,

    /// Проверить один файл и сразу вернуть отчёт.
    ScanFile { path: PathBuf },
    /// Запустить фоновую проверку; ход — событиями `ScanProgress`.
    StartScan { target: ScanTarget },
    CancelScan,
    /// Текущая или последняя задача проверки.
    GetScanJob,
    /// Завершённые проверки, новые сначала.
    ListScanHistory,
    /// Удалить журнал проверок (идущая проверка не затрагивается).
    ClearScanHistory,
    /// Здоровье устройства. `refresh` — собрать заново (служба делает это
    /// не чаще раза в 30 с, чтобы клиент не мог без конца опрашивать диски).
    GetDeviceHealth { refresh: bool },
    /// Готовность модулей сканера.
    GetScannerInfo,
    /// Структура файла (PE, подпись, энтропия) для инспектора и отчёта.
    InspectFile { path: PathBuf },
    /// Цифровые подписи программ (список брандмауэра). Файлы открываются от имени
    /// клиента; недоступный получает `Unknown`, остальных это не касается.
    CheckSignatures { paths: Vec<PathBuf> },

    ListQuarantine,
    /// Переместить файл в карантин. Файл открывается от имени клиента с правом
    /// удаления: убрать можно только то, что клиент и сам мог бы удалить.
    QuarantineFile { path: PathBuf, alert_id: Option<Uuid> },
    /// Вернуть файл на место (свою запись — любой клиент, чужую — администратор).
    RestoreQuarantine { id: Uuid },
    /// Удалить файл из карантина навсегда (те же правила, что и для восстановления).
    DeleteQuarantine { id: Uuid },

    GetBaselineDiff,
    /// Принять текущее состояние автозагрузки как новый эталон.
    AcceptBaseline,
    /// Все записи автозагрузки для редактора.
    ListAutorun,
    /// Включить, выключить или удалить запись. Запись ищется в последнем снимке
    /// службы (произвольные пути не принимаются); свою запись пользователя может
    /// менять он сам, общую для системы — только администратор. Правка реестра и
    /// файлов идёт от имени клиента.
    EditAutorun { location: crate::baseline::AutorunLocation, name: String, action: crate::baseline::AutorunAction },
    /// Скрыть уже показанные изменения автозагрузки (эталон не меняется: новое
    /// изменение появится снова). В журнале остаётся запись об очистке.
    ClearAutorunHistory,

    UpdateFeedsNow,
    /// Офлайн-импорт архива баз (air-gapped).
    /// Офлайн-импорт (без сети): файл в том же формате, что отдаёт источник
    /// (`recent.csv`, zip-архив правил YARA, список IP…), проходит ту же проверку
    /// и атомарную подмену, что и скачанный. Служба читает файл от имени клиента.
    ImportFeedFile { source_id: String, path: PathBuf },

    VtCheckHash { sha256: Sha256 },
    /// Поставить хеш в очередь до появления сети.
    VtQueueHash { sha256: Sha256 },
    /// Отправка файла — только с явным подтверждением в UI.
    VtSubmitFile { path: PathBuf, user_confirmed: bool },
    /// Ключ передаётся один раз; демон шифрует его DPAPI и никогда не отдаёт обратно.
    VtSetApiKey { api_key: SecretString },
    /// Ключ доступа к фиду (abuse.ch Auth-Key). Хранится зашифрованным DPAPI.
    SetFeedAuthKey { source_id: String, key: SecretString },

    GetConfig,
    SetConfig(Box<DaemonConfig>),
    /// Приостановить самозащиту на время обновления или удаления Heimdall
    /// (его вызывает установщик). Защита возвращается сама через 10 минут
    /// или при следующем запуске службы; в журнал пишется запись.
    BeginMaintenance,
}

impl ClientRequest {
    /// Минимальный уровень привилегий. Для `ProcessAction` демон дополнительно
    /// проверяет, что процесс принадлежит клиенту, если тот не администратор.
    pub fn required_privilege(&self) -> Privilege {
        use ClientRequest::*;
        match self {
            Hello { .. }
            | Subscribe
            | GetStatus
            | ListProcesses
            | GetProcessDetails { .. }
            | ListConnections
            | ListFirewallRules
            | ListAlerts { .. }
            | ListQuarantine
            | GetBaselineDiff
            | ListAutorun
            | GetScanJob
            | ListScanHistory
            | GetDeviceHealth { .. }
            | GetScannerInfo
            | GetConfig
            | SetLanguage { .. } => Privilege::ReadOnly,

            ProcessAction { .. }
            | AcknowledgeAlert { .. }
            | ClearAlerts
            | ClearScanHistory
            | EditAutorun { .. }
            | ClearAutorunHistory
            | ScanFile { .. }
            | InspectFile { .. }
            | CheckSignatures { .. }
            | StartScan { .. }
            | CancelScan
            | VtCheckHash { .. }
            | VtQueueHash { .. }
            | VtSubmitFile { .. }
            | QuarantineFile { .. }
            | RestoreQuarantine { .. }
            | DeleteQuarantine { .. }
            | UpdateFeedsNow => Privilege::User,

            BlockRemote { .. }
            | UnblockRemote { .. }
            | BlockApp { .. }
            | UnblockApp { .. }
            | AllowExecutable { .. }
            | AcceptBaseline
            | ImportFeedFile { .. }
            | VtSetApiKey { .. }
            | SetFeedAuthKey { .. }
            | SetConfig(_)
            | BeginMaintenance => Privilege::Admin,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    /// Монотонный идентификатор от клиента; возвращается в ответе.
    pub id: u64,
    pub request: ClientRequest,
}

// ───────────────────────────── Ответы и события ─────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DaemonResourceUsage {
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub disk_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedStatus {
    pub source_id: String,
    pub last_success: Option<Timestamp>,
    pub last_checked: Option<Timestamp>,
    pub item_count: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub daemon_version: String,
    pub protection_active: bool,
    pub started_at: Timestamp,
    pub resources: DaemonResourceUsage,
    pub feeds: Vec<FeedStatus>,
    pub unacknowledged_alerts: u32,
    pub baseline_changes: u32,
    pub quarantine_items: u32,
    pub vt: VtStatus,
    pub realtime: RealtimeStatus,
    #[serde(default)]
    pub self_protection: SelfProtectionStatus,
}

/// Совпадают ли файлы программы с установленными.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilesIntegrity {
    /// Ещё не проверялись.
    #[default]
    Unknown,
    Ok,
    /// Нет сведений от установщика (запуск из папки сборки или старая установка).
    NoManifest,
    /// Изменённые или пропавшие файлы.
    Modified(Vec<String>),
}

/// Состояние самозащиты.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfProtectionStatus {
    /// Включена в настройках.
    pub enabled: bool,
    /// Служба запущена через SCM (в консольном режиме разработки защиты нет).
    pub supported: bool,
    /// Остановка, изменение и удаление службы закрыты для администраторов.
    pub service_locked: bool,
    /// Процесс службы нельзя завершить, приостановить или читать его память
    /// без отладочных привилегий.
    pub process_locked: bool,
    pub files: FilesIntegrity,
    /// Защита приостановлена установщиком до этого момента.
    pub maintenance_until: Option<Timestamp>,
    /// Попыток вмешательства с запуска службы.
    pub tamper_events: u32,
    pub last_check: Option<Timestamp>,
    /// Что не удалось включить.
    pub problems: Vec<String>,
}

/// Сведения установщика о файлах программы: `%ProgramData%\Heimdall\install-manifest.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallManifest {
    pub version: String,
    pub install_dir: PathBuf,
    /// Имя файла в папке программы → SHA-256.
    pub files: std::collections::BTreeMap<String, Sha256>,
}

impl InstallManifest {
    pub const FILE_NAME: &'static str = "install-manifest.json";
}

/// Откуда защита на лету узнаёт о запуске программ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessEventSource {
    /// События ядра (ETW): сразу при запуске, короткоживущие процессы тоже.
    Etw,
    /// Опрос списка процессов: без прав на ETW (запуск службы не от SYSTEM).
    Polling,
}

/// Состояние защиты на лету.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealtimeStatus {
    /// Включена в настройках.
    pub enabled: bool,
    /// `None` — проверка запускаемых программ не работает.
    pub process_events: Option<ProcessEventSource>,
    /// Сколько папок сейчас под наблюдением.
    pub watched_folders: u32,
    /// Проверено файлов с запуска службы (без повторов из кеша).
    pub files_scanned: u64,
    /// Обнаружено угроз с запуска службы.
    pub threats: u64,
    pub last_detection: Option<Timestamp>,
    /// Что не удалось запустить (для подсказки в интерфейсе).
    pub problems: Vec<String>,
}

impl RealtimeStatus {
    /// Работает хотя бы один из источников.
    pub fn active(&self) -> bool {
        self.enabled && (self.process_events.is_some() || self.watched_folders > 0)
    }
}

/// Состояние интеграции с VirusTotal (без самого ключа).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VtStatus {
    pub enabled: bool,
    pub key_set: bool,
    /// Хешей в очереди «проверить, когда появится сеть / освободится лимит».
    pub queued: u32,
    pub requests_today: u32,
    pub daily_limit: u32,
}

/// Строка таблицы «Процессы» — облегчённая, без полного списка правил.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessRow {
    pub info: ProcessInfo,
    pub connection_count: u32,
    pub risk_score: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessDetails {
    pub info: ProcessInfo,
    pub connections: Vec<NetworkEvent>,
    pub assessment: RiskAssessment,
    pub scan: Option<MultiScanReport>,
    pub vt: Option<VtVerdict>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallRuleOrigin {
    User,
    /// Автоблок по фиду.
    Feed { source_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRuleInfo {
    /// Для правила программы — `0.0.0.0/0` (не используется).
    pub remote: IpAddr,
    pub prefix: u8,
    /// Правило для программы: вся её сеть заблокирована.
    #[serde(default)]
    pub app: Option<PathBuf>,
    pub origin: FirewallRuleOrigin,
    /// Правило реально установлено в WFP (а не только сохранено в БД).
    pub active: bool,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VtVerdict {
    pub sha256: Sha256,
    /// `false` — VirusTotal этот файл не видел (счётчики нулевые).
    pub found: bool,
    pub malicious: u32,
    pub suspicious: u32,
    pub undetected: u32,
    pub harmless: u32,
    /// Когда VT анализировал файл.
    pub analysis_date: Option<Timestamp>,
    /// Когда ответ был получен (для показа «сохранённого вердикта» в офлайне).
    pub fetched_at: Timestamp,
    pub from_cache: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ResponseBody {
    Hello { daemon_version: String, protocol_version: u16 },
    Ack,
    Status(DaemonStatus),
    Processes(Vec<ProcessRow>),
    ProcessDetails(Box<ProcessDetails>),
    Connections(Vec<NetworkEvent>),
    Alerts(Vec<SecurityAlert>),
    ScanReport(Box<MultiScanReport>),
    ScanJob(Option<Box<ScanJobStatus>>),
    ScanHistory(Vec<ScanJobStatus>),
    /// `None` — первая проверка ещё не закончилась.
    DeviceHealth(Option<Box<crate::health::DeviceHealth>>),
    ScannerInfo(Vec<ScannerModuleInfo>),
    Inspection(Box<crate::inspect::FileInspection>),
    /// В порядке запроса.
    Signatures(Vec<crate::process::SignatureStatus>),
    Quarantine(Vec<QuarantineEntry>),
    Baseline(Vec<BaselineDiff>),
    Autorun(Vec<crate::baseline::AutorunItem>),
    Vt(VtVerdict),
    /// Хеш поставлен в очередь VT (сети нет).
    VtQueued,
    Config(Box<DaemonConfig>),
    FirewallRules(Vec<FirewallRuleInfo>),
    /// Импорт применён: сколько записей (или правил YARA) в источнике.
    FeedImported { items: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum IpcError {
    #[error("{p}{client}, {d}{daemon}", p = crate::i18n::t("несовместимая версия протокола: клиент ", "incompatible protocol version: client "), d = crate::i18n::t("демон ", "daemon "))]
    VersionMismatch { client: u16, daemon: u16 },
    #[error("{p}{required:?}", p = crate::i18n::t("недостаточно прав: требуется ", "insufficient rights: requires "))]
    PermissionDenied { required: Privilege },
    #[error("{}", crate::i18n::t("не найдено", "not found"))]
    NotFound,
    /// Учётной записи клиента запрещён доступ к файлу (проверяется от его имени).
    #[error("{p}{0}", p = crate::i18n::t("нет доступа: ", "access denied: "))]
    AccessDenied(String),
    #[error("{}", crate::i18n::t("недоступно офлайн", "not available offline"))]
    Offline,
    #[error("{}", crate::i18n::t("не реализовано", "not implemented"))]
    NotImplemented,
    #[error("{p}{0}", p = crate::i18n::t("некорректный запрос: ", "bad request: "))]
    BadRequest(String),
    #[error("{p}{0}", p = crate::i18n::t("внутренняя ошибка: ", "internal error: "))]
    Internal(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DaemonEvent {
    Alert(Box<SecurityAlert>),
    AlertUpdated {
        id: Uuid,
        count: u32,
        last_seen: Timestamp,
        /// Уровень вырос внутри окна дедупликации — UI заново показывает Toast.
        escalated_to: Option<Severity>,
    },
    FeedUpdated(FeedStatus),
    BaselineChanged(Box<BaselineDiff>),
    /// Ход проверки (не чаще нескольких раз в секунду) и её завершение.
    ScanProgress(Box<ScanJobStatus>),
    Resources(DaemonResourceUsage),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DaemonMessage {
    Response { id: u64, result: Result<ResponseBody, IpcError> },
    Event(DaemonEvent),
}

// ───────────────────────────── Кодек ─────────────────────────────

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("{p}{0} > {MAX_FRAME_LEN}", p = crate::i18n::t("размер кадра превышает лимит: ", "frame size exceeds the limit: "))]
    TooLarge(usize),
    #[error("{p}{0}", p = crate::i18n::t("ошибка сериализации: ", "serialization error: "))]
    Encode(#[from] rmp_serde::encode::Error),
    #[error("{p}{0}", p = crate::i18n::t("ошибка десериализации: ", "deserialization error: "))]
    Decode(#[from] rmp_serde::decode::Error),
}

/// Кодирует сообщение в кадр «длина + тело».
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, FrameError> {
    let mut buf = vec![0u8; FRAME_HEADER_LEN];
    rmp_serde::encode::write_named(&mut buf, msg)?;
    let body_len = buf.len() - FRAME_HEADER_LEN;
    if body_len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(body_len));
    }
    buf[..FRAME_HEADER_LEN].copy_from_slice(&(body_len as u32).to_le_bytes());
    Ok(buf)
}

/// Разбирает заголовок; транспорт затем читает ровно столько байт тела.
pub fn decode_frame_len(header: [u8; FRAME_HEADER_LEN]) -> Result<usize, FrameError> {
    let len = u32::from_le_bytes(header) as usize;
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(len));
    }
    Ok(len)
}

pub fn decode_body<T: DeserializeOwned>(body: &[u8]) -> Result<T, FrameError> {
    Ok(rmp_serde::from_slice(body)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_frame_roundtrip() {
        let env = RequestEnvelope {
            id: 7,
            request: ClientRequest::ProcessAction { pid: 1234, action: ProcessAction::Freeze },
        };
        let frame = encode_frame(&env).unwrap();
        let len = decode_frame_len(frame[..4].try_into().unwrap()).unwrap();
        assert_eq!(len, frame.len() - 4);
        let back: RequestEnvelope = decode_body(&frame[4..]).unwrap();
        assert_eq!(back, env);
    }

    #[test]
    fn response_with_error_roundtrip() {
        let msg = DaemonMessage::Response {
            id: 1,
            result: Err(IpcError::PermissionDenied { required: Privilege::Admin }),
        };
        let frame = encode_frame(&msg).unwrap();
        let back: DaemonMessage = decode_body(&frame[4..]).unwrap();
        assert_eq!(back, msg);
    }

    #[test]
    fn secrets_are_not_logged() {
        let req = ClientRequest::VtSetApiKey { api_key: SecretString::new("super-secret") };
        assert!(!format!("{req:?}").contains("super-secret"));
    }

    #[test]
    fn oversized_header_rejected() {
        let header = ((MAX_FRAME_LEN + 1) as u32).to_le_bytes();
        assert!(matches!(decode_frame_len(header), Err(FrameError::TooLarge(_))));
    }

    #[test]
    fn privileges_are_deny_by_default_for_system_changes() {
        assert_eq!(ClientRequest::GetStatus.required_privilege(), Privilege::ReadOnly);
        assert_eq!(
            ClientRequest::AllowExecutable { path: "x".into(), sha256: crate::Sha256([0; 32]) }.required_privilege(),
            Privilege::Admin
        );
        // Карантин — от имени клиента: демон проверяет право удаления файла его токеном.
        assert_eq!(
            ClientRequest::QuarantineFile { path: "x".into(), alert_id: None }.required_privilege(),
            Privilege::User
        );
        assert_eq!(
            ClientRequest::VtSetApiKey { api_key: SecretString::new("k") }.required_privilege(),
            Privilege::Admin
        );
    }
}
