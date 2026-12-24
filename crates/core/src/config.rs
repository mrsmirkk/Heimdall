//! Конфигурация. Две независимые части:
//!
//! * [`DaemonConfig`] — `%ProgramData%\Heimdall\daemon.toml`, пишет только демон
//!   (изменения из UI приходят через IPC и проходят проверку привилегий);
//! * [`UiConfig`] — `%APPDATA%\Heimdall\ui.toml`, личные настройки пользователя
//!   (тема, трей, уведомления). Демону они не нужны.
//!
//! Секреты (API-ключ VirusTotal, Auth-Key abuse.ch) в TOML **не хранятся**:
//! демон держит их в SQLite, зашифрованными DPAPI.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::alert::Severity;
use crate::theme::{ThemeFamily, ThemeMode};

use crate::i18n::t;
// ───────────────────────────── Фиды ─────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HashAlgo {
    Sha256,
    /// Только для фидов, которые не публикуют SHA-256 (VirusShare).
    Md5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IndicatorCategory {
    /// Командные серверы ботнетов (Feodo Tracker, ThreatFox).
    C2,
    /// Раздача малвари (URLhaus).
    MalwareDistribution,
    /// Общий блоклист (Emerging Threats).
    Generic,
    MiningPool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum FeedKind {
    Hashes { algo: HashAlgo },
    YaraRules,
    NetIndicators { category: IndicatorCategory },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum FeedFormat {
    /// Один индикатор в строке; строки с `#` и `;` — комментарии.
    PlainLines,
    /// hosts-файл: `0.0.0.0 example.com`.
    HostsFile,
    /// CSV: значение из колонки `column` (с нуля).
    Csv {
        column: usize,
        #[serde(default)]
        transform: ValueTransform,
        /// Брать только строки, где колонка `filter.column` равна `filter.equals`
        /// (ThreatFox смешивает IP, домены, URL и хеши в одном CSV).
        #[serde(default)]
        filter: Option<CsvFilter>,
    },
    /// Zip-архив, каждый текстовый файл внутри разбирается форматом `inner`.
    Zip { inner: Box<FeedFormat> },
    /// Zip-архив репозитория с `.yar`/`.yara` файлами.
    YaraZip {
        /// Подкаталог внутри архива, откуда брать правила (например, `yara/rules`).
        subdir: Option<String>,
    },
}

/// Преобразование значения колонки перед валидацией.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ValueTransform {
    #[default]
    None,
    /// `1.2.3.4:443` → `1.2.3.4`, `[2001:db8::1]:443` → `2001:db8::1`.
    StripPort,
    /// `http://evil.example/x.exe` → `evil.example`.
    UrlHost,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsvFilter {
    pub column: usize,
    pub equals: String,
}

/// Как источник получает ключ доступа. Сам ключ хранится в секретах демона
/// (DPAPI) под именем `feed-auth:<id>` и никогда не пишется в конфиг и логи.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum FeedAuth {
    /// HTTP-заголовок с ключом.
    Header { name: String },
    /// Ключ подставляется в URL вместо `{auth_key}` (так устроены выгрузки abuse.ch с 10.2026).
    UrlPlaceholder,
}

impl FeedAuth {
    pub const PLACEHOLDER: &'static str = "{auth_key}";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FeedSchedule {
    /// Лёгкие фиды: раз в `light_interval_secs`.
    Light,
    /// Тяжёлые (YARA-репозитории, полные дампы): раз в `heavy_interval_secs`.
    Heavy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum UpdateMode {
    /// Полный список: старые записи источника заменяются целиком.
    Replace,
    /// Инкрементальный фид (например, «за 48 часов»): записи добавляются,
    /// устаревшие удаляются по `retention_days`.
    Merge { retention_days: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedSource {
    /// Стабильный идентификатор (ключ в SQLite).
    pub id: String,
    pub name: String,
    pub url: String,
    pub kind: FeedKind,
    pub format: FeedFormat,
    pub schedule: FeedSchedule,
    pub update_mode: UpdateMode,
    pub enabled: bool,
    /// Встроенный источник: можно отключить, но не удалить.
    pub builtin: bool,
    /// Способ передачи ключа доступа; `None` — публичный источник.
    #[serde(default)]
    pub auth: Option<FeedAuth>,
    /// Лимит размера ответа — защита от подмены фида гигантским файлом.
    pub max_bytes: u64,
}

const MIB: u64 = 1024 * 1024;

impl FeedSource {
    #[allow(clippy::too_many_arguments)]
    fn builtin(
        id: &str,
        name: &str,
        url: &str,
        kind: FeedKind,
        format: FeedFormat,
        schedule: FeedSchedule,
        update_mode: UpdateMode,
        enabled: bool,
        max_mib: u64,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            url: url.into(),
            kind,
            format,
            schedule,
            update_mode,
            enabled,
            builtin: true,
            auth: None,
            max_bytes: max_mib * MIB,
        }
    }

    /// Пользовательский источник: публичный (без ключа), список заменяется целиком.
    /// Наборы YARA обновляются раз в сутки, остальное — по лёгкому расписанию.
    pub fn custom(id: String, name: String, url: String, kind: FeedKind, format: FeedFormat) -> Self {
        let schedule = if kind == FeedKind::YaraRules { FeedSchedule::Heavy } else { FeedSchedule::Light };
        Self {
            id,
            name,
            url,
            kind,
            format,
            schedule,
            update_mode: UpdateMode::Replace,
            enabled: true,
            builtin: false,
            auth: None,
            max_bytes: 64 * MIB,
        }
    }

    /// Встроенные источники.
    ///
    /// Проверено 19.12.2026:
    /// * abuse.ch с 21.10.2026 отдаёт `410 Gone` на старые URL выгрузок MalwareBazaar,
    ///   URLhaus и ThreatFox. Новые выгрузки — `https://<сервис>-api.abuse.ch/v2/files/exports/<Auth-Key>/<файл>`,
    ///   ключ в пути URL. Имена `recent.csv` (MalwareBazaar, URLhaus) и `full.csv.zip` (ThreatFox)
    ///   взяты из примеров на страницах abuse.ch; номера колонок CSV не опубликованы без входа —
    ///   при ошибке валидатор отклонит фид целиком, а не загрузит мусор.
    ///   Источники выключены, пока не задан ключ (`SetFeedAuthKey`).
    /// * Feodo Tracker и Emerging Threats отвечают без ключа.
    /// * CoinBlockerLists (GitLab Pages) теперь требует авторизацию — выключен,
    ///   источник списка пулов выбираем на шаге 2.
    pub fn builtin_defaults() -> Vec<FeedSource> {
        use FeedFormat::*;
        use FeedSchedule::*;
        let lines = || PlainLines;
        let abuse_ch = |mut s: FeedSource| {
            s.auth = Some(FeedAuth::UrlPlaceholder);
            s.enabled = false;
            s
        };
        let csv = |column, transform| Csv { column, transform, filter: None };
        vec![
            // ── SHA-256 ──
            abuse_ch(Self::builtin(
                "malwarebazaar-recent",
                t("MalwareBazaar — SHA-256 за 48 ч", "MalwareBazaar — SHA-256, last 48 h"),
                "https://mb-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv",
                FeedKind::Hashes { algo: HashAlgo::Sha256 },
                csv(1, ValueTransform::None),
                Light,
                UpdateMode::Merge { retention_days: 365 },
                true,
                16,
            )),
            abuse_ch(Self::builtin(
                "malwarebazaar-full",
                t("MalwareBazaar — полный дамп SHA-256", "MalwareBazaar — full SHA-256 dump"),
                // Имя файла полного дампа не подтверждено — уточнить после входа на bazaar.abuse.ch/export/.
                "https://mb-api.abuse.ch/v2/files/exports/{auth_key}/full.csv.zip",
                FeedKind::Hashes { algo: HashAlgo::Sha256 },
                Zip { inner: Box::new(csv(1, ValueTransform::None)) },
                Heavy,
                UpdateMode::Replace,
                false, // ~100+ МБ: включается вручную или через офлайн-импорт
                1024,
            )),
            // VirusShare публикует только MD5 — используется как вспомогательный слой.
            Self::builtin(
                "virusshare-md5",
                t("VirusShare — MD5 (пакет 00000)", "VirusShare — MD5 (batch 00000)"),
                "https://virusshare.com/hashfiles/VirusShare_00000.md5",
                FeedKind::Hashes { algo: HashAlgo::Md5 },
                lines(),
                Heavy,
                UpdateMode::Merge { retention_days: 3650 },
                false,
                64,
            ),
            // ── YARA ──
            Self::builtin(
                "yara-signature-base",
                "Neo23x0/signature-base",
                "https://github.com/Neo23x0/signature-base/archive/refs/heads/master.zip",
                FeedKind::YaraRules,
                YaraZip { subdir: Some("yara".into()) },
                Heavy,
                UpdateMode::Replace,
                true,
                128,
            ),
            Self::builtin(
                "yara-rules-community",
                "Yara-Rules/rules",
                "https://github.com/Yara-Rules/rules/archive/refs/heads/master.zip",
                FeedKind::YaraRules,
                YaraZip { subdir: None },
                Heavy,
                UpdateMode::Replace,
                false,
                128,
            ),
            Self::builtin(
                "yara-elastic",
                "Elastic protections-artifacts",
                "https://github.com/elastic/protections-artifacts/archive/refs/heads/main.zip",
                FeedKind::YaraRules,
                YaraZip { subdir: Some("yara/rules".into()) },
                Heavy,
                UpdateMode::Replace,
                true,
                256,
            ),
            // ── IP / домены ──
            Self::builtin(
                "feodo-ip",
                "Feodo Tracker — C2 IP (recommended)",
                "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
                FeedKind::NetIndicators { category: IndicatorCategory::C2 },
                lines(),
                Light,
                UpdateMode::Replace,
                true,
                4,
            ),
            abuse_ch(Self::builtin(
                "urlhaus-hosts",
                t("URLhaus — домены раздачи малвари", "URLhaus — malware distribution domains"),
                "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv",
                FeedKind::NetIndicators { category: IndicatorCategory::MalwareDistribution },
                csv(2, ValueTransform::UrlHost),
                Light,
                UpdateMode::Replace,
                true,
                16,
            )),
            abuse_ch(Self::builtin(
                "threatfox-ip-port",
                t("ThreatFox — IP:порт", "ThreatFox — IP:port"),
                "https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/full.csv.zip",
                FeedKind::NetIndicators { category: IndicatorCategory::C2 },
                Zip {
                    inner: Box::new(Csv {
                        column: 2,
                        transform: ValueTransform::StripPort,
                        filter: Some(CsvFilter { column: 3, equals: "ip:port".into() }),
                    }),
                },
                Light,
                UpdateMode::Merge { retention_days: 30 },
                true,
                16,
            )),
            Self::builtin(
                "et-block-ips",
                "Emerging Threats — Block IPs",
                "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt",
                FeedKind::NetIndicators { category: IndicatorCategory::Generic },
                lines(),
                Light,
                UpdateMode::Replace,
                true,
                4,
            ),
            // ── Майнинг-пулы ──
            Self::builtin(
                "coinblocker-domains",
                t("CoinBlockerLists — домены пулов", "CoinBlockerLists — mining pool domains"),
                "https://zerodot1.gitlab.io/CoinBlockerLists/list.txt",
                FeedKind::NetIndicators { category: IndicatorCategory::MiningPool },
                lines(),
                Light,
                UpdateMode::Replace,
                false, // GitLab Pages требует авторизацию (302 → projects.gitlab.io/auth)
                16,
            ),
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FeedsConfig {
    pub light_interval_secs: u64,
    pub heavy_interval_secs: u64,
    /// Встроенные + пользовательские источники.
    pub sources: Vec<FeedSource>,
}

impl Default for FeedsConfig {
    fn default() -> Self {
        Self {
            light_interval_secs: 90 * 60,
            heavy_interval_secs: 24 * 60 * 60,
            sources: FeedSource::builtin_defaults(),
        }
    }
}

// ───────────────────────────── Скоринг ─────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScoringConfig {
    /// Порог «подозрительный» (жёлтый).
    pub suspicious_threshold: u32,
    /// Порог «опасный» (оранжевый) — порождает `Warning`.
    pub dangerous_threshold: u32,
    /// Порог «критический» (красный) — порождает `Critical`.
    pub critical_threshold: u32,
    /// Идентификаторы отключённых правил.
    pub disabled_rules: Vec<String>,
    /// Окно «старт → выход в сеть» для правила неподписанных бинарников.
    pub unsigned_network_window_secs: u64,
    /// Окно «старт → запись в автозагрузку».
    pub autorun_after_start_window_secs: u64,
    pub entropy_threshold: f64,
    /// Типичные порты майнинг-пулов.
    pub miner_pool_ports: Vec<u16>,
    /// Устойчивая нагрузка CPU (в % от всей машины), характерная для майнера.
    pub miner_cpu_percent: f32,
    pub miner_cpu_sustained_secs: u64,
}

impl Default for ScoringConfig {
    fn default() -> Self {
        Self {
            suspicious_threshold: 25,
            dangerous_threshold: 50,
            critical_threshold: 80,
            disabled_rules: Vec::new(),
            unsigned_network_window_secs: 15,
            autorun_after_start_window_secs: 60,
            entropy_threshold: 7.2,
            miner_pool_ports: vec![3333, 4444, 5555, 7777, 8888, 9999, 14444, 14433],
            miner_cpu_percent: 50.0,
            miner_cpu_sustained_secs: 300,
        }
    }
}

// ───────────────────────────── Демон ─────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertConfig {
    pub dedup_window_secs: u64,
    pub retention_days: u32,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self { dedup_window_secs: 45, retention_days: 90 }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VirusTotalConfig {
    /// Строго opt-in. Даже при `true` файлы не отправляются без явного подтверждения.
    pub enabled: bool,
    /// Проверять отложенную очередь хешей при появлении сети.
    pub process_queue_on_reconnect: bool,
    /// Лимиты публичного API (4 запроса/мин, 500/сутки).
    pub requests_per_minute: u32,
    pub requests_per_day: u32,
}

impl Default for VirusTotalConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            process_queue_on_reconnect: true,
            requests_per_minute: 4,
            requests_per_day: 500,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpcConfig {
    /// Разрешить обычным (не-админ) пользователям действия над *своими* процессами
    /// (заморозить/убить). Действия над чужими/системными процессами, карантин,
    /// фаервол и смена конфигурации всегда требуют членства в Administrators.
    pub allow_standard_user_actions: bool,
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self { allow_standard_user_actions: true }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FirewallConfig {
    pub enabled: bool,
    /// Категории индикаторов, IP/CIDR которых блокируются автоматически.
    /// По умолчанию — только C2: у общих блоклистов выше риск ложных срабатываний.
    pub auto_block: Vec<IndicatorCategory>,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self { enabled: true, auto_block: vec![IndicatorCategory::C2] }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonConfig {
    pub process_poll_interval_ms: u64,
    /// Как часто снимать состояние автозагрузки для Baseline.
    pub autorun_poll_interval_secs: u64,
    pub feeds: FeedsConfig,
    pub scoring: ScoringConfig,
    pub alerts: AlertConfig,
    pub virustotal: VirusTotalConfig,
    pub ipc: IpcConfig,
    pub firewall: FirewallConfig,
    pub scanner: ScannerConfig,
    pub realtime: RealtimeConfig,
    pub self_protection: SelfProtectionConfig,
}

/// Самозащита: служба и её процесс закрыты от остановки и изменения, файлы
/// программы сверяются с установленными.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SelfProtectionConfig {
    pub enabled: bool,
}

impl Default for SelfProtectionConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// Защита на лету: проверка запускаемых программ и новых файлов в папках пользователей.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RealtimeConfig {
    pub enabled: bool,
    /// Проверять образ каждого запущенного процесса.
    pub scan_process_starts: bool,
    /// Следить за папками из `watched_folders` в профилях пользователей.
    pub watch_user_folders: bool,
    /// Уверенное обнаружение (хеш-база, ClamAV или два модуля) замораживает процесс.
    /// Заморозка обратима: решение — завершить, восстановить или убрать в карантин —
    /// остаётся за пользователем.
    pub freeze_on_detection: bool,
    /// Папки относительно профиля пользователя; новые файлы в них проверяются сразу.
    pub watched_folders: Vec<String>,
}

impl Default for RealtimeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            scan_process_starts: true,
            watch_user_folders: true,
            freeze_on_detection: true,
            watched_folders: [
                r"Downloads",
                r"Desktop",
                r"AppData\Local\Temp",
                r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
            ]
            .map(String::from)
            .to_vec(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScannerConfig {
    /// Файлы крупнее не проверяются (пропускаются со счётчиком).
    pub max_file_size_mib: u64,
    /// Лимит времени YARA на один файл.
    pub yara_timeout_secs: u64,
    /// Адрес `clamd` для модуля ClamAV. Допускается только loopback: содержимое
    /// файлов не должно уходить с машины.
    pub clamd_address: Option<String>,
    /// Проверять файлы внутри архивов ZIP, 7z, RAR и CAB, образов ISO и программ.
    pub scan_archives: bool,
    /// Сколько данных распаковывать из одного архива (защита от «zip-бомб»).
    pub archive_max_unpacked_mib: u64,
    /// Проверять заранее, пока компьютер простаивает и работает от сети.
    pub idle_scan: bool,
    /// Расширения, которые смотрит быстрая проверка в папках пользователя.
    pub quick_scan_extensions: Vec<String>,
}

impl ScannerConfig {
    /// Расширения быстрой проверки и защиты на лету, в нижнем регистре. Кабинеты
    /// добавлены здесь: список в уже сохранённых настройках о них не знает.
    pub fn quick_extensions(&self) -> std::collections::HashSet<String> {
        let mut out: std::collections::HashSet<String> = self.quick_scan_extensions.iter().map(|e| e.to_ascii_lowercase()).collect();
        if self.scan_archives {
            out.extend(["cab", "msp"].map(String::from));
        }
        out
    }
}

impl Default for ScannerConfig {
    fn default() -> Self {
        Self {
            max_file_size_mib: 256,
            yara_timeout_secs: 10,
            clamd_address: Some("127.0.0.1:3310".into()),
            scan_archives: true,
            archive_max_unpacked_mib: 1024,
            idle_scan: true,
            quick_scan_extensions: [
                "exe", "dll", "scr", "com", "sys", "cpl", "msi", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf",
                "hta", "bat", "cmd", "lnk", "jar", "iso", "img", "zip", "rar", "7z", "docm", "xlsm", "pptm",
            ]
            .map(String::from)
            .to_vec(),
        }
    }
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            process_poll_interval_ms: 2_000,
            autorun_poll_interval_secs: 30,
            feeds: FeedsConfig::default(),
            scoring: ScoringConfig::default(),
            alerts: AlertConfig::default(),
            virustotal: VirusTotalConfig::default(),
            ipc: IpcConfig::default(),
            firewall: FirewallConfig::default(),
            scanner: ScannerConfig::default(),
            realtime: RealtimeConfig::default(),
            self_protection: SelfProtectionConfig::default(),
        }
    }
}

// ───────────────────────────── UI ─────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ThemeSelection {
    pub family: ThemeFamily,
    pub mode: ThemeMode,
    /// Альтернативный тёмный вариант, если он есть у семейства
    /// (Rosé Pine → Moon, Tokyo Night → Storm).
    pub dark_alternate: bool,
    /// Идентификатор пользовательской темы; при `Some` имеет приоритет над `family`.
    pub custom: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiConfig {
    pub theme: ThemeSelection,
    /// Папка с пользовательскими темами (`*.toml` / `*.json`).
    /// По умолчанию — `%APPDATA%\Heimdall\themes`.
    pub custom_themes_dir: Option<PathBuf>,
    pub minimize_to_tray: bool,
    /// Toast показывает UI/трей-процесс в сессии пользователя: служба в Session 0
    /// не может выводить уведомления на рабочий стол.
    pub toast_min_severity: Severity,
    /// Боковое меню свёрнуто до иконок.
    pub sidebar_collapsed: bool,
    /// Спрашивать подтверждение перед очисткой истории событий и проверок.
    pub confirm_clear_history: bool,
    /// Язык интерфейса; по умолчанию — по языку Windows.
    pub language: crate::i18n::LanguagePref,
    /// Прозрачность панелей.
    pub glass: GlassMode,
}

/// Вид панелей интерфейса.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GlassMode {
    /// Прозрачное стекло, если его умеет видеокарта.
    #[default]
    Clear,
    /// Плотное: фон сквозь панели едва виден.
    Dense,
    /// Обычные непрозрачные панели.
    Off,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            theme: ThemeSelection::default(),
            custom_themes_dir: None,
            minimize_to_tray: true,
            toast_min_severity: Severity::Warning,
            sidebar_collapsed: false,
            confirm_clear_history: true,
            language: crate::i18n::LanguagePref::System,
            glass: GlassMode::Clear,
        }
    }
}
