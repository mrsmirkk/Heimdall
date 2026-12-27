//! Состояние приложения: связь с демоном, данные экранов, трей и уведомления.
//!
//! `AppState` живёт всё время работы процесса; окно (`MainView`) можно закрыть
//! в трей и открыть снова — данные и подписка на события при этом не теряются.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use futures::StreamExt;
use gpui::{
    App, AppContext, Bounds, Context, SharedString, SystemNotification, SystemNotificationAction,
    SystemNotificationResponse, TitlebarOptions, WindowBounds, WindowHandle, WindowOptions, px, size,
};
use heimdall_core::alert::{AlertAction, SecurityAlert};
use heimdall_core::baseline::BaselineDiff;
use heimdall_core::config::{DaemonConfig, UiConfig};
use heimdall_core::ipc::{
    ClientRequest, DaemonEvent, DaemonStatus, FirewallRuleInfo, IpcError, Privilege, ProcessAction, ProcessDetails,
    ProcessRow, ResponseBody, SecretString, VtVerdict,
};
use heimdall_core::health::DeviceHealth;
use heimdall_core::inspect::FileInspection;
use heimdall_core::quarantine::QuarantineEntry;
use heimdall_core::report::FileReport;
use heimdall_core::Sha256;
use heimdall_core::network::NetworkEvent;
use heimdall_core::process::SignatureStatus;
use heimdall_core::scan::{MultiScanReport, ScanJobState, ScanJobStatus, ScanTarget, ScannerModuleInfo};
use heimdall_core::time::Timestamp;
use uuid::Uuid;

use crate::firewall::FirewallState;
use crate::firewall::apps::{FirewallApps, Presence};
use crate::ipc_client::{ClientError, ClientEvent, IpcClient};
use crate::theme::{Appearance, Theme, ThemeRegistry};
use crate::views::MainView;

use heimdall_core::i18n::t;
use heimdall_core::tr;
#[cfg(all(feature = "sandbox", windows))]
const SANDBOX_TIMEOUT: Duration = Duration::from_secs(30 * 60);

fn sandbox_state() -> Option<Result<(), String>> {
    #[cfg(all(feature = "sandbox", windows))]
    {
        use heimdall_core::sandbox::SandboxRunner;
        use heimdall_core::sandbox::SandboxError;
        Some(crate::sandbox::WindowsSandboxRunner::new().is_available().map_err(|e| match e {
            SandboxError::Unavailable(reason) => reason,
            other => other.to_string(),
        }))
    }
    #[cfg(not(all(feature = "sandbox", windows)))]
    None
}

fn file_name(path: &std::path::Path) -> String {
    path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned())
}

pub const APP_ID: &str = "Heimdall.Security";
const REFRESH_EVERY: Duration = Duration::from_secs(2);
/// Сколько замеров нагрузки держать для графика мониторинга (3 мин при опросе раз в 2 с).
pub const LOAD_HISTORY: usize = 90;

/// Замер для графика мониторинга: суммарная загрузка CPU процессами, их число и соединения.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LoadSample {
    pub cpu: f32,
    pub processes: u32,
    pub connections: u32,
}
const MAX_ALERTS: usize = 500;
/// Как часто перечитывать состояние брандмауэра Windows.
const FIREWALL_POLL: Duration = Duration::from_secs(10);

/// Формат экспорта отчёта по файлу.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Html,
    Markdown,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Screen {
    Overview,
    Protection,
    Events,
    Processes,
    Network,
    /// Брандмауэр Windows для одного вида сетей.
    Firewall(crate::firewall::Profile),
    Scanner,
    Autorun,
    Quarantine,
    ScanHistory,
    Feeds,
    Health,
    Settings,
}

impl Screen {
    pub const ALL: [Screen; 15] = [
        Screen::Overview,
        Screen::Protection,
        Screen::Events,
        Screen::Processes,
        Screen::Network,
        Screen::Firewall(crate::firewall::Profile::Domain),
        Screen::Firewall(crate::firewall::Profile::Private),
        Screen::Firewall(crate::firewall::Profile::Public),
        Screen::Scanner,
        Screen::Autorun,
        Screen::Quarantine,
        Screen::ScanHistory,
        Screen::Feeds,
        Screen::Health,
        Screen::Settings,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Screen::Overview => t("Главная", "Home"),
            Screen::Protection => t("Защита от угроз", "Threat protection"),
            Screen::Events => t("События", "Events"),
            Screen::Processes => t("Процессы", "Processes"),
            Screen::Network => t("Сеть и фаервол", "Network and firewall"),
            Screen::Firewall(p) => p.title(),
            Screen::Scanner => t("Сканер", "Scanner"),
            Screen::Autorun => t("Автозагрузка", "Autorun"),
            Screen::Quarantine => t("Карантин", "Quarantine"),
            Screen::ScanHistory => t("История проверок", "Scan history"),
            Screen::Feeds => t("Источники баз", "Database sources"),
            Screen::Health => t("Здоровье устройства", "Device health"),
            Screen::Settings => t("Настройки", "Settings"),
        }
    }

    /// Раздел, подстраницей которого является экран: в меню его нет, в заголовке —
    /// «Защита от угроз › Сканер».
    pub fn parent(self) -> Option<Screen> {
        match self {
            Screen::Scanner | Screen::Quarantine | Screen::ScanHistory | Screen::Feeds => Some(Screen::Protection),
            Screen::Firewall(_) => Some(Screen::Network),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Connection {
    Connecting,
    Online { daemon_version: String },
    Offline,
}

#[derive(Debug, Clone)]
pub struct Notice {
    pub text: SharedString,
    pub error: bool,
}

/// Что сейчас запрашивается — чтобы медленный демон не получал очередь одинаковых запросов.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Fetch {
    Status,
    Alerts,
    Processes,
    Details,
    Connections,
    Rules,
    Baseline,
    Autorun,
    Config,
    ScanJob,
    ScanHistory,
    ScannerInfo,
    Quarantine,
    Health,
    Signatures,
}

/// Путь программы и время изменения файла.
pub type SignatureKey = (PathBuf, Option<std::time::SystemTime>);

pub struct AppState {
    client: IpcClient,
    pub connection: Connection,
    pub status: Option<DaemonStatus>,
    pub alerts: Vec<SecurityAlert>,
    pub processes: Vec<ProcessRow>,
    /// История нагрузки для графика на «Главной», новые замеры в конце.
    pub load: VecDeque<LoadSample>,
    last_sample: Option<Instant>,
    pub details: Option<ProcessDetails>,
    pub selected_pid: Option<u32>,
    /// Тревога, открытая на вкладке «События».
    pub selected_alert: Option<Uuid>,
    pub connections: Vec<NetworkEvent>,
    pub rules: Vec<FirewallRuleInfo>,
    /// Брандмауэр Windows: `None` — ещё не опрошен, `Some(None)` — недоступен.
    pub firewall: Option<Option<FirewallState>>,
    /// Память и скорость сети машины — для процентов на «Процессах».
    pub system: crate::sysinfo::SystemInfo,
    firewall_polled: Option<Instant>,
    /// Действие, которое ждёт ответа на запрос прав администратора.
    pub firewall_pending: Option<crate::firewall::Request>,
    /// Программы с разрешёнными входящими подключениями. `None` — ещё не прочитаны.
    pub firewall_apps: Option<FirewallApps>,
    /// Программы, доступ которых меняли за этот сеанс, и в какой сети.
    pub firewall_touched: Vec<(PathBuf, crate::firewall::Profile)>,
    /// Подписи этих программ: проверяет служба, помним до изменения файла.
    pub firewall_signatures: HashMap<SignatureKey, SignatureStatus>,
    pub baseline: Vec<BaselineDiff>,
    /// Все записи автозагрузки (редактор); `None` — ещё не получены.
    pub autorun: Option<Vec<heimdall_core::AutorunItem>>,
    /// Записи, которые сейчас меняются (ключ записи): кнопки не нажимаются дважды.
    pub autorun_pending: HashSet<(heimdall_core::AutorunLocation, String)>,
    pub daemon_config: Option<DaemonConfig>,
    pub scan_job: Option<ScanJobStatus>,
    /// Журнал завершённых проверок, новые сначала (вкладка «Защита от угроз»).
    pub scan_history: Vec<ScanJobStatus>,
    pub scanner_info: Vec<ScannerModuleInfo>,
    /// Батареи, диски и драйверы; `None` — служба ещё не закончила первую проверку.
    pub device_health: Option<DeviceHealth>,
    /// Идёт проверка по кнопке «Проверить сейчас».
    pub health_refreshing: bool,
    /// Последняя проверка одного файла: путь и отчёт.
    pub file_report: Option<(PathBuf, MultiScanReport)>,
    pub quarantine: Vec<QuarantineEntry>,
    /// Последний разбор файла инспектором.
    pub inspection: Option<FileInspection>,
    /// `None` — сборка без фичи `sandbox`; `Some(Err)` — песочница недоступна (причина).
    pub sandbox: Option<Result<(), String>>,
    /// Ответы VirusTotal за сеанс (по хешу) и хеши, ждущие очереди.
    pub vt_results: HashMap<Sha256, VtVerdict>,
    pub vt_queued: HashSet<Sha256>,
    pub screen: Screen,
    pub ui_config: UiConfig,
    pub themes: ThemeRegistry,
    pub notice: Option<Notice>,
    in_flight: HashSet<Fetch>,
    window: Option<WindowHandle<MainView>>,
    #[cfg(windows)]
    tray: Option<crate::tray::Tray>,
}

impl AppState {
    pub fn new(ui_config: UiConfig, themes: ThemeRegistry, cx: &mut Context<Self>) -> Self {
        let (client, mut events) = IpcClient::start();

        cx.spawn(async move |this, cx| {
            while let Some(ev) = events.next().await {
                if this.update(cx, |s, cx| s.on_client_event(ev, cx)).is_err() {
                    break;
                }
            }
        })
        .detach();

        cx.spawn(async move |this, cx| {
            let mut tick: u64 = 0;
            loop {
                cx.background_executor().timer(REFRESH_EVERY).await;
                tick += 1;
                if this.update(cx, |s, cx| s.periodic(tick, cx)).is_err() {
                    break;
                }
            }
        })
        .detach();

        #[cfg(windows)]
        let tray = crate::tray::Tray::start(t("Heimdall — подключение к службе…", "Heimdall: connecting to the service…")).map(|(tray, mut rx)| {
            cx.spawn(async move |this, cx| {
                while let Some(ev) = rx.next().await {
                    let _ = this.update(cx, |s, cx| match ev {
                        crate::tray::TrayEvent::Open => s.show_window(cx),
                        crate::tray::TrayEvent::Quit => s.quit(cx),
                    });
                }
            })
            .detach();
            tray
        });

        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut state = Self::blank(client, ui_config, themes);
        #[cfg(windows)]
        {
            state.tray = tray;
        }
        state
    }

    /// Состояние без службы и значка в трее — для снимков экранов.
    #[cfg(feature = "shots")]
    pub fn offline(ui_config: UiConfig, themes: ThemeRegistry) -> Self {
        Self::blank(IpcClient::offline(), ui_config, themes)
    }

    fn blank(client: IpcClient, ui_config: UiConfig, themes: ThemeRegistry) -> Self {
        Self {
            client,
            connection: Connection::Connecting,
            status: None,
            alerts: Vec::new(),
            processes: Vec::new(),
            load: VecDeque::with_capacity(LOAD_HISTORY),
            last_sample: None,
            details: None,
            selected_pid: None,
            selected_alert: None,
            connections: Vec::new(),
            rules: Vec::new(),
            firewall: None,
            firewall_polled: None,
            firewall_pending: None,
            firewall_apps: None,
            firewall_touched: Vec::new(),
            firewall_signatures: HashMap::new(),
            system: crate::sysinfo::query(),
            baseline: Vec::new(),
            autorun: None,
            autorun_pending: HashSet::new(),
            daemon_config: None,
            scan_job: None,
            scan_history: Vec::new(),
            scanner_info: Vec::new(),
            device_health: None,
            health_refreshing: false,
            file_report: None,
            quarantine: Vec::new(),
            inspection: None,
            sandbox: sandbox_state(),
            vt_results: HashMap::new(),
            vt_queued: HashSet::new(),
            screen: Screen::Overview,
            ui_config,
            themes,
            notice: None,
            in_flight: HashSet::new(),
            window: None,
            #[cfg(windows)]
            tray: None,
        }
    }

    pub fn has_tray(&self) -> bool {
        #[cfg(windows)]
        return self.tray.is_some();
        #[cfg(not(windows))]
        false
    }

    pub fn theme(&self, system: Appearance) -> Theme {
        self.themes.resolve(&self.ui_config.theme, system)
    }

    pub fn scoring(&self) -> heimdall_core::config::ScoringConfig {
        self.daemon_config.as_ref().map(|c| c.scoring.clone()).unwrap_or_default()
    }

    // ───────────── Окно ─────────────

    pub fn show_window(&mut self, cx: &mut Context<Self>) {
        if let Some(handle) = self.window {
            let alive = handle.update(cx, |_, window, _| window.activate_window()).is_ok();
            if alive {
                return;
            }
        }
        let state = cx.entity();
        let bounds = Bounds::centered(None, size(px(1180.), px(760.)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            // Меньше этого вёрстка не помещается: таблицы теряют колонки.
            window_min_size: Some(size(px(crate::views::MIN_WINDOW_W), px(crate::views::MIN_WINDOW_H))),
            titlebar: Some(TitlebarOptions { title: Some("Heimdall".into()), ..Default::default() }),
            ..Default::default()
        };
        let opening = cx.open_window(options, move |window, cx| {
            let view = cx.new(|cx| MainView::new(state, window, cx));
            window.activate_window();
            view
        });
        cx.spawn(async move |this, cx| {
            if let Ok(handle) = opening.await {
                let _ = this.update(cx, |s, cx| {
                    s.window = Some(handle);
                    s.refresh(cx);
                });
            }
        })
        .detach();
    }

    /// Окно закрыто. Без трея закрытие окна завершает приложение.
    pub fn window_closed(&mut self, cx: &mut Context<Self>) {
        self.window = None;
        if !(self.ui_config.minimize_to_tray && self.has_tray()) {
            self.quit(cx);
        }
    }

    /// Выход: сначала убираем значок трея, потом завершаем приложение.
    pub fn quit(&mut self, cx: &mut Context<Self>) {
        #[cfg(windows)]
        drop(self.tray.take());
        cx.quit();
    }

    fn window_open(&self) -> bool {
        self.window.is_some()
    }

    // ───────────── Запросы ─────────────

    fn request(
        &mut self,
        req: ClientRequest,
        cx: &mut Context<Self>,
        done: impl FnOnce(&mut Self, Result<ResponseBody, ClientError>, &mut Context<Self>) + 'static,
    ) {
        let rx = self.client.request(req);
        cx.spawn(async move |this, cx| {
            let result = rx.await.unwrap_or(Err(ClientError::Disconnected));
            let _ = this.update(cx, |s, cx| {
                done(s, result, cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// Запрос данных экрана: не более одного одновременно на вид данных.
    fn fetch(
        &mut self,
        kind: Fetch,
        req: ClientRequest,
        cx: &mut Context<Self>,
        apply: impl FnOnce(&mut Self, ResponseBody) + 'static,
    ) {
        if !self.in_flight.insert(kind) {
            return;
        }
        self.request(req, cx, move |s, result, _| {
            s.in_flight.remove(&kind);
            if let Ok(body) = result {
                apply(s, body);
            }
        });
    }

    /// Действие пользователя: результат показывается строкой уведомления.
    fn act(&mut self, req: ClientRequest, ok_text: String, cx: &mut Context<Self>, after: impl FnOnce(&mut Self, &mut Context<Self>) + 'static) {
        self.request(req, cx, move |s, result, cx| {
            match result {
                Ok(_) => s.set_notice(ok_text, false),
                Err(e) => s.set_notice(describe_error(&e), true),
            }
            after(s, cx);
        });
    }

    pub fn set_notice(&mut self, text: impl Into<SharedString>, error: bool) {
        self.notice = Some(Notice { text: text.into(), error });
    }

    pub fn dismiss_notice(&mut self, cx: &mut Context<Self>) {
        self.notice = None;
        cx.notify();
    }

    fn periodic(&mut self, tick: u64, cx: &mut Context<Self>) {
        if self.connection == Connection::Offline {
            self.update_tray();
            return;
        }
        if self.window_open() {
            self.refresh(cx);
        } else if tick.is_multiple_of(5) {
            // Окно скрыто: только статус для подсказки трея.
            self.fetch(Fetch::Status, ClientRequest::GetStatus, cx, |s, b| {
                if let ResponseBody::Status(st) = b {
                    s.status = Some(st);
                    s.update_tray();
                }
            });
        }
    }

    /// Обновляет данные текущего экрана (и статус — он нужен везде).
    pub fn refresh(&mut self, cx: &mut Context<Self>) {
        self.fetch(Fetch::Status, ClientRequest::GetStatus, cx, |s, b| {
            if let ResponseBody::Status(st) = b {
                s.status = Some(st);
                s.update_tray();
            }
        });
        if self.daemon_config.is_none() {
            self.fetch(Fetch::Config, ClientRequest::GetConfig, cx, |s, b| {
                if let ResponseBody::Config(c) = b {
                    let mut c = *c;
                    localize_builtin_feeds(&mut c);
                    s.daemon_config = Some(c);
                }
            });
        }
        // Список процессов нужен всегда: из него строится график мониторинга.
        self.fetch_processes(cx);
        match self.screen {
            Screen::Overview => {
                self.poll_firewall(cx);
                // Итог последней проверки — для плитки «Сканер».
                if self.scan_job.is_none() {
                    self.fetch_scan_job(cx);
                }
            }
            Screen::Events | Screen::Feeds => {}
            // Ход и итог проверки — вверху страницы, число проверок — на плитке истории.
            Screen::Protection => {
                self.fetch_scan_job(cx);
                self.fetch_scan_history(cx);
            }
            Screen::ScanHistory => self.fetch_scan_history(cx),
            Screen::Processes => {
                self.system = crate::sysinfo::query();
                self.fetch_details(cx);
                // Для кнопки «Заблокировать / Разблокировать сеть».
                self.fetch_rules(cx);
            }
            Screen::Network => {
                self.poll_firewall(cx);
                self.fetch(Fetch::Connections, ClientRequest::ListConnections, cx, |s, b| {
                    if let ResponseBody::Connections(c) = b {
                        s.connections = c;
                    }
                });
                self.fetch_rules(cx);
            }
            Screen::Firewall(_) => self.poll_firewall(cx),
            Screen::Autorun => self.fetch_baseline(cx),
            Screen::Scanner => {
                // Ход проверки приходит событиями; запрос — на случай переподключения.
                self.fetch_scan_job(cx);
                self.fetch_scan_history(cx);
                if self.scanner_info.is_empty() {
                    self.fetch_scanner_info(cx);
                }
            }
            Screen::Quarantine => self.fetch_quarantine(cx),
            Screen::Health => self.fetch_device_health(cx),
            Screen::Settings => {}
        }
    }

    fn fetch_scan_history(&mut self, cx: &mut Context<Self>) {
        self.fetch(Fetch::ScanHistory, ClientRequest::ListScanHistory, cx, |s, b| {
            if let ResponseBody::ScanHistory(h) = b {
                s.scan_history = h;
            }
        });
    }

    /// Снимок из кеша службы: она сама проверяет раз в 15 минут.
    fn fetch_device_health(&mut self, cx: &mut Context<Self>) {
        self.fetch(Fetch::Health, ClientRequest::GetDeviceHealth { refresh: false }, cx, |s, b| {
            if let ResponseBody::DeviceHealth(Some(h)) = b {
                s.device_health = Some(*h);
            }
        });
    }

    /// Кнопка «Проверить сейчас»: служба собирает данные заново (не чаще раза в 30 с).
    pub fn refresh_device_health(&mut self, cx: &mut Context<Self>) {
        if self.health_refreshing {
            return;
        }
        self.health_refreshing = true;
        cx.notify();
        self.request(ClientRequest::GetDeviceHealth { refresh: true }, cx, |s, result, _| {
            s.health_refreshing = false;
            match result {
                Ok(ResponseBody::DeviceHealth(Some(h))) => s.device_health = Some(*h),
                Ok(_) => {}
                Err(e) => s.set_notice(describe_error(&e), true),
            }
        });
    }

    fn fetch_scan_job(&mut self, cx: &mut Context<Self>) {
        self.fetch(Fetch::ScanJob, ClientRequest::GetScanJob, cx, |s, b| {
            if let ResponseBody::ScanJob(j) = b {
                s.scan_job = j.map(|j| *j);
            }
        });
    }

    /// Снимки делаются на выдуманных данных: настоящий брандмауэр не опрашивается, даже
    /// когда тур переходит между экранами.
    #[cfg(feature = "shots")]
    pub fn freeze_firewall(&mut self) {
        self.firewall_polled = Some(Instant::now() + Duration::from_secs(24 * 3600));
    }

    /// Состояние брандмауэра Windows — не чаще раза в [`FIREWALL_POLL`], в фоновом потоке.
    fn poll_firewall(&mut self, cx: &mut Context<Self>) {
        if self.firewall_pending.is_some() || self.firewall_polled.is_some_and(|t| t.elapsed() < FIREWALL_POLL) {
            return;
        }
        self.firewall_polled = Some(Instant::now());
        // Список программ нужен только на экранах сети.
        let with_apps = matches!(self.screen, Screen::Network | Screen::Firewall(_));
        let task = cx.background_executor().spawn(async move { (crate::firewall::query(), with_apps.then(crate::firewall::apps::query)) });
        cx.spawn(async move |this, cx| {
            let (state, apps) = task.await;
            let _ = this.update(cx, |s, cx| {
                // Пока шёл опрос, началось изменение: оно само перечитает состояние.
                if s.firewall_pending.is_none() {
                    s.set_firewall(state, apps, cx);
                }
            });
        })
        .detach();
    }

    fn set_firewall(&mut self, state: Option<FirewallState>, apps: Option<Option<FirewallApps>>, cx: &mut Context<Self>) {
        if self.firewall != Some(state) {
            self.firewall = Some(state);
            cx.notify();
        }
        if let Some(apps) = apps
            && self.firewall_apps != apps
        {
            self.firewall_apps = apps;
            cx.notify();
        }
        self.fetch_firewall_signatures(cx);
    }

    /// Узнаёт у службы подписи программ, о которых ещё ничего не известно.
    fn fetch_firewall_signatures(&mut self, cx: &mut Context<Self>) {
        let keys: Vec<SignatureKey> = self
            .firewall_apps
            .iter()
            .flat_map(|l| &l.apps)
            .filter(|a| a.presence == Presence::Present)
            .map(|a| (a.path.clone(), a.modified))
            .filter(|k| !self.firewall_signatures.contains_key(k))
            .take(heimdall_core::ipc::MAX_SIGNATURE_PATHS)
            .collect();
        if keys.is_empty() || !self.in_flight.insert(Fetch::Signatures) {
            return;
        }
        let paths = keys.iter().map(|(p, _)| p.clone()).collect();
        self.request(ClientRequest::CheckSignatures { paths }, cx, move |s, result, cx| {
            s.in_flight.remove(&Fetch::Signatures);
            // Служба не ответила: программы показываем, честно говоря, что подпись не проверена.
            let mut found = match result {
                Ok(ResponseBody::Signatures(list)) => list,
                _ => Vec::new(),
            };
            found.resize(keys.len(), SignatureStatus::Unknown);
            s.firewall_signatures.extend(keys.into_iter().zip(found));
            s.fetch_firewall_signatures(cx);
        });
    }

    /// Меняет настройки брандмауэра Windows. Права администратора спрашивает сама Windows.
    pub fn change_firewall(&mut self, request: crate::firewall::Request, cx: &mut Context<Self>) {
        if self.firewall_pending.is_some() {
            return;
        }
        if let crate::firewall::Request::App { path, network, .. } = &request
            && !self.firewall_touched.iter().any(|(p, n)| p == path && n == network)
        {
            self.firewall_touched.push((path.clone(), *network));
        }
        self.firewall_pending = Some(request.clone());
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let result = crate::firewall::run(&request);
            (result, request, crate::firewall::query(), crate::firewall::apps::query())
        });
        cx.spawn(async move |this, cx| {
            let (result, request, state, apps) = task.await;
            let _ = this.update(cx, |s, cx| {
                (s.firewall_pending, s.firewall_polled) = (None, Some(Instant::now()));
                s.set_firewall(state, Some(apps), cx);
                match result {
                    Ok(true) => s.set_notice(request.done(), false),
                    Ok(false) => s.set_notice(t("Запрос прав администратора отклонён, ничего не изменилось", "The administrator rights request was declined; nothing changed"), false),
                    Err(e) => s.set_notice(e, true),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn fetch_scanner_info(&mut self, cx: &mut Context<Self>) {
        self.fetch(Fetch::ScannerInfo, ClientRequest::GetScannerInfo, cx, |s, b| {
            if let ResponseBody::ScannerInfo(i) = b {
                s.scanner_info = i;
            }
        });
    }

    fn fetch_processes(&mut self, cx: &mut Context<Self>) {
        self.fetch(Fetch::Processes, ClientRequest::ListProcesses, cx, |s, b| {
            if let ResponseBody::Processes(p) = b {
                s.processes = p;
                s.record_load();
            }
        });
    }

    fn record_load(&mut self) {
        let sample = LoadSample {
            cpu: self.processes.iter().map(|p| p.info.cpu_percent).sum::<f32>().clamp(0.0, 100.0),
            processes: self.processes.len() as u32,
            connections: self.processes.iter().map(|p| p.connection_count).sum(),
        };
        // Внеочередные запросы (переход между экранами) не растягивают шкалу времени.
        let fresh = self.last_sample.is_some_and(|t| t.elapsed() < REFRESH_EVERY.mul_f32(0.75));
        if fresh && let Some(last) = self.load.back_mut() {
            *last = sample;
            return;
        }
        if self.load.len() == LOAD_HISTORY {
            self.load.pop_front();
        }
        self.load.push_back(sample);
        self.last_sample = Some(Instant::now());
    }

    fn fetch_details(&mut self, cx: &mut Context<Self>) {
        let Some(pid) = self.selected_pid else { return };
        self.fetch(Fetch::Details, ClientRequest::GetProcessDetails { pid }, cx, move |s, b| {
            if let ResponseBody::ProcessDetails(d) = b
                && s.selected_pid == Some(pid)
            {
                s.details = Some(*d);
            }
        });
    }

    fn fetch_quarantine(&mut self, cx: &mut Context<Self>) {
        self.fetch(Fetch::Quarantine, ClientRequest::ListQuarantine, cx, |s, b| {
            if let ResponseBody::Quarantine(q) = b {
                s.quarantine = q;
            }
        });
    }

    fn fetch_baseline(&mut self, cx: &mut Context<Self>) {
        self.fetch(Fetch::Baseline, ClientRequest::GetBaselineDiff, cx, |s, b| {
            if let ResponseBody::Baseline(d) = b {
                s.baseline = d;
            }
        });
        self.fetch(Fetch::Autorun, ClientRequest::ListAutorun, cx, |s, b| {
            if let ResponseBody::Autorun(items) = b {
                s.autorun = Some(items);
            }
        });
    }

    fn fetch_alerts(&mut self, cx: &mut Context<Self>) {
        self.fetch(Fetch::Alerts, ClientRequest::ListAlerts { since: None, limit: 200 }, cx, |s, b| {
            if let ResponseBody::Alerts(a) = b {
                s.alerts = a;
            }
        });
    }

    // ───────────── Навигация и действия ─────────────

    pub fn navigate(&mut self, screen: Screen, cx: &mut Context<Self>) {
        if screen == Screen::Scanner && self.screen != Screen::Scanner {
            // Состояние модулей (ClamAV, базы) могло измениться — перечитываем при входе.
            self.scanner_info.clear();
        }
        self.screen = screen;
        self.notice = None;
        self.refresh(cx);
        cx.notify();
    }

    pub fn select_process(&mut self, pid: Option<u32>, cx: &mut Context<Self>) {
        if self.selected_pid == pid {
            return;
        }
        self.selected_pid = pid;
        self.details = None;
        self.fetch_details(cx);
        cx.notify();
    }

    pub fn select_alert(&mut self, id: Option<Uuid>, cx: &mut Context<Self>) {
        if self.selected_alert != id {
            self.selected_alert = id;
            cx.notify();
        }
    }

    pub fn open_alert(&mut self, id: Uuid, cx: &mut Context<Self>) {
        self.navigate(Screen::Events, cx);
        self.select_alert(Some(id), cx);
    }

    /// Отмечает прочитанными сразу несколько тревог («Прочитать все», автоматическое
    /// прочтение просмотренных). Запросы — по одному: так их понимает служба.
    pub fn acknowledge_many(&mut self, ids: Vec<Uuid>, cx: &mut Context<Self>) {
        for id in ids {
            if self.alerts.iter().any(|a| a.id == id && !a.acknowledged) {
                self.acknowledge(id, cx);
            }
        }
    }

    pub fn open_process(&mut self, pid: u32, cx: &mut Context<Self>) {
        self.navigate(Screen::Processes, cx);
        self.select_process(Some(pid), cx);
    }

    pub fn process_action(&mut self, pid: u32, action: ProcessAction, cx: &mut Context<Self>) {
        let verb = match action {
            ProcessAction::Freeze => t("заморожен", "frozen"),
            ProcessAction::Resume => t("возобновлён", "resumed"),
            ProcessAction::Kill => t("завершён", "ended"),
        };
        self.act(ClientRequest::ProcessAction { pid, action }, tr!("Процесс {pid} {verb}", "Process {pid} {verb}"), cx, |s, cx| {
            s.fetch_processes(cx);
            s.fetch_details(cx);
        });
    }

    pub fn acknowledge(&mut self, id: Uuid, cx: &mut Context<Self>) {
        self.request(ClientRequest::AcknowledgeAlert { id }, cx, move |s, result, cx| match result {
            Ok(_) => {
                if let Some(a) = s.alerts.iter_mut().find(|a| a.id == id) {
                    a.acknowledged = true;
                }
                if let Some(st) = s.status.as_mut() {
                    st.unacknowledged_alerts = st.unacknowledged_alerts.saturating_sub(1);
                }
                s.update_tray();
                cx.dismiss_system_notification(&id.to_string()).detach();
            }
            Err(e) => s.set_notice(describe_error(&e), true),
        });
    }

    pub fn block_remote(&mut self, ip: std::net::IpAddr, prefix: Option<u8>, cx: &mut Context<Self>) {
        let text = match prefix {
            Some(p) => tr!("Заблокировано: {ip}/{p}", "Blocked: {ip}/{p}"),
            None => tr!("Заблокировано: {ip}", "Blocked: {ip}"),
        };
        self.act(ClientRequest::BlockRemote { ip, prefix }, text, cx, |s, cx| {
            s.in_flight.remove(&Fetch::Rules);
            s.refresh(cx);
        });
    }

    pub fn unblock_remote(&mut self, ip: std::net::IpAddr, prefix: u8, cx: &mut Context<Self>) {
        self.act(ClientRequest::UnblockRemote { ip, prefix: Some(prefix) }, tr!("Разблокировано: {ip}/{prefix}", "Unblocked: {ip}/{prefix}"), cx, |s, cx| {
            s.refresh(cx)
        });
    }

    /// Правило фаервола для программы (кнопка «Заблокировать сеть» в панели процесса).
    pub fn app_blocked(&self, path: &std::path::Path) -> bool {
        self.rules.iter().any(|r| r.app.as_deref().is_some_and(|p| p.as_os_str().eq_ignore_ascii_case(path.as_os_str())))
    }

    pub fn block_app(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let text = tr!("Сеть программы «{}» заблокирована", "Network blocked for \"{}\"", file_name(&path));
        self.act(ClientRequest::BlockApp { path }, text, cx, |s, cx| {
            s.in_flight.remove(&Fetch::Rules);
            s.fetch_rules(cx);
        });
    }

    pub fn unblock_app(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let text = tr!("Сеть программы «{}» разблокирована", "Network unblocked for \"{}\"", file_name(&path));
        self.act(ClientRequest::UnblockApp { path }, text, cx, |s, cx| {
            s.in_flight.remove(&Fetch::Rules);
            s.fetch_rules(cx);
        });
    }

    fn fetch_rules(&mut self, cx: &mut Context<Self>) {
        self.fetch(Fetch::Rules, ClientRequest::ListFirewallRules, cx, |s, b| {
            if let ResponseBody::FirewallRules(r) = b {
                s.rules = r;
            }
        });
    }

    // ───────────── Сканер ─────────────

    pub fn scan_running(&self) -> bool {
        self.scan_job.as_ref().is_some_and(|j| j.state.is_active())
    }

    pub fn start_scan(&mut self, target: ScanTarget, cx: &mut Context<Self>) {
        self.request(ClientRequest::StartScan { target }, cx, |s, result, _| match result {
            Ok(ResponseBody::ScanJob(Some(job))) => {
                s.scan_job = Some(*job);
                s.notice = None;
            }
            Ok(_) => {}
            Err(e) => s.set_notice(describe_error(&e), true),
        });
    }

    pub fn cancel_scan(&mut self, cx: &mut Context<Self>) {
        self.act(ClientRequest::CancelScan, t("Проверка остановлена", "Scan stopped").into(), cx, |_, _| {});
    }

    /// Проверяет один файл и показывает отчёт (экран «Сканер» или детали процесса).
    pub fn scan_file(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let name = path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned());
        self.set_notice(tr!("Проверка «{name}»…", "Scanning \"{name}\"…"), false);
        cx.notify();
        let req = ClientRequest::ScanFile { path: path.clone() };
        self.request(req, cx, move |s, result, cx| match result {
            Ok(ResponseBody::ScanReport(report)) => {
                let (d, m) = report.detection_ratio();
                let unchecked = report.archive.as_ref().filter(|a| !a.complete());
                let verdict = if d > 0 {
                    tr!("сработало {d} из {m} модулей", "{d} of {m} modules triggered")
                } else if let Some(a) = unchecked {
                    // Непрочитанное содержимое — не «чисто».
                    tr!("угроз не найдено, но архив проверен не полностью: {}", "no threats found, but the archive was not fully checked: {}", a.summary())
                } else if report.genuine {
                    t("чисто: файл подписан Microsoft и не изменён", "clean: the file is signed by Microsoft and unmodified").into()
                } else {
                    tr!("чисто, {m} из {m} модулей", "clean, {m} of {m} modules")
                };
                s.set_notice(tr!("«{name}»: {verdict}", "\"{name}\": {verdict}"), d > 0 || unchecked.is_some());
                s.file_report = Some((path, *report));
                // Детали процесса покажут свежий отчёт.
                s.fetch_details(cx);
            }
            Ok(_) => {}
            Err(e) => s.set_notice(describe_error(&e), true),
        });
    }

    /// Проверяет файл или папку. Файл можно и во время другой проверки, папка ждёт её конца.
    pub fn scan_path(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if !path.is_dir() {
            self.scan_file(path, cx);
        } else if self.scan_running() {
            self.set_notice(t("Проверка уже идёт. Папку можно проверить, когда она закончится", "A scan is already running. The folder can be scanned after it finishes"), true);
            cx.notify();
        } else {
            self.start_scan(ScanTarget::Path(path), cx);
        }
    }

    /// Системный диалог выбора файла или папки, затем проверка.
    pub fn pick_and_scan(&mut self, folder: bool, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: !folder,
            directories: folder,
            multiple: false,
            prompt: Some(if folder { t("Проверить папку", "Scan folder").into() } else { t("Проверить файл", "Scan file").into() }),
        });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = rx.await else { return };
            let Some(path) = paths.into_iter().next() else { return };
            let _ = this.update(cx, |s, cx| {
                // Ход проверки и отчёт — на странице проверки.
                s.navigate(Screen::Scanner, cx);
                if folder {
                    s.start_scan(ScanTarget::Path(path), cx);
                } else {
                    s.scan_file(path, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    // ───────────── Карантин ─────────────

    pub fn quarantine_file(&mut self, path: PathBuf, alert_id: Option<Uuid>, cx: &mut Context<Self>) {
        let name = file_name(&path);
        self.request(ClientRequest::QuarantineFile { path: path.clone(), alert_id }, cx, move |s, result, cx| {
            match result {
                Ok(_) => {
                    s.set_notice(tr!("«{name}» перемещён в карантин", "\"{name}\" moved to quarantine"), false);
                    if let Some(id) = alert_id
                        && let Some(a) = s.alerts.iter_mut().find(|a| a.id == id)
                    {
                        a.acknowledged = true;
                    }
                    // Убранный файл больше не показываем как находку.
                    if s.file_report.as_ref().is_some_and(|(p, _)| *p == path) {
                        s.file_report = None;
                    }
                    if let Some(job) = s.scan_job.as_mut() {
                        job.findings.retain(|f| f.path != path);
                    }
                }
                Err(e) => s.set_notice(describe_error(&e), true),
            }
            s.fetch_quarantine(cx);
        });
    }

    pub fn restore_quarantine(&mut self, id: Uuid, cx: &mut Context<Self>) {
        self.request(ClientRequest::RestoreQuarantine { id }, cx, |s, result, cx| {
            match result {
                Ok(ResponseBody::Quarantine(e)) => {
                    let path = e.first().map(|e| e.original_path.display().to_string()).unwrap_or_default();
                    s.set_notice(tr!("Файл восстановлен: {path}", "File restored: {path}"), false);
                }
                Ok(_) => {}
                Err(e) => s.set_notice(describe_error(&e), true),
            }
            s.fetch_quarantine(cx);
        });
    }

    pub fn delete_quarantine(&mut self, id: Uuid, cx: &mut Context<Self>) {
        self.act(ClientRequest::DeleteQuarantine { id }, t("Файл удалён навсегда", "File deleted permanently").into(), cx, |s, cx| s.fetch_quarantine(cx));
    }

    // ───────────── Инспектор, отчёт, песочница ─────────────

    /// Разбирает файл и показывает результат на экране «Сканер».
    pub fn inspect_file(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.request(ClientRequest::InspectFile { path }, cx, |s, result, _| match result {
            Ok(ResponseBody::Inspection(i)) => {
                s.inspection = Some(*i);
                s.screen = Screen::Scanner;
            }
            Ok(_) => {}
            Err(e) => s.set_notice(describe_error(&e), true),
        });
    }

    /// Отчёт по проинспектированному файлу из всего, что о нём известно за сеанс.
    pub fn build_report(&self) -> Option<FileReport> {
        let i = self.inspection.as_ref()?;
        let mut r = FileReport::new(i.path.clone(), i.sha256, format!("Heimdall {}", env!("CARGO_PKG_VERSION")), Timestamp::now());
        r.inspection = Some(i.clone());
        let same = |p: &std::path::Path| p == i.path.as_path();
        r.scan = self
            .file_report
            .iter()
            .filter(|(p, rep)| same(p) && rep.sha256 == i.sha256)
            .map(|(_, rep)| rep.clone())
            .chain(self.scan_job.iter().flat_map(|j| &j.findings).filter(|f| f.report.sha256 == i.sha256).map(|f| f.report.clone()))
            .chain(self.details.iter().filter_map(|d| d.scan.clone()).filter(|rep| rep.sha256 == i.sha256))
            .next();
        r.virustotal = self
            .vt_results
            .get(&i.sha256)
            .cloned()
            .or_else(|| self.details.as_ref().and_then(|d| d.vt.clone()).filter(|v| v.sha256 == i.sha256));
        if let Some(d) = self.details.as_ref().filter(|d| d.info.sha256 == Some(i.sha256)) {
            r.process = Some(d.info.clone());
            r.risk = Some(d.assessment.clone());
        }
        Some(r)
    }

    /// Сохраняет отчёт туда, куда укажет пользователь (файл пишет UI от его имени).
    pub fn export_report(&mut self, format: ExportFormat, cx: &mut Context<Self>) {
        let Some(report) = self.build_report() else { return };
        let ext = match format {
            ExportFormat::Html => "html",
            ExportFormat::Markdown => "md",
            ExportFormat::Json => "json",
        };
        let name = report.suggested_name(ext);
        let dir = std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("Documents")).unwrap_or_default();
        let rx = cx.prompt_for_new_path(&dir, Some(&name));
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(path))) = rx.await else { return };
            let text = match format {
                ExportFormat::Html => Ok(report.to_html()),
                ExportFormat::Markdown => Ok(report.to_markdown()),
                ExportFormat::Json => report.to_json().map_err(|e| e.to_string()),
            };
            let result = text.and_then(|t| std::fs::write(&path, t).map_err(|e| e.to_string()));
            let _ = this.update(cx, |s, cx| {
                match result {
                    Ok(()) => s.set_notice(tr!("Отчёт сохранён: {}", "Report saved: {}", path.display()), false),
                    Err(e) => s.set_notice(tr!("Не удалось сохранить отчёт: {e}", "Failed to save the report: {e}"), true),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Запуск в Песочнице Windows от имени пользователя (только сборка с фичей `sandbox`).
    #[cfg(all(feature = "sandbox", windows))]
    pub fn run_in_sandbox(&mut self, path: PathBuf, sha256: Sha256, cx: &mut Context<Self>) {
        use heimdall_core::sandbox::{SandboxNetwork, SandboxRequest, SandboxRunner};
        let name = file_name(&path);
        self.set_notice(tr!("«{name}» запускается в песочнице…", "Starting \"{name}\" in the sandbox…"), false);
        cx.notify();
        let req = SandboxRequest { sample: path, sha256, network: SandboxNetwork::Disabled, timeout: SANDBOX_TIMEOUT };
        let task = cx.background_executor().spawn(async move { crate::sandbox::WindowsSandboxRunner::new().run(&req) });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |s, cx| {
                match result {
                    Ok(r) => s.set_notice(tr!("Песочница: {}", "Sandbox: {}", r.observations.last().cloned().unwrap_or_default()), false),
                    Err(e) => s.set_notice(tr!("Песочница: {e}", "Sandbox: {e}"), true),
                }
                cx.notify();
            });
        })
        .detach();
    }

    #[cfg(not(all(feature = "sandbox", windows)))]
    pub fn run_in_sandbox(&mut self, _path: PathBuf, _sha256: Sha256, _cx: &mut Context<Self>) {}

    // ───────────── VirusTotal ─────────────

    pub fn vt_enabled(&self) -> bool {
        self.status.as_ref().is_some_and(|s| s.vt.enabled && s.vt.key_set)
    }

    /// Проверка хеша: ответ сразу либо «в очереди» (нет сети или лимит).
    pub fn vt_check(&mut self, sha256: Sha256, cx: &mut Context<Self>) {
        self.request(ClientRequest::VtCheckHash { sha256 }, cx, move |s, result, cx| {
            match result {
                Ok(ResponseBody::Vt(v)) => {
                    s.vt_queued.remove(&sha256);
                    s.vt_results.insert(sha256, v);
                }
                Ok(ResponseBody::VtQueued) => {
                    s.vt_queued.insert(sha256);
                    s.set_notice(t("VirusTotal сейчас недоступен или лимит исчерпан: хеш в очереди, результат придёт тревогой", "VirusTotal is unavailable or the quota is used up: the hash is queued and the result will arrive as an event"), false);
                }
                Ok(_) => {}
                Err(e) => s.set_notice(describe_error(&e), true),
            }
            s.fetch_details(cx);
        });
    }

    pub fn vt_submit(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let name = file_name(&path);
        self.set_notice(tr!("Отправка «{name}» в VirusTotal…", "Uploading \"{name}\" to VirusTotal…"), false);
        cx.notify();
        self.act(
            ClientRequest::VtSubmitFile { path, user_confirmed: true },
            tr!("«{name}» отправлен в VirusTotal; результат анализа придёт тревогой через несколько минут", "\"{name}\" was uploaded to VirusTotal; the analysis result will arrive as an event in a few minutes"),
            cx,
            |_, _| {},
        );
    }

    /// Изменение настроек службы (с правами администратора).
    pub fn update_daemon_config(
        &mut self,
        text: impl Into<String>,
        cx: &mut Context<Self>,
        change: impl FnOnce(&mut heimdall_core::config::DaemonConfig),
    ) {
        let Some(mut cfg) = self.daemon_config.clone() else { return };
        change(&mut cfg);
        self.act(ClientRequest::SetConfig(Box::new(cfg)), text.into(), cx, |s, cx| {
            s.daemon_config = None;
            s.in_flight.remove(&Fetch::Status);
            s.refresh(cx);
        });
    }

    pub fn set_vt_enabled(&mut self, enabled: bool, cx: &mut Context<Self>) {
        let Some(mut cfg) = self.daemon_config.clone() else { return };
        cfg.virustotal.enabled = enabled;
        let text = if enabled { t("VirusTotal включён", "VirusTotal turned on") } else { t("VirusTotal выключен", "VirusTotal turned off") };
        self.act(ClientRequest::SetConfig(Box::new(cfg)), text.into(), cx, |s, cx| {
            s.daemon_config = None;
            s.in_flight.remove(&Fetch::Status);
            s.refresh(cx);
        });
    }

    /// Очистка журнала событий. Служба оставит в нём запись об очистке.
    pub fn clear_alerts(&mut self, cx: &mut Context<Self>) {
        self.act(ClientRequest::ClearAlerts, t("История событий очищена", "Event history cleared").into(), cx, |s, cx| {
            s.selected_alert = None;
            s.in_flight.remove(&Fetch::Alerts);
            s.in_flight.remove(&Fetch::Status);
            s.fetch_alerts(cx);
            s.refresh(cx);
        });
    }

    /// Очистка журнала проверок; итог последней проверки забывается вместе с ним.
    pub fn clear_scan_history(&mut self, cx: &mut Context<Self>) {
        self.act(ClientRequest::ClearScanHistory, t("История проверок очищена", "Scan history cleared").into(), cx, |s, cx| {
            s.scan_history.clear();
            if s.scan_job.as_ref().is_some_and(|j| !j.state.is_active()) {
                s.scan_job = None;
            }
            s.in_flight.remove(&Fetch::ScanHistory);
            s.fetch_scan_history(cx);
        });
    }

    /// Включить, выключить или удалить запись автозагрузки.
    pub fn edit_autorun(&mut self, entry: &heimdall_core::AutorunEntry, action: heimdall_core::AutorunAction, cx: &mut Context<Self>) {
        use heimdall_core::AutorunAction;
        let key = entry.key();
        if !self.autorun_pending.insert(key.clone()) {
            return;
        }
        let leaf = crate::format::task_leaf(entry.display_name()).to_owned();
        let ok = match action {
            AutorunAction::Enable => tr!("«{leaf}» снова запускается при входе", "\"{leaf}\" runs at sign-in again"),
            AutorunAction::Disable => tr!("«{leaf}» больше не запускается при входе", "\"{leaf}\" no longer runs at sign-in"),
            AutorunAction::Delete => tr!("«{leaf}» убрана из автозагрузки", "\"{leaf}\" removed from autorun"),
        };
        let req = ClientRequest::EditAutorun { location: entry.location.clone(), name: entry.name.clone(), action };
        cx.notify();
        self.act(req, ok, cx, move |s, cx| {
            s.autorun_pending.remove(&key);
            s.in_flight.remove(&Fetch::Autorun);
            s.in_flight.remove(&Fetch::Baseline);
            s.fetch_baseline(cx);
        });
    }

    /// Скрывает показанные изменения автозагрузки (эталон не меняется).
    pub fn clear_autorun_history(&mut self, cx: &mut Context<Self>) {
        self.act(ClientRequest::ClearAutorunHistory, t("История автозагрузки очищена", "Autorun history cleared").into(), cx, |s, cx| {
            s.baseline.clear();
            s.in_flight.remove(&Fetch::Baseline);
            s.fetch_baseline(cx);
        });
    }

    pub fn accept_baseline(&mut self, cx: &mut Context<Self>) {
        self.act(ClientRequest::AcceptBaseline, t("Текущая автозагрузка принята как эталон", "Current autorun accepted as the baseline").into(), cx, |s, cx| {
            s.fetch_baseline(cx)
        });
    }

    pub fn update_feeds(&mut self, cx: &mut Context<Self>) {
        self.act(ClientRequest::UpdateFeedsNow, t("Обновление фидов запущено", "Feed update started").into(), cx, |_, _| {});
    }

    fn feed_name(&self, id: &str) -> String {
        self.daemon_config
            .as_ref()
            .and_then(|c| c.feeds.sources.iter().find(|s| s.id == id))
            .map_or_else(|| id.to_owned(), |s| s.name.clone())
    }

    pub fn set_feed_enabled(&mut self, id: String, enabled: bool, cx: &mut Context<Self>) {
        let name = self.feed_name(&id);
        let text = if enabled { tr!("«{name}» включён", "\"{name}\" turned on") } else { tr!("«{name}» выключен, его записи удалены", "\"{name}\" turned off, its records removed") };
        self.update_daemon_config(text, cx, |d| {
            if let Some(s) = d.feeds.sources.iter_mut().find(|s| s.id == id) {
                s.enabled = enabled;
            }
        });
    }

    pub fn add_feed(&mut self, source: heimdall_core::config::FeedSource, cx: &mut Context<Self>) {
        let text = tr!("Источник «{}» добавлен, загрузка начнётся в течение минуты", "Source \"{}\" added; the download starts within a minute", source.name);
        self.update_daemon_config(text, cx, |d| d.feeds.sources.push(source));
    }

    pub fn remove_feed(&mut self, id: String, cx: &mut Context<Self>) {
        let text = tr!("Источник «{}» удалён", "Source \"{}\" removed", self.feed_name(&id));
        self.update_daemon_config(text, cx, |d| d.feeds.sources.retain(|s| s.id != id || s.builtin));
    }

    /// Офлайн-импорт: системный диалог выбора файла, затем проверка и применение службой.
    pub fn pick_and_import_feed(&mut self, source_id: String, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(t("Импортировать", "Import").into()),
        });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = rx.await else { return };
            let Some(path) = paths.into_iter().next() else { return };
            let _ = this.update(cx, |s, cx| s.import_feed(source_id, path, cx));
        })
        .detach();
    }

    pub fn import_feed(&mut self, source_id: String, path: PathBuf, cx: &mut Context<Self>) {
        let name = self.feed_name(&source_id);
        self.set_notice(tr!("«{name}»: проверка файла…", "\"{name}\": checking the file…"), false);
        cx.notify();
        self.request(ClientRequest::ImportFeedFile { source_id, path }, cx, move |s, result, cx| {
            match result {
                Ok(ResponseBody::FeedImported { items }) => {
                    s.set_notice(tr!("«{name}»: загружено из файла — {}", "\"{name}\": loaded from file: {}", crate::format::count(items)), false)
                }
                Ok(_) => {}
                Err(e) => s.set_notice(describe_error(&e), true),
            }
            s.in_flight.remove(&Fetch::Status);
            s.refresh(cx);
        });
    }

    pub fn set_feed_key(&mut self, source_id: String, key: String, cx: &mut Context<Self>) {
        let text = if key.is_empty() { tr!("Ключ «{source_id}» удалён", "Key \"{source_id}\" removed") } else { tr!("Ключ «{source_id}» сохранён", "Key \"{source_id}\" saved") };
        self.act(ClientRequest::SetFeedAuthKey { source_id, key: SecretString::new(key) }, text, cx, |_, _| {});
    }

    pub fn set_vt_key(&mut self, key: String, cx: &mut Context<Self>) {
        let text = if key.is_empty() { t("Ключ VirusTotal удалён", "VirusTotal key removed") } else { t("Ключ VirusTotal сохранён", "VirusTotal key saved") };
        self.act(ClientRequest::VtSetApiKey { api_key: SecretString::new(key) }, text.into(), cx, |_, _| {});
    }

    /// Язык интерфейса: применяется сразу ко всем окнам и уведомлениям и передаётся
    /// службе, чтобы её тревоги и ответы шли на том же языке.
    pub fn set_language(&mut self, pref: heimdall_core::i18n::LanguagePref, cx: &mut Context<Self>) {
        self.update_ui_config(cx, |u| u.language = pref);
        let lang = pref.resolve();
        heimdall_core::i18n::set(lang);
        if let Some(c) = &mut self.daemon_config {
            localize_builtin_feeds(c);
        }
        self.update_tray();
        if matches!(self.connection, Connection::Online { .. }) {
            self.request(ClientRequest::SetLanguage { lang }, cx, |s, result, cx| {
                // Списки модулей и баз приходят от службы уже переведёнными.
                if result.is_ok() {
                    s.refresh(cx);
                }
            });
        }
        cx.refresh_windows();
    }

    pub fn update_ui_config(&mut self, cx: &mut Context<Self>, change: impl FnOnce(&mut UiConfig)) {
        change(&mut self.ui_config);
        if let Err(e) = crate::config::save(&self.ui_config) {
            self.set_notice(tr!("Не удалось сохранить настройки: {e}", "Failed to save settings: {e}"), true);
        }
        cx.notify();
    }

    // ───────────── События демона ─────────────

    fn on_client_event(&mut self, ev: ClientEvent, cx: &mut Context<Self>) {
        match ev {
            ClientEvent::Connected { daemon_version } => {
                self.connection = Connection::Online { daemon_version };
                self.in_flight.clear();
                self.daemon_config = None;
                self.fetch_alerts(cx);
                self.refresh(cx);
            }
            ClientEvent::Disconnected => {
                self.connection = Connection::Offline;
                // Счётчики и списки устарели: служба могла перезапуститься с другими данными.
                self.status = None;
                self.update_tray();
            }
            ClientEvent::Daemon(ev) => self.on_daemon_event(ev, cx),
        }
        cx.notify();
    }

    fn on_daemon_event(&mut self, ev: DaemonEvent, cx: &mut Context<Self>) {
        match ev {
            DaemonEvent::Alert(alert) => {
                let alert = *alert;
                // Повторная находка заменяет прежнюю строку о том же файле.
                let same = |a: &SecurityAlert| a.id == alert.id || (alert.dedup_key.is_scan() && a.dedup_key == alert.dedup_key);
                let replaced = self.alerts.iter().filter(|a| same(a) && !a.acknowledged).count() as u32;
                self.alerts.retain(|a| !same(a));
                if let Some(st) = self.status.as_mut() {
                    st.unacknowledged_alerts = st.unacknowledged_alerts.saturating_sub(replaced);
                }
                if !alert.acknowledged {
                    self.notify_alert(&alert, cx);
                    if let Some(st) = self.status.as_mut() {
                        st.unacknowledged_alerts += 1;
                    }
                }
                self.alerts.insert(0, alert);
                self.alerts.truncate(MAX_ALERTS);
                self.update_tray();
            }
            DaemonEvent::AlertUpdated { id, count, last_seen, escalated_to } => {
                if let Some(a) = self.alerts.iter_mut().find(|a| a.id == id) {
                    a.count = count;
                    a.last_seen = last_seen;
                    if let Some(sev) = escalated_to {
                        a.severity = sev;
                        let a = a.clone();
                        // Эскалация — повод показать уведомление снова (тот же тег заменит старое).
                        self.notify_alert(&a, cx);
                    }
                }
            }
            DaemonEvent::FeedUpdated(feed) => {
                if let Some(st) = self.status.as_mut() {
                    match st.feeds.iter_mut().find(|f| f.source_id == feed.source_id) {
                        Some(f) => *f = feed,
                        None => st.feeds.push(feed),
                    }
                }
            }
            DaemonEvent::BaselineChanged(_) => {
                if self.screen == Screen::Autorun {
                    self.fetch_baseline(cx);
                }
            }
            DaemonEvent::Resources(r) => {
                if let Some(st) = self.status.as_mut() {
                    st.resources = r;
                }
            }
            DaemonEvent::ScanProgress(job) => {
                let finished = !job.state.is_active() && self.scan_running();
                if finished {
                    self.notify_scan_finished(&job, cx);
                    // Базы могли обновиться за время проверки.
                    self.scanner_info.clear();
                }
                self.scan_job = Some(*job);
                if finished {
                    // Проверка могла снять прежние тревоги.
                    self.fetch_alerts(cx);
                }
            }
        }
    }

    /// Итог проверки, если окно закрыто (находки сами приходят тревогами).
    fn notify_scan_finished(&self, job: &ScanJobStatus, cx: &mut Context<Self>) {
        if self.window_open() || job.state != ScanJobState::Completed || job.findings_total > 0 {
            return;
        }
        let mut body = tr!("Проверено файлов: {}. Угроз не найдено.", "Files scanned: {}. No threats found.", job.scanned);
        if job.unchecked_total > 0 {
            body.push(' ');
            body.push_str(&tr!("Архивов, проверенных не полностью: {}.", "Archives not fully checked: {}.", job.unchecked_total));
        }
        cx.show_system_notification(SystemNotification {
            tag: format!("scan-{}", job.id).into(),
            title: t("Проверка завершена", "Scan finished").into(),
            body: body.into(),
            actions: Vec::new(),
        });
    }

    fn update_tray(&self) {
        #[cfg(windows)]
        if let Some(tray) = &self.tray {
            tray.set_tooltip(&tray_tooltip(&self.connection, self.status.as_ref()));
        }
    }

    // ───────────── Уведомления ─────────────

    fn notify_alert(&self, alert: &SecurityAlert, cx: &mut Context<Self>) {
        if alert.severity < self.ui_config.toast_min_severity {
            return;
        }
        cx.show_system_notification(alert_notification(alert));
    }

    pub fn on_notification(&mut self, response: SystemNotificationResponse, cx: &mut Context<Self>) {
        let Ok(id) = Uuid::parse_str(&response.tag) else { return };
        let alert = self.alerts.iter().find(|a| a.id == id).cloned();
        match (response.action_id.as_deref(), alert) {
            (Some("freeze"), Some(alert)) => {
                let Some(pid) = alert.pid else { return };
                let window_open = self.window_open();
                self.request(ClientRequest::ProcessAction { pid, action: ProcessAction::Freeze }, cx, move |s, result, cx| {
                    let (text, error) = match result {
                        Ok(_) => (tr!("Процесс {pid} заморожен. Решите, что с ним делать, в разделе «Процессы».", "Process {pid} is frozen. Decide what to do with it in Processes."), false),
                        Err(e) => (tr!("Не удалось заморозить процесс {pid}: {}", "Failed to freeze process {pid}: {}", describe_error(&e)), true),
                    };
                    if window_open {
                        s.set_notice(text, error);
                    } else {
                        cx.show_system_notification(SystemNotification {
                            tag: format!("{id}-result").into(),
                            title: if error { t("Действие не выполнено", "Action failed") } else { t("Процесс заморожен", "Process frozen") }.into(),
                            body: text.into(),
                            actions: vec![],
                        });
                    }
                });
            }
            _ => {
                self.show_window(cx);
                self.open_alert(id, cx);
            }
        }
    }
}

/// Уведомление о тревоге. «Завершить» здесь сознательно нет: необратимое действие —
/// только в окне, с подтверждением. Заморозка обратима.
fn alert_notification(alert: &SecurityAlert) -> SystemNotification {
    let mut actions = vec![SystemNotificationAction { id: "open".into(), label: t("Открыть", "Open").into() }];
    if alert.pid.is_some() && alert.actions.contains(&AlertAction::Freeze) {
        actions.push(SystemNotificationAction { id: "freeze".into(), label: t("Заморозить", "Freeze").into() });
    }
    let mut body = alert.details.clone();
    if let Some(score) = alert.risk_score {
        body = tr!("Риск {score}. {body}", "Risk {score}. {body}");
    }
    SystemNotification {
        tag: alert.id.to_string().into(),
        title: format!("{}: {}", crate::format::severity(alert.severity), alert.title).into(),
        body: body.into(),
        actions,
    }
}

fn tray_tooltip(conn: &Connection, status: Option<&DaemonStatus>) -> String {
    match (conn, status) {
        (Connection::Offline, _) => t("Heimdall — служба недоступна", "Heimdall: service unavailable").into(),
        (Connection::Connecting, _) | (_, None) => t("Heimdall — подключение…", "Heimdall: connecting…").into(),
        (Connection::Online { .. }, Some(st)) => {
            let state = if st.protection_active { t("защита активна", "protection active") } else { t("защита выключена", "protection off") };
            match st.unacknowledged_alerts {
                0 => format!("Heimdall — {state}"),
                n => tr!("Heimdall — {state}, тревог: {n}", "Heimdall: {state}, alerts: {n}"),
            }
        }
    }
}

pub fn describe_error(e: &ClientError) -> String {
    match e {
        ClientError::Daemon(IpcError::PermissionDenied { required: Privilege::Admin }) => {
            t("Нужны права администратора: запустите Heimdall от имени администратора", "Administrator rights are required: run Heimdall as administrator").into()
        }
        ClientError::Daemon(IpcError::PermissionDenied { .. }) => {
            t("Недостаточно прав: служба разрешает это действие только для ваших процессов", "Insufficient rights: the service allows this only for your own processes").into()
        }
        ClientError::Daemon(IpcError::NotImplemented) => t("Эта функция ещё не реализована в службе", "This feature is not implemented in the service yet").into(),
        ClientError::Disconnected => t("Нет связи со службой Heimdall", "No connection to the Heimdall service").into(),
        ClientError::Protocol(what) => tr!("Ошибка протокола: {what}", "Protocol error: {what}"),
        ClientError::Daemon(other) => other.to_string(),
    }
}

/// Время, видимое пользователю «сейчас» (для «5 мин назад»).
pub fn now() -> Timestamp {
    Timestamp::now()
}

struct AppGlobal(#[allow(dead_code)] gpui::Entity<AppState>);

impl gpui::Global for AppGlobal {}

/// `start_in_tray` — запуск при входе в Windows: только значок в трее, окно по клику.
pub fn run(ui_config: UiConfig, themes: ThemeRegistry, start_in_tray: bool) {
    // Выход решаем сами (`window_closed`): по умолчанию gpui на Windows завершает
    // приложение с закрытием последнего окна, и трей бы не работал.
    gpui_platform::application().with_assets(crate::icons::Assets).with_quit_mode(gpui::QuitMode::Explicit).run(move |cx: &mut App| {
        cx.set_app_identity(APP_ID, "Heimdall");
        let state = cx.new(|cx| AppState::new(ui_config, themes, cx));
        // Состояние живёт до выхода, а не до закрытия окна: трей и подписка на события
        // должны работать и со свёрнутым в трей интерфейсом.
        cx.set_global(AppGlobal(state.clone()));
        let weak = state.downgrade();
        cx.on_system_notification_response(move |response, cx| {
            let _ = weak.update(cx, |s, cx| s.on_notification(response, cx));
        });
        #[cfg(windows)]
        crate::single_instance::listen(state.downgrade(), cx);
        state.update(cx, |s, cx| {
            // Без трея окно — единственный способ увидеть приложение.
            if !(start_in_tray && s.has_tray()) {
                s.show_window(cx);
            }
        });
    });
}

/// Названия встроенных источников задаёт код: служба сохраняет их на своём языке,
/// а интерфейс показывает на текущем.
fn localize_builtin_feeds(cfg: &mut heimdall_core::config::DaemonConfig) {
    let defaults = heimdall_core::config::FeedSource::builtin_defaults();
    for s in cfg.feeds.sources.iter_mut().filter(|s| s.builtin) {
        if let Some(d) = defaults.iter().find(|d| d.id == s.id) {
            s.name.clone_from(&d.name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heimdall_core::alert::{AlertKind, DedupKey, Severity};

    fn alert(actions: Vec<AlertAction>, pid: Option<u32>) -> SecurityAlert {
        let now = Timestamp::from_millis(0);
        SecurityAlert {
            id: Uuid::nil(),
            severity: Severity::Critical,
            kind: AlertKind::PotentialMiner,
            title: "xmrig".into(),
            details: "пул".into(),
            dedup_key: DedupKey::Custom("k".into()),
            pid,
            process_path: None,
            remote: None,
            sha256: None,
            risk_score: Some(90),
            rule_ids: vec![],
            actions,
            first_seen: now,
            last_seen: now,
            count: 1,
            acknowledged: false,
        }
    }

    #[test]
    fn notification_never_offers_kill() {
        let n = alert_notification(&alert(vec![AlertAction::Freeze, AlertAction::Kill], Some(42)));
        let ids: Vec<_> = n.actions.iter().map(|a| a.id.to_string()).collect();
        assert_eq!(ids, ["open", "freeze"]);
        assert_eq!(n.title.as_ref(), "Критично: xmrig");
        assert!(n.body.starts_with("Риск 90."));
    }

    #[test]
    fn freeze_needs_a_pid() {
        let n = alert_notification(&alert(vec![AlertAction::Freeze], None));
        assert_eq!(n.actions.len(), 1);
    }

    #[test]
    fn admin_errors_are_explained() {
        let e = ClientError::Daemon(IpcError::PermissionDenied { required: Privilege::Admin });
        assert!(describe_error(&e).contains("администратора"));
    }

    #[test]
    fn tooltip_reflects_state() {
        assert!(tray_tooltip(&Connection::Offline, None).contains("недоступна"));
    }
}
