//! Сборка демона: общее состояние и запуск фоновых задач.
//! Одинаково используется в режиме службы и в консольном режиме (`--console`).

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use heimdall_core::config::DaemonConfig;
use heimdall_core::ipc::DaemonEvent;
use heimdall_core::{BaselineDiff, Sha256, Timestamp};
use tokio::sync::{broadcast, mpsc, watch};

use crate::analysis::FileAnalyzer;
use crate::baseline::BaselineCommand;
use crate::feed_updater::{FeedTrigger, FeedUpdater};
use crate::firewall::FirewallCommand;
use crate::intel::IntelStore;
use crate::monitor::{AutorunWrites, MonitorView};
use crate::paths::DataPaths;
use crate::scanner::{ScanDeps, ScanService};
use crate::secrets::Secrets;
use crate::storage::Storage;
use crate::{alerts, config};

/// Состояние, разделяемое между IPC и модулями.
pub struct DaemonState {
    pub paths: DataPaths,
    pub config: Arc<ArcSwap<DaemonConfig>>,
    pub storage: Storage,
    /// IP и домены из фидов в памяти (перезагружается после удаления источника).
    pub intel: Arc<IntelStore>,
    pub secrets: Secrets,
    pub events: broadcast::Sender<DaemonEvent>,
    pub feed_trigger: mpsc::Sender<FeedTrigger>,
    pub monitor: Arc<ArcSwap<MonitorView>>,
    pub baseline: Arc<ArcSwap<Vec<BaselineDiff>>>,
    /// Записи автозагрузки для редактора (обновляет BaselineService).
    pub autorun: Arc<ArcSwap<Vec<heimdall_core::AutorunItem>>>,
    pub baseline_cmd: mpsc::Sender<BaselineCommand>,
    pub firewall_cmd: mpsc::Sender<FirewallCommand>,
    pub allowlist: Arc<ArcSwap<HashSet<Sha256>>>,
    pub scanner: Arc<ScanService>,
    pub quarantine: Arc<crate::quarantine::QuarantineService>,
    pub vt: Arc<crate::vt::VtService>,
    pub realtime: Arc<ArcSwap<heimdall_core::ipc::RealtimeStatus>>,
    pub health: Arc<crate::health::HealthService>,
    pub self_protect: Arc<crate::selfprotect::SelfProtect>,
    pub started_at: Timestamp,
    /// Шина событий (запись об очистке журнала) и номер очистки для дедупликации.
    pub alerts: mpsc::Sender<heimdall_core::alert::SecurityAlert>,
    pub alert_epoch: Arc<std::sync::atomic::AtomicU64>,
    /// Предыдущий замер CPU демона: (время CPU в 100 нс, момент).
    pub self_cpu: Mutex<Option<(u64, Instant)>>,
}

/// `service` — запуск через SCM: только тогда включается самозащита.
pub async fn run(mut shutdown: watch::Receiver<bool>, service: bool) -> anyhow::Result<()> {
    let paths = DataPaths::resolve();
    paths.ensure()?;
    tracing::info!(root = %paths.root.display(), version = env!("CARGO_PKG_VERSION"), "Heimdall daemon запускается");

    crate::language::init(&paths);
    let cfg = config::load_or_create(&paths.config_file)?;
    let dedup_window = Duration::from_secs(cfg.alerts.dedup_window_secs);
    let config = Arc::new(ArcSwap::from_pointee(cfg));

    let storage = {
        let db = paths.database.clone();
        tokio::task::spawn_blocking(move || Storage::open(&db)).await??
    };

    // Последняя валидная база доступна сразу, ещё до первого обновления фидов.
    let intel = Arc::new(IntelStore::default());
    intel.reload(&storage).await?;

    let (events, _) = broadcast::channel(256);
    let alert_epoch = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (alert_tx, bus) = alerts::channel(storage.clone(), events.clone(), dedup_window, Arc::clone(&alert_epoch));
    let (feed_tx, feed_rx) = mpsc::channel(8);
    let (baseline_tx, baseline_rx) = mpsc::channel(4);
    let (firewall_tx, firewall_rx) = mpsc::channel(32);
    let secrets = Secrets::new(storage.clone());

    let analyzer = Arc::new(Mutex::new(FileAnalyzer::new(storage.clone())));
    let monitor_view = Arc::new(ArcSwap::from_pointee(MonitorView::default()));
    let baseline_view = Arc::new(ArcSwap::from_pointee(Vec::new()));
    let autorun_items = Arc::new(ArcSwap::from_pointee(Vec::new()));
    let allowlist = Arc::new(ArcSwap::from_pointee(storage.allowlist().await?));
    let autorun_writes = AutorunWrites::default();
    // Свои файлы служба в карантин не уберёт: данные и каталог исполняемых файлов.
    let mut protected = vec![paths.root.clone()];
    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(Into::into)) {
        protected.push(dir);
    }
    let realtime_status = Arc::new(ArcSwap::from_pointee(heimdall_core::ipc::RealtimeStatus::default()));
    let realtime_excluded = protected.clone();
    let quarantine = Arc::new(crate::quarantine::QuarantineService::new(
        storage.clone(),
        paths.quarantine_dir.clone(),
        protected,
        alert_tx.clone(),
        Arc::clone(&monitor_view),
    ));
    let vt = Arc::new(crate::vt::VtService::new(storage.clone(), secrets.clone(), Arc::clone(&config), alert_tx.clone())?);
    let scanner = Arc::new(ScanService::new(ScanDeps {
        storage: storage.clone(),
        config: Arc::clone(&config),
        events: events.clone(),
        alerts: alert_tx.clone(),
        monitor: Arc::clone(&monitor_view),
        baseline: Arc::clone(&baseline_view),
        allowlist: Arc::clone(&allowlist),
        // В базе и правилах — приметы самих угроз, а писать сюда может только служба.
        own: vec![paths.root.clone()],
    }));
    scanner.restore_last().await;

    #[cfg(windows)]
    let health_source: Box<dyn heimdall_core::platform::HealthSource> = Box::new(crate::win::health::WinHealthSource);
    #[cfg(not(windows))]
    let health_source: Box<dyn heimdall_core::platform::HealthSource> = Box::new(crate::health::UnsupportedHealthSource);
    let health = Arc::new(crate::health::HealthService::new(health_source, alert_tx.clone()));

    // Самозащита — только у службы. В консоли разработки служба не трогает
    // дескрипторы чужой (установленной) службы.
    let marker = paths.root.join(crate::selfprotect::RUNNING_MARKER);
    let guard: Option<Box<dyn crate::selfprotect::Guard>> = if service { self_protect_guard(&paths) } else { None };
    let files = match (service, std::env::current_exe()) {
        (true, Ok(exe)) => exe.parent().map(|dir| {
            crate::selfprotect::FileCheck::load(dir.to_path_buf(), &paths.root.join(heimdall_core::ipc::InstallManifest::FILE_NAME))
        }),
        _ => None,
    };
    let self_protect = crate::selfprotect::SelfProtect::new(guard, files, Arc::clone(&config));
    if service {
        #[cfg(windows)]
        if crate::selfprotect::previous_run_interrupted(&marker, crate::win::selfprotect::boot_time()) {
            tracing::warn!("прошлый запуск службы завершился без остановки");
            let _ = alert_tx.send(crate::selfprotect::interrupted_alert(Timestamp::now())).await;
        }
        crate::selfprotect::mark_running(&marker, Timestamp::now());
    }

    let state = Arc::new(DaemonState {
        intel: Arc::clone(&intel),
        paths: paths.clone(),
        config: Arc::clone(&config),
        storage: storage.clone(),
        secrets: secrets.clone(),
        events: events.clone(),
        feed_trigger: feed_tx,
        monitor: Arc::clone(&monitor_view),
        baseline: Arc::clone(&baseline_view),
        autorun: Arc::clone(&autorun_items),
        baseline_cmd: baseline_tx,
        firewall_cmd: firewall_tx,
        allowlist: Arc::clone(&allowlist),
        scanner: Arc::clone(&scanner),
        quarantine,
        vt: Arc::clone(&vt),
        realtime: Arc::clone(&realtime_status),
        health: Arc::clone(&health),
        self_protect: Arc::clone(&self_protect),
        started_at: Timestamp::now(),
        alerts: alert_tx.clone(),
        alert_epoch,
        self_cpu: Mutex::new(None),
    });

    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(bus.run(shutdown.clone()));
    let scan_engine = scanner.engine();
    tasks.spawn(scanner.run(shutdown.clone()));
    tasks.spawn(vt.run(shutdown.clone()));
    tasks.spawn(health.run(shutdown.clone()));
    tasks.spawn(self_protect.run(alert_tx.clone(), shutdown.clone()));
    let realtime = crate::realtime::RealtimeService::new(crate::realtime::RealtimeDeps {
        engine: scan_engine,
        storage: storage.clone(),
        config: Arc::clone(&config),
        alerts: alert_tx.clone(),
        allowlist: Arc::clone(&allowlist),
        status: realtime_status,
        excluded: realtime_excluded,
    });
    tasks.spawn(realtime.run(shutdown.clone()));

    let updater = FeedUpdater::new(storage.clone(), Arc::clone(&intel), Arc::clone(&config), secrets, paths.feeds_tmp.clone(), paths.yara_dir.clone())?;
    tasks.spawn(updater.run(feed_rx, shutdown.clone()));

    #[cfg(windows)]
    {
        use crate::win;

        let monitor = crate::monitor::Monitor::new(
            Box::new(win::process::WinProcessSource::new()),
            Box::new(win::net::WinSocketSource::new()),
            crate::monitor::MonitorDeps {
                storage: storage.clone(),
                analyzer: Arc::clone(&analyzer),
                intel: Arc::clone(&intel),
                config: Arc::clone(&config),
                view: monitor_view,
                allowlist,
                autorun_writes: autorun_writes.clone(),
            },
        );
        // Трафик по процессам — события ядра; без прав администратора их нет.
        let monitor = match tokio::task::spawn_blocking(win::traffic::TrafficTrace::start).await? {
            Ok(trace) => monitor.with_traffic(Box::new(trace)),
            Err(e) => {
                tracing::warn!(error = %e, "трафик процессов недоступен (нужен запуск от SYSTEM)");
                monitor
            }
        };
        tasks.spawn(monitor.run(alert_tx.clone(), shutdown.clone()));

        let baseline = crate::baseline::BaselineService::new(
            Box::new(win::autorun::WinAutorunSource::new()),
            Arc::clone(&analyzer),
            storage.clone(),
            Arc::clone(&config),
            baseline_view,
            autorun_writes,
            events,
        )
        .with_items(autorun_items);
        tasks.spawn(baseline.run(baseline_rx, alert_tx.clone(), shutdown.clone()));

        let fw: Option<Box<dyn heimdall_core::platform::Firewall>> = if config.load().firewall.enabled {
            match tokio::task::spawn_blocking(win::wfp::WfpFirewall::open).await? {
                Ok(fw) => Some(Box::new(fw)),
                Err(e) => {
                    tracing::warn!(error = %e, "фаервол WFP недоступен (нужны права администратора) — правила только сохраняются");
                    None
                }
            }
        } else {
            None
        };
        let firewall = crate::firewall::FirewallService::new(fw, storage.clone(), Arc::clone(&config));
        tasks.spawn(firewall.run(Arc::clone(&intel), firewall_rx, shutdown.clone()));

        // Брандмауэр самой Windows: следим за чужими изменениями. Без уведомлений
        // реестра остаётся редкий опрос.
        let (changed_tx, changed_rx) = mpsc::channel(1);
        let policy_watch = win::firewall_watch::PolicyWatch::start(changed_tx)
            .inspect_err(|e| tracing::warn!(error = %e, "уведомления об изменении брандмауэра недоступны"))
            .ok();
        let watcher = crate::firewall_watch::FirewallWatch::new(Box::new(win::firewall_watch::WinPolicySource), storage.clone(), alert_tx.clone());
        let sd = shutdown.clone();
        tasks.spawn(async move {
            watcher.run(changed_rx, sd).await;
            drop(policy_watch);
        });

        let state = Arc::clone(&state);
        let sd = shutdown.clone();
        tasks.spawn(async move {
            if let Err(e) = crate::ipc::serve(state, sd).await {
                tracing::error!(error = %e, "IPC-сервер остановился с ошибкой");
            }
        });
    }
    #[cfg(not(windows))]
    let _ = (&state, analyzer, monitor_view, baseline_view, autorun_items, allowlist, autorun_writes, baseline_rx, firewall_rx, events);
    drop(alert_tx);

    tracing::info!("Heimdall daemon работает");
    let _ = shutdown.changed().await;
    tracing::info!("остановка…");

    // Даём задачам корректно завершиться (дописать алерты, закрыть транзакции).
    let drain = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(Duration::from_secs(10), drain).await.is_err() {
        tracing::warn!("не все задачи завершились за 10 с");
    }
    if service {
        crate::selfprotect::mark_stopped(&marker);
    }
    Ok(())
}

#[cfg(windows)]
fn self_protect_guard(paths: &DataPaths) -> Option<Box<dyn crate::selfprotect::Guard>> {
    let exe = std::env::current_exe().ok()?;
    match crate::win::selfprotect::WinGuard::new(exe, paths.root.clone()) {
        Ok(g) => Some(Box::new(g)),
        Err(e) => {
            tracing::error!(error = %e, "самозащита не запустилась");
            None
        }
    }
}

#[cfg(not(windows))]
fn self_protect_guard(_paths: &DataPaths) -> Option<Box<dyn crate::selfprotect::Guard>> {
    None
}
