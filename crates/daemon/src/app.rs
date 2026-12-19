//! Сборка демона: общее состояние и запуск фоновых задач.
//! Одинаково используется в режиме службы и в консольном режиме (`--console`).

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use heimdall_core::config::DaemonConfig;
use heimdall_core::ipc::DaemonEvent;
use heimdall_core::{SecurityAlert, Timestamp};
use tokio::sync::{broadcast, mpsc, watch};

use crate::feed_updater::{FeedTrigger, FeedUpdater};
use crate::intel::IntelStore;
use crate::paths::DataPaths;
use crate::storage::Storage;
use crate::{alerts, config};

/// Состояние, разделяемое между IPC и модулями.
/// `paths`, `intel`, `alerts` начнут читать модули мониторинга и сканер на шаге 2.
#[allow(dead_code)]
pub struct DaemonState {
    pub paths: DataPaths,
    pub config: Arc<ArcSwap<DaemonConfig>>,
    pub storage: Storage,
    pub intel: Arc<IntelStore>,
    pub events: broadcast::Sender<DaemonEvent>,
    /// Вход шины алертов для модулей-детекторов.
    pub alerts: mpsc::Sender<SecurityAlert>,
    pub feed_trigger: mpsc::Sender<FeedTrigger>,
    pub started_at: Timestamp,
}

pub async fn run(mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
    let paths = DataPaths::resolve();
    paths.ensure()?;
    tracing::info!(root = %paths.root.display(), version = env!("CARGO_PKG_VERSION"), "Heimdall daemon запускается");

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
    let (alert_tx, bus) = alerts::channel(storage.clone(), events.clone(), dedup_window);
    let (feed_tx, feed_rx) = mpsc::channel(8);

    let state = Arc::new(DaemonState {
        paths: paths.clone(),
        config: Arc::clone(&config),
        storage: storage.clone(),
        intel: Arc::clone(&intel),
        events,
        alerts: alert_tx,
        feed_trigger: feed_tx,
        started_at: Timestamp::now(),
    });

    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(bus.run(shutdown.clone()));

    let updater = FeedUpdater::new(storage, intel, config, paths.feeds_tmp.clone())?;
    tasks.spawn(updater.run(feed_rx, shutdown.clone()));

    #[cfg(windows)]
    {
        let state = Arc::clone(&state);
        let sd = shutdown.clone();
        tasks.spawn(async move {
            if let Err(e) = crate::ipc::serve(state, sd).await {
                tracing::error!(error = %e, "IPC-сервер остановился с ошибкой");
            }
        });
    }
    #[cfg(not(windows))]
    let _ = &state;

    tracing::info!("Heimdall daemon работает");
    let _ = shutdown.changed().await;
    tracing::info!("остановка…");

    // Даём задачам корректно завершиться (дописать алерты, закрыть транзакции).
    let drain = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(Duration::from_secs(10), drain).await.is_err() {
        tracing::warn!("не все задачи завершились за 10 с");
    }
    Ok(())
}
