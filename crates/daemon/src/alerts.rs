//! Шина алертов: дедупликация → SQLite → рассылка подписчикам IPC.
//!
//! Toast-уведомления показывает UI/трей-процесс, получив `DaemonEvent::Alert`:
//! служба работает в Session 0 и не имеет доступа к рабочему столу пользователя.

use std::time::Duration;

use heimdall_core::alert::{AlertDeduplicator, DedupOutcome, SecurityAlert};
use heimdall_core::ipc::DaemonEvent;
use heimdall_core::Timestamp;
use tokio::sync::{broadcast, mpsc, watch};

use crate::storage::Storage;

const QUEUE_CAPACITY: usize = 1024;
const PRUNE_EVERY: Duration = Duration::from_secs(60);

pub struct AlertBus {
    rx: mpsc::Receiver<SecurityAlert>,
    dedup: AlertDeduplicator,
    storage: Storage,
    events: broadcast::Sender<DaemonEvent>,
}

/// Создаёт шину; отправитель клонируется во все модули-детекторы.
pub fn channel(
    storage: Storage,
    events: broadcast::Sender<DaemonEvent>,
    window: Duration,
) -> (mpsc::Sender<SecurityAlert>, AlertBus) {
    let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
    (tx, AlertBus { rx, dedup: AlertDeduplicator::new(window), storage, events })
}

impl AlertBus {
    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        let mut prune = tokio::time::interval(PRUNE_EVERY);
        loop {
            tokio::select! {
                Some(alert) = self.rx.recv() => self.handle(alert).await,
                _ = prune.tick() => self.dedup.prune(Timestamp::now()),
                _ = shutdown.changed() => break,
            }
        }
        // Дописываем то, что уже в очереди, чтобы не потерять алерты при остановке.
        while let Ok(alert) = self.rx.try_recv() {
            self.handle(alert).await;
        }
    }

    async fn handle(&mut self, alert: SecurityAlert) {
        let now = Timestamp::now();
        match self.dedup.submit(alert, now) {
            DedupOutcome::New(alert) => {
                tracing::info!(id = %alert.id, severity = ?alert.severity, title = %alert.title, "новый алерт");
                if let Err(e) = self.storage.insert_alert((*alert).clone()).await {
                    tracing::error!(error = %e, "запись алерта в SQLite");
                }
                // Ошибка send означает лишь отсутствие подписчиков (UI закрыт).
                let _ = self.events.send(DaemonEvent::Alert(alert));
            }
            DedupOutcome::Merged { alert_id, count, last_seen, escalated_to } => {
                if let Err(e) = self.storage.update_alert_count(alert_id, count, last_seen, escalated_to).await {
                    tracing::error!(error = %e, "обновление счётчика алерта");
                }
                let _ = self.events.send(DaemonEvent::AlertUpdated { id: alert_id, count, last_seen, escalated_to });
            }
        }
    }
}
