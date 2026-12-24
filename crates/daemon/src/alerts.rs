//! Шина алертов: дедупликация → SQLite → рассылка подписчикам IPC.
//!
//! Toast-уведомления показывает UI/трей-процесс, получив `DaemonEvent::Alert`:
//! служба работает в Session 0 и не имеет доступа к рабочему столу пользователя.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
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
    window: Duration,
    /// Номер очистки журнала: после неё открытые группы дедупликации ссылаются
    /// на удалённые строки, и повторы должны стать новыми событиями.
    epoch: Arc<AtomicU64>,
    seen_epoch: u64,
}

/// Создаёт шину; отправитель клонируется во все модули-детекторы.
pub fn channel(
    storage: Storage,
    events: broadcast::Sender<DaemonEvent>,
    window: Duration,
    epoch: Arc<AtomicU64>,
) -> (mpsc::Sender<SecurityAlert>, AlertBus) {
    let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
    let seen_epoch = epoch.load(Ordering::Acquire);
    (tx, AlertBus { rx, dedup: AlertDeduplicator::new(window), storage, events, window, epoch, seen_epoch })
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
        let epoch = self.epoch.load(Ordering::Acquire);
        if epoch != self.seen_epoch {
            self.seen_epoch = epoch;
            self.dedup = AlertDeduplicator::new(self.window);
        }
        let now = Timestamp::now();
        match self.dedup.submit(alert, now) {
            DedupOutcome::New(alert) => {
                tracing::info!(id = %alert.id, severity = ?alert.severity, title = %alert.title, "новый алерт");
                let saved = if alert.dedup_key.is_scan() {
                    self.storage.replace_alert((*alert).clone()).await
                } else {
                    self.storage.insert_alert((*alert).clone()).await.map(|()| (*alert).clone())
                };
                let alert = match saved {
                    Ok(saved) => Box::new(saved),
                    Err(e) => {
                        tracing::error!(error = %e, "запись алерта в SQLite");
                        alert
                    }
                };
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

#[cfg(test)]
mod tests {
    use super::*;
    use heimdall_core::alert::{AlertKind, DedupKey, Severity};

    fn alert() -> SecurityAlert {
        SecurityAlert::new(Severity::Warning, AlertKind::Other, "повтор", DedupKey::Custom("same".into()), Timestamp::now())
    }

    /// Каждая проверка находит тот же файл заново — строка в журнале остаётся одна.
    #[tokio::test]
    async fn same_file_found_again_keeps_one_row() {
        let storage = Storage::open_in_memory().unwrap();
        let (events, _) = broadcast::channel(8);
        let (_tx, mut bus) = channel(storage.clone(), events, Duration::ZERO, Arc::default());
        let found = |sha: u8, first| {
            let key = DedupKey::scan(std::path::Path::new(r"C:\a.exe"), &heimdall_core::Sha256([sha; 32]));
            SecurityAlert::new(Severity::Warning, AlertKind::YaraMatch, "находка", key, Timestamp(first))
        };
        bus.handle(found(1, 10)).await;
        bus.handle(found(1, 20)).await;
        let list = storage.list_alerts(None, 10).await.unwrap();
        assert_eq!((list.len(), list[0].count, list[0].first_seen), (1, 2, Timestamp(10)));
        bus.handle(found(2, 30)).await;
        assert_eq!(storage.list_alerts(None, 10).await.unwrap().len(), 2, "другое содержимое — другая находка");
    }

    /// После очистки журнала повтор того же события — новая запись, а не
    /// обновление счётчика удалённой строки.
    #[tokio::test]
    async fn repeat_after_clear_is_new_alert() {
        let storage = Storage::open_in_memory().unwrap();
        let (events, _) = broadcast::channel(8);
        let epoch = Arc::new(AtomicU64::new(0));
        let (_tx, mut bus) = channel(storage.clone(), events, Duration::from_secs(60), Arc::clone(&epoch));

        bus.handle(alert()).await;
        bus.handle(alert()).await;
        assert_eq!(storage.list_alerts(None, 10).await.unwrap().len(), 1, "повтор схлопнут");

        storage.clear_alerts().await.unwrap();
        epoch.fetch_add(1, Ordering::AcqRel);
        bus.handle(alert()).await;
        let list = storage.list_alerts(None, 10).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].count, 1);
    }
}
