//! Здоровье устройства: периодический сбор и уведомления об ухудшении.
//!
//! Сбор идёт в отдельном потоке (`spawn_blocking`): запросы к дискам и
//! драйверам синхронные. Интервал — 15 минут, чтобы не будить диски; по
//! запросу из интерфейса — не чаще раза в 30 с.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use heimdall_core::alert::{AlertAction, AlertKind, DedupKey, SecurityAlert};
use heimdall_core::health::{health_changes, DeviceHealth};
use heimdall_core::platform::HealthSource;
use heimdall_core::Timestamp;
use tokio::sync::{mpsc, watch};

#[cfg(not(windows))]
use heimdall_core::i18n::t;
const INTERVAL: Duration = Duration::from_secs(15 * 60);
/// Первая проверка — после старта остальных модулей.
const FIRST_DELAY: Duration = Duration::from_secs(20);
/// Повторный сбор по запросу клиента — не чаще.
pub const MIN_REFRESH_AGE: Duration = Duration::from_secs(30);

pub struct HealthService {
    source: Arc<Mutex<Box<dyn HealthSource>>>,
    current: ArcSwapOption<DeviceHealth>,
    /// Один сбор за раз: параллельные запросы ждут его результата.
    collecting: tokio::sync::Mutex<()>,
    alerts: mpsc::Sender<SecurityAlert>,
}

impl HealthService {
    pub fn new(source: Box<dyn HealthSource>, alerts: mpsc::Sender<SecurityAlert>) -> Self {
        Self { source: Arc::new(Mutex::new(source)), current: ArcSwapOption::empty(), collecting: tokio::sync::Mutex::new(()), alerts }
    }

    pub fn current(&self) -> Option<Arc<DeviceHealth>> {
        self.current.load_full()
    }

    /// Собирает снимок, если текущий старше `min_age`, и возвращает актуальный.
    pub async fn refresh(&self, min_age: Duration) -> Option<Arc<DeviceHealth>> {
        let _guard = self.collecting.lock().await;
        let prev = self.current();
        if let Some(p) = &prev {
            let age = Timestamp::now().0.saturating_sub(p.collected_at.0);
            if age >= 0 && (age as u128) < min_age.as_millis() {
                return prev;
            }
        }
        let source = Arc::clone(&self.source);
        let prev_for_collect = prev.clone();
        let started = std::time::Instant::now();
        let new = tokio::task::spawn_blocking(move || {
            let mut src = source.lock().unwrap_or_else(|e| e.into_inner());
            src.collect(prev_for_collect.as_deref())
        })
        .await;
        let new = match new {
            Ok(h) => Arc::new(h),
            Err(e) => {
                tracing::error!(error = %e, "сбор сведений о здоровье устройства упал");
                return prev;
            }
        };
        tracing::info!(
            ms = started.elapsed().as_millis() as u64,
            batteries = new.batteries.len(),
            disks = new.disks.len(),
            summary = ?new.summary(),
            "здоровье устройства проверено"
        );
        for p in &new.problems {
            tracing::warn!(problem = %p, "часть сведений о здоровье устройства недоступна");
        }
        for change in health_changes(prev.as_deref(), &new) {
            let mut a = SecurityAlert::new(change.severity, AlertKind::DeviceHealth, change.title, DedupKey::Custom(change.key), new.collected_at);
            a.details = change.details;
            a.actions = vec![AlertAction::OpenDetails];
            let _ = self.alerts.send(a).await;
        }
        self.current.store(Some(Arc::clone(&new)));
        Some(new)
    }

    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let mut wait = FIRST_DELAY;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = shutdown.changed() => return,
            }
            self.refresh(Duration::ZERO).await;
            wait = INTERVAL;
        }
    }
}

/// Заглушка для платформ без реализации.
#[cfg(not(windows))]
pub struct UnsupportedHealthSource;

#[cfg(not(windows))]
impl HealthSource for UnsupportedHealthSource {
    fn collect(&mut self, _previous: Option<&DeviceHealth>) -> DeviceHealth {
        let mut h = DeviceHealth::empty(Timestamp::now());
        h.problems.push(t("на этой платформе пока не поддерживается", "not supported on this platform yet").into());
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heimdall_core::health::{ci_option, KernelIntegrity};

    struct Fake {
        calls: Arc<std::sync::atomic::AtomicU32>,
        options: u32,
    }

    impl HealthSource for Fake {
        fn collect(&mut self, _previous: Option<&DeviceHealth>) -> DeviceHealth {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut h = DeviceHealth::empty(Timestamp::now());
            h.kernel = Some(KernelIntegrity::from_options(self.options));
            h
        }
    }

    #[tokio::test]
    async fn refresh_is_rate_limited_and_alerts_on_weak_kernel() {
        let calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let (tx, mut rx) = mpsc::channel(8);
        let svc = HealthService::new(
            Box::new(Fake { calls: Arc::clone(&calls), options: ci_option::ENABLED | ci_option::TESTSIGN }),
            tx,
        );
        assert!(svc.current().is_none());
        svc.refresh(MIN_REFRESH_AGE).await.unwrap();
        svc.refresh(MIN_REFRESH_AGE).await.unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1, "второй запрос — из кеша");
        let a = rx.try_recv().unwrap();
        assert_eq!(a.kind, AlertKind::DeviceHealth);
        assert!(rx.try_recv().is_err(), "повтор того же состояния не уведомляет");
        svc.refresh(Duration::ZERO).await.unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(rx.try_recv().is_err());
    }
}
