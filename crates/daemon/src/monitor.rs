//! Цикл мониторинга: снимок процессов и сокетов → анализ файлов → скоринг →
//! алерты при росте уровня риска → снимок для IPC.
//!
//! Тяжёлая работа (Win32, чтение файлов) идёт в blocking-пуле; состояние
//! передаётся туда и обратно целиком, без блокировок между тиками.
//! Анализ новых файлов ограничен бюджетом на тик — первый запуск не грузит CPU.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use heimdall_core::alert::{AlertAction, AlertKind, DedupKey, SecurityAlert};
use heimdall_core::config::DaemonConfig;
use heimdall_core::ipc::{ProcessDetails, ProcessRow};
use heimdall_core::platform::{ProcessSource, SocketSource, TrafficSource};
use heimdall_core::scoring::{
    normalize_path, AutorunWrite, BehaviorFacts, MinerConfidence, RiskAssessment, RiskLevel, ScoringContext,
    ScoringEngine,
};
use heimdall_core::{NetworkEvent, ProcessInfo, Sha256, Timestamp};
use tokio::sync::{mpsc, watch};

use crate::analysis::FileAnalyzer;
use crate::intel::IntelStore;
use crate::storage::{self, Storage};

use heimdall_core::i18n::t;
/// Сколько новых файлов анализировать за тик (хеш + подпись).
const ANALYSIS_BUDGET_PER_TICK: usize = 16;
/// Процессы-мониторы: майнеры часто «затихают», когда их запускают.
const RESOURCE_MONITORS: &[&str] =
    &["taskmgr.exe", "procexp.exe", "procexp64.exe", "perfmon.exe", "resmon.exe", "processhacker.exe", "systeminformer.exe"];

/// Что видит IPC: последний снимок.
#[derive(Default)]
pub struct MonitorView {
    pub rows: Vec<ProcessRow>,
    pub details: HashMap<u32, ProcessDetails>,
    pub connections: Vec<NetworkEvent>,
}

/// Записи в автозагрузку, замеченные `baseline` (ключ — нормализованный путь образа).
pub type AutorunWrites = Arc<Mutex<HashMap<String, Vec<AutorunWrite>>>>;

#[derive(Default)]
struct CpuTrack {
    high_since: Option<Instant>,
    avg: f32,
    samples: u32,
    last: f32,
    throttled: bool,
    /// Large Pages: проверяется один раз, когда нагрузка стала устойчивой.
    large_pages: Option<bool>,
}

type ProcKey = (u32, i64);

pub struct Monitor {
    procs: Box<dyn ProcessSource>,
    socks: Box<dyn SocketSource>,
    /// Счётчики трафика по процессам; `None` — недоступны (нет прав на ETW, другая ОС).
    traffic: Option<Box<dyn TrafficSource>>,
    traffic_at: Option<Instant>,
    analyzer: Arc<Mutex<FileAnalyzer>>,
    engine: ScoringEngine,
    storage: Storage,
    intel: Arc<IntelStore>,
    config: Arc<ArcSwap<DaemonConfig>>,
    view: Arc<ArcSwap<MonitorView>>,
    allowlist: Arc<ArcSwap<HashSet<Sha256>>>,
    autorun_writes: AutorunWrites,
    cpu: HashMap<ProcKey, CpuTrack>,
    reported: HashMap<ProcKey, RiskLevel>,
    known_pids: HashSet<u32>,
    monitor_seen_at: Option<Instant>,
    first_tick: bool,
}

pub struct MonitorDeps {
    pub storage: Storage,
    pub analyzer: Arc<Mutex<FileAnalyzer>>,
    pub intel: Arc<IntelStore>,
    pub config: Arc<ArcSwap<DaemonConfig>>,
    pub view: Arc<ArcSwap<MonitorView>>,
    pub allowlist: Arc<ArcSwap<HashSet<Sha256>>>,
    pub autorun_writes: AutorunWrites,
}

fn proc_key(p: &ProcessInfo) -> ProcKey {
    (p.pid, p.started_at.map_or(0, |t| t.0))
}

impl Monitor {
    pub fn new(procs: Box<dyn ProcessSource>, socks: Box<dyn SocketSource>, d: MonitorDeps) -> Self {
        Self {
            procs,
            socks,
            traffic: None,
            traffic_at: None,
            analyzer: d.analyzer,
            engine: ScoringEngine::with_default_rules(),
            storage: d.storage,
            intel: d.intel,
            config: d.config,
            view: d.view,
            allowlist: d.allowlist,
            autorun_writes: d.autorun_writes,
            cpu: HashMap::new(),
            reported: HashMap::new(),
            known_pids: HashSet::new(),
            monitor_seen_at: None,
            first_tick: true,
        }
    }

    /// Подключает счётчики трафика: колонка «Сеть» получает скорость по процессам.
    pub fn with_traffic(mut self, traffic: Box<dyn TrafficSource>) -> Self {
        self.traffic = Some(traffic);
        self
    }

    pub async fn run(mut self, alerts: mpsc::Sender<SecurityAlert>, mut shutdown: watch::Receiver<bool>) {
        let interval = Duration::from_millis(self.config.load().process_poll_interval_ms.max(500));
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = shutdown.changed() => break,
            }
            let res = tokio::task::spawn_blocking(move || {
                let out = self.tick();
                (self, out)
            })
            .await;
            let (me, out) = match res {
                Ok(v) => v,
                Err(e) => {
                    tracing::error!(error = %e, "тик мониторинга упал — мониторинг остановлен");
                    return;
                }
            };
            self = me;
            match out {
                Ok(new_alerts) => {
                    for a in new_alerts {
                        let _ = alerts.send(a).await;
                    }
                }
                Err(e) => tracing::warn!(error = %e, "снимок процессов не удался"),
            }
        }
    }

    fn tick(&mut self) -> std::io::Result<Vec<SecurityAlert>> {
        let now = Timestamp::now();
        let mut processes = self.procs.snapshot()?;
        let sockets = self.socks.snapshot(now).unwrap_or_else(|e| {
            tracing::debug!(error = %e, "таблица сокетов недоступна");
            Vec::new()
        });
        let cfg = self.config.load_full();
        let intel = self.intel.snapshot();
        let allow = self.allowlist.load_full();

        // Видимые окна — только для процессов в сессии демона (см. win::desktop).
        let (windows, my_session) = visible_windows();
        let mut by_pid: HashMap<u32, Vec<NetworkEvent>> = HashMap::new();
        for s in &sockets {
            by_pid.entry(s.pid).or_default().push(s.clone());
        }

        // Появился монитор ресурсов?
        let pids: HashSet<u32> = processes.iter().map(|p| p.pid).collect();
        if !self.first_tick
            && processes.iter().any(|p| {
                !self.known_pids.contains(&p.pid) && RESOURCE_MONITORS.contains(&p.name.to_ascii_lowercase().as_str())
            })
        {
            self.monitor_seen_at = Some(Instant::now());
        }
        self.known_pids = pids;

        // Скорость сети: накопленные байты делим на время с прошлого снятия счётчиков.
        let traffic = self.traffic.as_mut().map(|t| t.take()).unwrap_or_default();
        let taken_at = Instant::now();
        let secs = self.traffic_at.replace(taken_at).map(|t| taken_at.duration_since(t).as_secs_f64()).unwrap_or(0.0);
        if secs >= 0.2 {
            for p in &mut processes {
                if let Some(t) = traffic.get(&p.pid) {
                    p.net_rx_bps = (t.received as f64 / secs) as u64;
                    p.net_tx_bps = (t.sent as f64 / secs) as u64;
                }
            }
        }

        let writes = self.autorun_writes.lock().map(|w| w.clone()).unwrap_or_default();
        let mut budget = ANALYSIS_BUDGET_PER_TICK;
        let mut rows = Vec::with_capacity(processes.len());
        let mut details = HashMap::with_capacity(processes.len());
        let mut alerts = Vec::new();
        let mut live = HashSet::with_capacity(processes.len());

        for p in &mut processes {
            let key = proc_key(p);
            live.insert(key);
            if let (Some(win), Some(mine)) = (&windows, my_session) {
                p.has_visible_window = (session_of(p.pid) == Some(mine)).then(|| win.contains(&p.pid));
            }

            // Анализ файла: из кеша, иначе в пределах бюджета.
            let report = p.exe_path.as_ref().and_then(|path| {
                let mut a = self.analyzer.lock().ok()?;
                a.cached(path).or_else(|| {
                    (budget > 0).then(|| {
                        budget -= 1;
                        a.analyze(path)
                    })?
                })
            });
            if let Some(r) = &report {
                p.sha256 = Some(r.sha256);
                p.signature = r.signature.clone();
            }

            let behavior = self.track_cpu(key, p.cpu_percent, &cfg);
            let conns = by_pid.remove(&p.pid).unwrap_or_default();
            let known_bad = report
                .as_ref()
                .and_then(|r| self.storage.blocking(|c| storage::known_hash(c, &r.sha256)).ok().flatten());
            let path_writes = p
                .exe_path
                .as_ref()
                .and_then(|e| writes.get(&normalize_path(&e.to_string_lossy())).cloned())
                .unwrap_or_default();

            let mut ctx = ScoringContext::new(p, &*intel, &cfg.scoring);
            ctx.connections = &conns;
            ctx.file = report.as_ref().map(|r| &r.facts);
            ctx.behavior = behavior.as_ref();
            ctx.autorun_writes = &path_writes;
            ctx.known_bad_hash = known_bad.as_deref();
            let assessment = self.engine.evaluate(&ctx);

            let allowed = p.sha256.is_some_and(|h| allow.contains(&h));
            if !allowed && let Some(a) = self.maybe_alert(p, &assessment, &conns, now) {
                alerts.push(a);
            }

            rows.push(ProcessRow { info: p.clone(), connection_count: conns.len() as u32, risk_score: assessment.total });
            details.insert(p.pid, ProcessDetails { info: p.clone(), connections: conns, assessment, scan: None, vt: None });
        }

        self.cpu.retain(|k, _| live.contains(k));
        self.reported.retain(|k, _| live.contains(k));
        self.first_tick = false;
        self.view.store(Arc::new(MonitorView { rows, details, connections: sockets }));
        Ok(alerts)
    }

    fn track_cpu(&mut self, key: ProcKey, cpu: f32, cfg: &DaemonConfig) -> Option<BehaviorFacts> {
        let threshold = cfg.scoring.miner_cpu_percent;
        let t = self.cpu.entry(key).or_default();
        let now = Instant::now();
        // Троттлинг: была высокая нагрузка, запустили монитор — нагрузка рухнула.
        if let Some(seen) = self.monitor_seen_at
            && now.duration_since(seen) < Duration::from_secs(10)
            && t.last >= threshold
            && cpu < threshold / 4.0
        {
            t.throttled = true;
        }
        t.last = cpu;
        if cpu >= threshold {
            if t.high_since.is_none() {
                t.high_since = Some(now);
                t.avg = 0.0;
                t.samples = 0;
            }
            t.samples += 1;
            t.avg += (cpu - t.avg) / t.samples as f32;
        } else if cpu < threshold * 0.6 && !t.throttled {
            // Гистерезис: короткие провалы не сбрасывают счётчик.
            t.high_since = None;
        }
        let sustained_for = t.high_since.map_or(Duration::ZERO, |s| now.duration_since(s));
        if sustained_for == Duration::ZERO && !t.throttled {
            return None;
        }
        let (avg, throttled) = (t.avg, t.throttled);
        let large_pages = match t.large_pages {
            Some(v) => v,
            None => {
                let v = self.procs.large_pages(key.0);
                if let Some(t) = self.cpu.get_mut(&key) {
                    t.large_pages = Some(v);
                }
                v
            }
        };
        Some(BehaviorFacts {
            sustained_cpu_percent: avg,
            sustained_for,
            uses_large_pages: large_pages,
            throttled_on_monitor: throttled,
            logical_cpus: std::thread::available_parallelism().map_or(1, |n| n.get()) as u32,
        })
    }

    /// Алерт только при росте уровня для конкретного экземпляра процесса.
    fn maybe_alert(
        &mut self,
        p: &ProcessInfo,
        a: &RiskAssessment,
        conns: &[NetworkEvent],
        now: Timestamp,
    ) -> Option<SecurityAlert> {
        let severity = a.alert_severity()?;
        let key = proc_key(p);
        if self.reported.get(&key).is_some_and(|prev| *prev >= a.level) {
            return None;
        }
        self.reported.insert(key, a.level);

        let miner = a.miner.as_ref().filter(|m| m.confidence >= MinerConfidence::Medium);
        let kind = if a.hits.iter().any(|h| h.rule_id == "intel.known-hash") {
            AlertKind::KnownMalwareHash
        } else if miner.is_some() {
            AlertKind::PotentialMiner
        } else if a.hits.iter().any(|h| h.rule_id == "intel.malicious-ip") {
            AlertKind::MaliciousConnection
        } else {
            AlertKind::SuspiciousProcess
        };
        let what = match kind {
            AlertKind::KnownMalwareHash => t("Известное вредоносное ПО", "Known malware"),
            AlertKind::PotentialMiner => t("Вероятный скрытый майнер", "Likely hidden miner"),
            AlertKind::MaliciousConnection => t("Соединение с вредоносным адресом", "Connection to a malicious address"),
            _ => t("Подозрительный процесс", "Suspicious process"),
        };
        let top = a.hits.first().map_or("score", |h| h.rule_id.as_str());
        let dedup = match &p.exe_path {
            Some(path) => DedupKey::path_rule(path, top),
            None => DedupKey::Custom(format!("pid:{}:{}", p.pid, top)),
        };
        let mut alert =
            SecurityAlert::new(severity, kind, format!("{what}: {} ({}/100)", p.name, a.total), dedup, now);
        alert.details = a
            .hits
            .iter()
            .map(|h| {
                let ev = if h.evidence.is_empty() { String::new() } else { format!(" — {}", h.evidence.join("; ")) };
                format!("+{} {}{ev}", h.points, h.title)
            })
            .collect::<Vec<_>>()
            .join("\n");
        alert.pid = Some(p.pid);
        alert.process_path = p.exe_path.clone();
        alert.sha256 = p.sha256;
        alert.risk_score = Some(a.total);
        alert.rule_ids = a.hits.iter().map(|h| h.rule_id.clone()).collect();
        let intel = self.intel.snapshot();
        alert.remote = conns
            .iter()
            .filter_map(|c| c.remote)
            .find(|r| heimdall_core::intel::ThreatIntel::is_malicious_ip(&*intel, r.ip()));
        alert.actions = vec![AlertAction::OpenDetails, AlertAction::Freeze, AlertAction::Kill, AlertAction::Quarantine];
        if alert.remote.is_some() {
            alert.actions.push(AlertAction::Block);
        }
        if p.sha256.is_some() {
            alert.actions.push(AlertAction::Allow);
        }
        Some(alert)
    }
}

#[cfg(windows)]
fn visible_windows() -> (Option<HashSet<u32>>, Option<u32>) {
    (Some(crate::win::desktop::visible_window_pids()), crate::win::desktop::current_session())
}

#[cfg(windows)]
fn session_of(pid: u32) -> Option<u32> {
    crate::win::desktop::session_of(pid)
}

#[cfg(not(windows))]
fn visible_windows() -> (Option<HashSet<u32>>, Option<u32>) {
    (None, None)
}

#[cfg(not(windows))]
fn session_of(_: u32) -> Option<u32> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use heimdall_core::scoring::RiskLevel;

    struct FakeProcs(Vec<ProcessInfo>);
    impl ProcessSource for FakeProcs {
        fn snapshot(&mut self) -> std::io::Result<Vec<ProcessInfo>> {
            Ok(self.0.clone())
        }
    }
    struct OneConn;
    impl SocketSource for OneConn {
        fn snapshot(&mut self, now: Timestamp) -> std::io::Result<Vec<NetworkEvent>> {
            Ok(vec![NetworkEvent {
                pid: 4242,
                protocol: heimdall_core::Protocol::Tcp,
                local: "192.168.1.5:50000".parse().unwrap(),
                remote: Some("203.0.113.10:4444".parse().unwrap()),
                state: heimdall_core::ConnectionState::Established,
                first_seen: now,
                remote_host: None,
            }])
        }
    }

    #[tokio::test]
    async fn fake_svchost_alerts_once_per_level() {
        let storage = Storage::open_in_memory().unwrap();
        let mut p = ProcessInfo::new(4242, "svchost.exe");
        p.exe_path = Some(r"C:\Users\bob\AppData\Roaming\svchost.exe".into());
        p.started_at = Some(Timestamp(1));
        let view = Arc::new(ArcSwap::from_pointee(MonitorView::default()));
        let mut m = Monitor::new(
            Box::new(FakeProcs(vec![p])),
            Box::new(OneConn),
            MonitorDeps {
                storage: storage.clone(),
                analyzer: Arc::new(Mutex::new(FileAnalyzer::new(storage))),
                intel: Arc::new(IntelStore::default()),
                config: Arc::new(ArcSwap::from_pointee(DaemonConfig::default())),
                view: Arc::clone(&view),
                allowlist: Arc::new(ArcSwap::from_pointee(HashSet::new())),
                autorun_writes: AutorunWrites::default(),
            },
        );
        let alerts = m.tick().unwrap();
        // 45 (системное имя из AppData) + 15 (порт пула) = 60 → «опасный».
        assert_eq!(alerts.len(), 1, "маскировка под svchost из AppData + порт пула");
        assert_eq!(alerts[0].kind, AlertKind::SuspiciousProcess);
        assert!(alerts[0].rule_ids.contains(&"masquerade.system-name".to_string()));
        assert!(m.tick().unwrap().is_empty(), "тот же уровень — без повторного алерта");
        let v = view.load();
        assert_eq!(v.rows.len(), 1);
        assert_eq!(v.rows[0].connection_count, 1);
        assert!(v.details[&4242].assessment.level >= RiskLevel::Suspicious);
    }
}
