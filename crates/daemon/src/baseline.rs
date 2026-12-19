//! Baseline автозагрузки: периодический снимок точек автозапуска и сравнение с эталоном.
//!
//! * Первый снимок без эталона становится эталоном молча.
//! * О каждом изменении сообщается один раз (отпечатки — в `baseline_reported`,
//!   переживают перезапуск демона); «Принять изменения» делает текущий снимок эталоном.
//! * Новые/изменённые записи передаются в мониторинг как `AutorunWrite` для правила
//!   «записал себя в автозагрузку сразу после запуска».
//! * Обновление самого Heimdall (новый хеш `heimdalld.exe`/`heimdall.exe` при той же
//!   команде) или добавление его записи установщиком молча входит в эталон. Изменённая
//!   команда и удаление записи Heimdall по-прежнему тревога: так выглядит попытка
//!   отключить защиту.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use heimdall_core::alert::{AlertAction, AlertKind, DedupKey, SecurityAlert, Severity};
use heimdall_core::config::DaemonConfig;
use heimdall_core::ipc::DaemonEvent;
use heimdall_core::platform::AutorunSource;
use heimdall_core::scoring::{normalize_path, AutorunWrite};
use heimdall_core::{AutorunClass, AutorunEntry, AutorunLocation, AutorunSnapshot, BaselineDiff, SignatureStatus, Timestamp};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

use crate::analysis::FileAnalyzer;
use crate::monitor::AutorunWrites;
use crate::storage::Storage;

pub enum BaselineCommand {
    Accept(oneshot::Sender<anyhow::Result<()>>),
}

pub struct BaselineService {
    source: Option<Box<dyn AutorunSource>>,
    analyzer: Arc<Mutex<FileAnalyzer>>,
    storage: Storage,
    config: Arc<ArcSwap<DaemonConfig>>,
    view: Arc<ArcSwap<Vec<BaselineDiff>>>,
    autorun_writes: AutorunWrites,
    events: broadcast::Sender<DaemonEvent>,
    last: Option<AutorunSnapshot>,
    /// Нормализованные пути собственных исполняемых файлов: служба и интерфейс рядом с ней.
    own_images: Vec<String>,
}

fn own_images() -> Vec<String> {
    let Ok(exe) = std::env::current_exe() else { return Vec::new() };
    let mut v = vec![normalize_path(&exe.to_string_lossy())];
    if let Some(dir) = exe.parent() {
        v.push(normalize_path(&dir.join("heimdall.exe").to_string_lossy()));
    }
    v
}

fn location_label(l: &AutorunLocation) -> String {
    match l {
        AutorunLocation::Registry { key } => key.clone(),
        AutorunLocation::StartupFolder { path } => path.clone(),
        AutorunLocation::ScheduledTask => "Планировщик заданий".into(),
        AutorunLocation::Service => "Службы".into(),
    }
}

/// Сколько помнить уже сообщённое изменение, которого сейчас нет в разнице.
const REPORTED_RETENTION_MS: i64 = 7 * 24 * 60 * 60 * 1000;

pub fn fingerprint(d: &BaselineDiff) -> String {
    let fp = |e: &AutorunEntry| {
        format!(
            "{:?}|{}|{}|{}",
            e.location,
            e.name.to_lowercase(),
            e.command,
            e.sha256.map(|h| h.to_string()).unwrap_or_default()
        )
    };
    match d {
        BaselineDiff::Added { entry, .. } => format!("+{}", fp(entry)),
        BaselineDiff::Removed { entry, .. } => format!("-{}", fp(entry)),
        BaselineDiff::Modified { before, after, .. } => format!("~{}>{}", fp(before), fp(after)),
    }
}

fn with_time(d: BaselineDiff, at: Timestamp) -> BaselineDiff {
    match d {
        BaselineDiff::Added { entry, .. } => BaselineDiff::Added { entry, detected_at: at },
        BaselineDiff::Removed { entry, .. } => BaselineDiff::Removed { entry, detected_at: at },
        BaselineDiff::Modified { before, after, .. } => BaselineDiff::Modified { before, after, detected_at: at },
    }
}

fn alert_for(d: &BaselineDiff, fp: &str, now: Timestamp) -> SecurityAlert {
    let (severity, title, entry) = match d {
        BaselineDiff::Added { entry, .. } => {
            let sev = match entry.signature {
                SignatureStatus::Valid { .. } => Severity::Info,
                _ => Severity::Warning,
            };
            (sev, format!("Новая запись автозагрузки: {}", entry.name), entry)
        }
        BaselineDiff::Modified { after, .. } => (Severity::Warning, format!("Изменена запись автозагрузки: {}", after.name), after),
        BaselineDiff::Removed { entry, .. } => (Severity::Info, format!("Удалена запись автозагрузки: {}", entry.name), entry),
    };
    let mut a = SecurityAlert::new(severity, AlertKind::AutorunChanged, title, DedupKey::Custom(format!("baseline:{fp}")), now);
    let mut details = vec![format!("Где: {}", location_label(&entry.location)), format!("Команда: {}", entry.command)];
    if let BaselineDiff::Modified { before, .. } = d {
        details.push(format!("Было: {}", before.command));
    }
    details.push(format!("Подпись: {}", entry.signature));
    a.details = details.join("\n");
    a.process_path = entry.image_path.as_ref().map(Into::into);
    a.sha256 = entry.sha256;
    a.actions = vec![AlertAction::OpenDetails, AlertAction::Quarantine, AlertAction::Allow];
    a
}

impl BaselineService {
    pub fn new(
        source: Box<dyn AutorunSource>,
        analyzer: Arc<Mutex<FileAnalyzer>>,
        storage: Storage,
        config: Arc<ArcSwap<DaemonConfig>>,
        view: Arc<ArcSwap<Vec<BaselineDiff>>>,
        autorun_writes: AutorunWrites,
        events: broadcast::Sender<DaemonEvent>,
    ) -> Self {
        Self { source: Some(source), analyzer, storage, config, view, autorun_writes, events, last: None, own_images: own_images() }
    }

    /// Снимок + хеши и подписи образов (в blocking-пуле, по одному файлу под мьютексом).
    async fn collect(&mut self) -> anyhow::Result<AutorunSnapshot> {
        let mut source = self.source.take().ok_or_else(|| anyhow::anyhow!("источник автозагрузки занят"))?;
        let analyzer = Arc::clone(&self.analyzer);
        let (source, res) = tokio::task::spawn_blocking(move || {
            let res = source.collect().map(|mut snap| {
                for e in &mut snap.entries {
                    let Some(img) = e.image_path.as_deref() else { continue };
                    let report = analyzer.lock().ok().and_then(|mut a| a.analyze(std::path::Path::new(img)));
                    if let Some(r) = report {
                        e.sha256 = Some(r.sha256);
                        e.signature = r.signature.clone();
                    }
                }
                snap
            });
            (source, res)
        })
        .await?;
        self.source = Some(source);
        Ok(res?)
    }

    pub async fn run(
        mut self,
        mut commands: mpsc::Receiver<BaselineCommand>,
        alerts: mpsc::Sender<SecurityAlert>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut reported = self.storage.baseline_reported().await.unwrap_or_default();
        let secs = self.config.load().autorun_poll_interval_secs.max(10);
        let mut tick = tokio::time::interval(Duration::from_secs(secs));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    if let Err(e) = self.poll(&mut reported, &alerts).await {
                        tracing::warn!(error = %e, "снимок автозагрузки не удался");
                    }
                }
                Some(cmd) = commands.recv() => match cmd {
                    BaselineCommand::Accept(reply) => {
                        let res = self.accept().await;
                        if res.is_ok() {
                            reported.clear();
                        }
                        let _ = reply.send(res);
                    }
                },
                _ = shutdown.changed() => break,
            }
        }
    }

    async fn accept(&mut self) -> anyhow::Result<()> {
        let snap = match self.last.clone() {
            Some(s) => s,
            None => self.collect().await?,
        };
        let n = snap.entries.len();
        self.storage.save_baseline(snap.entries, snap.unavailable, Some("принято пользователем".into()), true).await?;
        self.view.store(Arc::new(Vec::new()));
        tracing::info!(entries = n, "новый эталон автозагрузки принят");
        Ok(())
    }

    async fn poll(&mut self, reported: &mut HashMap<String, Timestamp>, alerts: &mpsc::Sender<SecurityAlert>) -> anyhow::Result<()> {
        let current = self.collect().await?;
        let now = Timestamp::now();
        let Some(stored) = self.storage.active_baseline().await? else {
            tracing::info!(entries = current.entries.len(), unavailable = ?current.unavailable, "первый снимок автозагрузки сохранён как эталон");
            self.storage
                .save_baseline(current.entries.clone(), current.unavailable.clone(), Some("первоначальный снимок".into()), true)
                .await?;
            self.last = Some(current);
            return Ok(());
        };
        let (mut base_entries, mut base_unavailable) = (stored.entries, stored.unavailable);

        // Охват вырос (демон получил права и видит задачи): эти классы молча
        // становятся частью эталона — их содержимое не «появилось», мы его просто не видели.
        let gained: Vec<AutorunClass> =
            base_unavailable.iter().copied().filter(|c| !current.unavailable.contains(c)).collect();
        if !gained.is_empty() {
            base_entries.retain(|e| !gained.contains(&e.location.class()));
            base_entries.extend(current.entries.iter().filter(|e| gained.contains(&e.location.class())).cloned());
            base_unavailable.retain(|c| !gained.contains(c));
            self.storage
                .save_baseline(base_entries.clone(), base_unavailable.clone(), Some(format!("расширен охват: {gained:?}")), false)
                .await?;
            tracing::info!(?gained, "эталон автозагрузки дополнен ранее недоступными классами");
        }

        // Сравниваем только то, что видно и в эталоне, и сейчас: потеря прав —
        // не повод сообщать об «удалении» всех задач.
        let comparable = |e: &&AutorunEntry| {
            let c = e.location.class();
            !current.unavailable.contains(&c) && !base_unavailable.contains(&c)
        };
        let base: Vec<AutorunEntry> = base_entries.iter().filter(comparable).cloned().collect();
        let cur: Vec<AutorunEntry> = current.entries.iter().filter(comparable).cloned().collect();

        let (own, diffs): (Vec<_>, Vec<_>) =
            BaselineDiff::compute(&base, &cur, now).into_iter().partition(|d| self.is_own_update(d));
        if !own.is_empty() {
            for d in &own {
                let (BaselineDiff::Added { entry, .. } | BaselineDiff::Modified { after: entry, .. }) = d else { continue };
                base_entries.retain(|e| e.key() != entry.key());
                base_entries.push(entry.clone());
            }
            self.storage
                .save_baseline(base_entries.clone(), base_unavailable.clone(), Some("обновление Heimdall".into()), false)
                .await?;
            tracing::info!(entries = own.len(), "записи автозагрузки Heimdall обновлены в эталоне");
        }
        let mut next = HashMap::with_capacity(diffs.len());
        let mut view = Vec::with_capacity(diffs.len());
        for d in diffs {
            let fp = fingerprint(&d);
            let at = match reported.get(&fp) {
                Some(at) => *at,
                None => {
                    let _ = alerts.send(alert_for(&d, &fp, now)).await;
                    let _ = self.events.send(DaemonEvent::BaselineChanged(Box::new(d.clone())));
                    self.note_autorun_write(&d, now);
                    now
                }
            };
            next.insert(fp, at);
            view.push(with_time(d, at));
        }
        // Запись может на время выпасть из разницы (Windows сама переключает тип
        // запуска служб вроде BITS) — чтобы не сообщать о ней снова, помним
        // отпечаток ещё REPORTED_RETENTION после первого сообщения.
        for (fp, at) in reported.iter() {
            if !next.contains_key(fp) && now.0.saturating_sub(at.0) < REPORTED_RETENTION_MS {
                next.insert(fp.clone(), *at);
            }
        }
        if next != *reported {
            self.storage.set_baseline_reported(next.iter().map(|(k, v)| (k.clone(), *v)).collect()).await?;
            *reported = next;
        }
        self.view.store(Arc::new(view));
        self.last = Some(current);
        Ok(())
    }

    /// Запись автозагрузки самого Heimdall, изменённая установщиком: добавлена или
    /// сменила только хеш файла (обновление), а команда осталась прежней.
    fn is_own_update(&self, d: &BaselineDiff) -> bool {
        let entry = match d {
            BaselineDiff::Added { entry, .. } => entry,
            BaselineDiff::Modified { before, after, .. } if before.command == after.command => after,
            _ => return false,
        };
        entry.image_path.as_deref().map(normalize_path).is_some_and(|p| self.own_images.contains(&p))
    }

    /// Передаёт мониторингу факт записи в автозагрузку для правила
    /// `persistence.autorun-after-start`. Общие системные бинарники
    /// (`cmd.exe`, `powershell.exe`, `schtasks.exe`…) не атрибутируются: иначе
    /// любая запущенная копию `cmd.exe` получила бы баллы за чужую задачу.
    fn note_autorun_write(&self, d: &BaselineDiff, now: Timestamp) {
        let (BaselineDiff::Added { entry, .. } | BaselineDiff::Modified { after: entry, .. }) = d else { return };
        let Some(img) = &entry.image_path else { return };
        let path = normalize_path(img);
        if is_system_binary(&path) {
            return;
        }
        if let Ok(mut w) = self.autorun_writes.lock() {
            w.entry(path).or_default().push(AutorunWrite { at: now, location: location_label(&entry.location) });
        }
    }
}

/// Файл внутри `%SystemRoot%` (путь уже нормализован: нижний регистр, `\`).
fn is_system_binary(normalized: &str) -> bool {
    let root = std::env::var("SystemRoot").map(|r| normalize_path(&r)).unwrap_or_else(|_| r"c:\windows".into());
    normalized.strip_prefix(root.as_str()).is_some_and(|rest| rest.starts_with('\\'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use heimdall_core::config::DaemonConfig;

    struct Script(Vec<AutorunSnapshot>);
    impl AutorunSource for Script {
        fn collect(&mut self) -> std::io::Result<AutorunSnapshot> {
            Ok(if self.0.len() > 1 { self.0.remove(0) } else { self.0[0].clone() })
        }
    }

    fn snap(entries: Vec<AutorunEntry>, unavailable: Vec<AutorunClass>) -> AutorunSnapshot {
        AutorunSnapshot { entries, unavailable }
    }

    fn task(name: &str) -> AutorunEntry {
        AutorunEntry { location: AutorunLocation::ScheduledTask, ..e(name, "t.exe") }
    }

    fn service(source: Script, storage: &Storage) -> (BaselineService, Arc<ArcSwap<Vec<BaselineDiff>>>) {
        let (events, _) = broadcast::channel(16);
        let view = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let svc = BaselineService::new(
            Box::new(source),
            Arc::new(Mutex::new(FileAnalyzer::new(storage.clone()))),
            storage.clone(),
            Arc::new(ArcSwap::from_pointee(DaemonConfig::default())),
            Arc::clone(&view),
            AutorunWrites::default(),
            events,
        );
        (svc, view)
    }

    fn e(name: &str, cmd: &str) -> AutorunEntry {
        AutorunEntry {
            location: AutorunLocation::Registry { key: r"HKLM\Run".into() },
            name: name.into(),
            command: cmd.into(),
            image_path: None,
            sha256: None,
            signature: SignatureStatus::Unknown,
        }
    }

    #[tokio::test]
    async fn first_snapshot_is_baseline_then_changes_alert_once() {
        let storage = Storage::open_in_memory().unwrap();
        let (mut svc, view) = service(
            Script(vec![
                snap(vec![e("a", "a.exe")], vec![]),
                snap(vec![e("a", "a.exe"), e("evil", r"C:\Users\x\evil.exe")], vec![]),
            ]),
            &storage,
        );
        let (tx, mut rx) = mpsc::channel(8);
        let mut reported = HashMap::new();
        svc.poll(&mut reported, &tx).await.unwrap();
        assert!(rx.try_recv().is_err(), "первый снимок — эталон без алертов");

        svc.poll(&mut reported, &tx).await.unwrap();
        let a = rx.try_recv().unwrap();
        assert_eq!(a.kind, AlertKind::AutorunChanged);
        assert_eq!(a.severity, Severity::Warning);
        assert_eq!(view.load().len(), 1);

        svc.poll(&mut reported, &tx).await.unwrap();
        assert!(rx.try_recv().is_err(), "повторно не сообщаем");
        // Отпечатки пережили бы перезапуск.
        assert_eq!(storage.baseline_reported().await.unwrap().len(), 1);

        svc.accept().await.unwrap();
        assert!(view.load().is_empty());
        let mut reported = HashMap::new();
        svc.poll(&mut reported, &tx).await.unwrap();
        assert!(rx.try_recv().is_err(), "после принятия изменений нет");
    }

    #[tokio::test]
    async fn flapping_entry_is_reported_once() {
        let storage = Storage::open_in_memory().unwrap();
        let (mut svc, _view) = service(
            Script(vec![
                snap(vec![e("a", "a.exe")], vec![]),
                snap(vec![e("a", "a.exe"), e("bits", "svchost.exe -k netsvcs")], vec![]),
                // Windows переключила тип запуска — запись на время пропала.
                snap(vec![e("a", "a.exe")], vec![]),
                snap(vec![e("a", "a.exe"), e("bits", "svchost.exe -k netsvcs")], vec![]),
            ]),
            &storage,
        );
        let (tx, mut rx) = mpsc::channel(8);
        let mut reported = HashMap::new();
        for _ in 0..4 {
            svc.poll(&mut reported, &tx).await.unwrap();
        }
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err(), "вернувшаяся запись — не новое изменение");
    }

    #[tokio::test]
    async fn coverage_changes_do_not_raise_alerts() {
        let storage = Storage::open_in_memory().unwrap();
        let (mut svc, view) = service(
            Script(vec![
                // без прав: задач не видно
                snap(vec![e("a", "a.exe")], vec![AutorunClass::ScheduledTask]),
                // с правами: 2 задачи — это охват, а не новые записи
                snap(vec![e("a", "a.exe"), task("t1"), task("t2")], vec![]),
                // снова без прав — не «удаление» задач
                snap(vec![e("a", "a.exe")], vec![AutorunClass::ScheduledTask]),
                // с правами и реально новой задачей
                snap(vec![e("a", "a.exe"), task("t1"), task("t2"), task("evil")], vec![]),
            ]),
            &storage,
        );
        let (tx, mut rx) = mpsc::channel(8);
        let mut reported = HashMap::new();
        for _ in 0..3 {
            svc.poll(&mut reported, &tx).await.unwrap();
            assert!(rx.try_recv().is_err());
            assert!(view.load().is_empty());
        }
        assert!(storage.active_baseline().await.unwrap().unwrap().unavailable.is_empty());
        svc.poll(&mut reported, &tx).await.unwrap();
        let a = rx.try_recv().unwrap();
        assert!(a.title.contains("evil"), "{}", a.title);
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn own_update_is_folded_into_baseline() {
        // Несуществующий путь: настоящий файл снимок перехешировал бы.
        let daemon = r"C:\Program Files\Heimdall-test-absent\heimdalld.exe";
        let own = |cmd: &str, sha: u8| AutorunEntry {
            location: AutorunLocation::Service,
            image_path: Some(daemon.into()),
            sha256: Some(heimdall_core::Sha256([sha; 32])),
            ..e("HeimdallDaemon", cmd)
        };
        let quoted = format!("\"{daemon}\"");
        let storage = Storage::open_in_memory().unwrap();
        let (mut svc, view) = service(
            Script(vec![
                snap(vec![e("a", "a.exe")], vec![]),
                // установщик добавил службу
                snap(vec![e("a", "a.exe"), own(&quoted, 1)], vec![]),
                // обновление: тот же путь, новый хеш
                snap(vec![e("a", "a.exe"), own(&quoted, 2)], vec![]),
                // подмена команды — уже не обновление
                snap(vec![e("a", "a.exe"), own(&format!("{quoted} --evil"), 2)], vec![]),
            ]),
            &storage,
        );
        svc.own_images = vec![normalize_path(daemon)];
        let (tx, mut rx) = mpsc::channel(8);
        let mut reported = HashMap::new();
        for _ in 0..3 {
            svc.poll(&mut reported, &tx).await.unwrap();
            assert!(rx.try_recv().is_err(), "установка и обновление Heimdall — без тревог");
            assert!(view.load().is_empty());
        }
        let base = storage.active_baseline().await.unwrap().unwrap();
        assert!(base.entries.iter().any(|x| x.sha256 == Some(heimdall_core::Sha256([2; 32]))));
        svc.poll(&mut reported, &tx).await.unwrap();
        assert_eq!(rx.try_recv().unwrap().kind, AlertKind::AutorunChanged);
    }

    #[test]
    fn system_binaries_are_not_attributed() {
        let root = normalize_path(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
        assert!(is_system_binary(&format!(r"{root}\system32\cmd.exe")));
        assert!(!is_system_binary(&format!(r"{root}x\evil.exe")));
        assert!(!is_system_binary(r"c:\users\bob\appdata\roaming\svchost.exe"));
    }
}
