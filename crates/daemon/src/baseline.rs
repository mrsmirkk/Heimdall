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
//! * Так же молча принимается обновление любой программы с прежней действительной
//!   подписью (условия — в [`BaselineDiff::is_signed_update`]).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use heimdall_core::alert::{AlertAction, AlertKind, DedupKey, SecurityAlert, Severity};
use heimdall_core::config::DaemonConfig;
use heimdall_core::ipc::DaemonEvent;
use heimdall_core::platform::AutorunSource;
use heimdall_core::scoring::{normalize_path, AutorunWrite};
use heimdall_core::{AutorunClass, AutorunEntry, AutorunItem, AutorunLocation, AutorunSnapshot, BaselineDiff, Sha256, SignatureStatus, Timestamp};
use sha2::Digest;
use tokio::sync::{broadcast, mpsc, oneshot, watch};

use crate::analysis::FileAnalyzer;
use crate::monitor::AutorunWrites;
use crate::storage::Storage;

use heimdall_core::i18n::t;
use heimdall_core::tr;
pub enum BaselineCommand {
    Accept(oneshot::Sender<anyhow::Result<()>>),
    /// Скрыть показанные изменения; ответ — сколько скрыто.
    ClearHistory(oneshot::Sender<anyhow::Result<u64>>),
    /// Запись изменена через редактор: удалённая молча уходит из эталона
    /// (это решение пользователя, а не «исчезновение»), затем — новый снимок.
    Edited { key: (AutorunLocation, String), deleted: bool, reply: oneshot::Sender<()> },
}

pub struct BaselineService {
    source: Option<Box<dyn AutorunSource>>,
    analyzer: Arc<Mutex<FileAnalyzer>>,
    storage: Storage,
    config: Arc<ArcSwap<DaemonConfig>>,
    view: Arc<ArcSwap<Vec<BaselineDiff>>>,
    /// Все записи для редактора.
    items: Arc<ArcSwap<Vec<AutorunItem>>>,
    autorun_writes: AutorunWrites,
    events: broadcast::Sender<DaemonEvent>,
    last: Option<AutorunSnapshot>,
    /// Отпечатки изменений, скрытых кнопкой «Очистить историю».
    dismissed: HashSet<String>,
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
        AutorunLocation::ScheduledTask => t("Планировщик заданий", "Task Scheduler").into(),
        AutorunLocation::Service => t("Службы", "Services").into(),
    }
}

/// Файл программы удалён. Проверяются только абсолютные пути на подключённом
/// диске: программа на отключённой флешке не «удалена», а `ComHandler` и голые
/// имена не пути.
fn file_missing(path: &str) -> bool {
    // Userinit и похожие значения — список через запятую.
    let path = path.trim_end_matches([',', ' ']);
    let b = path.as_bytes();
    if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return false;
    }
    if !std::path::Path::new(&path[..3]).exists() {
        return false;
    }
    matches!(std::fs::metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// Отпечаток «программы нет» — отдельное пространство (`!`) в `baseline_reported`.
fn missing_fingerprint(e: &AutorunEntry) -> String {
    format!("!{:?}|{}|{}", e.location, e.name.to_lowercase(), e.command)
}

fn missing_alert(e: &AutorunEntry, fp: &str, now: Timestamp) -> SecurityAlert {
    let mut a = SecurityAlert::new(
        Severity::Info,
        AlertKind::AutorunChanged,
        tr!("Программы из автозагрузки больше нет: {}", "Autorun program no longer exists: {}", e.display_name()),
        DedupKey::Custom(format!("autorun-missing:{fp}")),
        now,
    );
    a.details = tr!(
        "Файл не найден: {}\nГде: {}\nЗапись осталась после удаления программы. Её можно убрать в разделе «Автозагрузка».", "File not found: {}\nWhere: {}\nThe entry was left behind after the program was removed. You can remove it in the Autorun section.",
        e.image_path.as_deref().unwrap_or("?"),
        location_label(&e.location)
    );
    a.actions = vec![AlertAction::OpenDetails];
    a
}

/// Сколько помнить уже сообщённое изменение, которого сейчас нет в разнице.
const REPORTED_RETENTION_MS: i64 = 7 * 24 * 60 * 60 * 1000;

pub fn fingerprint(d: &BaselineDiff) -> String {
    let fp = |e: &AutorunEntry| {
        format!(
            "{:?}|{}|{}|{}",
            e.location,
            // Меняющееся имя не должно превращать одно изменение в новое при каждом входе.
            e.stable_name().unwrap_or_else(|| e.name.to_lowercase()),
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
            (sev, tr!("Новая запись автозагрузки: {}", "New autorun entry: {}", entry.display_name()), entry)
        }
        BaselineDiff::Modified { after, .. } => (Severity::Warning, tr!("Изменена запись автозагрузки: {}", "Autorun entry changed: {}", after.display_name()), after),
        BaselineDiff::Removed { entry, .. } => (Severity::Info, tr!("Удалена запись автозагрузки: {}", "Autorun entry removed: {}", entry.display_name()), entry),
    };
    let mut a = SecurityAlert::new(severity, AlertKind::AutorunChanged, title, DedupKey::Custom(format!("baseline:{fp}")), now);
    let mut details = vec![tr!("Где: {}", "Where: {}", location_label(&entry.location)), tr!("Команда: {}", "Command: {}", entry.command)];
    if let BaselineDiff::Modified { before, .. } = d {
        details.push(tr!("Было: {}", "Was: {}", before.command));
    }
    details.push(tr!("Подпись: {}", "Signature: {}", entry.signature));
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
        Self {
            source: Some(source),
            analyzer,
            storage,
            config,
            view,
            items: Arc::new(ArcSwap::from_pointee(Vec::new())),
            autorun_writes,
            events,
            last: None,
            dismissed: HashSet::new(),
            own_images: own_images(),
        }
    }

    /// Куда публиковать записи для редактора.
    pub fn with_items(mut self, items: Arc<ArcSwap<Vec<AutorunItem>>>) -> Self {
        self.items = items;
        self
    }

    /// Снимок + хеши и подписи образов (в blocking-пуле, по одному файлу под мьютексом).
    async fn collect(&mut self) -> anyhow::Result<AutorunSnapshot> {
        let mut source = self.source.take().ok_or_else(|| anyhow::anyhow!("{}", tr!("источник автозагрузки занят", "autorun source is busy")))?;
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
        self.dismissed = self.storage.baseline_dismissed().await.unwrap_or_default();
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
                            // «Программы нет» — не изменение эталона: о ней не напоминаем снова.
                            reported.retain(|fp, _| fp.starts_with('!'));
                            self.dismissed.clear();
                            let keep = reported.iter().map(|(k, v)| (k.clone(), *v)).collect();
                            if let Err(e) = self.storage.set_baseline_reported(keep).await {
                                tracing::warn!(error = %e, "не удалось сохранить отпечатки автозагрузки");
                            }
                        }
                        let _ = reply.send(res);
                    }
                    BaselineCommand::ClearHistory(reply) => {
                        let _ = reply.send(self.clear_history().await);
                    }
                    BaselineCommand::Edited { key, deleted, reply } => {
                        if deleted && let Err(e) = self.forget(&key).await {
                            tracing::warn!(error = %e, "не удалось убрать запись из эталона");
                        }
                        if let Err(e) = self.poll(&mut reported, &alerts).await {
                            tracing::warn!(error = %e, "снимок автозагрузки не удался");
                        }
                        let _ = reply.send(());
                    }
                },
                _ = shutdown.changed() => break,
            }
        }
    }

    async fn clear_history(&mut self) -> anyhow::Result<u64> {
        let fps: Vec<String> = self.view.load().iter().map(fingerprint).collect();
        let n = fps.len() as u64;
        self.storage.add_baseline_dismissed(fps.clone()).await?;
        self.dismissed.extend(fps);
        self.view.store(Arc::new(Vec::new()));
        Ok(n)
    }

    /// Убирает запись из эталона, не трогая остальное.
    async fn forget(&mut self, key: &(AutorunLocation, String)) -> anyhow::Result<()> {
        let Some(stored) = self.storage.active_baseline().await? else { return Ok(()) };
        let mut entries = stored.entries;
        let before = entries.len();
        entries.retain(|e| &e.key() != key);
        if entries.len() != before {
            self.storage.save_baseline(entries, stored.unavailable, Some(t("удалено через редактор", "removed in the editor").into()), false).await?;
        }
        Ok(())
    }

    async fn accept(&mut self) -> anyhow::Result<()> {
        let snap = match self.last.clone() {
            Some(s) => s,
            None => self.collect().await?,
        };
        let n = snap.entries.len();
        self.storage.save_baseline(snap.entries, snap.unavailable, Some(t("принято пользователем", "accepted by the user").into()), true).await?;
        self.view.store(Arc::new(Vec::new()));
        tracing::info!(entries = n, "новый эталон автозагрузки принят");
        Ok(())
    }

    /// Записи для редактора и «программы больше нет» (сообщаем один раз,
    /// только о том, что редактор может убрать).
    async fn publish_items(
        &mut self,
        current: &AutorunSnapshot,
        reported: &HashMap<String, Timestamp>,
        next: &mut HashMap<String, Timestamp>,
        alerts: &mpsc::Sender<SecurityAlert>,
        now: Timestamp,
    ) {
        let mut items = Vec::with_capacity(current.entries.len());
        for e in &current.entries {
            let missing = e.image_path.as_deref().is_some_and(file_missing);
            if missing && e.caps().delete {
                let fp = missing_fingerprint(e);
                let at = match reported.get(&fp) {
                    Some(at) => *at,
                    None => {
                        let _ = alerts.send(missing_alert(e, &fp, now)).await;
                        now
                    }
                };
                next.insert(fp, at);
            }
            let owner_sid = self.source.as_ref().and_then(|s| s.owner_sid(e));
            items.push(AutorunItem { entry: e.clone(), missing, owner_sid });
        }
        self.items.store(Arc::new(items));
    }

    async fn poll(&mut self, reported: &mut HashMap<String, Timestamp>, alerts: &mpsc::Sender<SecurityAlert>) -> anyhow::Result<()> {
        let current = self.collect().await?;
        let now = Timestamp::now();
        let Some(stored) = self.storage.active_baseline().await? else {
            tracing::info!(entries = current.entries.len(), unavailable = ?current.unavailable, "первый снимок автозагрузки сохранён как эталон");
            self.storage
                .save_baseline(current.entries.clone(), current.unavailable.clone(), Some(t("первоначальный снимок", "initial snapshot").into()), true)
                .await?;
            let mut next = HashMap::new();
            self.publish_items(&current, reported, &mut next, alerts, now).await;
            self.storage.set_baseline_reported(next.iter().map(|(k, v)| (k.clone(), *v)).collect()).await?;
            *reported = next;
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
                .save_baseline(base_entries.clone(), base_unavailable.clone(), Some(tr!("расширен охват: {gained:?}", "coverage extended: {gained:?}")), false)
                .await?;
            tracing::info!(?gained, "эталон автозагрузки дополнен ранее недоступными классами");
        }

        // Сравниваем только то, что видно и в эталоне, и сейчас: потеря прав —
        // не повод сообщать об «удалении» всех задач.
        let comparable = |e: &&AutorunEntry| {
            let c = e.location.class();
            !current.unavailable.contains(&c) && !base_unavailable.contains(&c)
        };
        let expanded = adopt_expanded_shortcuts(&mut base_entries, &current.entries);
        if expanded > 0 {
            self.storage
                .save_baseline(base_entries.clone(), base_unavailable.clone(), Some(t("ярлыки раскрыты до программ", "shortcuts resolved to programs").into()), false)
                .await?;
            tracing::info!(entries = expanded, "ярлыки автозагрузки в эталоне заменены программами, которые они запускают");
        }
        let base: Vec<AutorunEntry> = base_entries.iter().filter(comparable).cloned().collect();
        let cur: Vec<AutorunEntry> = current.entries.iter().filter(comparable).cloned().collect();

        let (updates, diffs): (Vec<_>, Vec<_>) =
            BaselineDiff::compute(&base, &cur, now).into_iter().partition(|d| self.is_own_update(d) || d.is_signed_update());
        if !updates.is_empty() {
            for d in &updates {
                let (BaselineDiff::Added { entry, .. } | BaselineDiff::Modified { after: entry, .. }) = d else { continue };
                base_entries.retain(|e| e.key() != entry.key());
                base_entries.push(entry.clone());
                tracing::info!(name = %entry.name, command = %entry.command, signature = %entry.signature, "обновление программы принято в эталон автозагрузки");
            }
            self.storage
                .save_baseline(base_entries.clone(), base_unavailable.clone(), Some(t("обновление программ", "program updates").into()), false)
                .await?;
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
            if !self.dismissed.contains(&fp) {
                view.push(with_time(d, at));
            }
            next.insert(fp, at);
        }
        self.publish_items(&current, reported, &mut next, alerts, now).await;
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
            self.dismissed.retain(|fp| reported.contains_key(fp));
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

/// Прежние версии хранили ярлык как файл: команда — путь к `.lnk`, хеш — самого ярлыка.
/// Если файл ярлыка с тех пор не менялся, запись эталона заменяется раскрытой. Другой
/// хеш или нечитаемый файл — настоящее изменение, о нём сообщит обычное сравнение.
fn adopt_expanded_shortcuts(base: &mut [AutorunEntry], current: &[AutorunEntry]) -> usize {
    let mut n = 0;
    for old in base.iter_mut() {
        let AutorunLocation::StartupFolder { path } = &old.location else { continue };
        let file = std::path::Path::new(path).join(&old.name);
        if !old.name.to_ascii_lowercase().ends_with(".lnk") || std::path::Path::new(&old.command) != file {
            continue;
        }
        let Some(known) = old.sha256 else { continue };
        let key = old.key();
        let Some(new) = current.iter().find(|e| e.key() == key && e.command != old.command) else { continue };
        // Папка доступна пользователю на запись: неправдоподобно большой файл не читаем.
        let same = std::fs::metadata(&file).is_ok_and(|m| m.len() <= 1024 * 1024)
            && std::fs::read(&file).is_ok_and(|d| Sha256(sha2::Sha256::digest(&d).into()) == known);
        if same {
            *old = new.clone();
            n += 1;
        }
    }
    n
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
            disabled: false,
        }
    }

    /// Обновление, научившее Heimdall читать ярлыки, не выглядит как подмена
    /// автозагрузки, а подменённый до обновления ярлык — выглядит.
    #[tokio::test]
    async fn shortcut_expansion_is_silent_unless_the_file_changed() {
        let dir = std::env::temp_dir().join(format!("heimdall-base-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let entry = |name: &str, command: String, sha: Option<Sha256>| AutorunEntry {
            location: AutorunLocation::StartupFolder { path: dir.to_string_lossy().into_owned() },
            sha256: sha,
            ..e(name, &command)
        };
        let (mut before, mut after) = (Vec::new(), Vec::new());
        for name in ["same.lnk", "changed.lnk"] {
            let file = dir.join(name);
            std::fs::write(&file, b"old").unwrap();
            before.push(entry(name, file.to_string_lossy().into_owned(), Some(Sha256(sha2::Sha256::digest(b"old").into()))));
            after.push(entry(name, r#""C:\App\app.exe" --tray"#.into(), None));
        }
        std::fs::write(dir.join("changed.lnk"), b"new").unwrap();

        let storage = Storage::open_in_memory().unwrap();
        let (mut svc, view) = service(Script(vec![snap(before, vec![]), snap(after, vec![])]), &storage);
        let (tx, mut rx) = mpsc::channel(8);
        let mut reported = HashMap::new();
        svc.poll(&mut reported, &tx).await.unwrap();
        svc.poll(&mut reported, &tx).await.unwrap();
        let alert = rx.try_recv().unwrap();
        assert!(alert.title.contains("changed.lnk"), "{}", alert.title);
        assert!(rx.try_recv().is_err(), "неизменённый ярлык тревоги не вызывает");
        assert_eq!(view.load().len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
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
    async fn cleared_history_stays_hidden_until_new_change() {
        let storage = Storage::open_in_memory().unwrap();
        let (mut svc, view) = service(
            Script(vec![
                snap(vec![e("a", "a.exe")], vec![]),
                snap(vec![e("a", "a.exe"), e("b", "b.exe")], vec![]),
                snap(vec![e("a", "a.exe"), e("b", "b.exe")], vec![]),
                snap(vec![e("a", "a.exe"), e("b", "b.exe"), e("c", "c.exe")], vec![]),
            ]),
            &storage,
        );
        let (tx, mut rx) = mpsc::channel(8);
        let mut reported = HashMap::new();
        svc.poll(&mut reported, &tx).await.unwrap();
        svc.poll(&mut reported, &tx).await.unwrap();
        assert_eq!(view.load().len(), 1);
        assert_eq!(svc.clear_history().await.unwrap(), 1);
        assert!(view.load().is_empty());
        svc.poll(&mut reported, &tx).await.unwrap();
        assert!(view.load().is_empty(), "скрытое не возвращается");
        svc.poll(&mut reported, &tx).await.unwrap();
        let v = view.load();
        assert_eq!(v.len(), 1, "новое изменение видно");
        assert!(matches!(&v[0], BaselineDiff::Added { entry, .. } if entry.name == "c"));
        // Эталон очистка не трогает.
        assert_eq!(storage.active_baseline().await.unwrap().unwrap().entries.len(), 1);
        while rx.try_recv().is_ok() {}
    }

    #[tokio::test]
    async fn missing_program_is_reported_once_and_listed() {
        let storage = Storage::open_in_memory().unwrap();
        let gone = AutorunEntry {
            location: AutorunLocation::Registry { key: r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run".into() },
            image_path: Some(r"C:\Heimdall-test-absent\gone.exe".into()),
            ..e("Gone", r"C:\Heimdall-test-absent\gone.exe")
        };
        let items = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let (svc, _view) = service(Script(vec![snap(vec![gone.clone()], vec![])]), &storage);
        let mut svc = svc.with_items(Arc::clone(&items));
        let (tx, mut rx) = mpsc::channel(8);
        let mut reported = HashMap::new();
        svc.poll(&mut reported, &tx).await.unwrap();
        let a = rx.try_recv().unwrap();
        assert!(a.title.contains("Gone"), "{}", a.title);
        assert_eq!(a.severity, Severity::Info);
        svc.poll(&mut reported, &tx).await.unwrap();
        assert!(rx.try_recv().is_err(), "один раз");
        let listed = items.load();
        assert!(listed[0].missing);
        assert_eq!(listed[0].owner_sid.as_deref(), Some("S-1-5-21-1"));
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

    #[tokio::test]
    async fn signed_update_is_accepted_silently() {
        // Несуществующий путь: настоящий файл снимок перехешировал бы.
        let app = |version: &str, sha: u8, signer: &str| {
            let image = format!(r"C:\Heimdall-test-absent\{version}\app.exe");
            AutorunEntry {
                sha256: Some(heimdall_core::Sha256([sha; 32])),
                signature: SignatureStatus::Valid { signer: signer.into() },
                image_path: Some(image.clone()),
                ..e("App", &format!("\"{image}\" --tray"))
            }
        };
        let storage = Storage::open_in_memory().unwrap();
        let (mut svc, view) = service(
            Script(vec![
                snap(vec![app("1.0.0", 1, "Vendor")], vec![]),
                snap(vec![app("1.0.1", 2, "Vendor")], vec![]),
                snap(vec![app("1.0.1", 3, "Vendor")], vec![]),
                // Издатель сменился: сравнение идёт уже с принятым обновлением.
                snap(vec![app("1.0.1", 4, "Other")], vec![]),
            ]),
            &storage,
        );
        let (tx, mut rx) = mpsc::channel(8);
        let mut reported = HashMap::new();
        for _ in 0..3 {
            svc.poll(&mut reported, &tx).await.unwrap();
            assert!(rx.try_recv().is_err(), "обновление с той же подписью — без тревог");
            assert!(view.load().is_empty());
        }
        let base = storage.active_baseline().await.unwrap().unwrap();
        assert_eq!(base.entries, [app("1.0.1", 3, "Vendor")]);
        svc.poll(&mut reported, &tx).await.unwrap();
        assert_eq!(rx.try_recv().unwrap().severity, Severity::Warning);
        assert_eq!(view.load().len(), 1);
    }

    #[test]
    fn system_binaries_are_not_attributed() {
        let root = normalize_path(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
        assert!(is_system_binary(&format!(r"{root}\system32\cmd.exe")));
        assert!(!is_system_binary(&format!(r"{root}x\evil.exe")));
        assert!(!is_system_binary(r"c:\users\bob\appdata\roaming\svchost.exe"));
    }
}
