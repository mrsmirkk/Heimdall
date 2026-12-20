//! Сканер по запросу: локальный мульти-скан «N из M модулей» в стиле VirusTotal.
//!
//! Модули: хеш-база (фиды SHA-256/MD5), YARA, статический анализ PE и ClamAV
//! (если запущен `clamd`). Недоступный модуль не входит в знаменатель.
//!
//! Безопасность:
//! * файлы и папки из запроса открываются **от имени клиента** (токен имперсонации),
//!   иначе пользователь мог бы руками службы прочитать чужие файлы;
//! * быстрая проверка выбирает места сама; обычному пользователю — только его
//!   профиль, администратору — все профили;
//! * содержимое файлов никуда не отправляется (ClamAV — только loopback).
//!
//! Проверка идёт в одном потоке с фоновым приоритетом (CPU и диск), чтобы не мешать работе.

pub mod clamd;
pub mod inspect;
pub mod pe;
pub mod yara;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use heimdall_core::alert::{AlertAction, AlertKind, DedupKey, SecurityAlert, Severity};
use heimdall_core::config::DaemonConfig;
use heimdall_core::ipc::{DaemonEvent, IpcError};
use heimdall_core::scan::{
    shannon_entropy, ModuleResult, ModuleState, ModuleVerdict, MultiScanReport, ScanFinding, ScanJobState,
    ScanJobStatus, ScanModule, ScanTarget, ScannerModuleInfo, MAX_FINDINGS,
};
use heimdall_core::scoring::normalize_path;
use heimdall_core::inspect::FileInspection;
use heimdall_core::{BaselineDiff, Md5, SignatureStatus, Sha256, Timestamp};
use sha2::Digest;
use tokio::sync::{broadcast, mpsc};

use crate::ipc::{ClientIdentity, ClientToken};
use crate::monitor::MonitorView;
use crate::storage::{self, Storage};

/// Наборы YARA выгружаются из памяти, если проверок не было столько времени.
const YARA_IDLE_UNLOAD: Duration = Duration::from_secs(10 * 60);
const PROGRESS_INTERVAL: Duration = Duration::from_millis(300);
/// Сколько помнить результат проверки clamd: подключение к закрытому порту
/// на Windows ждёт таймаута, и без кеша каждая проверка файла теряла бы на этом время.
const CLAMD_PROBE_TTL: Duration = Duration::from_secs(60);
/// Предел списка файлов одной задачи (защита памяти при проверке целого диска).
const MAX_FILES: usize = 2_000_000;
/// Глубина обхода папок пользователя при быстрой проверке.
const QUICK_DEPTH: usize = 3;

// ───────────── Движок ─────────────

struct YaraCache {
    key: Vec<(String, i64)>,
    sets: Arc<Vec<yara::LoadedRuleset>>,
    last_used: Instant,
}

/// Базы, загруженные на время одной проверки.
pub struct ScanContext {
    yara: Arc<Vec<yara::LoadedRuleset>>,
    yara_state: ModuleState,
    hash_entries: u64,
    /// `Ok((адрес, версия))` или причина недоступности.
    clamd: Result<(String, String), String>,
    max_file_size: u64,
    yara_timeout: Duration,
    generation: i64,
}

impl ScanContext {
    pub fn max_file_size(&self) -> u64 {
        self.max_file_size
    }

    /// Поколение баз: меняется с обновлением хеш-базы или наборов YARA.
    pub fn generation(&self) -> i64 {
        self.generation
    }

    pub fn yara_sets(&self) -> &[yara::LoadedRuleset] {
        &self.yara
    }

    pub fn yara_timeout(&self) -> Duration {
        self.yara_timeout
    }
}

type ClamdProbe = Result<(String, String), String>;

pub struct ScanEngine {
    storage: Storage,
    config: Arc<ArcSwap<DaemonConfig>>,
    yara: Mutex<Option<YaraCache>>,
    clamd: Mutex<Option<(Instant, Option<String>, ClamdProbe)>>,
}

fn rule_word(n: u64) -> &'static str {
    match (n % 10, n % 100) {
        (1, r) if r != 11 => "правило",
        (2..=4, r) if !(12..=14).contains(&r) => "правила",
        _ => "правил",
    }
}

impl ScanEngine {
    pub fn new(storage: Storage, config: Arc<ArcSwap<DaemonConfig>>) -> Self {
        Self { storage, config, yara: Mutex::new(None), clamd: Mutex::new(None) }
    }

    /// Доступность clamd с кешем на [`CLAMD_PROBE_TTL`] (адрес из настроек мог смениться).
    async fn clamd(&self, fresh: bool) -> ClamdProbe {
        let addr = self.config.load().scanner.clamd_address.clone();
        if !fresh
            && let Some((at, a, probe)) = lock(&self.clamd).as_ref()
            && at.elapsed() < CLAMD_PROBE_TTL
            && *a == addr
        {
            return probe.clone();
        }
        let a = addr.clone();
        let probe = tokio::task::spawn_blocking(move || probe_clamd(a)).await.unwrap_or(Err("ошибка проверки".into()));
        *lock(&self.clamd) = Some((Instant::now(), addr, probe.clone()));
        probe
    }

    /// Готовность модулей без загрузки баз (для экрана «Сканер»).
    pub async fn info(&self) -> Vec<ScannerModuleInfo> {
        let hashes = self.storage.call(|c| Ok(storage::known_hash_count(c)?)).await.unwrap_or(0);
        let rows = self.storage.yara_rulesets().await.unwrap_or_default();
        // Экран «Сканер» показывает актуальное состояние: без кеша.
        let clamd = self.clamd(true).await;
        vec![
            ScannerModuleInfo { module: ScanModule::HashDatabase, state: hash_state(hashes) },
            ScannerModuleInfo { module: ScanModule::Yara, state: yara_state_from_rows(&rows) },
            ScannerModuleInfo {
                module: ScanModule::StaticPe,
                state: ModuleState::Ready { detail: "упаковщики, внедрение кода, аномалии заголовков".into() },
            },
            ScannerModuleInfo {
                module: ScanModule::ClamAv,
                state: match clamd {
                    Ok((_, v)) => ModuleState::Ready { detail: v },
                    Err(reason) => ModuleState::Unavailable { reason },
                },
            },
        ]
    }

    /// Загружает базы для проверки (наборы YARA — из кеша, если не менялись).
    pub async fn context(&self) -> ScanContext {
        let hash_entries = self.storage.call(|c| Ok(storage::known_hash_count(c)?)).await.unwrap_or(0);
        let rows = self.storage.yara_rulesets().await.unwrap_or_default();
        let key: Vec<(String, i64)> = rows.iter().map(|r| (r.source_id.clone(), r.applied_at.0)).collect();
        let generation = key.iter().map(|(_, t)| *t).max().unwrap_or(0) ^ hash_entries as i64;

        let cached = {
            let mut guard = self.yara.lock().unwrap_or_else(|p| p.into_inner());
            match guard.as_mut() {
                Some(c) if c.key == key => {
                    c.last_used = Instant::now();
                    Some(Arc::clone(&c.sets))
                }
                _ => None,
            }
        };
        let sets = match cached {
            Some(s) => s,
            None => {
                let load_rows = rows.clone();
                let (loaded, broken) = tokio::task::spawn_blocking(move || {
                    let mut loaded = Vec::new();
                    let mut broken = Vec::new();
                    for r in &load_rows {
                        match yara::load(&r.source_id, Path::new(&r.compiled_path)) {
                            Ok(set) => loaded.push(set),
                            Err(e) => broken.push((r.source_id.clone(), e.to_string())),
                        }
                    }
                    (loaded, broken)
                })
                .await
                .unwrap_or_default();
                for (source, error) in broken {
                    tracing::warn!(%source, %error, "набор YARA не читается — будет скачан и скомпилирован заново");
                    let _ = self.storage.drop_yara_ruleset(source).await;
                }
                let sets = Arc::new(loaded);
                tracing::info!(sets = sets.len(), rules = sets.iter().map(|s| s.rule_count).sum::<usize>(), "наборы YARA загружены");
                *self.yara.lock().unwrap_or_else(|p| p.into_inner()) =
                    Some(YaraCache { key, sets: Arc::clone(&sets), last_used: Instant::now() });
                sets
            }
        };

        let clamd = self.clamd(false).await;
        let cfg = self.config.load();
        let rule_total: usize = sets.iter().map(|s| s.rule_count).sum();
        let yara_state = if sets.is_empty() {
            yara_state_from_rows(&[])
        } else {
            ModuleState::Ready { detail: format!("{rule_total} {}", rule_word(rule_total as u64)) }
        };
        ScanContext {
            yara: sets,
            yara_state,
            hash_entries,
            clamd,
            max_file_size: cfg.scanner.max_file_size_mib.saturating_mul(1024 * 1024),
            yara_timeout: Duration::from_secs(cfg.scanner.yara_timeout_secs.max(1)),
            generation,
        }
    }

    /// Освобождает память наборов YARA после простоя.
    pub fn release_idle(&self) {
        let mut guard = self.yara.lock().unwrap_or_else(|p| p.into_inner());
        if guard.as_ref().is_some_and(|c| c.last_used.elapsed() > YARA_IDLE_UNLOAD && Arc::strong_count(&c.sets) == 1) {
            *guard = None;
            tracing::info!("наборы YARA выгружены из памяти после простоя");
        }
    }

    /// Мульти-скан данных файла (blocking).
    pub fn scan_data(&self, ctx: &ScanContext, scanners: &mut yara::Scanners<'_>, path: &Path, data: &[u8]) -> MultiScanReport {
        let sha256 = Sha256(sha2::Sha256::digest(data).into());
        let md5 = Md5(md5::Md5::digest(data).into());
        let mut results = Vec::with_capacity(4);

        let hash_verdict = if ctx.hash_entries == 0 {
            ModuleVerdict::Unavailable { reason: "база хешей пуста (нужен ключ abuse.ch)".into() }
        } else {
            match self.storage.blocking(|c| storage::known_hash_any(c, &sha256, &md5)) {
                Ok(Some(family)) => ModuleVerdict::Detected { name: family, details: vec![format!("SHA-256 {sha256}")] },
                Ok(None) => ModuleVerdict::Clean,
                Err(e) => ModuleVerdict::Error { message: e.to_string() },
            }
        };
        results.push(ModuleResult {
            module: ScanModule::HashDatabase,
            verdict: hash_verdict,
            db_version: (ctx.hash_entries > 0).then(|| format!("{} хешей", ctx.hash_entries)),
        });

        let yara_verdict = match &ctx.yara_state {
            ModuleState::Unavailable { reason } => ModuleVerdict::Unavailable { reason: reason.clone() },
            ModuleState::Ready { .. } => scanners.scan(&yara::FileVars { path, data }),
        };
        results.push(ModuleResult {
            module: ScanModule::Yara,
            verdict: yara_verdict,
            db_version: match &ctx.yara_state {
                ModuleState::Ready { detail } => Some(detail.clone()),
                ModuleState::Unavailable { .. } => None,
            },
        });

        results.push(ModuleResult { module: ScanModule::StaticPe, verdict: pe::scan(data), db_version: None });

        let (clam_verdict, clam_version) = match &ctx.clamd {
            Ok((addr, version)) => (
                clamd::scan(addr, data).unwrap_or_else(|e| ModuleVerdict::Error { message: e.to_string() }),
                Some(version.clone()),
            ),
            Err(reason) => (ModuleVerdict::Unavailable { reason: reason.clone() }, None),
        };
        results.push(ModuleResult { module: ScanModule::ClamAv, verdict: clam_verdict, db_version: clam_version });

        MultiScanReport {
            sha256,
            size: data.len() as u64,
            scanned_at: Timestamp::now(),
            results,
            entropy: Some(shannon_entropy(data)),
        }
    }
}

fn hash_state(entries: u64) -> ModuleState {
    if entries == 0 {
        ModuleState::Unavailable { reason: "база хешей пуста: задайте ключ abuse.ch в настройках".into() }
    } else {
        ModuleState::Ready { detail: format!("{entries} хешей") }
    }
}

fn yara_state_from_rows(rows: &[storage::YaraRulesetRow]) -> ModuleState {
    if rows.is_empty() {
        return ModuleState::Unavailable { reason: "наборы правил ещё не загружены (обновите базы)".into() };
    }
    let rules: u64 = rows.iter().map(|r| r.rule_count).sum();
    ModuleState::Ready { detail: format!("{rules} {} из {} наборов", rule_word(rules), rows.len()) }
}

fn probe_clamd(addr: Option<String>) -> Result<(String, String), String> {
    let addr = addr.ok_or_else(|| "отключён в настройках".to_owned())?;
    clamd::version(&addr).map(|v| (addr, v)).map_err(|e| match e {
        clamd::ClamdError::NotRunning => "clamd не запущен (ClamAV не установлен или служба остановлена)".into(),
        other => other.to_string(),
    })
}

// ───────────── Тревоги ─────────────

fn module_title(m: ScanModule) -> &'static str {
    match m {
        ScanModule::HashDatabase => "Хеш-база",
        ScanModule::Yara => "YARA",
        ScanModule::StaticPe => "Эвристика PE",
        ScanModule::ClamAv => "ClamAV",
        ScanModule::FuzzyHash => "Нечёткие хеши",
    }
}

/// Тревога по результату проверки. Одна эвристика PE тревогу не поднимает:
/// она остаётся в отчёте, но слишком часто срабатывает на легитимные упаковщики.
pub fn alert_for(path: &Path, report: &MultiScanReport) -> Option<SecurityAlert> {
    let detected: Vec<&ModuleResult> = report.results.iter().filter(|r| r.detected()).collect();
    let by = |m: ScanModule| detected.iter().any(|r| r.module == m);
    let strong = by(ScanModule::HashDatabase) || by(ScanModule::ClamAv);
    if !strong && !by(ScanModule::Yara) {
        return None;
    }
    let (d, p) = report.detection_ratio();
    let severity = if strong || d >= 2 { Severity::Critical } else { Severity::Warning };
    let kind = if strong { AlertKind::KnownMalwareHash } else { AlertKind::YaraMatch };
    let name = path.file_name().map_or_else(|| path.to_string_lossy(), |n| n.to_string_lossy());
    let mut a = SecurityAlert::new(
        severity,
        kind,
        format!("Обнаружена угроза: {name} ({d}/{p})"),
        DedupKey::path_rule(path, format!("scan:{}", report.sha256)),
        report.scanned_at,
    );
    let mut lines = vec![format!("Файл: {}", path.display())];
    for r in &detected {
        if let ModuleVerdict::Detected { name, .. } = &r.verdict {
            lines.push(format!("{}: {name}", module_title(r.module)));
        }
    }
    a.details = lines.join("\n");
    a.process_path = Some(path.to_path_buf());
    a.sha256 = Some(report.sha256);
    a.rule_ids = detected.iter().map(|r| format!("scan.{:?}", r.module).to_lowercase()).collect();
    a.actions = vec![AlertAction::OpenDetails, AlertAction::Quarantine, AlertAction::Allow];
    Some(a)
}

// ───────────── Задачи проверки ─────────────

/// Откуда брать файлы.
enum Plan {
    Path { root: PathBuf, token: Arc<ClientToken> },
    Quick { images: Vec<PathBuf>, profiles: Vec<PathBuf>, extensions: HashSet<String> },
}

pub struct ScanService {
    engine: Arc<ScanEngine>,
    storage: Storage,
    job: Arc<Mutex<Option<ScanJobStatus>>>,
    cancel: Arc<AtomicBool>,
    events: broadcast::Sender<DaemonEvent>,
    alerts: mpsc::Sender<SecurityAlert>,
    monitor: Arc<ArcSwap<MonitorView>>,
    baseline: Arc<ArcSwap<Vec<BaselineDiff>>>,
    allowlist: Arc<ArcSwap<HashSet<Sha256>>>,
    config: Arc<ArcSwap<DaemonConfig>>,
}

pub struct ScanDeps {
    pub storage: Storage,
    pub config: Arc<ArcSwap<DaemonConfig>>,
    pub events: broadcast::Sender<DaemonEvent>,
    pub alerts: mpsc::Sender<SecurityAlert>,
    pub monitor: Arc<ArcSwap<MonitorView>>,
    pub baseline: Arc<ArcSwap<Vec<BaselineDiff>>>,
    pub allowlist: Arc<ArcSwap<HashSet<Sha256>>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl ScanService {
    pub fn new(d: ScanDeps) -> Self {
        Self {
            engine: Arc::new(ScanEngine::new(d.storage.clone(), Arc::clone(&d.config))),
            storage: d.storage,
            job: Arc::new(Mutex::new(None)),
            cancel: Arc::new(AtomicBool::new(false)),
            events: d.events,
            alerts: d.alerts,
            monitor: d.monitor,
            baseline: d.baseline,
            allowlist: d.allowlist,
            config: d.config,
        }
    }

    /// Подхватывает итог последней проверки из БД (после перезапуска службы).
    pub async fn restore_last(&self) {
        match self.storage.last_scan_job().await {
            Ok(Some(last)) => {
                let mut guard = lock(&self.job);
                if guard.is_none() {
                    *guard = Some(last);
                }
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "история проверок не прочитана"),
        }
    }

    pub async fn info(&self) -> Vec<ScannerModuleInfo> {
        self.engine.info().await
    }

    /// Общий движок: базы YARA загружаются один раз для проверок по запросу и на лету.
    pub fn engine(&self) -> Arc<ScanEngine> {
        Arc::clone(&self.engine)
    }

    pub fn job(&self) -> Option<ScanJobStatus> {
        lock(&self.job).clone()
    }

    /// Забывает завершённую проверку (после очистки журнала); идущую не трогает.
    pub fn forget_finished(&self) {
        let mut job = lock(&self.job);
        if job.as_ref().is_some_and(|j| !j.state.is_active()) {
            *job = None;
        }
    }

    pub fn cancel(&self) -> bool {
        let active = lock(&self.job).as_ref().is_some_and(|j| j.state.is_active());
        if active {
            self.cancel.store(true, Ordering::Relaxed);
        }
        active
    }

    /// Фоновая уборка: выгрузка YARA после простоя.
    pub async fn run(self: Arc<Self>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tokio::select! {
                _ = tick.tick() => self.engine.release_idle(),
                _ = shutdown.changed() => {
                    self.cancel.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }
    }

    /// Проверка одного файла с немедленным отчётом.
    pub async fn scan_file(&self, client: &ClientIdentity, path: PathBuf) -> Result<MultiScanReport, IpcError> {
        let token = client.token.clone().ok_or(IpcError::PermissionDenied { required: heimdall_core::ipc::Privilege::User })?;
        check_path(&path)?;
        let ctx = self.engine.context().await;
        let engine = Arc::clone(&self.engine);
        let max = ctx.max_file_size;
        let (report, data_path) = tokio::task::spawn_blocking(move || {
            let data = read_as(&token, &path, max)?;
            let mut scanners = yara::Scanners::new(&ctx.yara, ctx.yara_timeout);
            let report = engine.scan_data(&ctx, &mut scanners, &path, &data);
            drop(scanners);
            Ok::<_, IpcError>((report, (path, ctx.generation)))
        })
        .await
        .map_err(|e| IpcError::Internal(e.to_string()))??;
        let (path, generation) = data_path;
        self.record(&path, &report, generation).await;
        Ok(report)
    }

    /// Структура файла для инспектора: читается от имени клиента, как и при проверке.
    pub async fn inspect(&self, client: &ClientIdentity, path: PathBuf) -> Result<FileInspection, IpcError> {
        let token = client.token.clone().ok_or(IpcError::PermissionDenied { required: heimdall_core::ipc::Privilege::User })?;
        check_path(&path)?;
        let max = self.config.load().scanner.max_file_size_mib * 1024 * 1024;
        tokio::task::spawn_blocking(move || {
            let data = read_as(&token, &path, max)?;
            // WinVerifyTrust открывает файл сам — тоже от имени клиента.
            let signature = token.run_as(|| signature_of(&path)).unwrap_or(SignatureStatus::Unknown);
            let (pe, not_pe) = match inspect::inspect(&data) {
                Ok(r) => (Some(r), None),
                Err(e) => (None, Some(e)),
            };
            Ok(FileInspection {
                sha256: Sha256(sha2::Sha256::digest(&data).into()),
                size: data.len() as u64,
                entropy: shannon_entropy(&data),
                signature,
                pe,
                not_pe,
                inspected_at: Timestamp::now(),
                strings: heimdall_core::inspect::extract_strings(&data),
                path,
            })
        })
        .await
        .map_err(|e| IpcError::Internal(e.to_string()))?
    }

    /// Сохраняет отчёт и при срабатывании поднимает тревогу.
    async fn record(&self, path: &Path, report: &MultiScanReport, generation: i64) {
        let r = report.clone();
        if let Err(e) = self.storage.call(move |c| storage::save_scan_result(c, &r, generation)).await {
            tracing::warn!(error = %e, "сохранение результата проверки");
        }
        if !self.allowlist.load().contains(&report.sha256)
            && let Some(alert) = alert_for(path, report)
        {
            let _ = self.alerts.send(alert).await;
        }
    }

    pub async fn start(&self, client: &ClientIdentity, target: ScanTarget) -> Result<ScanJobStatus, IpcError> {
        let plan = match &target {
            ScanTarget::Path(root) => {
                check_path(root)?;
                let token =
                    client.token.clone().ok_or(IpcError::PermissionDenied { required: heimdall_core::ipc::Privilege::User })?;
                Plan::Path { root: root.clone(), token }
            }
            ScanTarget::Quick => self.quick_plan(client).await,
        };

        let status = {
            let mut guard = lock(&self.job);
            if guard.as_ref().is_some_and(|j| j.state.is_active()) {
                return Err(IpcError::BadRequest("проверка уже идёт".into()));
            }
            let status = ScanJobStatus {
                id: uuid::Uuid::new_v4(),
                target,
                state: ScanJobState::Collecting,
                started_at: Timestamp::now(),
                finished_at: None,
                scanned: 0,
                total: None,
                skipped: 0,
                current: None,
                findings: Vec::new(),
                findings_total: 0,
            };
            *guard = Some(status.clone());
            status
        };
        self.cancel.store(false, Ordering::Relaxed);
        tracing::info!(target = ?status.target, account = ?client.account, "проверка запущена");
        let _ = self.events.send(DaemonEvent::ScanProgress(Box::new(status.clone())));

        let ctx = self.engine.context().await;
        let runner = Runner {
            engine: Arc::clone(&self.engine),
            storage: self.storage.clone(),
            job: Arc::clone(&self.job),
            cancel: Arc::clone(&self.cancel),
            events: self.events.clone(),
            alerts: self.alerts.clone(),
            allowlist: Arc::clone(&self.allowlist),
            last_emit: Instant::now(),
        };
        let (job, storage) = (Arc::clone(&self.job), self.storage.clone());
        tokio::spawn(async move {
            if tokio::task::spawn_blocking(move || runner.run(plan, ctx)).await.is_err() {
                return;
            }
            let done = lock(&job).clone().filter(|j| !j.state.is_active());
            if let Some(done) = done
                && let Err(e) = storage.save_scan_job(&done).await
            {
                tracing::warn!(error = %e, "итог проверки не сохранён");
            }
        });
        Ok(status)
    }

    async fn quick_plan(&self, client: &ClientIdentity) -> Plan {
        let mut images: Vec<PathBuf> = self.monitor.load().rows.iter().filter_map(|r| r.info.exe_path.clone()).collect();
        if let Ok(Some(base)) = self.storage.active_baseline().await {
            images.extend(base.entries.iter().filter_map(|e| e.image_path.as_ref().map(PathBuf::from)));
        }
        for d in self.baseline.load().iter() {
            let e = match d {
                BaselineDiff::Added { entry, .. } => entry,
                BaselineDiff::Modified { after, .. } => after,
                BaselineDiff::Removed { .. } => continue,
            };
            images.extend(e.image_path.as_ref().map(PathBuf::from));
        }
        let is_admin = client.privilege >= heimdall_core::ipc::Privilege::Admin;
        let profiles = user_profiles(if is_admin { None } else { client.sid.as_deref().or(Some("")) });
        let extensions = self.config.load().scanner.quick_scan_extensions.iter().map(|e| e.to_ascii_lowercase()).collect();
        Plan::Quick { images, profiles, extensions }
    }
}

/// Профили для быстрой проверки: `None` — все, `Some(sid)` — только этот.
#[cfg(windows)]
fn user_profiles(only: Option<&str>) -> Vec<PathBuf> {
    crate::win::autorun::user_profiles()
        .into_iter()
        .filter(|(sid, _)| only.is_none_or(|o| o.eq_ignore_ascii_case(sid)))
        .map(|(_, p)| PathBuf::from(p))
        .collect()
}

#[cfg(not(windows))]
fn user_profiles(_: Option<&str>) -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(windows)]
fn signature_of(path: &Path) -> SignatureStatus {
    crate::win::signature::verify(path)
}

#[cfg(not(windows))]
fn signature_of(_: &Path) -> SignatureStatus {
    SignatureStatus::Unknown
}

pub(crate) fn check_path(path: &Path) -> Result<(), IpcError> {
    if !path.is_absolute() {
        return Err(IpcError::BadRequest("нужен полный путь".into()));
    }
    // \\?\GLOBALROOT, \\.\PhysicalDrive и подобное — не файлы для проверки.
    let s = path.to_string_lossy();
    if s.starts_with(r"\\.\") || s.starts_with(r"\\?\GLOBALROOT") {
        return Err(IpcError::BadRequest("путь к устройству не поддерживается".into()));
    }
    Ok(())
}

/// Читает файл от имени клиента, не больше `max` байт.
pub(crate) fn read_as(token: &ClientToken, path: &Path, max: u64) -> Result<Vec<u8>, IpcError> {
    let res = token.run_as(|| read_limited(path, max)).map_err(|e| IpcError::Internal(e.to_string()))?;
    res.map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => {
            IpcError::AccessDenied(format!("у вашей учётной записи нет прав на чтение {}", path.display()))
        }
        std::io::ErrorKind::NotFound => IpcError::NotFound,
        std::io::ErrorKind::FileTooLarge => IpcError::BadRequest(format!("файл больше {} МБ", max / 1024 / 1024)),
        _ => IpcError::BadRequest(e.to_string()),
    })
}

fn read_limited(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "не файл"));
    }
    if meta.len() > max {
        return Err(std::io::Error::from(std::io::ErrorKind::FileTooLarge));
    }
    std::fs::read(path)
}

/// Точка повторной обработки (симлинк, junction): не идём внутрь, чтобы не
/// зациклиться и не выйти за пределы выбранной папки.
fn is_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Обход папки без перехода по ссылкам. `filter` — по пути файла.
fn walk(root: &Path, max_depth: usize, cancel: &AtomicBool, out: &mut Vec<PathBuf>, filter: &dyn Fn(&Path) -> bool) -> u64 {
    let mut skipped = 0u64;
    let Ok(meta) = std::fs::symlink_metadata(root) else { return 1 };
    if meta.is_file() {
        if filter(root) {
            out.push(root.to_path_buf());
        }
        return 0;
    }
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) || out.len() >= MAX_FILES {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            skipped += 1;
            continue;
        };
        for entry in rd.flatten() {
            let Ok(meta) = entry.metadata() else {
                skipped += 1;
                continue;
            };
            if is_reparse(&meta) {
                continue;
            }
            let path = entry.path();
            if meta.is_dir() {
                if depth < max_depth {
                    stack.push((path, depth + 1));
                }
            } else if meta.is_file() && filter(&path) {
                out.push(path);
            }
        }
    }
    skipped
}

struct Runner {
    engine: Arc<ScanEngine>,
    storage: Storage,
    job: Arc<Mutex<Option<ScanJobStatus>>>,
    cancel: Arc<AtomicBool>,
    events: broadcast::Sender<DaemonEvent>,
    alerts: mpsc::Sender<SecurityAlert>,
    allowlist: Arc<ArcSwap<HashSet<Sha256>>>,
    last_emit: Instant,
}

impl Runner {
    fn update(&mut self, force: bool, f: impl FnOnce(&mut ScanJobStatus)) {
        let snapshot = {
            let mut guard = lock(&self.job);
            let Some(job) = guard.as_mut() else { return };
            f(job);
            job.clone()
        };
        if force || self.last_emit.elapsed() >= PROGRESS_INTERVAL {
            self.last_emit = Instant::now();
            let _ = self.events.send(DaemonEvent::ScanProgress(Box::new(snapshot)));
        }
    }

    fn collect(&self, plan: &Plan) -> (Vec<PathBuf>, Option<Arc<ClientToken>>, u64) {
        match plan {
            Plan::Path { root, token } => {
                let mut files = Vec::new();
                let skipped = token
                    .run_as(|| walk(root, usize::MAX, &self.cancel, &mut files, &|_| true))
                    .unwrap_or(1);
                (files, Some(Arc::clone(token)), skipped)
            }
            Plan::Quick { images, profiles, extensions } => {
                let mut files: Vec<PathBuf> = images.clone();
                let mut skipped = 0;
                let wanted = |p: &Path| {
                    p.extension().is_some_and(|e| extensions.contains(&e.to_string_lossy().to_ascii_lowercase()))
                };
                for profile in profiles {
                    for sub in [r"Downloads", r"Desktop", r"AppData\Local\Temp", r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"] {
                        skipped += walk(&profile.join(sub), QUICK_DEPTH, &self.cancel, &mut files, &wanted);
                    }
                }
                let mut seen = HashSet::new();
                files.retain(|p| seen.insert(normalize_path(&p.to_string_lossy())));
                (files, None, skipped)
            }
        }
    }

    fn run(mut self, plan: Plan, ctx: ScanContext) {
        let _background = BackgroundMode::enter();
        let (files, token, skipped) = self.collect(&plan);
        let total = files.len() as u64;
        self.update(true, |j| {
            j.state = ScanJobState::Running;
            j.total = Some(total);
            j.skipped += skipped;
        });

        let mut scanners = yara::Scanners::new(&ctx.yara, ctx.yara_timeout);
        let mut cancelled = false;
        for path in files {
            if self.cancel.load(Ordering::Relaxed) {
                cancelled = true;
                break;
            }
            self.update(false, |j| j.current = Some(path.clone()));
            let data = match &token {
                Some(t) => t.run_as(|| read_limited(&path, ctx.max_file_size)).unwrap_or_else(Err),
                None => read_limited(&path, ctx.max_file_size),
            };
            let Ok(data) = data else {
                self.update(false, |j| j.skipped += 1);
                continue;
            };
            let report = self.engine.scan_data(&ctx, &mut scanners, &path, &data);
            drop(data);
            if let Err(e) = self.storage.blocking(|c| storage::save_scan_result(c, &report, ctx.generation)) {
                tracing::warn!(error = %e, "сохранение результата проверки");
            }
            let hit = report.results.iter().any(|r| r.detected()) && !self.allowlist.load().contains(&report.sha256);
            if hit && let Some(alert) = alert_for(&path, &report) {
                let _ = self.alerts.blocking_send(alert);
            }
            self.update(hit, |j| {
                j.scanned += 1;
                if hit {
                    j.findings_total += 1;
                    if j.findings.len() < MAX_FINDINGS {
                        j.findings.push(ScanFinding { path: path.clone(), report });
                    }
                }
            });
        }

        drop(scanners);
        let state = if cancelled { ScanJobState::Cancelled } else { ScanJobState::Completed };
        let mut summary = (0, 0, 0);
        self.update(true, |j| {
            j.state = state;
            j.current = None;
            j.finished_at = Some(Timestamp::now());
            summary = (j.scanned, j.skipped, j.findings_total);
        });
        tracing::info!(scanned = summary.0, skipped = summary.1, findings = summary.2, cancelled, "проверка завершена");
    }
}

/// Фоновый режим потока: пониженный приоритет CPU и ввода-вывода (Windows).
struct BackgroundMode;

impl BackgroundMode {
    fn enter() -> Self {
        #[cfg(windows)]
        // SAFETY: псевдохэндл текущего потока.
        unsafe {
            use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN};
            SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
        }
        Self
    }
}

impl Drop for BackgroundMode {
    fn drop(&mut self) {
        // Поток вернётся в пул tokio — приоритет обязательно восстанавливаем.
        #[cfg(windows)]
        // SAFETY: см. выше.
        unsafe {
            use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_END};
            SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(verdicts: &[(ScanModule, ModuleVerdict)]) -> MultiScanReport {
        MultiScanReport {
            sha256: Sha256([9; 32]),
            size: 1,
            scanned_at: Timestamp(1),
            results: verdicts
                .iter()
                .map(|(m, v)| ModuleResult { module: *m, verdict: v.clone(), db_version: None })
                .collect(),
            entropy: None,
        }
    }

    fn hit(name: &str) -> ModuleVerdict {
        ModuleVerdict::Detected { name: name.into(), details: vec![] }
    }

    #[test]
    fn alert_severity_follows_modules() {
        let path = Path::new(r"C:\Users\u\Downloads\x.exe");
        let pe_only = report(&[(ScanModule::StaticPe, hit("Эвристика PE")), (ScanModule::Yara, ModuleVerdict::Clean)]);
        assert!(alert_for(path, &pe_only).is_none(), "одна эвристика тревогу не поднимает");

        let yara = report(&[(ScanModule::Yara, hit("sb: Rule")), (ScanModule::HashDatabase, ModuleVerdict::Clean)]);
        let a = alert_for(path, &yara).unwrap();
        assert_eq!((a.severity, a.kind), (Severity::Warning, AlertKind::YaraMatch));
        assert!(a.title.contains("x.exe (1/2)"));

        let known = report(&[(ScanModule::HashDatabase, hit("AgentTesla")), (ScanModule::ClamAv, ModuleVerdict::Unavailable { reason: "-".into() })]);
        let a = alert_for(path, &known).unwrap();
        assert_eq!((a.severity, a.kind), (Severity::Critical, AlertKind::KnownMalwareHash));
        assert!(!a.actions.contains(&AlertAction::Kill));
    }

    #[test]
    fn walk_skips_reparse_points_and_respects_depth() {
        let dir = std::env::temp_dir().join(format!("heimdall-walk-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join(r"a\b\c")).unwrap();
        for f in ["top.exe", r"a\one.exe", r"a\b\two.txt", r"a\b\c\deep.exe"] {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        let cancel = AtomicBool::new(false);
        let mut out = Vec::new();
        walk(&dir, 1, &cancel, &mut out, &|p| p.extension().is_some_and(|e| e == "exe"));
        let mut names: Vec<_> = out.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, ["one.exe", "top.exe"]);

        out.clear();
        walk(&dir.join("top.exe"), 0, &cancel, &mut out, &|_| true);
        assert_eq!(out.len(), 1, "одиночный файл");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn device_and_relative_paths_are_rejected() {
        assert!(check_path(Path::new("relative.exe")).is_err());
        assert!(check_path(Path::new(r"\\.\PhysicalDrive0")).is_err());
        assert!(check_path(Path::new(r"C:\Users\u\x.exe")).is_ok());
    }

    #[test]
    fn russian_plural_for_rules() {
        assert_eq!([1, 2, 5, 11, 21, 104].map(rule_word), ["правило", "правила", "правил", "правил", "правило", "правила"]);
    }
}
