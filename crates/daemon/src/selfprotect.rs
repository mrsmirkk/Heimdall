//! Самозащита службы.
//!
//! Раз в 10 секунд (и сразу после изменения настроек) служба проверяет, что:
//! * её дескриптор в SCM закрывает остановку, изменение и удаление;
//! * дескриптор её процесса закрывает завершение, приостановку и доступ к памяти;
//! * запись службы в реестре (тип запуска, путь, учётная запись) не изменена;
//! * в папки программы и данных не могут писать обычные пользователи;
//! * файлы программы совпадают с записанными установщиком.
//!
//! Нарушение — тревога «Самозащита» и возврат как было. Установщик перед
//! обновлением или удалением просит паузу ([`SelfProtect::begin_maintenance`]):
//! она снимает защиту службы на 10 минут и оставляет запись в журнале.
//!
//! Защита работает только в режиме службы; в консоли разработки её нет.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use heimdall_core::alert::{AlertKind, DedupKey, SecurityAlert, Severity};
use heimdall_core::config::DaemonConfig;
use heimdall_core::ipc::{FilesIntegrity, InstallManifest, SelfProtectionStatus};
use heimdall_core::{Sha256, Timestamp};
use sha2::Digest;
use tokio::sync::{mpsc, watch, Notify};

use heimdall_core::i18n::t;
use heimdall_core::tr;
const INTERVAL: Duration = Duration::from_secs(10);
pub const MAINTENANCE: Duration = Duration::from_secs(10 * 60);
/// Метка «служба работает»: остаётся, если процесс завершили без остановки.
pub const RUNNING_MARKER: &str = "service.running";

/// Платформенная часть: дескрипторы, реестр, права каталогов.
pub trait Guard: Send {
    fn set_service_locked(&mut self, locked: bool) -> std::io::Result<()>;
    fn service_locked(&mut self) -> std::io::Result<bool>;
    fn set_process_locked(&mut self, locked: bool) -> std::io::Result<()>;
    fn process_locked(&mut self) -> std::io::Result<bool>;
    /// Расхождения регистрации службы с установленной.
    fn service_drift(&mut self) -> std::io::Result<Vec<String>>;
    fn restore_service(&mut self) -> std::io::Result<()>;
    /// Каталоги программы, в которые может писать кто-то, кроме SYSTEM и администраторов.
    fn weak_dirs(&mut self) -> Vec<(PathBuf, Vec<String>)>;
    fn resecure_dir(&mut self, dir: &Path) -> std::io::Result<()>;
}

// ───────────── Файлы программы ─────────────

/// Сверка файлов программы с манифестом установщика. Хеш считается заново,
/// только если у файла изменились размер или время записи.
pub struct FileCheck {
    dir: PathBuf,
    manifest: Option<InstallManifest>,
    seen: HashMap<String, (u64, Option<SystemTime>, bool)>,
}

impl FileCheck {
    pub fn new(dir: PathBuf, manifest: Option<InstallManifest>) -> Self {
        Self { dir, manifest, seen: HashMap::new() }
    }

    pub fn load(dir: PathBuf, manifest_path: &Path) -> Self {
        let manifest = std::fs::read(manifest_path).ok().and_then(|b| serde_json::from_slice(&b).ok());
        Self::new(dir, manifest)
    }

    pub fn check(&mut self) -> FilesIntegrity {
        let Some(manifest) = &self.manifest else { return FilesIntegrity::NoManifest };
        let mut modified = Vec::new();
        for (name, expected) in &manifest.files {
            let path = self.dir.join(name);
            let Ok(meta) = std::fs::metadata(&path) else {
                self.seen.remove(name);
                modified.push(tr!("{name} (файла нет)", "{name} (file missing)"));
                continue;
            };
            let key = (meta.len(), meta.modified().ok());
            let ok = match self.seen.get(name) {
                Some(&(len, time, ok)) if (len, time) == key => ok,
                _ => {
                    let ok = sha256_file(&path).is_ok_and(|h| h == *expected);
                    self.seen.insert(name.clone(), (key.0, key.1, ok));
                    ok
                }
            };
            if !ok {
                modified.push(name.clone());
            }
        }
        if modified.is_empty() { FilesIntegrity::Ok } else { FilesIntegrity::Modified(modified) }
    }
}

pub fn sha256_file(path: &Path) -> std::io::Result<Sha256> {
    let mut f = std::fs::File::open(path)?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(Sha256::from_slice(&hasher.finalize()).expect("32 байта"))
}

// ───────────── Прерванная работа ─────────────

/// Прошлый запуск службы в этом сеансе Windows закончился без остановки:
/// процесс завершили принудительно или он упал. Метка от прошлого сеанса
/// (выключение питания, сбой системы) тревогой не считается.
pub fn previous_run_interrupted(marker: &Path, boot: Timestamp) -> bool {
    std::fs::read_to_string(marker)
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .is_some_and(|started| started > boot.as_millis())
}

pub fn mark_running(marker: &Path, now: Timestamp) {
    let _ = std::fs::write(marker, now.as_millis().to_string());
}

pub fn mark_stopped(marker: &Path) {
    let _ = std::fs::remove_file(marker);
}

pub fn interrupted_alert(now: Timestamp) -> SecurityAlert {
    let mut a = SecurityAlert::new(
        Severity::Warning,
        AlertKind::SelfProtection,
        t("Служба Heimdall была завершена и перезапущена", "The Heimdall service was terminated and restarted"),
        DedupKey::Custom(format!("selfprotect:interrupted:{}", now.as_millis())),
        now,
    );
    a.details = t("Процесс службы завершился без обычной остановки: его завершили принудительно или произошёл сбой. \
                 Windows перезапустила службу. Если вы ничего не делали, проверьте компьютер.", "The service process ended without a normal stop: it was killed or crashed. Windows restarted the service. If you did nothing, check your computer.")
        .into();
    a
}

// ───────────── Служба ─────────────

struct Inner {
    guard: Option<Box<dyn Guard>>,
    files: Option<FileCheck>,
    /// Защита службы и процесса выставлена.
    applied: bool,
    maintenance_until: Option<Timestamp>,
    tamper: u32,
    service_locked: bool,
    process_locked: bool,
    files_state: FilesIntegrity,
    /// О каком состоянии файлов уже сообщено (тревога одна на изменение).
    reported_files: FilesIntegrity,
    problems: Vec<String>,
    last_check: Option<Timestamp>,
}

pub struct SelfProtect {
    inner: Mutex<Inner>,
    status: ArcSwap<SelfProtectionStatus>,
    config: Arc<ArcSwap<DaemonConfig>>,
    poke: Notify,
}

fn tamper_alert(title: &str, key: &str, details: String, now: Timestamp) -> SecurityAlert {
    let mut a = SecurityAlert::new(Severity::Critical, AlertKind::SelfProtection, title, DedupKey::Custom(format!("selfprotect:{key}")), now);
    a.details = details;
    a
}

fn restored(r: std::io::Result<()>) -> String {
    match r {
        Ok(()) => t("Heimdall вернул как было.", "Heimdall restored the original state.").into(),
        Err(e) => tr!("Вернуть не удалось: {e}.", "Restoring failed: {e}."),
    }
}

impl SelfProtect {
    /// `guard` = `None` — защита не поддерживается (консольный режим, не Windows).
    pub fn new(guard: Option<Box<dyn Guard>>, files: Option<FileCheck>, config: Arc<ArcSwap<DaemonConfig>>) -> Arc<Self> {
        let me = Arc::new(Self {
            inner: Mutex::new(Inner {
                guard,
                files,
                applied: false,
                maintenance_until: None,
                tamper: 0,
                service_locked: false,
                process_locked: false,
                files_state: FilesIntegrity::Unknown,
                reported_files: FilesIntegrity::Unknown,
                problems: Vec::new(),
                last_check: None,
            }),
            status: ArcSwap::from_pointee(SelfProtectionStatus::default()),
            config,
            poke: Notify::new(),
        });
        let inner = me.inner.lock().unwrap();
        me.publish(&inner);
        drop(inner);
        me
    }

    pub fn status(&self) -> SelfProtectionStatus {
        (**self.status.load()).clone()
    }

    /// Проверить сейчас (после изменения настроек).
    pub fn poke(&self) {
        self.poke.notify_one();
    }

    fn publish(&self, inner: &Inner) {
        self.status.store(Arc::new(SelfProtectionStatus {
            enabled: self.config.load().self_protection.enabled,
            supported: inner.guard.is_some(),
            service_locked: inner.service_locked,
            process_locked: inner.process_locked,
            files: inner.files_state.clone(),
            maintenance_until: inner.maintenance_until,
            tamper_events: inner.tamper,
            last_check: inner.last_check,
            problems: inner.problems.clone(),
        }));
    }

    /// Пауза для установщика: защита службы снимается до `now + MAINTENANCE`.
    /// Возвращает запись для журнала; `None` — защиты в этом режиме нет.
    pub fn begin_maintenance(&self, account: &str, now: Timestamp) -> Result<Option<SecurityAlert>, String> {
        let mut inner = self.inner.lock().unwrap();
        let Some(guard) = inner.guard.as_mut() else { return Ok(None) };
        guard.set_service_locked(false).map_err(|e| tr!("не удалось снять защиту службы: {e}", "failed to remove service protection: {e}"))?;
        let until = now.saturating_add(MAINTENANCE);
        inner.maintenance_until = Some(until);
        inner.service_locked = false;
        self.publish(&inner);
        let mut a = SecurityAlert::new(
            Severity::Info,
            AlertKind::SelfProtection,
            t("Самозащита приостановлена для обновления или удаления", "Self-protection paused for an update or uninstall"),
            DedupKey::Custom(format!("selfprotect:maintenance:{}", now.as_millis())),
            now,
        );
        a.details = tr!(
            "Установщик Heimdall попросил снять защиту службы. Учётная запись: {account}. \
             Защита вернётся через 10 минут или при следующем запуске службы.", "The Heimdall installer asked to remove service protection. Account: {account}. Protection returns in 10 minutes or at the next service start."
        );
        a.acknowledged = true;
        Ok(Some(a))
    }

    /// Одна проверка. Возвращает тревоги для журнала.
    pub fn tick(&self, now: Timestamp) -> Vec<SecurityAlert> {
        let enabled = self.config.load().self_protection.enabled;
        let mut guard_lock = self.inner.lock().unwrap();
        let inner = &mut *guard_lock;
        let mut alerts = Vec::new();
        let Some(guard) = inner.guard.as_mut() else {
            self.publish(inner);
            return alerts;
        };
        inner.problems.clear();
        if inner.maintenance_until.is_some_and(|until| now >= until) {
            inner.maintenance_until = None;
            inner.applied = false;
        }
        let maintenance = inner.maintenance_until.is_some();

        if !enabled {
            if inner.applied {
                if let Err(e) = guard.set_service_locked(false) {
                    inner.problems.push(tr!("защита службы не снята: {e}", "service protection not removed: {e}"));
                }
                if let Err(e) = guard.set_process_locked(false) {
                    inner.problems.push(tr!("защита процесса не снята: {e}", "process protection not removed: {e}"));
                }
                inner.applied = false;
            }
            inner.service_locked = false;
            inner.process_locked = false;
            inner.files_state = FilesIntegrity::Unknown;
            inner.reported_files = FilesIntegrity::Unknown;
        } else if maintenance {
            inner.service_locked = false;
            inner.process_locked = guard.process_locked().unwrap_or(false);
        } else {
            if !inner.applied {
                if let Err(e) = guard.set_service_locked(true) {
                    inner.problems.push(tr!("служба: {e}", "service: {e}"));
                }
                if let Err(e) = guard.set_process_locked(true) {
                    inner.problems.push(tr!("процесс: {e}", "process: {e}"));
                }
                inner.applied = true;
            } else {
                if let Ok(false) = guard.service_locked() {
                    inner.tamper += 1;
                    let r = restored(guard.set_service_locked(true));
                    alerts.push(tamper_alert(
                        t("Изменены права службы Heimdall", "Heimdall service permissions changed"),
                        "service",
                        tr!("Кто-то переписал права службы, чтобы её можно было остановить, изменить или удалить. {r}", "Someone rewrote the service permissions so it could be stopped, changed or deleted. {r}"),
                        now,
                    ));
                }
                if let Ok(false) = guard.process_locked() {
                    inner.tamper += 1;
                    let r = restored(guard.set_process_locked(true));
                    alerts.push(tamper_alert(
                        t("Изменены права процесса службы Heimdall", "Heimdall service process permissions changed"),
                        "process",
                        tr!("Кто-то переписал права процесса службы, чтобы его можно было завершить. {r}", "Someone rewrote the service process permissions so it could be terminated. {r}"),
                        now,
                    ));
                }
            }
            match guard.service_locked() {
                Ok(v) => inner.service_locked = v,
                Err(e) => {
                    inner.service_locked = false;
                    inner.problems.push(tr!("права службы не читаются: {e}", "service permissions cannot be read: {e}"));
                }
            }
            inner.process_locked = guard.process_locked().unwrap_or(false);

            match guard.service_drift() {
                Ok(drift) if !drift.is_empty() => {
                    inner.tamper += 1;
                    let r = restored(guard.restore_service());
                    alerts.push(tamper_alert(
                        t("Изменена регистрация службы Heimdall", "Heimdall service registration changed"),
                        "registry",
                        tr!("В реестре: {}. Такие изменения отключают защиту после перезагрузки. {r}", "In the registry: {}. Such changes disable protection after a restart. {r}", drift.join("; ")),
                        now,
                    ));
                }
                Ok(_) => {}
                Err(e) => inner.problems.push(tr!("запись службы в реестре: {e}", "service registry entry: {e}")),
            }
            for (dir, who) in guard.weak_dirs() {
                inner.tamper += 1;
                let r = restored(guard.resecure_dir(&dir));
                alerts.push(tamper_alert(
                    t("Изменены права на папку Heimdall", "Heimdall folder permissions changed"),
                    &format!("dir:{}", dir.display()),
                    tr!("{}: {}. Так можно подменить файлы или базы программы. {r}", "{}: {}. This allows replacing the program files or databases. {r}", dir.display(), who.join(", ")),
                    now,
                ));
            }

            if let Some(files) = inner.files.as_mut() {
                let state = files.check();
                if state != inner.reported_files {
                    if let FilesIntegrity::Modified(list) = &state {
                        inner.tamper += 1;
                        alerts.push(tamper_alert(
                            t("Файлы Heimdall изменены", "Heimdall files changed"),
                            &format!("files:{}", list.join(",")),
                            tr!(
                                "Не совпадают с установленными: {}. Программу могли подменить. \
                                 Переустановите Heimdall с официальной страницы проекта.", "Do not match the installed ones: {}. The program may have been replaced. Reinstall Heimdall from the official project page.",
                                list.join(", ")
                            ),
                            now,
                        ));
                    }
                    inner.reported_files = state.clone();
                }
                inner.files_state = state;
            }
        }
        inner.last_check = Some(now);
        self.publish(inner);
        alerts
    }

    pub async fn run(self: Arc<Self>, alerts: mpsc::Sender<SecurityAlert>, mut shutdown: watch::Receiver<bool>) {
        loop {
            let me = Arc::clone(&self);
            let out = tokio::task::spawn_blocking(move || me.tick(Timestamp::now())).await.unwrap_or_default();
            for a in out {
                tracing::warn!(title = %a.title, details = %a.details, "самозащита");
                let _ = alerts.send(a).await;
            }
            tokio::select! {
                _ = tokio::time::sleep(INTERVAL) => {}
                _ = self.poke.notified() => {}
                _ = shutdown.changed() => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// Имитация Windows: состояние в общих ячейках, чтобы тест мог «вмешаться».
    #[derive(Default)]
    struct World {
        service: Mutex<bool>,
        process: Mutex<bool>,
        drift: Mutex<Vec<String>>,
        weak: Mutex<Vec<(PathBuf, Vec<String>)>>,
        restores: AtomicU32,
    }

    struct Fake(Arc<World>);

    impl Guard for Fake {
        fn set_service_locked(&mut self, locked: bool) -> std::io::Result<()> {
            *self.0.service.lock().unwrap() = locked;
            Ok(())
        }
        fn service_locked(&mut self) -> std::io::Result<bool> {
            Ok(*self.0.service.lock().unwrap())
        }
        fn set_process_locked(&mut self, locked: bool) -> std::io::Result<()> {
            *self.0.process.lock().unwrap() = locked;
            Ok(())
        }
        fn process_locked(&mut self) -> std::io::Result<bool> {
            Ok(*self.0.process.lock().unwrap())
        }
        fn service_drift(&mut self) -> std::io::Result<Vec<String>> {
            Ok(self.0.drift.lock().unwrap().clone())
        }
        fn restore_service(&mut self) -> std::io::Result<()> {
            self.0.drift.lock().unwrap().clear();
            self.0.restores.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        fn weak_dirs(&mut self) -> Vec<(PathBuf, Vec<String>)> {
            self.0.weak.lock().unwrap().clone()
        }
        fn resecure_dir(&mut self, dir: &Path) -> std::io::Result<()> {
            self.0.weak.lock().unwrap().retain(|(d, _)| d != dir);
            Ok(())
        }
    }

    fn setup(files: Option<FileCheck>) -> (Arc<World>, Arc<SelfProtect>, Arc<ArcSwap<DaemonConfig>>) {
        let world = Arc::new(World::default());
        let config = Arc::new(ArcSwap::from_pointee(DaemonConfig::default()));
        let sp = SelfProtect::new(Some(Box::new(Fake(Arc::clone(&world)))), files, Arc::clone(&config));
        (world, sp, config)
    }

    fn t(sec: i64) -> Timestamp {
        Timestamp::from_millis(1_700_000_000_000 + sec * 1000)
    }

    #[test]
    fn locks_on_start_and_reverts_tampering() {
        let (world, sp, _) = setup(None);
        assert!(sp.tick(t(0)).is_empty(), "первое включение — без тревоги");
        let st = sp.status();
        assert!(st.supported && st.enabled && st.service_locked && st.process_locked, "{st:?}");

        *world.service.lock().unwrap() = false;
        *world.drift.lock().unwrap() = vec!["тип запуска изменён (Start = 4)".into()];
        world.weak.lock().unwrap().push((PathBuf::from(r"C:\Program Files\Heimdall"), vec!["запись для Users".into()]));
        let alerts = sp.tick(t(10));
        let titles: Vec<&str> = alerts.iter().map(|a| a.title.as_str()).collect();
        assert_eq!(titles.len(), 3, "{titles:?}");
        assert!(alerts.iter().all(|a| a.severity == Severity::Critical && a.kind == AlertKind::SelfProtection));
        assert!(alerts.iter().all(|a| a.details.contains("вернул как было")), "{alerts:?}");
        assert!(*world.service.lock().unwrap(), "права службы возвращены");
        assert!(world.drift.lock().unwrap().is_empty() && world.weak.lock().unwrap().is_empty());
        assert_eq!(sp.status().tamper_events, 3);

        assert!(sp.tick(t(20)).is_empty(), "после возврата тихо");
    }

    #[test]
    fn maintenance_unlocks_for_ten_minutes_then_relocks() {
        let (world, sp, _) = setup(None);
        sp.tick(t(0));
        let audit = sp.begin_maintenance("PC\\admin", t(5)).unwrap().unwrap();
        assert!(audit.acknowledged && audit.details.contains("PC\\admin"), "{audit:?}");
        assert!(!*world.service.lock().unwrap());
        // Во время паузы снятая защита службы — не вмешательство.
        assert!(sp.tick(t(15)).is_empty());
        assert!(!*world.service.lock().unwrap());
        assert!(sp.status().maintenance_until.is_some());

        assert!(sp.tick(t(5 + 600)).is_empty());
        assert!(*world.service.lock().unwrap(), "через 10 минут защита вернулась");
        assert!(sp.status().maintenance_until.is_none());
    }

    #[test]
    fn disabling_in_settings_unlocks_quietly() {
        let (world, sp, config) = setup(None);
        sp.tick(t(0));
        let mut cfg = (**config.load()).clone();
        cfg.self_protection.enabled = false;
        config.store(Arc::new(cfg));
        assert!(sp.tick(t(10)).is_empty());
        assert!(!*world.service.lock().unwrap() && !*world.process.lock().unwrap());
        let st = sp.status();
        assert!(!st.enabled && !st.service_locked);
        // Выключенная защита не реагирует на изменения.
        *world.drift.lock().unwrap() = vec!["x".into()];
        assert!(sp.tick(t(20)).is_empty());
    }

    #[test]
    fn unsupported_mode_does_nothing() {
        let config = Arc::new(ArcSwap::from_pointee(DaemonConfig::default()));
        let sp = SelfProtect::new(None, None, config);
        assert!(sp.tick(t(0)).is_empty());
        assert!(sp.begin_maintenance("x", t(0)).unwrap().is_none());
        assert!(!sp.status().supported);
    }

    #[test]
    fn modified_program_files_raise_one_alert_per_change() {
        let dir = std::env::temp_dir().join(format!("heimdall-sp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("heimdalld.exe");
        std::fs::write(&exe, b"original").unwrap();
        let mut manifest = InstallManifest { version: "0.1.0".into(), install_dir: dir.clone(), ..Default::default() };
        manifest.files.insert("heimdalld.exe".into(), sha256_file(&exe).unwrap());
        manifest.files.insert("heimdall.exe".into(), Sha256::from_slice(&[7; 32]).unwrap());
        std::fs::write(dir.join("heimdall.exe"), b"x").unwrap();
        // Файл интерфейса не совпадает с манифестом с самого начала.
        let (_, sp, _) = setup(Some(FileCheck::new(dir.clone(), Some(manifest.clone()))));
        let alerts = sp.tick(t(0));
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert!(alerts[0].details.contains("heimdall.exe") && !alerts[0].details.contains("heimdalld.exe"));
        assert!(sp.tick(t(10)).is_empty(), "та же картина — без повтора");

        std::fs::write(&exe, b"patched by malware").unwrap();
        let alerts = sp.tick(t(20));
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].details.contains("heimdalld.exe"));
        assert_eq!(
            sp.status().files,
            FilesIntegrity::Modified(vec!["heimdall.exe".into(), "heimdalld.exe".into()])
        );

        std::fs::remove_file(&exe).unwrap();
        let alerts = sp.tick(t(30));
        assert!(alerts[0].details.contains("heimdalld.exe (файла нет)"), "{alerts:?}");

        // Совпадающие файлы.
        std::fs::write(&exe, b"original").unwrap();
        std::fs::write(dir.join("heimdall.exe"), b"ui").unwrap();
        manifest.files.insert("heimdall.exe".into(), sha256_file(&dir.join("heimdall.exe")).unwrap());
        let mut fc = FileCheck::new(dir.clone(), Some(manifest));
        assert_eq!(fc.check(), FilesIntegrity::Ok);
        assert_eq!(FileCheck::new(dir.clone(), None).check(), FilesIntegrity::NoManifest);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn interrupted_run_is_detected_only_in_the_same_boot() {
        let marker = std::env::temp_dir().join(format!("heimdall-marker-{}", std::process::id()));
        let boot = t(0);
        assert!(!previous_run_interrupted(&marker, boot), "метки нет — первый запуск");
        mark_running(&marker, t(100));
        assert!(previous_run_interrupted(&marker, boot), "метка этого сеанса осталась — службу завершили");
        assert!(!previous_run_interrupted(&marker, t(200)), "метка от прошлого сеанса Windows");
        mark_stopped(&marker);
        assert!(!previous_run_interrupted(&marker, boot), "обычная остановка убирает метку");
        assert_eq!(interrupted_alert(t(1)).severity, Severity::Warning);
    }
}
