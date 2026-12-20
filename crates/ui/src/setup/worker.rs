//! Часть установщика, работающая с правами администратора (после запроса UAC).
//!
//! Без окна: аргументы — только флаги, все пути вычисляются здесь же из известных
//! папок Windows. Повышенный процесс не принимает путей от неповышенного: иначе
//! любая программа пользователя могла бы подсунуть свою папку для службы SYSTEM.
//! Подробности пишутся в `setup.log` в папке программы (её может прочитать окно).

use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceSidType, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::payload::Bundle;
use super::{code, win, Options, DAEMON_EXE, RUN_KEY, RUN_VALUE, SERVICE_NAME, UI_EXE, UNINSTALL_KEY};

/// Папка программы: владелец — администраторы, запись — только SYSTEM и администраторы,
/// пользователи читают и запускают. Без наследования от `Program Files`.
const INSTALL_DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;
const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;

struct Log(Vec<String>);

impl Log {
    fn line(&mut self, s: impl Into<String>) {
        let s = s.into();
        eprintln!("{s}");
        self.0.push(s);
    }

    fn save(&self, path: &Path) {
        let _ = std::fs::write(path, self.0.join("\r\n") + "\r\n");
    }
}

pub fn run(action: &str, opts: &Options) -> i32 {
    if !win::is_elevated() {
        return code::NOT_ELEVATED;
    }
    let mut log = Log(vec![format!("Heimdall {} — {action}", env!("CARGO_PKG_VERSION"))]);
    match action {
        "install" => install(opts, &mut log),
        "uninstall" => uninstall(opts, &mut log),
        _ => code::USAGE,
    }
}

// ───────────── Установка ─────────────

fn install(opts: &Options, log: &mut Log) -> i32 {
    let bundle = match win::open_own_image().and_then(Bundle::from_file) {
        Ok(b) => b,
        Err(e) => {
            log.line(format!("нагрузка установщика: {e}"));
            return code::PAYLOAD;
        }
    };
    let daemon = match bundle.file(DAEMON_EXE) {
        Ok(d) => d,
        Err(e) => {
            log.line(format!("в установщике нет службы: {e}"));
            return code::PAYLOAD;
        }
    };
    let dir = match super::install_dir() {
        Ok(d) => d,
        Err(e) => {
            log.line(format!("папка Program Files: {e}"));
            return code::FILES;
        }
    };
    let result = install_into(&dir, &bundle, &daemon, opts, log);
    log.save(&dir.join("setup.log"));
    result
}

fn install_into(dir: &Path, bundle: &Bundle, daemon: &[u8], opts: &Options, log: &mut Log) -> i32 {
    if let Err(e) = std::fs::create_dir_all(dir).and_then(|_| win::secure_directory(dir, INSTALL_DIR_SDDL)) {
        log.line(format!("папка {}: {e}", dir.display()));
        return code::FILES;
    }
    clean_stray_files(dir, log);

    if let Err(e) = super::protect::unlock_service(&mut log.0) {
        log.line(format!("самозащита службы: {e}"));
        return code::SERVICE;
    }
    if let Err(e) = stop_service(log) {
        log.line(format!("остановка службы: {e}"));
        return code::SERVICE;
    }
    let except: Vec<u32> = [Some(win::current_pid()), opts.parent].into_iter().flatten().collect();
    win::close_running(dir, &except, super::QUIT_EVENT, &mut log.0);

    for (name, data) in [(DAEMON_EXE, daemon), (UI_EXE, bundle.ui_exe())] {
        if let Err(e) = place(&dir.join(name), data, log) {
            log.line(format!("{name}: {e}"));
            return code::FILES;
        }
    }
    log.line(format!("файлы записаны в {}", dir.display()));
    // Служба сверяет с этими хешами свои файлы (самозащита).
    if let Err(e) = super::protect::write_manifest(dir, &[(DAEMON_EXE, daemon), (UI_EXE, bundle.ui_exe())]) {
        log.line(format!("сведения о файлах для самозащиты не записаны: {e}"));
    }

    let daemon_path = dir.join(DAEMON_EXE);
    if let Err(e) = register_service(&daemon_path) {
        log.line(format!("регистрация службы: {e}"));
        return code::SERVICE;
    }
    log.line("служба зарегистрирована: автозапуск, LocalSystem, перезапуск при сбое");

    let ui = dir.join(UI_EXE);
    register_programs_entry(dir, &ui, opts, log);

    match start_service() {
        Ok(()) => {
            log.line("служба запущена");
            code::OK
        }
        Err(e) => {
            log.line(format!("служба не запустилась: {e}"));
            code::SERVICE_START
        }
    }
}

/// Остатки прошлых обновлений и чужие DLL: служба SYSTEM грузит DLL из своей папки
/// раньше системных, а мы своих DLL не поставляем.
fn clean_stray_files(dir: &Path, log: &mut Log) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_lowercase();
        if name.ends_with(".dll") || name.contains(".old-") || name.ends_with(".new") {
            match std::fs::remove_file(e.path()) {
                Ok(()) => log.line(format!("удалён лишний файл {name}")),
                Err(_) => {
                    let _ = win::delete_on_reboot(&e.path());
                }
            }
        }
    }
}

/// Пишет файл рядом и подменяет. Занятый файл (интерфейс в другом сеансе, который не
/// удалось закрыть) переименовывается: запущенный exe переименовать можно, а удалится
/// он при перезагрузке.
fn place(path: &Path, data: &[u8], log: &mut Log) -> io::Result<()> {
    let tmp = path.with_extension("exe.new");
    std::fs::write(&tmp, data)?;
    if win::move_replace(&tmp, path).is_ok() {
        return Ok(());
    }
    let old = path.with_extension(format!("exe.old-{}", win::current_pid()));
    std::fs::rename(path, &old)?;
    win::move_replace(&tmp, path)?;
    if std::fs::remove_file(&old).is_err() {
        let _ = win::delete_on_reboot(&old);
        log.line(format!("{} был занят: старая копия удалится при перезагрузке", path.display()));
    }
    Ok(())
}

fn manager() -> windows_service::Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
}

fn is_os_error(e: &windows_service::Error, code: i32) -> bool {
    matches!(e, windows_service::Error::Winapi(io) if io.raw_os_error() == Some(code))
}

/// Останавливает службу, если она есть и работает.
fn stop_service(log: &mut Log) -> windows_service::Result<()> {
    let service = match manager()?.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP) {
        Ok(s) => s,
        Err(e) if is_os_error(&e, ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(()),
        Err(e) => return Err(e),
    };
    match service.stop() {
        Ok(_) => log.line("служба остановлена"),
        Err(e) if is_os_error(&e, ERROR_SERVICE_NOT_ACTIVE) => return Ok(()),
        Err(e) => return Err(e),
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if service.query_status()?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(windows_service::Error::Winapi(io::Error::new(io::ErrorKind::TimedOut, "служба не остановилась за 30 с")))
}

fn register_service(exe: &Path) -> windows_service::Result<()> {
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: "Heimdall".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.to_path_buf(),
        launch_arguments: Vec::new(),
        dependencies: Vec::new(),
        account_name: None, // LocalSystem
        account_password: None,
    };
    let access = ServiceAccess::QUERY_STATUS
        | ServiceAccess::START
        | ServiceAccess::CHANGE_CONFIG
        | ServiceAccess::QUERY_CONFIG;
    let manager = manager()?;
    let service = match manager.open_service(SERVICE_NAME, access) {
        Ok(s) => {
            s.change_config(&info)?;
            s
        }
        Err(e) if is_os_error(&e, ERROR_SERVICE_DOES_NOT_EXIST) => manager.create_service(&info, access)?,
        Err(e) => return Err(e),
    };
    service.set_description(
        "Защита Heimdall: мониторинг процессов и сети, проверка файлов, карантин. \
         Интерфейс работает без прав администратора и обращается к службе через именованный канал.",
    )?;
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 60 * 60)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            // Быстро: завершённую службу (taskkill от администратора) Windows поднимает
            // через секунду. Последнее действие повторяется при всех следующих сбоях.
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(1) },
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(1) },
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(10) },
        ]),
    })?;
    service.set_failure_actions_on_non_crash_failures(true)?;
    // Свой SID службы: по нему можно выдавать права на объекты только этой службе.
    service.set_config_service_sid_info(ServiceSidType::Unrestricted)?;
    Ok(())
}

fn start_service() -> windows_service::Result<()> {
    let service = manager()?.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::START)?;
    match service.start::<&str>(&[]) {
        Ok(()) => {}
        Err(e) if is_os_error(&e, ERROR_SERVICE_ALREADY_RUNNING) => return Ok(()),
        Err(e) => return Err(e),
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        match service.query_status()?.current_state {
            ServiceState::Running => return Ok(()),
            ServiceState::Stopped => break,
            _ => std::thread::sleep(Duration::from_millis(250)),
        }
    }
    Err(windows_service::Error::Winapi(io::Error::other("служба не перешла в состояние «работает»")))
}

/// Запись в «Программы и компоненты», автозапуск и ярлык. Ошибки здесь не
/// отменяют установку: защита уже работает.
fn register_programs_entry(dir: &Path, ui: &Path, opts: &Options, log: &mut Log) {
    let ui_quoted = format!("\"{}\"", ui.display());
    let size_kb = [DAEMON_EXE, UI_EXE]
        .iter()
        .filter_map(|n| std::fs::metadata(dir.join(n)).ok())
        .map(|m| m.len())
        .sum::<u64>()
        / 1024;
    let entry = [
        win::set_string(UNINSTALL_KEY, "DisplayName", "Heimdall"),
        win::set_string(UNINSTALL_KEY, "DisplayVersion", env!("CARGO_PKG_VERSION")),
        win::set_string(UNINSTALL_KEY, "Publisher", "Heimdall"),
        win::set_string(UNINSTALL_KEY, "InstallLocation", &dir.display().to_string()),
        win::set_string(UNINSTALL_KEY, "DisplayIcon", &ui.display().to_string()),
        win::set_string(UNINSTALL_KEY, "UninstallString", &format!("{ui_quoted} --uninstall")),
        win::set_string(UNINSTALL_KEY, "QuietUninstallString", &format!("{ui_quoted} --uninstall --quiet")),
        win::set_dword(UNINSTALL_KEY, "NoModify", 1),
        win::set_dword(UNINSTALL_KEY, "NoRepair", 1),
        win::set_dword(UNINSTALL_KEY, "EstimatedSize", size_kb.min(u64::from(u32::MAX)) as u32),
    ];
    match entry.into_iter().find_map(Result::err) {
        None => log.line("запись в «Программы и компоненты» создана"),
        Some(e) => log.line(format!("запись в «Программы и компоненты»: {e}")),
    }

    let autostart = if opts.autostart {
        win::set_string(RUN_KEY, RUN_VALUE, &format!("{ui_quoted} --tray"))
    } else {
        win::delete_value(RUN_KEY, RUN_VALUE)
    };
    match autostart {
        Ok(()) => log.line(format!("автозапуск интерфейса: {}", if opts.autostart { "включён" } else { "выключен" })),
        Err(e) => log.line(format!("автозапуск интерфейса: {e}")),
    }

    match shortcut_path() {
        Ok(lnk) if opts.shortcut => {
            match win::create_shortcut(&lnk, ui, "Heimdall — антивирус и монитор безопасности", crate::app::APP_ID) {
                Ok(()) => log.line(format!("ярлык: {}", lnk.display())),
                Err(e) => log.line(format!("ярлык: {e}")),
            }
        }
        Ok(lnk) => {
            let _ = std::fs::remove_file(lnk);
        }
        Err(e) => log.line(format!("меню «Пуск»: {e}")),
    }
}

fn shortcut_path() -> io::Result<PathBuf> {
    Ok(win::common_programs()?.join("Heimdall.lnk"))
}

// ───────────── Удаление ─────────────

fn uninstall(opts: &Options, log: &mut Log) -> i32 {
    let mut result = code::OK;
    if let Err(e) = super::protect::unlock_service(&mut log.0) {
        log.line(format!("самозащита службы: {e}"));
        return code::SERVICE;
    }
    if let Err(e) = stop_service(log).and_then(|_| delete_service()) {
        log.line(format!("удаление службы: {e}"));
        return code::SERVICE;
    }
    log.line("служба удалена");

    let dir = match super::install_dir() {
        Ok(d) => d,
        Err(e) => {
            log.line(format!("папка Program Files: {e}"));
            return code::FILES;
        }
    };
    let except: Vec<u32> = [Some(win::current_pid()), opts.parent].into_iter().flatten().collect();
    win::close_running(&dir, &except, super::QUIT_EVENT, &mut log.0);

    for r in [win::delete_value(RUN_KEY, RUN_VALUE), win::delete_tree(UNINSTALL_KEY)] {
        if let Err(e) = r {
            log.line(format!("реестр: {e}"));
        }
    }
    if let Ok(lnk) = shortcut_path() {
        let _ = std::fs::remove_file(lnk);
    }

    if !remove_program_dir(&dir, log) {
        result = code::REBOOT;
    }

    if let Ok(data) = win::program_data().map(|d| d.join("Heimdall")) {
        if opts.keep_data {
            log.line(format!("данные сохранены: {}", data.display()));
            log.save(&data.join("logs").join("uninstall.log"));
        } else if data.exists() {
            match std::fs::remove_dir_all(&data) {
                Ok(()) => log.line("карантин, базы и настройки службы удалены"),
                Err(e) => {
                    log.line(format!("данные службы удалены не полностью: {e}"));
                    result = code::REBOOT;
                }
            }
        }
    }
    result
}

fn delete_service() -> windows_service::Result<()> {
    match manager()?.open_service(SERVICE_NAME, ServiceAccess::DELETE) {
        Ok(s) => s.delete(),
        Err(e) if is_os_error(&e, ERROR_SERVICE_DOES_NOT_EXIST) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Папка программы удаляется сразу. Сам `heimdall.exe` сейчас запущен (окно
/// удаления и этот процесс) — его переносим во временную папку Windows и удаляем
/// при перезагрузке; так `Program Files\Heimdall` исчезает сразу.
fn remove_program_dir(dir: &Path, log: &mut Log) -> bool {
    if !dir.exists() {
        return true;
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let path = e.path();
            if std::fs::remove_file(&path).is_ok() || std::fs::remove_dir_all(&path).is_ok() {
                continue;
            }
            let aside = win::windows_temp().map(|t| {
                t.join(format!("heimdall-{}-{}.delete", win::current_pid(), e.file_name().to_string_lossy()))
            });
            match aside {
                Ok(to) if std::fs::rename(&path, &to).is_ok() => {
                    let _ = win::delete_on_reboot(&to);
                }
                _ => {
                    let _ = win::delete_on_reboot(&path);
                }
            }
        }
    }
    match std::fs::remove_dir(dir) {
        Ok(()) => {
            log.line(format!("папка {} удалена", dir.display()));
            true
        }
        Err(e) => {
            let _ = win::delete_on_reboot(dir);
            log.line(format!("папка {} удалится при перезагрузке: {e}", dir.display()));
            false
        }
    }
}
