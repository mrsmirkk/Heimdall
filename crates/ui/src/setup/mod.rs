//! Установщик и удаление Heimdall.
//!
//! Один исполняемый файл на всё:
//! * `heimdall-setup.exe` — `heimdall.exe` с дописанной нагрузкой ([`payload`]):
//!   без аргументов показывает окно установки;
//! * установленный `heimdall.exe --uninstall` — окно удаления (его вызывает
//!   «Программы и компоненты»);
//! * `--quiet` — то же без окна (для развёртывания скриптом), код возврата — итог;
//! * `--setup-worker install|uninstall` — сама работа, с правами администратора.
//!
//! Окно работает с правами пользователя и запрашивает UAC только для рабочего
//! процесса. Поэтому после установки интерфейс запускается обычным, а не
//! повышенным процессом.

pub mod payload;
mod protect;
mod view;
pub(crate) mod win;
mod worker;

use std::path::PathBuf;

pub use view::run as run_window;

pub const SERVICE_NAME: &str = "HeimdallDaemon";
pub const DAEMON_EXE: &str = "heimdalld.exe";
pub const UI_EXE: &str = "heimdall.exe";
/// Лицензия Heimdall и лицензии вошедших в него библиотек: их полагается отдавать вместе с программой.
pub const LICENSES: [&str; 2] = ["LICENSE.txt", "THIRD-PARTY-LICENSES.txt"];
pub const UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Heimdall";
pub const RUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
pub const RUN_VALUE: &str = "Heimdall";
pub use crate::single_instance::QUIT_EVENT;

/// Коды возврата рабочего процесса (и `--quiet`).
pub mod code {
    use heimdall_core::i18n::t;

    pub const OK: i32 = 0;
    /// Готово, но часть файлов удалится только после перезагрузки.
    pub const REBOOT: i32 = 1;
    pub const USAGE: i32 = 2;
    pub const NOT_ELEVATED: i32 = 3;
    pub const PAYLOAD: i32 = 10;
    pub const FILES: i32 = 11;
    pub const SERVICE: i32 = 12;
    pub const SERVICE_START: i32 = 13;
    /// ERROR_CANCELLED: пользователь отклонил запрос UAC.
    pub const CANCELLED: i32 = 1223;

    pub fn describe(code: i32) -> &'static str {
        match code {
            OK => t("Готово", "Done"),
            REBOOT => t("Готово; часть файлов удалится после перезагрузки", "Done; some files will be removed after a restart"),
            USAGE => t("Неверные аргументы", "Invalid arguments"),
            NOT_ELEVATED => t("Нужны права администратора", "Administrator rights are required"),
            PAYLOAD => t("Файл установщика повреждён — скачайте его заново", "The installer file is corrupted: download it again"),
            FILES => t("Не удалось записать файлы программы", "Failed to write the program files"),
            SERVICE => t("Не удалось зарегистрировать или остановить службу Heimdall", "Failed to register or stop the Heimdall service"),
            SERVICE_START => t("Программа установлена, но служба защиты не запустилась", "The program is installed, but the protection service did not start"),
            CANCELLED => t("Запрос прав администратора отклонён", "The administrator rights request was declined"),
            _ => t("Непредвиденная ошибка", "Unexpected error"),
        }
    }
}

/// Флаги рабочего процесса. Путей среди них нет намеренно.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub autostart: bool,
    pub shortcut: bool,
    pub keep_data: bool,
    /// PID окна установки: его не закрываем вместе с запущенным интерфейсом.
    pub parent: Option<u32>,
}

impl Default for Options {
    fn default() -> Self {
        Self { autostart: true, shortcut: true, keep_data: true, parent: None }
    }
}

impl Options {
    fn parse(args: &[String]) -> Option<Self> {
        let mut o = Self::default();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--no-autostart" => o.autostart = false,
                "--no-shortcut" => o.shortcut = false,
                "--keep-data" => o.keep_data = true,
                "--remove-data" => o.keep_data = false,
                "--parent" => o.parent = Some(it.next()?.parse().ok()?),
                "--quiet" => {}
                _ => return None,
            }
        }
        Some(o)
    }

    fn to_args(&self) -> String {
        let mut v = Vec::new();
        if !self.autostart {
            v.push("--no-autostart".to_owned());
        }
        if !self.shortcut {
            v.push("--no-shortcut".to_owned());
        }
        v.push(if self.keep_data { "--keep-data" } else { "--remove-data" }.to_owned());
        if let Some(p) = self.parent {
            v.push(format!("--parent {p}"));
        }
        v.join(" ")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// `installed` — версия, которая уже стоит (обновление или переустановка).
    Install { installed: Option<String> },
    Uninstall,
}

pub enum Launch {
    /// Обычный интерфейс.
    App,
    Window(Mode),
    Exit(i32),
}

/// Решает, чем быть этому запуску.
pub fn route(args: &[String]) -> Launch {
    let quiet = args.iter().any(|a| a == "--quiet");
    match args.first().map(String::as_str) {
        Some("--setup-worker") => {
            let (Some(action), Some(opts)) = (args.get(1), Options::parse(args.get(2..).unwrap_or_default())) else {
                return Launch::Exit(code::USAGE);
            };
            Launch::Exit(worker::run(action, &opts))
        }
        Some("--uninstall") => match Options::parse(&args[1..]) {
            Some(opts) if quiet => Launch::Exit(run_worker("uninstall", &opts)),
            Some(_) => Launch::Window(Mode::Uninstall),
            None => Launch::Exit(code::USAGE),
        },
        _ if has_payload() => match Options::parse(args) {
            Some(opts) if quiet => Launch::Exit(run_worker("install", &opts)),
            Some(_) => Launch::Window(Mode::Install { installed: installed_version() }),
            None => Launch::Exit(code::USAGE),
        },
        _ => Launch::App,
    }
}

fn has_payload() -> bool {
    std::env::current_exe().ok().and_then(|exe| payload::locate(&exe).ok().flatten()).is_some()
}

/// Версия из «Программ и компонентов», если Heimdall уже установлен.
pub fn installed_version() -> Option<String> {
    win::get_string(UNINSTALL_KEY, "DisplayVersion")
}

pub fn install_dir() -> std::io::Result<PathBuf> {
    Ok(win::program_files()?.join("Heimdall"))
}

/// Рабочий процесс: здесь же, если права уже есть, иначе — через запрос UAC.
pub fn run_worker(action: &str, opts: &Options) -> i32 {
    if win::is_elevated() {
        return worker::run(action, opts);
    }
    let Ok(exe) = std::env::current_exe() else { return code::FILES };
    // Этот процесс ждёт рабочий — его нельзя закрывать вместе с запущенным интерфейсом.
    let opts = Options { parent: Some(std::process::id()), ..opts.clone() };
    match win::run_elevated(&exe, &format!("--setup-worker {action} {}", opts.to_args())) {
        Ok(win::Elevated::Exited(c)) => c as i32,
        Ok(win::Elevated::Cancelled) => code::CANCELLED,
        Err(_) => code::NOT_ELEVATED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn options_roundtrip_through_arguments() {
        let o = Options { autostart: false, shortcut: true, keep_data: false, parent: Some(42) };
        assert_eq!(Options::parse(&args(&o.to_args())), Some(o));
        assert_eq!(Options::parse(&args("--quiet")), Some(Options::default()));
    }

    #[test]
    fn worker_takes_no_paths() {
        assert_eq!(Options::parse(&args(r"--dir C:\Users\x")), None);
        assert_eq!(Options::parse(&args("--parent")), None);
        assert_eq!(Options::parse(&args("--parent abc")), None);
    }

    #[test]
    fn every_code_is_explained() {
        for c in [code::OK, code::REBOOT, code::PAYLOAD, code::FILES, code::SERVICE, code::SERVICE_START, code::CANCELLED] {
            assert_ne!(code::describe(c), code::describe(-1));
        }
    }
}
