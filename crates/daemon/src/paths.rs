//! Расположение данных демона.
//!
//! Windows: `%ProgramData%\Heimdall\` (переопределяется `HEIMDALL_DATA_DIR` для разработки).
//!
//! Корень по умолчанию создаётся с защищённым DACL (только `SYSTEM` и
//! `Administrators`, наследуется на БД, фиды, карантин и логи). Если каталог уже
//! есть, проверяется владелец: `ProgramData` разрешает обычным пользователям
//! создавать подкаталоги, и заранее созданный `Heimdall\` дал бы им контроль над БД.
//! Пользовательский UI читает всё только через IPC.
//!
//! При `HEIMDALL_DATA_DIR` (разработка) защита не применяется.

use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct DataPaths {
    pub root: PathBuf,
    /// Корень задан через `HEIMDALL_DATA_DIR`.
    pub overridden: bool,
    pub config_file: PathBuf,
    pub database: PathBuf,
    pub feeds_dir: PathBuf,
    pub feeds_tmp: PathBuf,
    /// Скомпилированные наборы YARA.
    pub yara_dir: PathBuf,
    pub quarantine_dir: PathBuf,
    pub logs_dir: PathBuf,
}

impl DataPaths {
    pub fn resolve() -> Self {
        let custom = std::env::var_os("HEIMDALL_DATA_DIR").map(PathBuf::from);
        let overridden = custom.is_some();
        let root = custom.unwrap_or_else(default_root);
        Self {
            overridden,
            config_file: root.join("daemon.toml"),
            database: root.join("heimdall.db"),
            feeds_dir: root.join("feeds"),
            feeds_tmp: root.join("feeds").join("tmp"),
            yara_dir: root.join("feeds").join("yara"),
            quarantine_dir: root.join("quarantine"),
            logs_dir: root.join("logs"),
            root,
        }
    }

    pub fn ensure(&self) -> std::io::Result<()> {
        #[cfg(windows)]
        if !self.overridden {
            if let Some(parent) = self.root.parent() {
                std::fs::create_dir_all(parent)?;
            }
            crate::win::security::secure_directory(&self.root, crate::win::security::DATA_DIR_SDDL)?;
        }
        for dir in [&self.root, &self.feeds_dir, &self.feeds_tmp, &self.yara_dir, &self.quarantine_dir, &self.logs_dir] {
            std::fs::create_dir_all(dir)?;
        }
        Ok(())
    }
}

#[cfg(windows)]
fn default_root() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("Heimdall")
}

#[cfg(not(windows))]
fn default_root() -> PathBuf {
    PathBuf::from("/var/lib/heimdall")
}
