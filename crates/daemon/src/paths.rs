//! Расположение данных демона.
//!
//! Windows: `%ProgramData%\Heimdall\` (переопределяется `HEIMDALL_DATA_DIR` для разработки).
//!
//! TODO(шаг 2, безопасность): `ProgramData` по умолчанию разрешает обычным
//! пользователям создавать подкаталоги. Если злоумышленник создаст
//! `Heimdall\` заранее, он станет его владельцем и сможет подменить БД/фиды.
//! Демон должен создавать корень с защищённым DACL
//! (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)`), а если каталог
//! уже существует — проверять владельца (`SYSTEM`/`Administrators`) и отказываться
//! стартовать иначе. Каталог карантина — без доступа для `BU` вовсе.

use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct DataPaths {
    pub root: PathBuf,
    pub config_file: PathBuf,
    pub database: PathBuf,
    pub feeds_dir: PathBuf,
    pub feeds_tmp: PathBuf,
    pub quarantine_dir: PathBuf,
    pub logs_dir: PathBuf,
}

impl DataPaths {
    pub fn resolve() -> Self {
        let root = std::env::var_os("HEIMDALL_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(default_root);
        Self {
            config_file: root.join("daemon.toml"),
            database: root.join("heimdall.db"),
            feeds_dir: root.join("feeds"),
            feeds_tmp: root.join("feeds").join("tmp"),
            quarantine_dir: root.join("quarantine"),
            logs_dir: root.join("logs"),
            root,
        }
    }

    pub fn ensure(&self) -> std::io::Result<()> {
        for dir in [&self.root, &self.feeds_dir, &self.feeds_tmp, &self.quarantine_dir, &self.logs_dir] {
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
