//! `heimdalld` — привилегированная служба Heimdall.
//!
//! Запуск:
//! * без аргументов — как Windows Service (SCM);
//! * `--console` — в консоли, для разработки (Ctrl+C для остановки).
//!   Для теста без прав администратора: `HEIMDALL_DATA_DIR=.\devdata heimdalld --console`.

mod alerts;
mod analysis;
mod app;
mod baseline;
mod config;
mod feed_updater;
mod health;
mod firewall;
#[cfg(windows)]
mod firewall_watch;
mod intel;
mod language;
mod ipc;
mod monitor;
mod paths;
mod quarantine;
mod realtime;
mod scanner;
mod secrets;
mod selfprotect;
#[cfg(windows)]
mod service;
mod storage;
mod streams;
mod vt;
#[cfg(windows)]
mod win;

use tracing_subscriber::EnvFilter;

fn main() -> anyhow::Result<()> {
    let console = std::env::args().skip(1).any(|a| a == "--console");
    if console || !cfg!(windows) {
        init_logging(true);
        return run_console();
    }
    #[cfg(windows)]
    {
        init_logging(false);
        service::run_dispatcher()
    }
    #[cfg(not(windows))]
    unreachable!()
}

pub(crate) fn build_runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    // Пул небольшой: демон в основном ждёт таймеров и I/O.
    Ok(tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(8)
        .thread_name("heimdall")
        .enable_all()
        .build()?)
}

fn run_console() -> anyhow::Result<()> {
    let runtime = build_runtime()?;
    runtime.block_on(async {
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = tx.send(true);
        });
        app::run(rx, false).await
    })
}

fn init_logging(console: bool) {
    let filter = EnvFilter::try_from_env("HEIMDALL_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter).with_target(false);
    if console {
        builder.init();
        return;
    }
    // Служба: консоли нет — пишем в файл. Ротация — шаг 2.
    let paths = paths::DataPaths::resolve();
    let file = paths.ensure().and_then(|_| {
        std::fs::OpenOptions::new().create(true).append(true).open(paths.logs_dir.join("daemon.log"))
    });
    match file {
        Ok(f) => builder.with_ansi(false).with_writer(std::sync::Mutex::new(f)).init(),
        Err(_) => builder.with_ansi(false).with_writer(std::io::sink).init(),
    }
}
