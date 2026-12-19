//! Интеграция с Service Control Manager.
//!
//! Установка (шаг 2 — через инсталлятор/`heimdalld install`):
//! `sc.exe create HeimdallDaemon binPath= "...\heimdalld.exe" start= auto obj= LocalSystem`
//! + `sc.exe failure HeimdallDaemon reset= 86400 actions= restart/5000/restart/5000/restart/60000`
//! + `sc.exe sidtype HeimdallDaemon unrestricted` (свой SID службы для DACL каталогов).

use std::ffi::OsString;
use std::time::Duration;

use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "HeimdallDaemon";
const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;

define_windows_service!(ffi_service_main, service_main);

/// Передаёт управление SCM. Возвращается, когда служба остановлена.
pub fn run_dispatcher() -> anyhow::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
    Ok(())
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        tracing::error!(error = %e, "служба завершилась с ошибкой");
    }
}

fn status(state: ServiceState, accept: ServiceControlAccept, exit: u32, wait: Duration) -> ServiceStatus {
    ServiceStatus {
        service_type: SERVICE_TYPE,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: 0,
        wait_hint: wait,
        process_id: None,
    }
}

fn run_service() -> anyhow::Result<()> {
    let (tx, rx) = tokio::sync::watch::channel(false);
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            let _ = tx.send(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let handle = service_control_handler::register(SERVICE_NAME, handler)?;
    handle.set_service_status(status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        0,
        Duration::from_secs(10),
    ))?;

    let runtime = crate::build_runtime()?;
    handle.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        0,
        Duration::ZERO,
    ))?;

    let result = runtime.block_on(crate::app::run(rx));
    if let Err(e) = &result {
        tracing::error!(error = %e, "ошибка в работе демона");
    }
    runtime.shutdown_timeout(Duration::from_secs(5));

    handle.set_service_status(status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        u32::from(result.is_err()),
        Duration::ZERO,
    ))?;
    result
}
