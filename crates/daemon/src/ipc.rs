//! IPC-сервер на Named Pipe.
//!
//! Безопасность канала:
//! * DACL: `SYSTEM` и `Administrators` — полный доступ, интерактивные
//!   пользователи — чтение/запись; сетевые, сервисные и анонимные — нет;
//! * `reject_remote_clients` — никаких подключений по SMB;
//! * `first_pipe_instance` — если имя уже занято (pipe squatting), демон не стартует;
//! * каждый запрос проходит `required_privilege()`; до реализации проверки токена
//!   клиента (шаг 2) все клиенты считаются `ReadOnly` — deny by default.

use std::sync::Arc;

use heimdall_core::ipc::{
    self, ClientRequest, DaemonMessage, DaemonStatus, DaemonResourceUsage, IpcError, Privilege, RequestEnvelope,
    ResponseBody, FRAME_HEADER_LEN, PROTOCOL_VERSION,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

use crate::app::DaemonState;
use crate::feed_updater::FeedTrigger;

/// Кто подключился. На шаге 2 заполняется из `GetNamedPipeClientProcessId`
/// + `OpenProcessToken` + `CheckTokenMembership(BUILTIN\Administrators)`.
#[derive(Debug, Clone)]
pub struct ClientIdentity {
    pub pid: Option<u32>,
    pub privilege: Privilege,
}

impl ClientIdentity {
    pub fn unverified() -> Self {
        Self { pid: None, privilege: Privilege::ReadOnly }
    }
}

// ───────────── Транспорт (Windows) ─────────────

#[cfg(windows)]
mod transport {
    use std::ffi::c_void;
    use std::io;

    use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

    /// D:P — защищённый DACL без наследования.
    /// SY/BA — полный доступ; IU (INTERACTIVE) — чтение+запись.
    /// Метка целостности не задаётся → Medium: процессы Low IL (песочницы браузеров) писать не могут.
    const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

    struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

    impl SecurityDescriptor {
        fn from_sddl(sddl: &str) -> io::Result<Self> {
            let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: `wide` — NUL-терминированная UTF-16 строка; `sd` получает
            // буфер, выделенный LocalAlloc, который освобождается в Drop.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(Self(sd)) }
        }
    }

    impl Drop for SecurityDescriptor {
        fn drop(&mut self) {
            // SAFETY: указатель получен от ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe { LocalFree(self.0 as _) };
        }
    }

    pub fn create(first: bool) -> io::Result<NamedPipeServer> {
        let sd = SecurityDescriptor::from_sddl(PIPE_SDDL)?;
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        // SAFETY: `sa` и дескриптор живут до конца вызова; ядро копирует
        // дескриптор в объект канала при создании.
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .pipe_mode(PipeMode::Byte)
                .max_instances(16)
                .create_with_security_attributes_raw(heimdall_core::ipc::PIPE_NAME, &mut sa as *mut _ as *mut c_void)
        }
    }
}

#[cfg(windows)]
pub async fn serve(state: Arc<DaemonState>, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
    use anyhow::Context;

    let mut server = transport::create(true).context(
        "не удалось создать Named Pipe (имя уже занято другим процессом или демон уже запущен)",
    )?;
    tracing::info!(pipe = ipc::PIPE_NAME, "IPC слушает");
    loop {
        tokio::select! {
            res = server.connect() => {
                if let Err(e) = res {
                    tracing::warn!(error = %e, "ошибка подключения клиента");
                    continue;
                }
                let connected = std::mem::replace(&mut server, transport::create(false)?);
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    // TODO(шаг 2): идентификация клиента по токену.
                    let identity = ClientIdentity::unverified();
                    if let Err(e) = handle_client(connected, state, identity).await {
                        tracing::debug!(error = %e, "клиент отключился");
                    }
                });
            }
            _ = shutdown.changed() => break,
        }
    }
    Ok(())
}

// ───────────── Обработка соединения (кросс-платформенно) ─────────────

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> anyhow::Result<Option<Vec<u8>>> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    match r.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = ipc::decode_frame_len(header)?;
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok(Some(body))
}

pub async fn handle_client<S>(stream: S, state: Arc<DaemonState>, identity: ClientIdentity) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (out_tx, mut out_rx) = mpsc::channel::<DaemonMessage>(64);

    // Писатель: единственная задача, пишущая в канал, — ответы и события не перемешиваются.
    let writer_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            let frame = ipc::encode_frame(&msg)?;
            writer.write_all(&frame).await?;
        }
        anyhow::Ok(())
    });

    let mut subscribed = false;
    while let Some(body) = read_frame(&mut reader).await? {
        let env: RequestEnvelope = match ipc::decode_body(&body) {
            Ok(env) => env,
            Err(e) => {
                // Протокол нарушен — отвечаем и закрываем соединение.
                let _ = out_tx
                    .send(DaemonMessage::Response { id: 0, result: Err(IpcError::BadRequest(e.to_string())) })
                    .await;
                break;
            }
        };

        if matches!(env.request, ClientRequest::Subscribe) && !subscribed {
            subscribed = true;
            let mut events = state.events.subscribe();
            let tx = out_tx.clone();
            tokio::spawn(async move {
                loop {
                    match events.recv().await {
                        Ok(ev) => {
                            if tx.send(DaemonMessage::Event(ev)).await.is_err() {
                                break;
                            }
                        }
                        // Медленный клиент пропустил события — UI перезапросит список алертов.
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            tracing::debug!(skipped = n, "клиент не успевает за событиями");
                        }
                        Err(_) => break,
                    }
                }
            });
        }

        let result = dispatch(&state, &identity, env.request).await;
        if out_tx.send(DaemonMessage::Response { id: env.id, result }).await.is_err() {
            break;
        }
    }
    drop(out_tx);
    let _ = writer_task.await;
    Ok(())
}

pub async fn dispatch(
    state: &DaemonState,
    client: &ClientIdentity,
    request: ClientRequest,
) -> Result<ResponseBody, IpcError> {
    let required = request.required_privilege();
    if required > client.privilege {
        tracing::info!(?required, client_pid = ?client.pid, "запрос отклонён: недостаточно прав");
        return Err(IpcError::PermissionDenied { required });
    }
    let internal = |e: anyhow::Error| IpcError::Internal(e.to_string());

    match request {
        ClientRequest::Hello { protocol_version, .. } => {
            if protocol_version != PROTOCOL_VERSION {
                return Err(IpcError::VersionMismatch { client: protocol_version, daemon: PROTOCOL_VERSION });
            }
            Ok(ResponseBody::Hello {
                daemon_version: env!("CARGO_PKG_VERSION").into(),
                protocol_version: PROTOCOL_VERSION,
            })
        }
        ClientRequest::Subscribe => Ok(ResponseBody::Ack),
        ClientRequest::GetStatus => Ok(ResponseBody::Status(DaemonStatus {
            daemon_version: env!("CARGO_PKG_VERSION").into(),
            protection_active: true,
            started_at: state.started_at,
            // TODO(шаг 2): GetProcessTimes / GetProcessMemoryInfo для собственного процесса.
            resources: DaemonResourceUsage { cpu_percent: 0.0, memory_bytes: 0, disk_bytes: 0 },
            feeds: state.storage.feed_statuses().await.map_err(internal)?,
            unacknowledged_alerts: state.storage.unacknowledged_alerts().await.map_err(internal)?,
            baseline_changes: 0,
            quarantine_items: 0,
        })),
        ClientRequest::ListAlerts { since, limit } => {
            Ok(ResponseBody::Alerts(state.storage.list_alerts(since, limit).await.map_err(internal)?))
        }
        ClientRequest::GetConfig => Ok(ResponseBody::Config(Box::new((**state.config.load()).clone()))),
        ClientRequest::UpdateFeedsNow => {
            // Повторное нажатие, пока обновление в очереди, — не ошибка.
            let _ = state.feed_trigger.try_send(FeedTrigger::All);
            Ok(ResponseBody::Ack)
        }
        ClientRequest::ImportOfflineBundle { path } => {
            crate::feed_updater::import_offline_bundle(&path).await.map_err(internal)?;
            Ok(ResponseBody::Ack)
        }
        _ => Err(IpcError::NotImplemented),
    }
}
