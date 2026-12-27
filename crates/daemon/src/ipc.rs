//! IPC-сервер на Named Pipe.
//!
//! Безопасность канала:
//! * DACL: `SYSTEM` и `Administrators` — полный доступ, интерактивные
//!   пользователи — чтение/запись; сетевые, сервисные и анонимные — нет;
//! * `reject_remote_clients` — никаких подключений по SMB;
//! * `first_pipe_instance` — если имя уже занято (pipe squatting), демон не стартует;
//! * личность клиента определяется по его токену (имперсонация после первого
//!   кадра): повышенный администратор → `Admin`, остальные → `User` (или
//!   `ReadOnly`, если `ipc.allow_standard_user_actions = false`); при любой
//!   ошибке определения — `ReadOnly` (deny by default);
//! * каждый запрос проходит `required_privilege()`; действия над процессами
//!   уровня `User` разрешены только над собственными процессами клиента.

use std::sync::Arc;

use heimdall_core::ipc::{
    self, ClientRequest, DaemonMessage, DaemonResourceUsage, DaemonStatus, IpcError, Privilege, ProcessAction,
    RequestEnvelope, ResponseBody, FRAME_HEADER_LEN, PROTOCOL_VERSION,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};

use crate::app::DaemonState;
use crate::feed_updater::FeedTrigger;

use heimdall_core::i18n::t;
use heimdall_core::tr;
/// Кто подключился.
#[derive(Debug, Clone)]
pub struct ClientIdentity {
    pub pid: Option<u32>,
    pub privilege: Privilege,
    /// Строковый SID пользователя (для проверки владельца процесса).
    pub sid: Option<String>,
    pub account: Option<String>,
    /// Токен имперсонации: пути из запросов открываются от имени клиента.
    /// `None` — клиент не опознан; такие запросы с путями отклоняются.
    pub token: Option<Arc<ClientToken>>,
}

impl ClientIdentity {
    pub fn unverified() -> Self {
        Self { pid: None, privilege: Privilege::ReadOnly, sid: None, account: None, token: None }
    }
}

#[cfg(windows)]
pub use crate::win::security::ClientToken;

/// Вне Windows имперсонации нет: демон под Linux будет проверять доступ иначе.
#[cfg(not(windows))]
#[derive(Debug)]
pub struct ClientToken;

#[cfg(not(windows))]
impl ClientToken {
    pub fn run_as<R>(&self, f: impl FnOnce() -> R) -> std::io::Result<R> {
        Ok(f())
    }
}

/// Процессы, остановка которых роняет систему (BSOD) или сам Heimdall.
const PROTECTED_PROCESSES: &[&str] =
    &["csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe", "system", "registry", "memory compression"];

// ───────────── Транспорт (Windows) ─────────────

#[cfg(windows)]
mod transport {
    use std::ffi::c_void;
    use std::io;

    use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};

    use crate::win::security::SecurityDescriptor;

    /// D:P — защищённый DACL без наследования.
    /// SY/BA — полный доступ; IU (INTERACTIVE) — чтение+запись.
    /// Метка целостности не задаётся → Medium: процессы Low IL (песочницы браузеров) писать не могут.
    const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

    pub fn create(first: bool) -> io::Result<NamedPipeServer> {
        let sd = SecurityDescriptor::from_sddl(PIPE_SDDL)?;
        let mut sa = sd.attributes();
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
        t("не удалось создать Named Pipe (имя уже занято другим процессом или демон уже запущен)", "failed to create the named pipe (the name is taken by another process or the daemon is already running)"),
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
                    use std::os::windows::io::AsRawHandle;
                    // Хэндл живёт, пока жив `connected` (внутри handle_client).
                    let raw = connected.as_raw_handle() as usize;
                    let allow_user = state.config.load().ipc.allow_standard_user_actions;
                    let identify = move || identify_client(raw, allow_user);
                    if let Err(e) = handle_client(connected, state, identify).await {
                        tracing::debug!(error = %e, "клиент отключился");
                    }
                });
            }
            _ = shutdown.changed() => break,
        }
    }
    Ok(())
}

#[cfg(windows)]
fn identify_client(raw: usize, allow_user: bool) -> ClientIdentity {
    match crate::win::security::identify_pipe_client(raw as windows_sys::Win32::Foundation::HANDLE) {
        Ok(c) => {
            let privilege = if c.is_admin {
                Privilege::Admin
            } else if allow_user {
                Privilege::User
            } else {
                Privilege::ReadOnly
            };
            tracing::info!(pid = ?c.pid, account = ?c.account, ?privilege, "клиент IPC подключён");
            ClientIdentity { pid: c.pid, privilege, sid: Some(c.sid), account: c.account, token: Some(Arc::new(c.token)) }
        }
        Err(e) => {
            tracing::warn!(error = %e, "не удалось определить клиента IPC — только чтение");
            ClientIdentity::unverified()
        }
    }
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

/// `identify` вызывается после первого прочитанного кадра: имперсонация клиента
/// канала возможна только когда из канала уже что-то прочитано.
pub async fn handle_client<S, F>(stream: S, state: Arc<DaemonState>, identify: F) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
    F: FnOnce() -> ClientIdentity + Send,
{
    let mut identify = Some(identify);
    let mut identity = ClientIdentity::unverified();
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
        if let Some(f) = identify.take() {
            identity = f();
        }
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
    let internal = |e: anyhow::Error| IpcError::Internal(format!("{e:#}"));

    match request {
        ClientRequest::Hello { protocol_version, language, .. } => {
            if protocol_version != PROTOCOL_VERSION {
                return Err(IpcError::VersionMismatch { client: protocol_version, daemon: PROTOCOL_VERSION });
            }
            if let Some(lang) = language {
                crate::language::apply(&state.paths, lang);
            }
            Ok(ResponseBody::Hello {
                daemon_version: env!("CARGO_PKG_VERSION").into(),
                protocol_version: PROTOCOL_VERSION,
            })
        }
        ClientRequest::Subscribe => Ok(ResponseBody::Ack),
        ClientRequest::SetLanguage { lang } => {
            crate::language::apply(&state.paths, lang);
            Ok(ResponseBody::Ack)
        }
        ClientRequest::GetStatus => Ok(ResponseBody::Status(DaemonStatus {
            daemon_version: env!("CARGO_PKG_VERSION").into(),
            protection_active: state.realtime.load().active(),
            started_at: state.started_at,
            resources: resource_usage(state),
            feeds: state.storage.feed_statuses().await.map_err(internal)?,
            unacknowledged_alerts: state.storage.unacknowledged_alerts().await.map_err(internal)?,
            baseline_changes: state.baseline.load().len() as u32,
            quarantine_items: state.quarantine.active_count().await.map_err(internal)?,
            vt: state.vt.status().await.map_err(internal)?,
            realtime: (**state.realtime.load()).clone(),
            self_protection: state.self_protect.status(),
        })),

        // ── Процессы и сеть ──
        ClientRequest::ListProcesses => Ok(ResponseBody::Processes(state.monitor.load().rows.clone())),
        ClientRequest::GetProcessDetails { pid } => {
            let mut details = state.monitor.load().details.get(&pid).cloned().ok_or(IpcError::NotFound)?;
            // Последний отчёт сканера по образу процесса, если файл проверялся.
            if let Some(sha) = details.info.sha256 {
                details.scan = state.storage.scan_result(sha).await.map_err(internal)?;
                // Сохранённый вердикт VT показывается и офлайн; запроса в сеть здесь нет.
                details.vt = state.vt.cached(sha).await.map_err(internal)?;
            }
            Ok(ResponseBody::ProcessDetails(Box::new(details)))
        }
        ClientRequest::ListConnections => Ok(ResponseBody::Connections(state.monitor.load().connections.clone())),
        ClientRequest::ProcessAction { pid, action } => process_action(state, client, pid, action).await,

        // ── Фаервол ──
        ClientRequest::BlockRemote { ip, prefix } => {
            check_block_target(ip, prefix)?;
            let (reply, rx) = oneshot::channel();
            send(&state.firewall_cmd, crate::firewall::FirewallCommand::Block { ip, prefix, reply }).await?;
            rx.await.map_err(|_| IpcError::Internal(t("фаервол остановлен", "the firewall module is stopped").into()))?.map_err(internal)?;
            tracing::info!(%ip, ?prefix, account = ?client.account, "адрес заблокирован пользователем");
            Ok(ResponseBody::Ack)
        }
        ClientRequest::UnblockRemote { ip, prefix } => {
            let (reply, rx) = oneshot::channel();
            send(&state.firewall_cmd, crate::firewall::FirewallCommand::Unblock { ip, prefix, reply }).await?;
            let removed = rx.await.map_err(|_| IpcError::Internal(t("фаервол остановлен", "the firewall module is stopped").into()))?.map_err(internal)?;
            if removed { Ok(ResponseBody::Ack) } else { Err(IpcError::NotFound) }
        }
        ClientRequest::BlockApp { path } => {
            crate::scanner::check_path(&path)?;
            check_block_app(&path)?;
            let (reply, rx) = oneshot::channel();
            send(&state.firewall_cmd, crate::firewall::FirewallCommand::BlockApp { path: path.clone(), reply }).await?;
            rx.await.map_err(|_| IpcError::Internal(t("фаервол остановлен", "the firewall module is stopped").into()))?.map_err(|e| IpcError::BadRequest(e.to_string()))?;
            tracing::info!(app = %path.display(), account = ?client.account, "сеть программы заблокирована");
            let account = client.account.clone().unwrap_or_default();
            let _ = state
                .alerts
                .send(audit_alert_of(
                    heimdall_core::alert::AlertKind::MaliciousConnection,
                    t("Сеть программы заблокирована", "Program network access blocked"),
                    tr!("Программе запрещены все соединения: {}. Учётная запись: {account}.", "All connections are blocked for the program: {}. Account: {account}.", path.display()),
                ))
                .await;
            Ok(ResponseBody::Ack)
        }
        ClientRequest::UnblockApp { path } => {
            let (reply, rx) = oneshot::channel();
            send(&state.firewall_cmd, crate::firewall::FirewallCommand::UnblockApp { path: path.clone(), reply }).await?;
            let removed = rx.await.map_err(|_| IpcError::Internal(t("фаервол остановлен", "the firewall module is stopped").into()))?.map_err(internal)?;
            if !removed {
                return Err(IpcError::NotFound);
            }
            tracing::info!(app = %path.display(), account = ?client.account, "сеть программы разблокирована");
            let account = client.account.clone().unwrap_or_default();
            let _ = state
                .alerts
                .send(audit_alert_of(
                    heimdall_core::alert::AlertKind::MaliciousConnection,
                    t("Сеть программы разблокирована", "Program network access unblocked"),
                    tr!("Программе снова разрешены соединения: {}. Учётная запись: {account}.", "Connections are allowed again for the program: {}. Account: {account}.", path.display()),
                ))
                .await;
            Ok(ResponseBody::Ack)
        }
        ClientRequest::ListFirewallRules => {
            let (reply, rx) = oneshot::channel();
            send(&state.firewall_cmd, crate::firewall::FirewallCommand::List(reply)).await?;
            let rules = rx.await.map_err(|_| IpcError::Internal(t("фаервол остановлен", "the firewall module is stopped").into()))?.map_err(internal)?;
            Ok(ResponseBody::FirewallRules(rules))
        }
        ClientRequest::AllowExecutable { path, sha256 } => {
            state.storage.allowlist_add(sha256, Some(path.to_string_lossy().into_owned())).await.map_err(internal)?;
            state.allowlist.store(Arc::new(state.storage.allowlist().await.map_err(internal)?));
            tracing::info!(path = %path.display(), %sha256, account = ?client.account, "файл добавлен в доверенные");
            Ok(ResponseBody::Ack)
        }

        // ── Алерты ──
        ClientRequest::ListAlerts { since, limit } => {
            Ok(ResponseBody::Alerts(state.storage.list_alerts(since, limit).await.map_err(internal)?))
        }
        ClientRequest::AcknowledgeAlert { id } => {
            if state.storage.acknowledge_alert(id).await.map_err(internal)? { Ok(ResponseBody::Ack) } else { Err(IpcError::NotFound) }
        }
        ClientRequest::ClearAlerts => {
            let removed = state.storage.clear_alerts().await.map_err(internal)?;
            state.alert_epoch.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            let account = client.account.clone().unwrap_or_else(|| t("неизвестная учётная запись", "unknown account").into());
            tracing::warn!(removed, %account, "журнал событий очищен");
            // След очистки остаётся в журнале: стереть историю незаметно нельзя.
            let _ = state.alerts.send(history_cleared_alert(removed, &account)).await;
            Ok(ResponseBody::Ack)
        }

        // ── Сканер ──
        ClientRequest::ScanFile { path } => {
            tracing::info!(path = %path.display(), account = ?client.account, "проверка файла по запросу");
            Ok(ResponseBody::ScanReport(Box::new(state.scanner.scan_file(client, path).await?)))
        }
        ClientRequest::InspectFile { path } => {
            Ok(ResponseBody::Inspection(Box::new(state.scanner.inspect(client, path).await?)))
        }
        ClientRequest::CheckSignatures { paths } => Ok(ResponseBody::Signatures(state.scanner.signatures(client, paths).await?)),
        ClientRequest::StartScan { target } => {
            Ok(ResponseBody::ScanJob(Some(Box::new(state.scanner.start(client, target).await?))))
        }
        ClientRequest::CancelScan => {
            if state.scanner.cancel() { Ok(ResponseBody::Ack) } else { Err(IpcError::NotFound) }
        }
        ClientRequest::GetScanJob => Ok(ResponseBody::ScanJob(state.scanner.job().map(Box::new))),
        ClientRequest::ListScanHistory => Ok(ResponseBody::ScanHistory(state.storage.scan_history().await.map_err(internal)?)),
        ClientRequest::ClearScanHistory => {
            let removed = state.storage.clear_scan_history().await.map_err(internal)?;
            state.scanner.forget_finished();
            tracing::info!(removed, account = ?client.account, "журнал проверок очищен");
            Ok(ResponseBody::Ack)
        }
        ClientRequest::GetDeviceHealth { refresh } => {
            let health = if refresh {
                state.health.refresh(crate::health::MIN_REFRESH_AGE).await
            } else {
                state.health.current()
            };
            Ok(ResponseBody::DeviceHealth(health.map(|h| Box::new((*h).clone()))))
        }
        ClientRequest::GetScannerInfo => Ok(ResponseBody::ScannerInfo(state.scanner.info().await)),

        // ── Карантин ──
        ClientRequest::ListQuarantine => Ok(ResponseBody::Quarantine(state.quarantine.list().await.map_err(internal)?)),
        ClientRequest::QuarantineFile { path, alert_id } => {
            let entry = state.quarantine.quarantine(client, path, alert_id).await?;
            Ok(ResponseBody::Quarantine(vec![entry]))
        }
        ClientRequest::RestoreQuarantine { id } => {
            Ok(ResponseBody::Quarantine(vec![state.quarantine.restore(client, id).await?]))
        }
        ClientRequest::DeleteQuarantine { id } => {
            state.quarantine.delete(client, id).await?;
            Ok(ResponseBody::Ack)
        }

        // ── VirusTotal ──
        ClientRequest::VtCheckHash { sha256 } => state.vt.check(sha256).await,
        ClientRequest::VtQueueHash { sha256 } => state.vt.queue(sha256).await,
        ClientRequest::VtSubmitFile { path, user_confirmed } => state.vt.submit(client, path, user_confirmed).await,

        // ── Автозагрузка ──
        ClientRequest::GetBaselineDiff => Ok(ResponseBody::Baseline((**state.baseline.load()).clone())),
        ClientRequest::AcceptBaseline => {
            let (reply, rx) = oneshot::channel();
            send(&state.baseline_cmd, crate::baseline::BaselineCommand::Accept(reply)).await?;
            rx.await.map_err(|_| IpcError::Internal(t("Baseline остановлен", "Baseline module is stopped").into()))?.map_err(internal)?;
            Ok(ResponseBody::Ack)
        }

        ClientRequest::ListAutorun => Ok(ResponseBody::Autorun((**state.autorun.load()).clone())),
        ClientRequest::EditAutorun { location, name, action } => edit_autorun(state, client, location, name, action).await,
        ClientRequest::ClearAutorunHistory => {
            let (reply, rx) = oneshot::channel();
            send(&state.baseline_cmd, crate::baseline::BaselineCommand::ClearHistory(reply)).await?;
            let hidden = rx.await.map_err(|_| IpcError::Internal(t("Baseline остановлен", "Baseline module is stopped").into()))?.map_err(internal)?;
            let account = client.account.clone().unwrap_or_else(|| t("неизвестная учётная запись", "unknown account").into());
            tracing::warn!(hidden, %account, "история автозагрузки очищена");
            let _ = state
                .alerts
                .send(audit_alert(
                    t("История автозагрузки очищена", "Autorun history cleared"),
                    tr!("Скрыто изменений: {hidden}. Эталон не изменился. Учётная запись: {account}.", "Changes hidden: {hidden}. The baseline did not change. Account: {account}."),
                ))
                .await;
            Ok(ResponseBody::Ack)
        }

        // ── Базы и секреты ──
        ClientRequest::UpdateFeedsNow => {
            // Повторное нажатие, пока обновление в очереди, — не ошибка.
            let _ = state.feed_trigger.try_send(FeedTrigger::All);
            Ok(ResponseBody::Ack)
        }
        ClientRequest::ImportFeedFile { source_id, path } => {
            crate::scanner::check_path(&path)?;
            if !state.config.load().feeds.sources.iter().any(|s| s.id == source_id) {
                return Err(IpcError::NotFound);
            }
            // Файл открывается от имени клиента: через службу нельзя подсунуть
            // то, что сам пользователь прочитать не может.
            let token = client.token.clone().ok_or_else(|| IpcError::AccessDenied(t("клиент не опознан", "client not identified").into()))?;
            let open_path = path.clone();
            let file = tokio::task::spawn_blocking(move || token.run_as(|| std::fs::File::open(&open_path)))
                .await
                .map_err(|e| IpcError::Internal(e.to_string()))?
                .map_err(|e| IpcError::Internal(e.to_string()))?
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => IpcError::NotFound,
                    std::io::ErrorKind::PermissionDenied => {
                        IpcError::AccessDenied(tr!("у вашей учётной записи нет прав на чтение {}", "your account has no permission to read {}", path.display()))
                    }
                    _ => IpcError::BadRequest(e.to_string()),
                })?;
            if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
                return Err(IpcError::BadRequest(t("нужен файл, а не папка", "a file is required, not a folder").into()));
            }
            let (reply, rx) = oneshot::channel();
            send(&state.feed_trigger, FeedTrigger::Import { source_id: source_id.clone(), file, reply }).await?;
            let items = rx
                .await
                .map_err(|_| IpcError::Internal(t("обновление баз остановлено", "database updates are stopped").into()))?
                .map_err(|e| IpcError::BadRequest(tr!("файл не подошёл: {e}", "the file was rejected: {e}")))?;
            tracing::info!(source = %source_id, items, account = ?client.account, "импорт базы из файла");
            Ok(ResponseBody::FeedImported { items })
        }
        ClientRequest::SetFeedAuthKey { source_id, key } => {
            let cfg = state.config.load();
            let source = cfg.feeds.sources.iter().find(|s| s.id == source_id).ok_or(IpcError::NotFound)?;
            if source.auth.is_none() {
                return Err(IpcError::BadRequest(t("источник не использует ключ доступа", "the source does not use an access key").into()));
            }
            state.secrets.set(crate::secrets::feed_key(&source_id), key).await.map_err(internal)?;
            tracing::info!(source = %source_id, account = ?client.account, "ключ доступа к фиду обновлён");
            let _ = state.feed_trigger.try_send(FeedTrigger::One(source_id));
            Ok(ResponseBody::Ack)
        }
        ClientRequest::VtSetApiKey { api_key } => {
            state.secrets.set(crate::secrets::VT_API_KEY.into(), api_key).await.map_err(internal)?;
            tracing::info!(account = ?client.account, "ключ VirusTotal обновлён");
            Ok(ResponseBody::Ack)
        }
        ClientRequest::GetConfig => Ok(ResponseBody::Config(Box::new((**state.config.load()).clone()))),
        ClientRequest::SetConfig(cfg) => {
            let mut cfg = *cfg;
            crate::config::normalize(&mut cfg).map_err(IpcError::BadRequest)?;
            crate::config::save(&state.paths.config_file, &cfg).map_err(internal)?;
            tracing::info!(account = ?client.account, virustotal = cfg.virustotal.enabled, "конфигурация изменена");
            let old = state.config.load_full();
            // Выключенный или удалённый источник перестаёт влиять на проверки сразу.
            let gone: Vec<String> = old
                .feeds
                .sources
                .iter()
                .filter(|o| o.enabled && !cfg.feeds.sources.iter().any(|n| n.id == o.id && n.enabled))
                .map(|o| o.id.clone())
                .collect();
            let added = cfg.feeds.sources.iter().any(|n| n.enabled && !old.feeds.sources.iter().any(|o| o.id == n.id && o.enabled));
            state.config.store(Arc::new(cfg));
            for id in &gone {
                match state.storage.purge_feed_source(id.clone()).await {
                    Ok(yara) => {
                        if let Some(p) = yara {
                            let _ = std::fs::remove_file(p);
                        }
                        tracing::info!(source = %id, "записи источника удалены");
                    }
                    Err(e) => tracing::error!(source = %id, error = %e, "удаление записей источника"),
                }
            }
            if !gone.is_empty()
                && let Err(e) = state.intel.reload(&state.storage).await
            {
                tracing::error!(error = %e, "перезагрузка индикаторов в память");
            }
            if added {
                let _ = state.feed_trigger.try_send(FeedTrigger::All);
            }
            let now_on = state.config.load().self_protection.enabled;
            if old.self_protection.enabled != now_on {
                let account = client.account.clone().unwrap_or_default();
                tracing::warn!(enabled = now_on, account = %account, "самозащита переключена");
                let mut alert = audit_alert_of(
                    heimdall_core::alert::AlertKind::SelfProtection,
                    if now_on { t("Самозащита Heimdall включена", "Heimdall self-protection turned on") } else { t("Самозащита Heimdall выключена", "Heimdall self-protection turned off") },
                    if now_on {
                        tr!("Учётная запись: {account}.", "Account: {account}.")
                    } else {
                        tr!("Службу Heimdall теперь можно остановить, изменить и удалить. Учётная запись: {account}.", "The Heimdall service can now be stopped, changed and deleted. Account: {account}.")
                    },
                );
                // Выключение — заметное событие: вдруг это не вы.
                if !now_on {
                    alert.severity = heimdall_core::alert::Severity::Warning;
                    alert.acknowledged = false;
                }
                let _ = state.alerts.send(alert).await;
                state.self_protect.poke();
            }
            Ok(ResponseBody::Ack)
        }
        ClientRequest::BeginMaintenance => {
            let account = client.account.clone().unwrap_or_default();
            let sp = Arc::clone(&state.self_protect);
            let acc = account.clone();
            let audit = tokio::task::spawn_blocking(move || sp.begin_maintenance(&acc, heimdall_core::Timestamp::now()))
                .await
                .map_err(|e| IpcError::Internal(e.to_string()))?
                .map_err(IpcError::Internal)?;
            tracing::info!(account = %account, "самозащита приостановлена для обслуживания");
            if let Some(a) = audit {
                let _ = state.alerts.send(a).await;
            }
            Ok(ResponseBody::Ack)
        }
    }
}

async fn send<T>(tx: &mpsc::Sender<T>, cmd: T) -> Result<(), IpcError> {
    tx.send(cmd).await.map_err(|_| IpcError::Internal(t("модуль демона остановлен", "a daemon module is stopped").into()))
}

/// Системные программы Windows и сам Heimdall блокировать нельзя: без сети у
/// `svchost.exe` перестанут работать DNS, обновления и вход в домен.
fn check_block_app(path: &std::path::Path) -> Result<(), IpcError> {
    let lower = path.to_string_lossy().to_lowercase().replace('/', "\\");
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_lowercase();
    if lower.starts_with(&format!("{}\\", windir.trim_end_matches('\\'))) {
        return Err(IpcError::BadRequest(t("системные программы Windows блокировать нельзя — это нарушит работу сети", "Windows system programs cannot be blocked: it would break networking").into()));
    }
    let own = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.to_string_lossy().to_lowercase()));
    if own.is_some_and(|d| lower.starts_with(&format!("{}\\", d.trim_end_matches('\\')))) {
        return Err(IpcError::BadRequest(t("Heimdall нельзя заблокировать им самим", "Heimdall cannot block itself").into()));
    }
    if !lower.ends_with(".exe") {
        return Err(IpcError::BadRequest(t("блокировать можно только программу (.exe)", "only a program (.exe) can be blocked").into()));
    }
    Ok(())
}

/// Блокировка всего интернета одной кнопкой или loopback сломает систему — не даём.
fn check_block_target(ip: std::net::IpAddr, prefix: Option<u8>) -> Result<(), IpcError> {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return Err(IpcError::BadRequest(t("этот адрес нельзя блокировать", "this address cannot be blocked").into()));
    }
    let min = if ip.is_ipv4() { 8 } else { 16 };
    if prefix.is_some_and(|p| p < min || p > if ip.is_ipv4() { 32 } else { 128 }) {
        return Err(IpcError::BadRequest(tr!("префикс должен быть от /{min}", "the prefix must be /{min} or longer")));
    }
    Ok(())
}

async fn process_action(
    state: &DaemonState,
    client: &ClientIdentity,
    pid: u32,
    action: ProcessAction,
) -> Result<ResponseBody, IpcError> {
    let info = state.monitor.load().details.get(&pid).map(|d| d.info.clone()).ok_or(IpcError::NotFound)?;
    if pid <= 4 || pid == std::process::id() || PROTECTED_PROCESSES.contains(&info.name.to_ascii_lowercase().as_str()) {
        return Err(IpcError::BadRequest(tr!("{} — критический процесс, действие запрещено", "{} is a critical process; the action is not allowed", info.name)));
    }
    // Не администратор может управлять только своими процессами.
    let owner_required = (client.privilege < Privilege::Admin).then(|| client.sid.clone());
    let expected_start = info.started_at;
    tokio::task::spawn_blocking(move || -> Result<(), IpcError> {
        // PID мог освободиться и достаться другому процессу после снимка.
        if platform::start_time(pid) != expected_start {
            return Err(IpcError::NotFound);
        }
        if let Some(client_sid) = owner_required {
            let owner = platform::owner_sid(pid).map_err(|e| IpcError::Internal(e.to_string()))?;
            if client_sid.as_deref() != Some(owner.as_str()) {
                return Err(IpcError::PermissionDenied { required: Privilege::Admin });
            }
        }
        platform::act(pid, action).map_err(|e| IpcError::Internal(e.to_string()))
    })
    .await
    .map_err(|e| IpcError::Internal(e.to_string()))??;
    tracing::info!(pid, name = %info.name, ?action, account = ?client.account, "действие над процессом выполнено");
    Ok(ResponseBody::Ack)
}

#[cfg(windows)]
mod platform {
    use heimdall_core::ipc::ProcessAction;
    use heimdall_core::Timestamp;

    use crate::win::{process, security};

    pub fn start_time(pid: u32) -> Option<Timestamp> {
        process::start_time(pid)
    }

    pub fn owner_sid(pid: u32) -> std::io::Result<String> {
        security::process_owner(pid).map(|(sid, _)| sid)
    }

    pub fn act(pid: u32, action: ProcessAction) -> std::io::Result<()> {
        match action {
            ProcessAction::Freeze => process::suspend(pid),
            ProcessAction::Resume => process::resume(pid),
            ProcessAction::Kill => process::terminate(pid),
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use heimdall_core::ipc::ProcessAction;
    use heimdall_core::Timestamp;

    pub fn start_time(_: u32) -> Option<Timestamp> {
        None
    }
    pub fn owner_sid(_: u32) -> std::io::Result<String> {
        Err(std::io::Error::other(t("не реализовано для этой платформы", "not implemented for this platform")))
    }
    pub fn act(_: u32, _: ProcessAction) -> std::io::Result<()> {
        Err(std::io::Error::other(t("не реализовано для этой платформы", "not implemented for this platform")))
    }
}

/// Редактор автозагрузки. Запись берётся из последнего снимка службы; свою
/// запись пользователь меняет сам, общую для системы — администратор. Реестр и
/// файлы правятся под имперсонацией клиента (служба не добавляет ему прав),
/// задачи — `schtasks.exe` от имени службы после проверки прав администратора.
async fn edit_autorun(
    state: &DaemonState,
    client: &ClientIdentity,
    location: heimdall_core::AutorunLocation,
    name: String,
    action: heimdall_core::AutorunAction,
) -> Result<ResponseBody, IpcError> {
    use heimdall_core::{AutorunAction, AutorunLocation};

    let key = (location, name.to_lowercase());
    let item = state.autorun.load().iter().find(|i| i.entry.key() == key).cloned().ok_or(IpcError::NotFound)?;
    let caps = item.entry.caps();
    if !(if action == AutorunAction::Delete { caps.delete } else { caps.toggle }) {
        return Err(IpcError::BadRequest(t("эту запись нельзя менять из Heimdall", "this entry cannot be changed from Heimdall").into()));
    }
    let own = item.owner_sid.is_some() && item.owner_sid == client.sid;
    if !own && client.privilege < Privilege::Admin {
        return Err(IpcError::PermissionDenied { required: Privilege::Admin });
    }

    #[cfg(windows)]
    {
        let entry = item.entry.clone();
        let res = if entry.location == AutorunLocation::ScheduledTask {
            tokio::task::spawn_blocking(move || crate::win::autorun::apply(&entry, action)).await
        } else {
            let token = client.token.clone().ok_or_else(|| IpcError::AccessDenied(t("клиент не опознан", "client not identified").into()))?;
            tokio::task::spawn_blocking(move || token.run_as(|| crate::win::autorun::apply(&entry, action)).and_then(|r| r)).await
        };
        match res.map_err(|e| IpcError::Internal(e.to_string()))? {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(IpcError::AccessDenied(t("учётной записи не хватает прав на эту запись", "your account lacks permission for this entry").into()));
            }
            Err(e) => return Err(IpcError::Internal(tr!("не удалось изменить автозагрузку: {e}", "failed to change autorun: {e}"))),
        }
    }
    #[cfg(not(windows))]
    return Err(IpcError::NotImplemented);

    #[cfg_attr(not(windows), allow(unreachable_code))]
    {
        let (reply, rx) = oneshot::channel();
        let deleted = action == AutorunAction::Delete;
        send(&state.baseline_cmd, crate::baseline::BaselineCommand::Edited { key, deleted, reply }).await?;
        let _ = rx.await;

        let account = client.account.clone().unwrap_or_else(|| t("неизвестная учётная запись", "unknown account").into());
        let what = match action {
            AutorunAction::Enable => t("включена", "enabled"),
            AutorunAction::Disable => t("выключена", "disabled"),
            AutorunAction::Delete => t("удалена", "removed"),
        };
        tracing::info!(name = %item.entry.name, ?action, %account, "запись автозагрузки изменена");
        let _ = state
            .alerts
            .send(audit_alert(
                tr!("Запись автозагрузки {what}: {}", "Autorun entry {what}: {}", item.entry.name),
                tr!("Команда: {}\nИзменено в Heimdall. Учётная запись: {account}.", "Command: {}\nChanged in Heimdall. Account: {account}.", item.entry.command),
            ))
            .await;
        Ok(ResponseBody::Ack)
    }
}

/// Запись о действии пользователя: сведения, уже прочитана.
fn audit_alert(title: impl Into<String>, details: String) -> heimdall_core::alert::SecurityAlert {
    audit_alert_of(heimdall_core::alert::AlertKind::AutorunChanged, title, details)
}

/// Запись аудита: сведения, уже прочитана — для журнала, а не для внимания.
fn audit_alert_of(
    kind: heimdall_core::alert::AlertKind,
    title: impl Into<String>,
    details: String,
) -> heimdall_core::alert::SecurityAlert {
    use heimdall_core::alert::{DedupKey, SecurityAlert, Severity};
    let now = heimdall_core::Timestamp::now();
    let mut a = SecurityAlert::new(Severity::Info, kind, title, DedupKey::Custom(format!("audit:{}", uuid::Uuid::new_v4())), now);
    a.details = details;
    a.acknowledged = true;
    a
}

/// Запись «Журнал событий очищен»: сведения, уже прочитана — внимания не требует,
/// но остаётся в журнале со временем и учётной записью.
fn history_cleared_alert(removed: u64, account: &str) -> heimdall_core::alert::SecurityAlert {
    use heimdall_core::alert::{AlertKind, DedupKey, SecurityAlert, Severity};
    let now = heimdall_core::Timestamp::now();
    let mut alert = SecurityAlert::new(
        Severity::Info,
        AlertKind::Other,
        t("Журнал событий очищен", "Event log cleared"),
        DedupKey::Custom(format!("history-cleared:{}", now.0)),
        now,
    );
    alert.details = tr!("Удалено событий: {removed}. Учётная запись: {account}.", "Events removed: {removed}. Account: {account}.");
    alert.acknowledged = true;
    alert
}

fn resource_usage(state: &DaemonState) -> DaemonResourceUsage {
    #[cfg(windows)]
    let (memory_bytes, cpu_total) = crate::win::process::self_usage();
    #[cfg(not(windows))]
    let (memory_bytes, cpu_total) = (0u64, 0u64);

    let now = std::time::Instant::now();
    let mut cpu_percent = 0.0;
    if let Ok(mut prev) = state.self_cpu.lock() {
        if let Some((p_cpu, p_at)) = *prev {
            let wall = now.duration_since(p_at).as_secs_f64();
            let cpus = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
            if wall > 0.0 {
                cpu_percent = (cpu_total.saturating_sub(p_cpu) as f64 / 1e7 / wall / cpus * 100.0) as f32;
            }
        }
        *prev = Some((cpu_total, now));
    }
    let disk_bytes = ["heimdall.db", "heimdall.db-wal"]
        .iter()
        .filter_map(|f| std::fs::metadata(state.paths.root.join(f)).ok())
        .map(|m| m.len())
        .sum();
    DaemonResourceUsage { cpu_percent, memory_bytes, disk_bytes }
}
