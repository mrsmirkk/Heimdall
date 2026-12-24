//! IPC-клиент UI.
//!
//! Два соединения с демоном, каждое в своём потоке:
//! * **запросы** — строго «запрос → ответ», синхронный канал;
//! * **события** — `Subscribe` и бесконечное чтение `DaemonEvent`.
//!
//! Раздельные соединения проще и надёжнее мультиплексирования: синхронный
//! хэндл канала сериализует операции, и висящее чтение событий блокировало бы
//! запись запросов. При обрыве оба потока переподключаются сами; UI видит это
//! как [`ClientEvent::Connected`] / [`ClientEvent::Disconnected`].

use std::io::{self, Read, Write};
use std::sync::mpsc as std_mpsc;
use std::time::Duration;

use futures::channel::{mpsc, oneshot};
use heimdall_core::ipc::{
    self, ClientRequest, DaemonEvent, DaemonMessage, IpcError, RequestEnvelope, ResponseBody, PROTOCOL_VERSION,
};

use heimdall_core::tr;
const RECONNECT_DELAY: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, thiserror::Error)]
pub enum ClientError {
    #[error("нет связи со службой Heimdall")]
    Disconnected,
    #[error("{0}")]
    Daemon(#[from] IpcError),
    #[error("ошибка протокола: {0}")]
    Protocol(String),
}

#[derive(Debug)]
pub enum ClientEvent {
    Connected { daemon_version: String },
    Disconnected,
    Daemon(DaemonEvent),
}

type Reply = oneshot::Sender<Result<ResponseBody, ClientError>>;

#[derive(Clone)]
pub struct IpcClient {
    requests: std_mpsc::Sender<(ClientRequest, Reply)>,
}

impl IpcClient {
    /// Запускает оба потока. События приходят в возвращённый канал.
    pub fn start() -> (Self, mpsc::UnboundedReceiver<ClientEvent>) {
        let (req_tx, req_rx) = std_mpsc::channel::<(ClientRequest, Reply)>();
        let (ev_tx, ev_rx) = mpsc::unbounded();
        std::thread::Builder::new()
            .name("ipc-requests".into())
            .spawn(move || request_loop(req_rx))
            .expect("поток IPC-запросов");
        std::thread::Builder::new()
            .name("ipc-events".into())
            .spawn(move || event_loop(ev_tx))
            .expect("поток IPC-событий");
        (Self { requests: req_tx }, ev_rx)
    }

    /// Клиент без службы: на любой запрос — «нет связи».
    #[cfg(feature = "shots")]
    pub fn offline() -> Self {
        Self { requests: std_mpsc::channel().0 }
    }

    /// Отправляет запрос; результат — future, которую можно ждать в задаче GPUI.
    pub fn request(&self, request: ClientRequest) -> oneshot::Receiver<Result<ResponseBody, ClientError>> {
        let (tx, rx) = oneshot::channel();
        if let Err(std_mpsc::SendError((_, tx))) = self.requests.send((request, tx)) {
            let _ = tx.send(Err(ClientError::Disconnected));
        }
        rx
    }
}

// ───────────── Транспорт ─────────────

fn connect() -> io::Result<std::fs::File> {
    std::fs::OpenOptions::new().read(true).write(true).open(ipc::PIPE_NAME)
}

fn write_request<W: Write>(w: &mut W, id: u64, request: ClientRequest) -> Result<(), ClientError> {
    let frame = ipc::encode_frame(&RequestEnvelope { id, request }).map_err(|e| ClientError::Protocol(e.to_string()))?;
    w.write_all(&frame).map_err(|_| ClientError::Disconnected)
}

fn read_message<R: Read>(r: &mut R) -> Result<DaemonMessage, ClientError> {
    let mut header = [0u8; ipc::FRAME_HEADER_LEN];
    r.read_exact(&mut header).map_err(|_| ClientError::Disconnected)?;
    let len = ipc::decode_frame_len(header).map_err(|e| ClientError::Protocol(e.to_string()))?;
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).map_err(|_| ClientError::Disconnected)?;
    ipc::decode_body(&body).map_err(|e| ClientError::Protocol(e.to_string()))
}

/// Один обмен «запрос → ответ» с пропуском посторонних сообщений.
fn exchange<S: Read + Write>(s: &mut S, id: u64, request: ClientRequest) -> Result<ResponseBody, ClientError> {
    write_request(s, id, request)?;
    loop {
        match read_message(s)? {
            DaemonMessage::Response { id: rid, result } if rid == id => return result.map_err(ClientError::Daemon),
            // Ответ с id 0 — демон сообщает о нарушении протокола.
            DaemonMessage::Response { id: 0, result: Err(e) } => return Err(ClientError::Daemon(e)),
            _ => continue,
        }
    }
}

fn hello<S: Read + Write>(s: &mut S, id: u64) -> Result<String, ClientError> {
    let req = ClientRequest::Hello { protocol_version: PROTOCOL_VERSION, client_version: env!("CARGO_PKG_VERSION").into(), language: Some(heimdall_core::i18n::current()) };
    match exchange(s, id, req)? {
        ResponseBody::Hello { daemon_version, .. } => Ok(daemon_version),
        other => Err(ClientError::Protocol(tr!("неожиданный ответ на Hello: {other:?}", "unexpected Hello response: {other:?}"))),
    }
}

fn request_loop(rx: std_mpsc::Receiver<(ClientRequest, Reply)>) {
    let mut conn: Option<std::fs::File> = None;
    let mut next_id: u64 = 1;
    while let Ok((request, reply)) = rx.recv() {
        // Переподключение по требованию: без запросов соединение не держим «на всякий случай» открытым.
        if conn.is_none() {
            conn = connect().ok().and_then(|mut c| {
                next_id += 1;
                hello(&mut c, next_id).ok().map(|_| c)
            });
        }
        let result = match conn.as_mut() {
            None => Err(ClientError::Disconnected),
            Some(c) => {
                next_id += 1;
                exchange(c, next_id, request)
            }
        };
        if matches!(result, Err(ClientError::Disconnected | ClientError::Protocol(_))) {
            conn = None;
        }
        let _ = reply.send(result);
    }
}

fn event_loop(tx: mpsc::UnboundedSender<ClientEvent>) {
    let mut announced_down = false;
    loop {
        let session = (|| -> Result<(), ClientError> {
            let mut c = connect().map_err(|_| ClientError::Disconnected)?;
            let daemon_version = hello(&mut c, 1)?;
            exchange(&mut c, 2, ClientRequest::Subscribe)?;
            announced_down = false;
            if tx.unbounded_send(ClientEvent::Connected { daemon_version }).is_err() {
                return Ok(());
            }
            loop {
                if let DaemonMessage::Event(ev) = read_message(&mut c)?
                    && tx.unbounded_send(ClientEvent::Daemon(ev)).is_err()
                {
                    return Ok(()); // UI закрыт
                }
            }
        })();
        if tx.is_closed() {
            return;
        }
        if session.is_err() && !announced_down {
            announced_down = true;
            let _ = tx.unbounded_send(ClientEvent::Disconnected);
        }
        std::thread::sleep(RECONNECT_DELAY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Канал «в памяти»: чтение из заготовленных ответов, запись — в буфер.
    struct Duplex {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }
    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn frames(msgs: &[DaemonMessage]) -> Vec<u8> {
        msgs.iter().flat_map(|m| ipc::encode_frame(m).unwrap()).collect()
    }

    #[test]
    fn exchange_skips_foreign_messages() {
        let input = frames(&[
            DaemonMessage::Event(DaemonEvent::Resources(ipc::DaemonResourceUsage { cpu_percent: 0.0, memory_bytes: 0, disk_bytes: 0 })),
            DaemonMessage::Response { id: 6, result: Ok(ResponseBody::Ack) },
            DaemonMessage::Response { id: 7, result: Err(IpcError::NotFound) },
        ]);
        let mut d = Duplex { input: Cursor::new(input), output: Vec::new() };
        let r = exchange(&mut d, 7, ClientRequest::GetStatus);
        assert!(matches!(r, Err(ClientError::Daemon(IpcError::NotFound))));
        // Запрос действительно записан одним кадром.
        let len = ipc::decode_frame_len(d.output[..4].try_into().unwrap()).unwrap();
        let env: RequestEnvelope = ipc::decode_body(&d.output[4..4 + len]).unwrap();
        assert_eq!(env.id, 7);
        assert_eq!(env.request, ClientRequest::GetStatus);
    }

    #[test]
    fn eof_means_disconnected() {
        let mut d = Duplex { input: Cursor::new(Vec::new()), output: Vec::new() };
        assert!(matches!(exchange(&mut d, 1, ClientRequest::GetStatus), Err(ClientError::Disconnected)));
    }
}
