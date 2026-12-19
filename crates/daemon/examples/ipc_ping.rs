//! Отладочный IPC-клиент: `cargo run -p heimdall-daemon --example ipc_ping`
//! (демон должен быть запущен: `heimdalld --console`).
//! Проверяет рукопожатие, чтение статуса и то, что привилегированный запрос
//! от непроверенного клиента отклоняется (deny by default).

use std::io::{Read, Write};

use heimdall_core::ipc::{self, ClientRequest, DaemonMessage, RequestEnvelope, PROTOCOL_VERSION};

fn call(pipe: &mut std::fs::File, id: u64, request: ClientRequest) -> anyhow::Result<DaemonMessage> {
    pipe.write_all(&ipc::encode_frame(&RequestEnvelope { id, request })?)?;
    let mut header = [0u8; ipc::FRAME_HEADER_LEN];
    pipe.read_exact(&mut header)?;
    let mut body = vec![0u8; ipc::decode_frame_len(header)?];
    pipe.read_exact(&mut body)?;
    Ok(ipc::decode_body(&body)?)
}

fn main() -> anyhow::Result<()> {
    let mut pipe = std::fs::OpenOptions::new().read(true).write(true).open(ipc::PIPE_NAME)?;
    let hello = ClientRequest::Hello { protocol_version: PROTOCOL_VERSION, client_version: "ipc_ping".into() };
    println!("Hello          → {:?}", call(&mut pipe, 1, hello)?);
    match call(&mut pipe, 2, ClientRequest::GetStatus)? {
        DaemonMessage::Response { result: Ok(ipc::ResponseBody::Status(s)), .. } => {
            println!("GetStatus      → v{}, алертов: {}, фидов: {}", s.daemon_version, s.unacknowledged_alerts, s.feeds.len());
            for f in s.feeds {
                println!("                 {:<24} записей: {:>6}  ошибка: {:?}", f.source_id, f.item_count, f.last_error);
            }
        }
        other => println!("GetStatus      → {other:?}"),
    }
    let quarantine = ClientRequest::QuarantineFile { path: r"C:\Windows\System32\cmd.exe".into(), alert_id: None };
    println!("QuarantineFile → {:?}", call(&mut pipe, 3, quarantine)?);
    Ok(())
}
