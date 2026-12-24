//! Отладочный клиент сканера (демон должен быть запущен: `heimdalld --console`).
//!
//! ```text
//! cargo run -p heimdall-daemon --example ipc_scan -- info
//! cargo run -p heimdall-daemon --example ipc_scan -- update-feeds
//! cargo run -p heimdall-daemon --example ipc_scan -- file C:\path\to\file.exe
//! cargo run -p heimdall-daemon --example ipc_scan -- folder C:\path   (ждёт завершения)
//! cargo run -p heimdall-daemon --example ipc_scan -- quick            (ждёт завершения)
//! cargo run -p heimdall-daemon --example ipc_scan -- quarantine C:\path\to\file.exe
//! cargo run -p heimdall-daemon --example ipc_scan -- qlist | restore <id> | delete <id>
//! cargo run -p heimdall-daemon --example ipc_scan -- vt <sha256> | status
//! ```

use std::io::{Read, Write};
use std::time::Duration;

use heimdall_core::ipc::{self, ClientRequest, DaemonMessage, RequestEnvelope, ResponseBody, PROTOCOL_VERSION};
use heimdall_core::scan::{ScanJobStatus, ScanTarget};

fn call(pipe: &mut std::fs::File, id: u64, request: ClientRequest) -> anyhow::Result<DaemonMessage> {
    pipe.write_all(&ipc::encode_frame(&RequestEnvelope { id, request })?)?;
    loop {
        let mut header = [0u8; ipc::FRAME_HEADER_LEN];
        pipe.read_exact(&mut header)?;
        let mut body = vec![0u8; ipc::decode_frame_len(header)?];
        pipe.read_exact(&mut body)?;
        let msg: DaemonMessage = ipc::decode_body(&body)?;
        if matches!(&msg, DaemonMessage::Response { id: got, .. } if *got == id) {
            return Ok(msg);
        }
    }
}

fn body(msg: DaemonMessage) -> anyhow::Result<ResponseBody> {
    match msg {
        DaemonMessage::Response { result: Ok(b), .. } => Ok(b),
        DaemonMessage::Response { result: Err(e), .. } => anyhow::bail!("демон: {e}"),
        DaemonMessage::Event(_) => anyhow::bail!("неожиданное событие"),
    }
}

fn print_job(j: &ScanJobStatus) {
    println!(
        "{:?}: проверено {} из {:?} (не изменились {}, подписаны Microsoft {}), внутри архивов {}, пропущено {}, находок {}",
        j.state, j.scanned, j.total, j.unchanged, j.genuine, j.inside, j.skipped, j.findings_total
    );
    for (path, why) in &j.unchecked_archives {
        println!("  не полностью: {} — {why}", path.display());
    }
    for (path, why) in &j.skipped_files {
        println!("  пропущено: {} — {why}", path.display());
    }
    println!("  необычных: {}, названы {}", j.notes_total, j.notes.len());
    for (path, why) in &j.notes {
        println!("  необычное: {} — {why}", path.display());
    }
    for f in &j.findings {
        let (d, m) = f.report.detection_ratio();
        println!("  {d}/{m}  {}", f.path.display());
        for r in f.report.results.iter().filter(|r| r.detected()) {
            println!("        {:?}: {:?}", r.module, r.verdict);
        }
        if let Some(a) = &f.report.archive {
            println!("        {}", a.summary());
        }
    }
}

fn wait_job(pipe: &mut std::fs::File) -> anyhow::Result<()> {
    let started = std::time::Instant::now();
    let mut id = 100;
    loop {
        std::thread::sleep(Duration::from_secs(2));
        id += 1;
        if let ResponseBody::ScanJob(Some(j)) = body(call(pipe, id, ClientRequest::GetScanJob)?)? {
            if !j.state.is_active() {
                print_job(&j);
                println!("время: {:.1} с", started.elapsed().as_secs_f32());
                return Ok(());
            }
            println!("  … {:?} {} из {:?} (найдено {})", j.state, j.scanned, j.total, j.listed);
        }
    }
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut pipe = std::fs::OpenOptions::new().read(true).write(true).open(ipc::PIPE_NAME)?;
    body(call(&mut pipe, 1, ClientRequest::Hello { protocol_version: PROTOCOL_VERSION, client_version: "ipc_scan".into(), language: None })?)?;

    match args.first().map(String::as_str) {
        Some("info") => {
            if let ResponseBody::ScannerInfo(info) = body(call(&mut pipe, 2, ClientRequest::GetScannerInfo)?)? {
                for m in info {
                    println!("{:?}: {:?}", m.module, m.state);
                }
            }
        }
        Some("update-feeds") => println!("{:?}", body(call(&mut pipe, 2, ClientRequest::UpdateFeedsNow)?)?),
        Some("file") => {
            let path = args.get(1).ok_or_else(|| anyhow::anyhow!("нужен путь"))?;
            let started = std::time::Instant::now();
            if let ResponseBody::ScanReport(r) = body(call(&mut pipe, 2, ClientRequest::ScanFile { path: path.into() })?)? {
                let (d, m) = r.detection_ratio();
                println!("{d}/{m}  sha256 {}  ({:.2} с)", r.sha256, started.elapsed().as_secs_f32());
                for x in &r.results {
                    println!("  {:?}: {:?}  [{}]", x.module, x.verdict, x.db_version.clone().unwrap_or_default());
                }
                if let Some(a) = &r.archive {
                    println!("  {}", a.summary());
                }
            }
        }
        Some("folder") | Some("quick") | Some("full") => {
            let target = match args[0].as_str() {
                "quick" => ScanTarget::Quick,
                "full" => ScanTarget::Full,
                _ => ScanTarget::Path(args.get(1).ok_or_else(|| anyhow::anyhow!("нужен путь"))?.into()),
            };
            body(call(&mut pipe, 2, ClientRequest::StartScan { target })?)?;
            wait_job(&mut pipe)?;
        }
        Some("cancel") => println!("{:?}", body(call(&mut pipe, 2, ClientRequest::CancelScan)?)?),
        Some("quarantine") => {
            let path = args.get(1).ok_or_else(|| anyhow::anyhow!("нужен путь"))?;
            println!("{:?}", body(call(&mut pipe, 2, ClientRequest::QuarantineFile { path: path.into(), alert_id: None })?)?);
        }
        Some("qlist") => {
            if let ResponseBody::Quarantine(list) = body(call(&mut pipe, 2, ClientRequest::ListQuarantine)?)? {
                for e in list {
                    println!("{}  {}  {:?}  by {:?}  restored {:?}", e.id, e.original_path.display(), e.reason, e.quarantined_by, e.restored_at);
                }
            }
        }
        Some(cmd @ ("restore" | "delete")) => {
            let id = args.get(1).ok_or_else(|| anyhow::anyhow!("нужен id"))?.parse()?;
            let req = if cmd == "restore" { ClientRequest::RestoreQuarantine { id } } else { ClientRequest::DeleteQuarantine { id } };
            println!("{:?}", body(call(&mut pipe, 2, req)?));
        }
        Some("vt") => {
            let hex = args.get(1).ok_or_else(|| anyhow::anyhow!("нужен sha256"))?;
            let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16)).collect::<Result<_, _>>()?;
            let sha256 = heimdall_core::Sha256(bytes.try_into().map_err(|_| anyhow::anyhow!("нужно 64 hex-символа"))?);
            println!("{:?}", body(call(&mut pipe, 2, ClientRequest::VtCheckHash { sha256 })?));
        }
        Some("alerts") => {
            if let ResponseBody::Alerts(list) = body(call(&mut pipe, 2, ClientRequest::ListAlerts { since: None, limit: 5 })?)? {
                for a in list {
                    println!("[{:?}] {} (PID {:?}) {:?} @{}\n  {}", a.severity, a.title, a.pid, a.actions, a.last_seen.0, a.details.replace('\n', "\n  "));
                }
            }
        }
        Some("history") => {
            if let ResponseBody::ScanHistory(list) = body(call(&mut pipe, 2, ClientRequest::ListScanHistory)?)? {
                for j in list {
                    let took = j.finished_at.map_or(0, |t| (t.0 - j.started_at.0) / 1000);
                    println!("== {} {:?}, {took} с", j.started_at.to_utc_string(), j.target);
                    print_job(&j);
                }
            }
        }
        Some("status") => {
            if let ResponseBody::Status(st) = body(call(&mut pipe, 2, ClientRequest::GetStatus)?)? {
                println!("карантин: {}, VT: {:?}", st.quarantine_items, st.vt);
                println!("защита активна: {}, на лету: {:?}", st.protection_active, st.realtime);
                println!("изменений автозагрузки: {}, служба запущена: {}", st.baseline_changes, st.started_at.0);
            }
        }
        _ => anyhow::bail!("команды: info | update-feeds | file | folder | quick | full | cancel | quarantine | qlist | restore | delete | vt | status | history | alerts"),
    }
    Ok(())
}
