//! Отладочный IPC-клиент: `cargo run -p heimdall-daemon --example ipc_ping`
//! (демон должен быть запущен: `heimdalld --console`).
//!
//! Проверяет рукопожатие, статус, снимки процессов/сети/автозагрузки/фаервола
//! и разграничение прав: обычному пользователю карантин недоступен, а действие
//! над чужим процессом (PID 4 — System) отклоняется. Из повышенной консоли
//! дополнительно проверяется путь администратора: блокировка и снятие блокировки
//! документационной подсети 203.0.113.0/24 (TEST-NET-3, в интернете не маршрутизируется).

use std::io::{Read, Write};

use heimdall_core::ipc::{self, ClientRequest, DaemonMessage, ProcessAction, RequestEnvelope, ResponseBody, PROTOCOL_VERSION};

fn call(pipe: &mut std::fs::File, id: u64, request: ClientRequest) -> anyhow::Result<DaemonMessage> {
    pipe.write_all(&ipc::encode_frame(&RequestEnvelope { id, request })?)?;
    let mut header = [0u8; ipc::FRAME_HEADER_LEN];
    pipe.read_exact(&mut header)?;
    let mut body = vec![0u8; ipc::decode_frame_len(header)?];
    pipe.read_exact(&mut body)?;
    Ok(ipc::decode_body(&body)?)
}

fn ok(msg: DaemonMessage) -> Option<ResponseBody> {
    match msg {
        DaemonMessage::Response { result: Ok(body), .. } => Some(body),
        other => {
            println!("                 {other:?}");
            None
        }
    }
}

fn main() -> anyhow::Result<()> {
    let mut pipe = std::fs::OpenOptions::new().read(true).write(true).open(ipc::PIPE_NAME)?;
    let hello = ClientRequest::Hello { protocol_version: PROTOCOL_VERSION, client_version: "ipc_ping".into(), language: None };
    println!("Hello          → {:?}", call(&mut pipe, 1, hello)?);

    if let Some(ResponseBody::Status(s)) = ok(call(&mut pipe, 2, ClientRequest::GetStatus)?) {
        println!(
            "GetStatus      → v{}, алертов: {}, изменений автозагрузки: {}, RAM демона: {} МБ, БД: {} КБ",
            s.daemon_version,
            s.unacknowledged_alerts,
            s.baseline_changes,
            s.resources.memory_bytes / 1024 / 1024,
            s.resources.disk_bytes / 1024
        );
        println!("                 самозащита: {:?}", s.self_protection);
        if let Some(ResponseBody::Alerts(alerts)) = ok(call(&mut pipe, 40, ClientRequest::ListAlerts { since: None, limit: 8 })?) {
            for a in alerts {
                println!("                 [{:?}] {:?} {} — {}", a.severity, a.kind, a.title, a.details);
            }
        }
        for f in s.feeds {
            let applied = f.last_success.map_or_else(|| "никогда".into(), |t| t.to_utc_string());
            println!("                 {:<24} записей: {:>6}  обновлён: {applied}  ошибка: {:?}", f.source_id, f.item_count, f.last_error);
        }
    }

    if let Some(ResponseBody::Processes(mut rows)) = ok(call(&mut pipe, 3, ClientRequest::ListProcesses)?) {
        let with_path = rows.iter().filter(|r| r.info.exe_path.is_some()).count();
        let hashed = rows.iter().filter(|r| r.info.sha256.is_some()).count();
        println!("ListProcesses  → {} процессов, с путём: {with_path}, проанализировано: {hashed}", rows.len());
        rows.sort_by_key(|r| std::cmp::Reverse(r.risk_score));
        for r in rows.iter().take(5) {
            println!(
                "                 {:>3} баллов  pid {:<6} {:<28} {:?}",
                r.risk_score, r.info.pid, r.info.name, r.info.signature
            );
        }
        // Прозрачность: за что начислены баллы самому «рискованному» процессу.
        if let Some(top) = rows.first().filter(|r| r.risk_score > 0)
            && let Some(ResponseBody::ProcessDetails(d)) =
                ok(call(&mut pipe, 30, ClientRequest::GetProcessDetails { pid: top.info.pid })?)
        {
            for h in &d.assessment.hits {
                println!("                   +{} {} {:?}", h.points, h.title, h.evidence);
            }
        }
    }
    if let Some(ResponseBody::Connections(c)) = ok(call(&mut pipe, 4, ClientRequest::ListConnections)?) {
        let est = c.iter().filter(|e| e.is_outbound() && e.remote_is_public()).count();
        println!("ListConnections→ {} сокетов, исходящих на публичные адреса: {est}", c.len());
    }
    if let Some(ResponseBody::Baseline(d)) = ok(call(&mut pipe, 5, ClientRequest::GetBaselineDiff)?) {
        println!("GetBaselineDiff→ {} изменений относительно эталона", d.len());
    }
    if let Some(ResponseBody::FirewallRules(r)) = ok(call(&mut pipe, 6, ClientRequest::ListFirewallRules)?) {
        let active = r.iter().filter(|x| x.active).count();
        println!("ListFirewall   → {} правил, установлено в WFP: {active}", r.len());
    }

    // Админский запрос без последствий: архива нет, импортировать нечего.
    let import = ClientRequest::ImportFeedFile { source_id: "feodo-ip".into(), path: r"C:\nonexistent\bundle.zip".into() };
    println!("ImportBundle   → {:?}", call(&mut pipe, 7, import)?);
    let freeze_system = ClientRequest::ProcessAction { pid: 4, action: ProcessAction::Freeze };
    println!("Freeze(PID 4)  → {:?}", call(&mut pipe, 8, freeze_system)?);

    let net: std::net::IpAddr = "203.0.113.0".parse()?;
    let block = ClientRequest::BlockRemote { ip: net, prefix: Some(24) };
    println!("Block TEST-NET → {:?}", call(&mut pipe, 9, block)?);
    if let Some(ResponseBody::FirewallRules(r)) = ok(call(&mut pipe, 10, ClientRequest::ListFirewallRules)?) {
        for rule in r.iter().filter(|x| x.remote == net) {
            println!("                 {}/{} активно в WFP: {}", rule.remote, rule.prefix, rule.active);
        }
    }
    let unblock = ClientRequest::UnblockRemote { ip: net, prefix: Some(24) };
    println!("Unblock        → {:?}", call(&mut pipe, 11, unblock)?);
    Ok(())
}
