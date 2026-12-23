//! ClamAV через уже запущенный `clamd` (протокол INSTREAM по TCP).
//!
//! `clamscan` на каждый файл заново грузит базы (десятки секунд), поэтому
//! используем демон ClamAV, если пользователь его поставил. Адрес — только
//! loopback: содержимое файлов не должно покидать машину.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use heimdall_core::scan::ModuleVerdict;

use heimdall_core::i18n::t;
use heimdall_core::tr;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
const IO_TIMEOUT: Duration = Duration::from_secs(60);
/// Кусок потока; `StreamMaxLength` clamd по умолчанию — 25 МБ на весь файл.
const CHUNK: usize = 64 * 1024;
const MAX_REPLY: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamdError {
    /// Адрес не loopback или не разобран.
    BadAddress(String),
    NotRunning,
    Io(String),
}

impl std::fmt::Display for ClamdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadAddress(a) => write!(f, "{}", tr!("адрес clamd «{a}» не loopback: файлы не отправляются по сети", "clamd address \"{a}\" is not loopback: files are not sent over the network")),
            Self::NotRunning => f.write_str(t("clamd не запущен", "clamd is not running")),
            Self::Io(e) => write!(f, "clamd: {e}"),
        }
    }
}

fn parse_loopback(addr: &str) -> Result<SocketAddr, ClamdError> {
    let sa: SocketAddr = addr.parse().map_err(|_| ClamdError::BadAddress(addr.to_owned()))?;
    if sa.ip().is_loopback() { Ok(sa) } else { Err(ClamdError::BadAddress(addr.to_owned())) }
}

fn connect(addr: &str) -> Result<TcpStream, ClamdError> {
    let sa = parse_loopback(addr)?;
    let s = TcpStream::connect_timeout(&sa, CONNECT_TIMEOUT).map_err(|_| ClamdError::NotRunning)?;
    s.set_read_timeout(Some(IO_TIMEOUT)).map_err(|e| ClamdError::Io(e.to_string()))?;
    s.set_write_timeout(Some(IO_TIMEOUT)).map_err(|e| ClamdError::Io(e.to_string()))?;
    Ok(s)
}

fn read_reply(s: &mut TcpStream) -> Result<String, ClamdError> {
    let mut buf = Vec::new();
    s.take(MAX_REPLY).read_to_end(&mut buf).map_err(|e| ClamdError::Io(e.to_string()))?;
    Ok(String::from_utf8_lossy(&buf).trim_end_matches(['\0', '\n']).trim().to_owned())
}

/// Версия ClamAV и баз (`ClamAV 1.4.1/27490/...`) — заодно проверка доступности.
pub fn version(addr: &str) -> Result<String, ClamdError> {
    let mut s = connect(addr)?;
    s.write_all(b"zVERSION\0").map_err(|e| ClamdError::Io(e.to_string()))?;
    read_reply(&mut s)
}

pub fn scan(addr: &str, data: &[u8]) -> Result<ModuleVerdict, ClamdError> {
    let mut s = connect(addr)?;
    let io = |e: std::io::Error| ClamdError::Io(e.to_string());
    s.write_all(b"zINSTREAM\0").map_err(io)?;
    for chunk in data.chunks(CHUNK) {
        s.write_all(&(chunk.len() as u32).to_be_bytes()).map_err(io)?;
        s.write_all(chunk).map_err(io)?;
    }
    s.write_all(&0u32.to_be_bytes()).map_err(io)?;
    Ok(parse_reply(&read_reply(&mut s)?))
}

/// `stream: OK` / `stream: Win.Test.EICAR_HDB-1 FOUND` / `INSTREAM size limit exceeded. ERROR`.
fn parse_reply(reply: &str) -> ModuleVerdict {
    let body = reply.strip_prefix("stream:").map_or(reply, str::trim);
    if body == "OK" {
        ModuleVerdict::Clean
    } else if let Some(name) = body.strip_suffix(" FOUND") {
        ModuleVerdict::Detected { name: name.trim().to_owned(), details: Vec::new() }
    } else {
        ModuleVerdict::Error { message: body.trim_end_matches(" ERROR").to_owned() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn non_loopback_address_is_refused() {
        assert!(matches!(scan("192.0.2.10:3310", b"x"), Err(ClamdError::BadAddress(_))));
        assert!(matches!(scan("clamd.example:3310", b"x"), Err(ClamdError::BadAddress(_))));
    }

    #[test]
    fn replies_are_parsed() {
        assert_eq!(parse_reply("stream: OK"), ModuleVerdict::Clean);
        assert_eq!(
            parse_reply("stream: Win.Test.EICAR_HDB-1 FOUND"),
            ModuleVerdict::Detected { name: "Win.Test.EICAR_HDB-1".into(), details: vec![] }
        );
        assert!(matches!(parse_reply("INSTREAM size limit exceeded. ERROR"), ModuleVerdict::Error { .. }));
    }

    /// Поддельный clamd: принимает поток кусками и отвечает по содержимому.
    #[test]
    fn instream_protocol_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            let mut cmd = [0u8; 10];
            c.read_exact(&mut cmd).unwrap();
            assert_eq!(&cmd, b"zINSTREAM\0");
            let mut data = Vec::new();
            loop {
                let mut len = [0u8; 4];
                c.read_exact(&mut len).unwrap();
                let len = u32::from_be_bytes(len) as usize;
                if len == 0 {
                    break;
                }
                let mut chunk = vec![0u8; len];
                c.read_exact(&mut chunk).unwrap();
                data.extend(chunk);
            }
            let reply: &[u8] = if data.windows(5).any(|w| w == b"EICAR") { b"stream: Eicar-Signature FOUND\0" } else { b"stream: OK\0" };
            c.write_all(reply).unwrap();
        });
        let data = [vec![b'a'; CHUNK + 10], b"EICAR".to_vec()].concat();
        let verdict = scan(&addr, &data).unwrap();
        server.join().unwrap();
        assert_eq!(verdict, ModuleVerdict::Detected { name: "Eicar-Signature".into(), details: vec![] });
    }
}
