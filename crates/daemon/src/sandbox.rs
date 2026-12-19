//! Этап 3 (фича `sandbox`): `SandboxRunner` для Windows Sandbox.
//!
//! Важно: Windows Sandbox — приложение пользовательской сессии; из службы
//! (Session 0) его нельзя запустить напрямую. Демон готовит `.wsb` и папку с
//! образцом, а запуск выполняет либо UI, либо демон через
//! `WTSQueryUserToken` + `CreateProcessAsUserW` в активной сессии.

// Подключается к IPC (`ClientRequest::RunInSandbox`) на этапе 3.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use heimdall_core::sandbox::{SandboxError, SandboxNetwork, SandboxReport, SandboxRequest, SandboxRunner};
use heimdall_core::Timestamp;

pub struct WindowsSandboxRunner {
    work_dir: PathBuf,
}

impl WindowsSandboxRunner {
    pub fn new(work_dir: PathBuf) -> Self {
        Self { work_dir }
    }

    fn exe() -> PathBuf {
        let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
        root.join("System32").join("WindowsSandbox.exe")
    }
}

/// Минимальное экранирование для текстовых узлов XML.
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

/// Генерирует конфигурацию `.wsb`: всё лишнее выключено, образец смонтирован только для чтения.
pub fn render_wsb(sample_dir: &Path, sample_name: &str, args: &[String], network: SandboxNetwork) -> String {
    let net = match network {
        SandboxNetwork::Disabled => "Disable",
        SandboxNetwork::Enabled => "Enable",
    };
    let mut command = format!(r"C:\Sample\{sample_name}");
    for a in args {
        command.push(' ');
        command.push_str(a);
    }
    format!(
        r#"<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>{net}</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{host}</HostFolder>
      <SandboxFolder>C:\Sample</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>{cmd}</Command>
  </LogonCommand>
</Configuration>
"#,
        host = xml_escape(&sample_dir.to_string_lossy()),
        cmd = xml_escape(&command),
    )
}

impl SandboxRunner for WindowsSandboxRunner {
    fn name(&self) -> &'static str {
        "Windows Sandbox"
    }

    fn is_available(&self) -> Result<(), SandboxError> {
        if Self::exe().exists() {
            Ok(())
        } else {
            Err(SandboxError::Unavailable(
                "компонент «Песочница Windows» не включён (нужна редакция Pro/Enterprise)".into(),
            ))
        }
    }

    fn run(&self, req: &SandboxRequest) -> Result<SandboxReport, SandboxError> {
        self.is_available()?;
        let case_dir = self.work_dir.join(req.sha256.to_string());
        let sample_dir = case_dir.join("sample");
        std::fs::create_dir_all(&sample_dir)?;
        // Имя образца — по хешу: исходное имя может содержать что угодно.
        let sample_name = format!("{}.bin.exe", &req.sha256.to_string()[..16]);
        std::fs::copy(&req.sample, sample_dir.join(&sample_name))?;

        let wsb_path = case_dir.join("heimdall.wsb");
        std::fs::write(&wsb_path, render_wsb(&sample_dir, &sample_name, &req.arguments, req.network))?;

        let started_at = Timestamp::now();
        let begin = Instant::now();
        let mut child = Command::new(Self::exe())
            .arg(&wsb_path)
            .spawn()
            .map_err(|e| SandboxError::Launch(e.to_string()))?;
        let mut timed_out = false;
        loop {
            if child.try_wait()?.is_some() {
                break;
            }
            if begin.elapsed() >= req.timeout {
                timed_out = true;
                let _ = child.kill();
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        Ok(SandboxReport {
            sha256: req.sha256,
            started_at,
            finished_at: Timestamp::now(),
            timed_out,
            observations: vec!["Сбор отчёта из песочницы будет реализован на этапе 3".into()],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wsb_is_locked_down_and_escaped() {
        let xml = render_wsb(Path::new(r"C:\Data\a&b"), "x.exe", &["<arg>".into()], SandboxNetwork::Disabled);
        assert!(xml.contains("<Networking>Disable</Networking>"));
        assert!(xml.contains("<ReadOnly>true</ReadOnly>"));
        assert!(xml.contains(r"C:\Data\a&amp;b"));
        assert!(xml.contains("&lt;arg&gt;"));
    }
}
