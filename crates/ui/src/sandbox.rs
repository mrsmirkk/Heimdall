//! Песочница Windows (фича `sandbox`): запуск образца в одноразовой ВМ от имени
//! пользователя.
//!
//! Конфигурация `.wsb` закрывает всё лишнее: сеть, буфер обмена, принтеры,
//! микрофон, камеру и vGPU. Папка с образцом монтируется **только для чтения**;
//! на хосте образец лежит как `sample.bin` (не запустится двойным кликом)
//! и копируется внутрь песочницы под исходным расширением уже при входе.
//! Наблюдения автоматически не собираются: доступной на запись папки, через
//! которую образец мог бы что-то передать на хост, нет.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime};

use heimdall_core::sandbox::{SandboxError, SandboxNetwork, SandboxReport, SandboxRequest, SandboxRunner};
use heimdall_core::{Sha256, Timestamp};
use sha2::Digest;

use heimdall_core::i18n::t;
use heimdall_core::tr;
/// Если клиент песочницы завершился так быстро, это запускатель: сама ВМ
/// продолжает работать, и время её жизни мы не контролируем.
const LAUNCHER_EXIT: Duration = Duration::from_secs(15);
/// Старые папки запусков удаляются при следующем запуске.
const STALE_CASE: Duration = Duration::from_secs(6 * 3600);

pub struct WindowsSandboxRunner {
    work_dir: PathBuf,
}

impl WindowsSandboxRunner {
    /// `%LOCALAPPDATA%\Heimdall\sandbox`.
    pub fn new() -> Self {
        let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        Self { work_dir: base.join("Heimdall").join("sandbox") }
    }

    fn exe() -> PathBuf {
        let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
        root.join("System32").join("WindowsSandbox.exe")
    }

    fn remove_stale_cases(&self) {
        let Ok(dir) = std::fs::read_dir(&self.work_dir) else { return };
        for entry in dir.flatten() {
            let old = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| SystemTime::now().duration_since(t).ok())
                .is_some_and(|age| age > STALE_CASE);
            if old {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
}

/// Расширение образца для запуска внутри песочницы: только `[a-z0-9]`, до 8 символов.
/// Строка запуска собирается из него, поэтому ничего другого туда не попадает.
pub fn safe_extension(path: &Path) -> String {
    let ext: String = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    if ext.is_empty() { "exe".into() } else { ext }
}

/// Минимальное экранирование для текстовых узлов XML.
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

/// Конфигурация `.wsb`: всё лишнее выключено, папка образца только для чтения.
pub fn render_wsb(sample_dir: &Path, ext: &str, network: SandboxNetwork) -> String {
    let net = match network {
        SandboxNetwork::Disabled => "Disable",
        SandboxNetwork::Enabled => "Enable",
    };
    // Образец копируется на рабочий стол песочницы и открывается по ассоциации
    // (exe, msi, js, ps1…) — так же, как его открыл бы пользователь.
    let target = format!(r#""%USERPROFILE%\Desktop\sample.{ext}""#);
    let command = format!(r#"cmd.exe /c copy /y C:\Sample\sample.bin {target} &amp; start "" {target}"#);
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
    <Command>{command}</Command>
  </LogonCommand>
</Configuration>
"#,
        host = xml_escape(&sample_dir.to_string_lossy()),
    )
}

/// Копирует образец, считая SHA-256 по дороге.
fn copy_hashed(src: &Path, dst: &Path) -> std::io::Result<Sha256> {
    let mut input = std::fs::File::open(src)?;
    let mut out = std::fs::File::create(dst)?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    out.sync_all()?;
    Ok(Sha256(hasher.finalize().into()))
}

impl SandboxRunner for WindowsSandboxRunner {
    fn name(&self) -> &'static str {
        t("Песочница Windows", "Windows Sandbox")
    }

    fn is_available(&self) -> Result<(), SandboxError> {
        if Self::exe().exists() {
            Ok(())
        } else {
            Err(SandboxError::Unavailable(
                t("компонент «Песочница Windows» не включён (Windows Pro/Enterprise: \
                 «Включение или отключение компонентов Windows»)", "the Windows Sandbox feature is not enabled (Windows Pro/Enterprise: \"Turn Windows features on or off\")")
                    .into(),
            ))
        }
    }

    fn run(&self, req: &SandboxRequest) -> Result<SandboxReport, SandboxError> {
        self.is_available()?;
        self.remove_stale_cases();
        let case_dir = self.work_dir.join(format!("{}-{}", &req.sha256.to_string()[..16], Timestamp::now().0));
        let sample_dir = case_dir.join("sample");
        std::fs::create_dir_all(&sample_dir)?;

        let copied = copy_hashed(&req.sample, &sample_dir.join("sample.bin"))?;
        if copied != req.sha256 {
            let _ = std::fs::remove_dir_all(&case_dir);
            return Err(SandboxError::Setup(t("файл изменился после проверки — проверьте его заново", "the file changed after the scan: scan it again").into()));
        }
        let wsb_path = case_dir.join("heimdall.wsb");
        std::fs::write(&wsb_path, render_wsb(&sample_dir, &safe_extension(&req.sample), req.network))?;

        let started_at = Timestamp::now();
        let begin = Instant::now();
        let mut child = Command::new(Self::exe()).arg(&wsb_path).spawn().map_err(|e| SandboxError::Launch(e.to_string()))?;
        let mut timed_out = false;
        let exited_early = loop {
            if child.try_wait()?.is_some() {
                break begin.elapsed() < LAUNCHER_EXIT;
            }
            if begin.elapsed() >= req.timeout {
                timed_out = true;
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
            std::thread::sleep(Duration::from_millis(500));
        };

        let mut observations = vec![
            tr!("Сеть: {}", "Network: {}", if req.network == SandboxNetwork::Disabled { t("отключена", "disabled") } else { t("включена", "enabled") }),
            t("Папка с образцом смонтирована только для чтения; после закрытия окна всё внутри песочницы удаляется", "The sample folder is mounted read-only; everything inside the sandbox is deleted when the window closes").into(),
            t("Поведение автоматически не записывается — наблюдения делаются в окне песочницы", "Behavior is not recorded automatically; observe it in the sandbox window").into(),
        ];
        if exited_early {
            // Новые версии Windows запускают ВМ отдельным процессом; папку не трогаем,
            // пока песочница может её использовать (удалится при следующем запуске).
            observations.push(t("Песочница запущена; закройте её окно, когда закончите", "The sandbox is running; close its window when you are done").into());
        } else {
            let _ = std::fs::remove_dir_all(&case_dir);
        }
        if timed_out {
            observations.push(tr!("Песочница закрыта по таймауту ({} мин)", "The sandbox was closed after a timeout ({} min)", req.timeout.as_secs() / 60));
        }
        Ok(SandboxReport { sha256: req.sha256, started_at, finished_at: Timestamp::now(), timed_out, observations })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wsb_is_locked_down_and_escaped() {
        let xml = render_wsb(Path::new(r"C:\Data\a&b<c>"), "exe", SandboxNetwork::Disabled);
        for tag in ["Networking", "ClipboardRedirection", "PrinterRedirection", "AudioInput", "VideoInput", "VGpu"] {
            assert!(xml.contains(&format!("<{tag}>Disable</{tag}>")), "{tag}");
        }
        assert!(xml.contains("<ReadOnly>true</ReadOnly>"));
        assert!(xml.contains(r"C:\Data\a&amp;b&lt;c&gt;"));
        assert!(xml.contains(r#"sample.exe""#));
        assert_eq!(xml.matches("<MappedFolder>").count(), 1, "единственная папка, и та только для чтения");
    }

    #[test]
    fn extension_cannot_inject_commands() {
        assert_eq!(safe_extension(Path::new(r"C:\x\a.EXE")), "exe");
        assert_eq!(safe_extension(Path::new(r"C:\x\a.ps1")), "ps1");
        assert_eq!(safe_extension(Path::new(r#"C:\x\a.e"x&calc"#)), "excalc");
        assert_eq!(safe_extension(Path::new(r"C:\x\noext")), "exe");
        assert_eq!(safe_extension(Path::new(r"C:\x\a.verylongextension")), "verylong");
    }

    #[test]
    fn copy_verifies_hash() {
        let dir = std::env::temp_dir().join(format!("heimdall-sbx-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.exe"), b"MZ test").unwrap();
        let sha = copy_hashed(&dir.join("a.exe"), &dir.join("sample.bin")).unwrap();
        assert_eq!(sha, Sha256(sha2::Sha256::digest(b"MZ test").into()));
        assert_eq!(std::fs::read(dir.join("sample.bin")).unwrap(), b"MZ test");
        let _ = std::fs::remove_dir_all(dir);
    }
}
