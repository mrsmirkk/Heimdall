//! Общие эвристики: маскировка, подпись, упаковка, закрепление, разведка, YARA.

use super::{
    RuleCategory, RuleHit, ScoringContext, is_user_writable_location, strip_drive, Rule,
};
use crate::process::SignatureStatus;

use crate::i18n::t;
use crate::tr;
const SYS32: &str = r"\windows\system32\";
const SYSWOW64: &str = r"\windows\syswow64\";
const WINDIR: &str = r"\windows\";

/// Системные бинарники и каталоги, где они легитимно живут.
const SYSTEM_BINARIES: &[(&str, &[&str])] = &[
    ("svchost.exe", &[SYS32, SYSWOW64]),
    ("lsass.exe", &[SYS32]),
    ("csrss.exe", &[SYS32]),
    ("smss.exe", &[SYS32]),
    ("wininit.exe", &[SYS32]),
    ("winlogon.exe", &[SYS32]),
    ("services.exe", &[SYS32]),
    ("spoolsv.exe", &[SYS32]),
    ("lsm.exe", &[SYS32]),
    ("taskhost.exe", &[SYS32]),
    ("taskhostw.exe", &[SYS32]),
    ("sihost.exe", &[SYS32]),
    ("dllhost.exe", &[SYS32, SYSWOW64]),
    ("conhost.exe", &[SYS32]),
    ("rundll32.exe", &[SYS32, SYSWOW64]),
    ("ctfmon.exe", &[SYS32, SYSWOW64]),
    ("runtimebroker.exe", &[SYS32]),
    ("searchindexer.exe", &[SYS32]),
    ("wmiprvse.exe", &[r"\windows\system32\wbem\", r"\windows\syswow64\wbem\"]),
    ("explorer.exe", &[WINDIR, SYSWOW64]),
];

fn file_name(normalized: &str) -> &str {
    normalized.rsplit('\\').next().unwrap_or(normalized)
}

/// Файл лежит *непосредственно* в одном из каталогов (без подкаталогов).
fn directly_in(normalized: &str, dirs: &[&str]) -> bool {
    let p = strip_drive(normalized);
    dirs.iter().any(|d| p.strip_prefix(d).is_some_and(|rest| !rest.contains('\\')))
}

fn signed_by_microsoft(sig: &SignatureStatus) -> bool {
    matches!(sig, SignatureStatus::Valid { signer } if signer.to_ascii_lowercase().contains("microsoft"))
}

// ─────────────── Маскировка под системное имя ───────────────

/// `svchost.exe` вне `System32`/`SysWOW64`. Из пользовательских каталогов — больше баллов.
pub struct SystemNameMasqueradeRule;

impl SystemNameMasqueradeRule {
    pub const ID: &'static str = "masquerade.system-name";
}

impl Rule for SystemNameMasqueradeRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn evaluate(&self, ctx: &ScoringContext<'_>) -> Option<RuleHit> {
        let path = ctx.normalized_path()?;
        let name = file_name(&path);
        let (_, dirs) = SYSTEM_BINARIES.iter().find(|(n, _)| *n == name)?;
        if directly_in(&path, dirs) {
            return None;
        }
        let (points, title) = if is_user_writable_location(&path) {
            (45, t("Системное имя запущено из пользовательского каталога", "System process name running from a user folder"))
        } else {
            (30, t("Системное имя запущено из нестандартного каталога", "System process name running from an unusual folder"))
        };
        let expected = dirs.iter().map(|d| format!("%SystemDrive%{d}")).collect::<Vec<_>>().join(", ");
        Some(
            RuleHit::new(Self::ID, RuleCategory::Masquerade, points, title)
                .evidence(tr!("Имя: {name}", "Name: {name}"))
                .evidence(tr!("Фактический путь: {}", "Actual path: {}", ctx.process.exe_path.as_ref()?.display()))
                .evidence(tr!("Ожидаемое расположение: {expected}", "Expected location: {expected}")),
        )
    }
}

// ─────────────── Тайпсквоттинг системных имён ───────────────

/// `svch0st.exe`, `scvhost.exe`, `lsasss.exe` — расстояние Дамерау–Левенштейна 1
/// до системного имени (сравнивается основа без `.exe`, не короче 5 символов).
pub struct TyposquatSystemNameRule;

impl TyposquatSystemNameRule {
    pub const ID: &'static str = "masquerade.typosquat";
}

impl Rule for TyposquatSystemNameRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn evaluate(&self, ctx: &ScoringContext<'_>) -> Option<RuleHit> {
        if signed_by_microsoft(&ctx.process.signature) {
            return None;
        }
        let name = ctx.process.name.to_lowercase();
        let stem = name.strip_suffix(".exe")?;
        if SYSTEM_BINARIES.iter().any(|(n, _)| *n == name) {
            return None; // точное совпадение — забота SystemNameMasqueradeRule
        }
        let target = SYSTEM_BINARIES.iter().map(|(n, _)| n.trim_end_matches(".exe")).find(|sys| {
            sys.len() >= 5 && osa_distance(stem.as_bytes(), sys.as_bytes()) == 1
        })?;
        Some(
            RuleHit::new(Self::ID, RuleCategory::Masquerade, 35, t("Имя почти совпадает с системным процессом", "Name closely resembles a system process"))
                .evidence(tr!("Имя: {name}", "Name: {name}"))
                .evidence(tr!("Похоже на: {target}.exe", "Resembles: {target}.exe")),
        )
    }
}

/// Optimal String Alignment distance (Левенштейн + перестановка соседних символов).
fn osa_distance(a: &[u8], b: &[u8]) -> usize {
    if a.len().abs_diff(b.len()) > 1 {
        return usize::MAX; // нас интересует только расстояние ≤ 1
    }
    let (n, m) = (a.len(), b.len());
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            d[i][j] = (d[i - 1][j] + 1).min(d[i][j - 1] + 1).min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
            }
        }
    }
    d[n][m]
}

// ─────────────── Нет подписи + мгновенный выход в сеть ───────────────

pub struct UnsignedEarlyNetworkRule;

impl UnsignedEarlyNetworkRule {
    pub const ID: &'static str = "signature.unsigned-early-network";
}

impl Rule for UnsignedEarlyNetworkRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn evaluate(&self, ctx: &ScoringContext<'_>) -> Option<RuleHit> {
        let invalid_reason = match &ctx.process.signature {
            SignatureStatus::Unsigned => None,
            SignatureStatus::Invalid { reason } => Some(reason.as_str()),
            SignatureStatus::Valid { .. } | SignatureStatus::Unknown => return None,
        };
        let window = std::time::Duration::from_secs(ctx.config.unsigned_network_window_secs);
        let early = ctx.process.started_at.and_then(|start| {
            ctx.public_outbound()
                .filter_map(|c| c.first_seen.duration_since(start).map(|d| (c, d)))
                .filter(|(_, d)| *d <= window)
                .min_by_key(|(_, d)| *d)
        });

        let hit = match (invalid_reason, early) {
            (None, None) => return None,
            (Some(reason), None) => {
                RuleHit::new(Self::ID, RuleCategory::Signature, 15, t("Недействительная цифровая подпись", "Invalid digital signature"))
                    .evidence(tr!("Причина: {reason}", "Reason: {reason}"))
            }
            (reason, Some((conn, delay))) => {
                let (points, title) = match reason {
                    Some(_) => (35, t("Недействительная подпись и выход в сеть сразу после запуска", "Invalid signature and network access right after start")),
                    None => (20, t("Неподписанный файл вышел в сеть сразу после запуска", "Unsigned file accessed the network right after start")),
                };
                let mut hit = RuleHit::new(Self::ID, RuleCategory::Signature, points, title);
                if let Some(remote) = conn.remote {
                    hit = hit.evidence(tr!("Соединение: {remote} через {} мс после старта", "Connection: {remote} {} ms after start", delay.as_millis()));
                }
                if let Some(r) = reason {
                    hit = hit.evidence(tr!("Причина недействительности: {r}", "Why it is invalid: {r}"));
                }
                hit
            }
        };
        Some(hit)
    }
}

// ─────────────── Высокая энтропия / упаковщик ───────────────

pub struct HighEntropyRule;

impl HighEntropyRule {
    pub const ID: &'static str = "packing.high-entropy";
}

const PACKER_SECTIONS: &[&str] =
    &["upx0", "upx1", "upx2", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1", ".enigma1", ".mpress1", ".petite"];

impl Rule for HighEntropyRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn evaluate(&self, ctx: &ScoringContext<'_>) -> Option<RuleHit> {
        let file = ctx.file?;
        let threshold = ctx.config.entropy_threshold;
        let mut points = 0;
        let mut evidence = Vec::new();

        if let Some(e) = file.entropy.filter(|&e| e >= threshold) {
            points += if e >= 7.6 { 20 } else { 15 };
            evidence.push(tr!("Энтропия файла: {e:.2} (порог {threshold:.1})", "File entropy: {e:.2} (threshold {threshold:.1})"));
        }
        for s in file.sections.iter().filter(|s| s.executable && s.entropy >= 7.0) {
            evidence.push(tr!("Исполняемая секция {} с энтропией {:.2}", "Executable section {} with entropy {:.2}", s.name, s.entropy));
            points += 5;
        }
        let packers: Vec<_> = file
            .sections
            .iter()
            .filter(|s| PACKER_SECTIONS.contains(&s.name.to_ascii_lowercase().as_str()))
            .map(|s| s.name.as_str())
            .collect();
        if !packers.is_empty() {
            points += 10;
            evidence.push(tr!("Секции упаковщика: {}", "Packer sections: {}", packers.join(", ")));
        }
        if points == 0 {
            return None;
        }
        let mut hit = RuleHit::new(Self::ID, RuleCategory::Packing, points.min(25), t("Признаки упаковщика/криптора", "Packer/crypter indicators"));
        hit.evidence = evidence;
        Some(hit)
    }
}

// ─────────────── Автозагрузка сразу после старта ───────────────

pub struct AutorunAfterStartRule;

impl AutorunAfterStartRule {
    pub const ID: &'static str = "persistence.autorun-after-start";
}

impl Rule for AutorunAfterStartRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn evaluate(&self, ctx: &ScoringContext<'_>) -> Option<RuleHit> {
        let start = ctx.process.started_at?;
        let window = std::time::Duration::from_secs(ctx.config.autorun_after_start_window_secs);
        let (w, delay) = ctx
            .autorun_writes
            .iter()
            .filter_map(|w| w.at.duration_since(start).map(|d| (w, d)))
            .filter(|(_, d)| *d <= window)
            .min_by_key(|(_, d)| *d)?;
        Some(
            RuleHit::new(Self::ID, RuleCategory::Persistence, 25, t("Добавил себя в автозагрузку сразу после запуска", "Added itself to autorun right after start"))
                .evidence(tr!("Точка автозапуска: {}", "Autorun location: {}", w.location))
                .evidence(tr!("Через {} с после старта", "{} s after start", delay.as_secs())),
        )
    }
}

// ─────────────── Разведка ───────────────

pub struct KnownBadHashRule;

impl KnownBadHashRule {
    pub const ID: &'static str = "intel.known-hash";
}

impl Rule for KnownBadHashRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn evaluate(&self, ctx: &ScoringContext<'_>) -> Option<RuleHit> {
        let family = ctx.known_bad_hash?;
        let mut hit = RuleHit::new(Self::ID, RuleCategory::ThreatIntel, 100, t("SHA-256 найден в базе известной малвари", "SHA-256 found in a known malware database"))
            .evidence(tr!("Источник/семейство: {family}", "Source/family: {family}"));
        if let Some(h) = ctx.process.sha256 {
            hit = hit.evidence(format!("SHA-256: {h}"));
        }
        Some(hit)
    }
}

pub struct MaliciousIpRule;

impl MaliciousIpRule {
    pub const ID: &'static str = "intel.malicious-ip";
}

impl Rule for MaliciousIpRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn evaluate(&self, ctx: &ScoringContext<'_>) -> Option<RuleHit> {
        let bad: Vec<_> = ctx
            .public_outbound()
            .filter_map(|c| c.remote)
            .filter(|r| ctx.intel.is_malicious_ip(r.ip()))
            .collect();
        if bad.is_empty() {
            return None;
        }
        let mut hit = RuleHit::new(Self::ID, RuleCategory::ThreatIntel, 60, t("Соединение с адресом из блоклиста C2/малвари", "Connection to an address on a C2/malware blocklist"));
        for r in bad.iter().take(5) {
            hit = hit.evidence(tr!("Адрес: {r}", "Address: {r}"));
        }
        Some(hit)
    }
}

// ─────────────── YARA (не майнеры) ───────────────

pub struct GenericYaraRule;

impl GenericYaraRule {
    pub const ID: &'static str = "yara.match";
}

impl Rule for GenericYaraRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn evaluate(&self, ctx: &ScoringContext<'_>) -> Option<RuleHit> {
        let matches: Vec<_> =
            ctx.yara_matches.iter().filter(|m| !super::miner::is_miner_yara(m)).collect();
        if matches.is_empty() {
            return None;
        }
        let points = (30 + 10 * (matches.len() as u32 - 1)).min(60);
        let mut hit = RuleHit::new(Self::ID, RuleCategory::Yara, points, t("Сработали правила YARA", "YARA rules matched"));
        for m in matches.iter().take(8) {
            hit = hit.evidence(format!("{}:{}", m.namespace, m.rule));
        }
        Some(hit)
    }
}

#[cfg(test)]
mod tests {
    use super::osa_distance;

    #[test]
    fn osa_distance_cases() {
        assert_eq!(osa_distance(b"svchost", b"svchost"), 0);
        assert_eq!(osa_distance(b"svch0st", b"svchost"), 1);
        assert_eq!(osa_distance(b"scvhost", b"svchost"), 1); // перестановка
        assert_eq!(osa_distance(b"svchosts", b"svchost"), 1);
        assert!(osa_distance(b"chrome", b"svchost") > 1);
        assert_eq!(osa_distance(b"cmd", b"svchost"), usize::MAX); // ранний выход по длине
    }
}
