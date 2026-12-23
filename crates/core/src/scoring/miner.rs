//! Детекция потенциальных майнеров — четыре независимых слоя:
//! 1. сеть (порты пулов, фиды пулов, протокол Stratum);
//! 2. поведение (устойчивая фоновая нагрузка, Large Pages, троттлинг под монитором);
//! 3. аргументы запуска (`--algo=rx/0`, `--donate-level`, `stratum+tcp://`);
//! 4. YARA-сигнатуры (XMRig и аналоги).
//!
//! Ни один слой сам по себе не даёт «критического» вердикта (кроме Stratum),
//! уверенность растёт с числом слоёв — см. `miner_verdict` в `mod.rs`.

use super::{MinerLayer, Rule, RuleCategory, RuleHit, ScoringContext, YaraMatch};

use crate::i18n::t;
use crate::tr;
// ─────────────── Слой 1: сеть ───────────────

/// Исходящее соединение на типичный порт пула. Вес низкий: 8888/9999 используют
/// и легитимные приложения — правило ценно только в сумме с другими слоями.
pub struct MinerPoolPortRule;

impl MinerPoolPortRule {
    pub const ID: &'static str = "miner.pool-port";
}

impl Rule for MinerPoolPortRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn evaluate(&self, ctx: &ScoringContext<'_>) -> Option<RuleHit> {
        let ports = &ctx.config.miner_pool_ports;
        let remotes: Vec<_> = ctx
            .public_outbound()
            .filter_map(|c| c.remote)
            .filter(|r| ports.contains(&r.port()))
            .collect();
        if remotes.is_empty() {
            return None;
        }
        let mut hit = RuleHit::new(
            Self::ID,
            RuleCategory::Miner(MinerLayer::Network),
            15,
            t("Соединение на типичный порт майнинг-пула", "Connection to a typical mining pool port"),
        );
        for r in remotes.iter().take(5) {
            hit = hit.evidence(tr!("Адрес: {r}", "Address: {r}"));
        }
        Some(hit)
    }
}

/// Адрес или домен из фида майнинг-пулов.
pub struct MiningPoolIntelRule;

impl MiningPoolIntelRule {
    pub const ID: &'static str = "miner.pool-intel";
}

impl Rule for MiningPoolIntelRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn evaluate(&self, ctx: &ScoringContext<'_>) -> Option<RuleHit> {
        let mut evidence = Vec::new();
        for c in ctx.public_outbound() {
            let by_host = c.remote_host.as_deref().filter(|h| ctx.intel.is_mining_pool_domain(h));
            let by_ip = c.remote.filter(|r| ctx.intel.is_mining_pool_ip(r.ip()));
            match (by_host, by_ip) {
                (Some(h), _) => evidence.push(tr!("Домен пула: {h}", "Pool domain: {h}")),
                (None, Some(r)) => evidence.push(tr!("IP пула: {r}", "Pool IP: {r}")),
                _ => {}
            }
        }
        if evidence.is_empty() {
            return None;
        }
        evidence.dedup();
        let mut hit = RuleHit::new(
            Self::ID,
            RuleCategory::Miner(MinerLayer::Network),
            45,
            t("Соединение с известным майнинг-пулом", "Connection to a known mining pool"),
        );
        hit.evidence = evidence;
        Some(hit)
    }
}

/// Маркеры протокола Stratum в начале исходящих TCP-потоков.
pub struct StratumProtocolRule;

impl StratumProtocolRule {
    pub const ID: &'static str = "miner.stratum";
}

const STRATUM_METHODS: &[&str] = &["mining.subscribe", "mining.authorize", "mining.submit", "mining.notify"];

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

impl Rule for StratumProtocolRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn evaluate(&self, ctx: &ScoringContext<'_>) -> Option<RuleHit> {
        let mut methods: Vec<&str> = Vec::new();
        let mut jsonrpc_job = false;
        for sample in ctx.payload_samples {
            for m in STRATUM_METHODS {
                if !methods.contains(m) && contains(sample, m.as_bytes()) {
                    methods.push(m);
                }
            }
            // XMRig-подобный Stratum (Monero): "method":"login" + "job_id"
            jsonrpc_job |= contains(sample, b"jsonrpc") && contains(sample, b"job_id");
        }
        let layer = RuleCategory::Miner(MinerLayer::Network);
        if !methods.is_empty() {
            Some(
                RuleHit::new(Self::ID, layer, 60, t("Трафик протокола Stratum (майнинг)", "Stratum protocol traffic (mining)"))
                    .evidence(tr!("Методы: {}", "Methods: {}", methods.join(", "))),
            )
        } else if jsonrpc_job {
            Some(
                RuleHit::new(Self::ID, layer, 30, t("JSON-RPC с полем job_id (похоже на Stratum)", "JSON-RPC with a job_id field (looks like Stratum)"))
                    .evidence(t("Найдены маркеры: jsonrpc, job_id", "Markers found: jsonrpc, job_id")),
            )
        } else {
            None
        }
    }
}

// ─────────────── Слой 2: поведение ───────────────

pub struct MinerBehaviorRule;

impl MinerBehaviorRule {
    pub const ID: &'static str = "miner.behavior";
}

impl Rule for MinerBehaviorRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn evaluate(&self, ctx: &ScoringContext<'_>) -> Option<RuleHit> {
        let b = ctx.behavior?;
        let cfg = ctx.config;
        let sustained = b.sustained_cpu_percent >= cfg.miner_cpu_percent
            && b.sustained_for.as_secs() >= cfg.miner_cpu_sustained_secs;
        // Служба в Session 0 не видит окна пользовательского рабочего стола:
        // `None` — «не проверено», такой сигнал весит меньше подтверждённого.
        let window_points = match ctx.process.has_visible_window {
            Some(false) => Some((25, t("без видимого окна", "no visible window"))),
            None => Some((15, t("наличие окна не проверено", "window presence not checked"))),
            Some(true) => None,
        };

        let mut points = 0;
        let mut evidence = Vec::new();
        if let (true, Some((base, window_note))) = (sustained, window_points) {
            points += base;
            evidence.push(tr!(
                "Фоновая нагрузка CPU {:.0}% в течение {} мин, {window_note}", "Background CPU load {:.0}% for {} min, {window_note}",
                b.sustained_cpu_percent,
                b.sustained_for.as_secs() / 60
            ));
            if b.logical_cpus > 0 && ctx.process.thread_count >= (b.logical_cpus / 2).max(2) {
                points += 5;
                evidence.push(tr!(
                    "Потоков: {} при {} логических CPU", "Threads: {} on {} logical CPUs",
                    ctx.process.thread_count, b.logical_cpus
                ));
            }
            if b.uses_large_pages {
                points += 10;
                evidence.push(t("Используются Large Pages (HugePages)", "Uses Large Pages (HugePages)").into());
            }
        }
        // Снижение нагрузки при открытии Диспетчера задач — признак уклонения
        // само по себе, поэтому учитывается и без длительной нагрузки.
        if b.throttled_on_monitor {
            points += 30;
            evidence.push(t("Нагрузка падает при запуске монитора ресурсов", "Load drops when a resource monitor starts").into());
        }
        if points == 0 {
            return None;
        }
        let mut hit = RuleHit::new(
            Self::ID,
            RuleCategory::Miner(MinerLayer::Behavior),
            points,
            t("Поведение, характерное для майнера", "Miner-like behavior"),
        );
        hit.evidence = evidence;
        Some(hit)
    }
}

// ─────────────── Слой 3: аргументы запуска ───────────────

pub struct MinerCmdlineRule;

impl MinerCmdlineRule {
    pub const ID: &'static str = "miner.cmdline";
}

/// `(маркер в нижнем регистре, баллы)`.
const CMDLINE_MARKERS: &[(&str, u32)] = &[
    ("stratum+tcp://", 40),
    ("stratum+ssl://", 40),
    ("stratum+tls://", 40),
    ("stratum2+tcp://", 40),
    ("--donate-level", 35),
    ("xmrig", 30),
    ("rx/0", 25),
    ("cryptonight", 25),
    ("--cpu-max-threads-hint", 20),
    ("--randomx-1gb-pages", 15),
    ("--algo", 15),
    ("--coin", 15),
    ("--nicehash", 15),
    ("--rig-id", 15),
];

impl Rule for MinerCmdlineRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn evaluate(&self, ctx: &ScoringContext<'_>) -> Option<RuleHit> {
        let cmd = ctx.process.cmdline.as_deref()?.to_lowercase();
        let found: Vec<_> = CMDLINE_MARKERS.iter().filter(|(m, _)| cmd.contains(m)).collect();
        if found.is_empty() {
            return None;
        }
        let points = found.iter().map(|(_, p)| p).sum::<u32>().min(70);
        Some(
            RuleHit::new(
                Self::ID,
                RuleCategory::Miner(MinerLayer::CommandLine),
                points,
                t("Аргументы запуска майнера", "Miner launch arguments"),
            )
            .evidence(tr!(
                "Маркеры: {}", "Markers: {}",
                found.iter().map(|(m, _)| *m).collect::<Vec<_>>().join(", ")
            )),
        )
    }
}

// ─────────────── Слой 4: YARA ───────────────

pub(super) fn is_miner_yara(m: &YaraMatch) -> bool {
    const KEYWORDS: &[&str] = &["miner", "xmrig", "cryptonight", "coinhive", "monero"];
    let hay = |s: &str| {
        let s = s.to_ascii_lowercase();
        KEYWORDS.iter().any(|k| s.contains(k))
    };
    hay(&m.rule) || m.tags.iter().any(|t| hay(t))
}

pub struct MinerYaraRule;

impl MinerYaraRule {
    pub const ID: &'static str = "miner.yara";
}

impl Rule for MinerYaraRule {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn evaluate(&self, ctx: &ScoringContext<'_>) -> Option<RuleHit> {
        let matches: Vec<_> = ctx.yara_matches.iter().filter(|m| is_miner_yara(m)).collect();
        if matches.is_empty() {
            return None;
        }
        let mut hit = RuleHit::new(
            Self::ID,
            RuleCategory::Miner(MinerLayer::Yara),
            50,
            t("YARA-сигнатура майнера", "Miner YARA signature"),
        );
        for m in matches.iter().take(5) {
            hit = hit.evidence(format!("{}:{}", m.namespace, m.rule));
        }
        Some(hit)
    }
}
