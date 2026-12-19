//! Эвристический скоринг: прозрачная сумма баллов от независимых правил.
//!
//! Каждое правило — маленькая чистая функция над [`ScoringContext`], которая
//! возвращает [`RuleHit`] с баллами и человекочитаемыми доказательствами.
//! Итоговая оценка — сумма (с потолком 100); UI показывает список сработавших
//! правил целиком, решение принимает пользователь.
//!
//! Движок не делает I/O: все факты (подпись, энтропия, соединения, полезная
//! нагрузка, совпадения YARA) собирает демон и передаёт в контексте.

mod miner;
mod rules;

#[cfg(test)]
mod tests;

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::alert::Severity;
use crate::config::ScoringConfig;
use crate::intel::ThreatIntel;
use crate::network::NetworkEvent;
use crate::process::ProcessInfo;
use crate::time::Timestamp;

pub use miner::{
    MinerBehaviorRule, MinerCmdlineRule, MinerPoolPortRule, MinerYaraRule, MiningPoolIntelRule,
    StratumProtocolRule,
};
pub use rules::{
    AutorunAfterStartRule, GenericYaraRule, HighEntropyRule, KnownBadHashRule, MaliciousIpRule,
    SystemNameMasqueradeRule, TyposquatSystemNameRule, UnsignedEarlyNetworkRule,
};

/// Максимальная итоговая оценка.
pub const MAX_SCORE: u32 = 100;

// ───────────────────────────── Факты ─────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectionFacts {
    pub name: String,
    pub entropy: f64,
    pub executable: bool,
}

/// Статические факты о файле (PE-парсер в демоне).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FileFacts {
    pub entropy: Option<f64>,
    pub sections: Vec<SectionFacts>,
}

/// Поведенческие наблюдения за процессом, накопленные демоном за время жизни.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BehaviorFacts {
    /// Средняя загрузка CPU (в % от всей машины) за последнее окно наблюдения.
    pub sustained_cpu_percent: f32,
    /// Сколько непрерывно держится эта нагрузка.
    pub sustained_for: Duration,
    /// Процесс включил `SeLockMemoryPrivilege` / Large Pages (HugePages у XMRig).
    pub uses_large_pages: bool,
    /// Нагрузка резко падала при запуске монитора ресурсов (taskmgr, procexp, perfmon).
    pub throttled_on_monitor: bool,
    pub logical_cpus: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraMatch {
    pub namespace: String,
    pub rule: String,
    pub tags: Vec<String>,
}

/// Запись в точку автозапуска, атрибутированная процессу.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutorunWrite {
    pub at: Timestamp,
    pub location: String,
}

/// Всё, что правило может знать о процессе.
pub struct ScoringContext<'a> {
    pub process: &'a ProcessInfo,
    pub connections: &'a [NetworkEvent],
    pub file: Option<&'a FileFacts>,
    pub behavior: Option<&'a BehaviorFacts>,
    pub autorun_writes: &'a [AutorunWrite],
    pub yara_matches: &'a [YaraMatch],
    /// Совпадение с хеш-базой: имя семейства/источника.
    pub known_bad_hash: Option<&'a str>,
    /// Начальные байты исходящих TCP-потоков (если доступен захват трафика;
    /// без драйвера/ETW-провайдера список пуст и Stratum-правило молчит).
    pub payload_samples: &'a [Vec<u8>],
    pub intel: &'a dyn ThreatIntel,
    pub config: &'a ScoringConfig,
}

impl<'a> ScoringContext<'a> {
    pub fn new(process: &'a ProcessInfo, intel: &'a dyn ThreatIntel, config: &'a ScoringConfig) -> Self {
        Self {
            process,
            connections: &[],
            file: None,
            behavior: None,
            autorun_writes: &[],
            yara_matches: &[],
            known_bad_hash: None,
            payload_samples: &[],
            intel,
            config,
        }
    }

    /// Исходящие соединения на публичные адреса.
    pub fn public_outbound(&self) -> impl Iterator<Item = &'a NetworkEvent> + 'a {
        self.connections.iter().filter(|c| c.is_outbound() && c.remote_is_public())
    }

    /// Нормализованный путь к образу.
    pub fn normalized_path(&self) -> Option<String> {
        self.process.exe_path.as_ref().map(|p| normalize_path(&p.to_string_lossy()))
    }
}

// ───────────────────────────── Результат ─────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MinerLayer {
    Network,
    Behavior,
    CommandLine,
    Yara,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleCategory {
    Masquerade,
    Signature,
    Packing,
    Persistence,
    ThreatIntel,
    Yara,
    Miner(MinerLayer),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHit {
    pub rule_id: String,
    pub category: RuleCategory,
    pub points: u32,
    /// Короткое объяснение для UI («Системное имя запущено из AppData»).
    pub title: String,
    /// Конкретные доказательства («Путь: …», «Порт: 4444»).
    pub evidence: Vec<String>,
}

impl RuleHit {
    pub fn new(rule_id: &str, category: RuleCategory, points: u32, title: impl Into<String>) -> Self {
        Self {
            rule_id: rule_id.to_owned(),
            category,
            points,
            title: title.into(),
            evidence: Vec::new(),
        }
    }

    pub fn evidence(mut self, line: impl Into<String>) -> Self {
        self.evidence.push(line.into());
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RiskLevel {
    Clean,
    Suspicious,
    Dangerous,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MinerConfidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinerVerdict {
    /// Слои, на которых есть признаки (сеть, поведение, аргументы, YARA).
    pub layers: Vec<MinerLayer>,
    pub points: u32,
    pub confidence: MinerConfidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub pid: u32,
    /// Сумма баллов, ограниченная [`MAX_SCORE`].
    pub total: u32,
    pub level: RiskLevel,
    /// Сработавшие правила, по убыванию баллов.
    pub hits: Vec<RuleHit>,
    pub miner: Option<MinerVerdict>,
}

impl RiskAssessment {
    /// Какой уровень алерта породить (или никакого).
    pub fn alert_severity(&self) -> Option<Severity> {
        match self.level {
            RiskLevel::Clean | RiskLevel::Suspicious => None,
            RiskLevel::Dangerous => Some(Severity::Warning),
            RiskLevel::Critical => Some(Severity::Critical),
        }
    }
}

// ───────────────────────────── Движок ─────────────────────────────

pub trait Rule: Send + Sync {
    /// Стабильный идентификатор (`masquerade.system-name`): по нему правило
    /// отключают в конфиге и ссылаются в отчётах.
    fn id(&self) -> &'static str;
    fn evaluate(&self, ctx: &ScoringContext<'_>) -> Option<RuleHit>;
}

pub struct ScoringEngine {
    rules: Vec<Box<dyn Rule>>,
}

impl ScoringEngine {
    pub fn empty() -> Self {
        Self { rules: Vec::new() }
    }

    /// Все встроенные правила.
    pub fn with_default_rules() -> Self {
        let mut e = Self::empty();
        // Общие эвристики
        e.add(SystemNameMasqueradeRule);
        e.add(TyposquatSystemNameRule);
        e.add(UnsignedEarlyNetworkRule);
        e.add(HighEntropyRule);
        e.add(AutorunAfterStartRule);
        e.add(KnownBadHashRule);
        e.add(MaliciousIpRule);
        e.add(GenericYaraRule);
        // Майнеры: 4 слоя
        e.add(MinerPoolPortRule);
        e.add(MiningPoolIntelRule);
        e.add(StratumProtocolRule);
        e.add(MinerBehaviorRule);
        e.add(MinerCmdlineRule);
        e.add(MinerYaraRule);
        e
    }

    pub fn add(&mut self, rule: impl Rule + 'static) {
        self.rules.push(Box::new(rule));
    }

    pub fn rule_ids(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.rules.iter().map(|r| r.id())
    }

    pub fn evaluate(&self, ctx: &ScoringContext<'_>) -> RiskAssessment {
        let disabled = &ctx.config.disabled_rules;
        let mut hits: Vec<RuleHit> = self
            .rules
            .iter()
            .filter(|r| !disabled.iter().any(|d| d == r.id()))
            .filter_map(|r| r.evaluate(ctx))
            .filter(|h| h.points > 0)
            .collect();
        hits.sort_by(|a, b| b.points.cmp(&a.points).then_with(|| a.rule_id.cmp(&b.rule_id)));

        let raw: u32 = hits.iter().map(|h| h.points).sum();
        let total = raw.min(MAX_SCORE);
        let cfg = ctx.config;
        let level = if total >= cfg.critical_threshold {
            RiskLevel::Critical
        } else if total >= cfg.dangerous_threshold {
            RiskLevel::Dangerous
        } else if total >= cfg.suspicious_threshold {
            RiskLevel::Suspicious
        } else {
            RiskLevel::Clean
        };

        RiskAssessment {
            pid: ctx.process.pid,
            total,
            level,
            miner: miner_verdict(&hits),
            hits,
        }
    }
}

impl Default for ScoringEngine {
    fn default() -> Self {
        Self::with_default_rules()
    }
}

fn miner_verdict(hits: &[RuleHit]) -> Option<MinerVerdict> {
    let mut layers = Vec::new();
    let mut points = 0;
    let mut stratum = false;
    for h in hits {
        if let RuleCategory::Miner(layer) = h.category {
            points += h.points;
            stratum |= h.rule_id == StratumProtocolRule::ID;
            if !layers.contains(&layer) {
                layers.push(layer);
            }
        }
    }
    if layers.is_empty() {
        return None;
    }
    layers.sort();
    let confidence = match layers.len() {
        _ if stratum => MinerConfidence::High,
        n if n >= 3 => MinerConfidence::High,
        2 => MinerConfidence::Medium,
        _ => MinerConfidence::Low,
    };
    Some(MinerVerdict { layers, points, confidence })
}

// ───────────────────────────── Утилиты ─────────────────────────────

/// Нормализует Windows-путь для сравнения: нижний регистр, `\` как разделитель,
/// без префиксов `\\?\` и `\??\`.
pub fn normalize_path(path: &str) -> String {
    let p = path.replace('/', "\\").to_lowercase();
    let p = p
        .strip_prefix(r"\\?\")
        .or_else(|| p.strip_prefix(r"\??\"))
        .unwrap_or(&p);
    p.to_owned()
}

/// Отрезает букву диска: `c:\windows\…` → `\windows\…`.
/// Сравнение каталогов идёт без привязки к букве системного диска.
pub(crate) fn strip_drive(normalized: &str) -> &str {
    let b = normalized.as_bytes();
    if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        &normalized[2..]
    } else {
        normalized
    }
}

/// Каталоги, куда пишет обычный пользователь без UAC — классическое место
/// для дропперов и «системных» самозванцев.
pub(crate) fn is_user_writable_location(normalized: &str) -> bool {
    const MARKERS: &[&str] = &[
        r"\appdata\",
        r"\temp\",
        r"\tmp\",
        r"\downloads\",
        r"\users\public\",
        r"\desktop\",
        r"\$recycle.bin\",
    ];
    let p = strip_drive(normalized);
    MARKERS.iter().any(|m| p.contains(m)) || p.starts_with(r"\programdata\")
}
