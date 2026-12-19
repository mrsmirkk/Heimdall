use std::net::SocketAddr;
use std::time::Duration;

use super::*;
use crate::config::ScoringConfig;
use crate::intel::{NoIntel, StaticIntel};
use crate::network::{ConnectionState, NetworkEvent, Protocol};
use crate::process::{ProcessInfo, SignatureStatus};

const T0: Timestamp = Timestamp::from_millis(1_700_000_000_000);

fn process(pid: u32, path: &str) -> ProcessInfo {
    let name = path.rsplit('\\').next().unwrap().to_owned();
    let mut p = ProcessInfo::new(pid, name);
    p.exe_path = Some(path.into());
    p.started_at = Some(T0);
    p
}

fn outbound(pid: u32, remote: &str, after_ms: i64, host: Option<&str>) -> NetworkEvent {
    NetworkEvent {
        pid,
        protocol: Protocol::Tcp,
        local: "192.168.1.10:50000".parse().unwrap(),
        remote: Some(remote.parse::<SocketAddr>().unwrap()),
        state: ConnectionState::Established,
        first_seen: Timestamp::from_millis(T0.0 + after_ms),
        remote_host: host.map(str::to_owned),
    }
}

fn hit_ids(a: &RiskAssessment) -> Vec<&str> {
    a.hits.iter().map(|h| h.rule_id.as_str()).collect()
}

#[test]
fn fake_svchost_in_appdata_is_flagged() {
    let cfg = ScoringConfig::default();
    let mut p = process(100, r"C:\Users\alice\AppData\Roaming\Microsoft\svchost.exe");
    p.signature = SignatureStatus::Unsigned;
    let conns = [outbound(100, "198.51.100.20:443", 1_500, None)];

    let mut ctx = ScoringContext::new(&p, &NoIntel, &cfg);
    ctx.connections = &conns;
    let a = ScoringEngine::with_default_rules().evaluate(&ctx);

    let ids = hit_ids(&a);
    assert!(ids.contains(&SystemNameMasqueradeRule::ID), "{ids:?}");
    assert!(ids.contains(&UnsignedEarlyNetworkRule::ID), "{ids:?}");
    assert_eq!(a.total, 65);
    assert_eq!(a.level, RiskLevel::Dangerous);
    assert_eq!(a.alert_severity(), Some(Severity::Warning));
    assert!(a.miner.is_none());
}

#[test]
fn genuine_svchost_is_clean() {
    let cfg = ScoringConfig::default();
    let mut p = process(4, r"\\?\C:\Windows\System32\svchost.exe");
    p.signature = SignatureStatus::Valid { signer: "Microsoft Windows Publisher".into() };
    let conns = [outbound(4, "20.190.160.1:443", 500, None)];

    let mut ctx = ScoringContext::new(&p, &NoIntel, &cfg);
    ctx.connections = &conns;
    let a = ScoringEngine::with_default_rules().evaluate(&ctx);
    assert!(a.hits.is_empty(), "{:?}", a.hits);
    assert_eq!(a.level, RiskLevel::Clean);
}

#[test]
fn system_dir_subfolder_is_not_trusted() {
    // C:\Windows\System32\Tasks\svchost.exe — не непосредственно в System32.
    let cfg = ScoringConfig::default();
    let p = process(5, r"C:\Windows\System32\Tasks\svchost.exe");
    let a = ScoringEngine::with_default_rules().evaluate(&ScoringContext::new(&p, &NoIntel, &cfg));
    assert!(hit_ids(&a).contains(&SystemNameMasqueradeRule::ID));
}

#[test]
fn typosquat_is_flagged() {
    let cfg = ScoringConfig::default();
    let p = process(7, r"C:\ProgramData\scvhost.exe");
    let a = ScoringEngine::with_default_rules().evaluate(&ScoringContext::new(&p, &NoIntel, &cfg));
    assert!(hit_ids(&a).contains(&TyposquatSystemNameRule::ID));
}

#[test]
fn xmrig_like_process_is_critical_miner() {
    let cfg = ScoringConfig::default();
    let mut p = process(666, r"C:\Users\bob\AppData\Local\Temp\AudioHost.exe");
    p.signature = SignatureStatus::Unsigned;
    p.cmdline = Some(
        r#"AudioHost.exe -o stratum+tcp://pool.example-xmr.net:4444 -u 4AbC... --donate-level=1 --algo=rx/0"#
            .into(),
    );
    p.has_visible_window = Some(false);
    p.thread_count = 8;

    let conns = [outbound(666, "203.0.113.50:4444", 3_000, Some("pool.example-xmr.net"))];
    let payload = vec![br#"{"id":1,"jsonrpc":"2.0","method":"login","params":{"agent":"XMRig/6.21"}}"#.to_vec()];
    let behavior = BehaviorFacts {
        sustained_cpu_percent: 85.0,
        sustained_for: Duration::from_secs(15 * 60),
        uses_large_pages: true,
        throttled_on_monitor: false,
        logical_cpus: 8,
    };
    let mut intel = StaticIntel::default();
    intel.mining_pool_domains.insert("example-xmr.net".into());

    let mut ctx = ScoringContext::new(&p, &intel, &cfg);
    ctx.connections = &conns;
    ctx.behavior = Some(&behavior);
    ctx.payload_samples = &payload;

    let a = ScoringEngine::with_default_rules().evaluate(&ctx);
    let ids = hit_ids(&a);
    for id in [
        MinerCmdlineRule::ID,
        MinerPoolPortRule::ID,
        MiningPoolIntelRule::ID,
        MinerBehaviorRule::ID,
        UnsignedEarlyNetworkRule::ID,
    ] {
        assert!(ids.contains(&id), "нет {id} в {ids:?}");
    }
    assert_eq!(a.total, MAX_SCORE);
    assert_eq!(a.level, RiskLevel::Critical);

    let miner = a.miner.expect("должен быть вердикт по майнеру");
    assert_eq!(miner.confidence, MinerConfidence::High);
    assert_eq!(
        miner.layers,
        vec![MinerLayer::Network, MinerLayer::Behavior, MinerLayer::CommandLine]
    );
    // Правила отсортированы по убыванию баллов.
    assert!(a.hits.windows(2).all(|w| w[0].points >= w[1].points));
}

#[test]
fn stratum_alone_gives_high_confidence() {
    let cfg = ScoringConfig::default();
    let p = process(9, r"C:\Program Files\Tool\tool.exe");
    let payload = vec![br#"{"id":1,"method":"mining.subscribe","params":[]}"#.to_vec()];
    let mut ctx = ScoringContext::new(&p, &NoIntel, &cfg);
    ctx.payload_samples = &payload;
    let a = ScoringEngine::with_default_rules().evaluate(&ctx);
    assert_eq!(a.miner.unwrap().confidence, MinerConfidence::High);
}

#[test]
fn single_weak_signal_stays_below_alert() {
    // Порт 8888 сам по себе (например, локальный Jupyter-прокси) не должен поднимать тревогу.
    let cfg = ScoringConfig::default();
    let mut p = process(10, r"C:\Program Files\App\app.exe");
    p.signature = SignatureStatus::Valid { signer: "Example Corp".into() };
    let conns = [outbound(10, "198.51.100.7:8888", 60_000, None)];
    let mut ctx = ScoringContext::new(&p, &NoIntel, &cfg);
    ctx.connections = &conns;
    let a = ScoringEngine::with_default_rules().evaluate(&ctx);
    assert_eq!(a.total, 15);
    assert_eq!(a.level, RiskLevel::Clean);
    assert_eq!(a.alert_severity(), None);
    assert_eq!(a.miner.unwrap().confidence, MinerConfidence::Low);
}

#[test]
fn disabled_rule_is_skipped() {
    let cfg = ScoringConfig {
        disabled_rules: vec![SystemNameMasqueradeRule::ID.into()],
        ..ScoringConfig::default()
    };
    let p = process(11, r"C:\Users\x\Downloads\lsass.exe");
    let a = ScoringEngine::with_default_rules().evaluate(&ScoringContext::new(&p, &NoIntel, &cfg));
    assert!(!hit_ids(&a).contains(&SystemNameMasqueradeRule::ID));
}

#[test]
fn rule_ids_are_unique() {
    let e = ScoringEngine::with_default_rules();
    let mut ids: Vec<_> = e.rule_ids().collect();
    let n = ids.len();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), n);
}

#[test]
fn pool_domain_matches_parent() {
    let mut intel = StaticIntel::default();
    intel.mining_pool_domains.insert("minexmr.com".into());
    assert!(intel.is_mining_pool_domain("pool.minexmr.com."));
    assert!(intel.is_mining_pool_domain("MINEXMR.COM"));
    assert!(!intel.is_mining_pool_domain("com"));
    assert!(!intel.is_mining_pool_domain("notminexmr.com"));
}
