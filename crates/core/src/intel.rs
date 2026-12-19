//! Контракт доступа к индикаторам угроз (фиды IP/доменов/пулов).
//!
//! Демон реализует его поверх структур в памяти, которые атомарно подменяются
//! после обновления фидов; скоринг-движок видит только этот трейт.

use std::collections::HashSet;
use std::net::IpAddr;

pub trait ThreatIntel: Send + Sync {
    /// IP входит в список майнинг-пулов.
    fn is_mining_pool_ip(&self, ip: IpAddr) -> bool;
    /// Домен (или любой его родительский домен) входит в список майнинг-пулов.
    fn is_mining_pool_domain(&self, domain: &str) -> bool;
    /// IP входит в блоклисты C2/малвари (Feodo, ThreatFox, ET…).
    fn is_malicious_ip(&self, ip: IpAddr) -> bool;
}

/// Пустая разведка — когда фиды ещё не загружены.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoIntel;

impl ThreatIntel for NoIntel {
    fn is_mining_pool_ip(&self, _: IpAddr) -> bool {
        false
    }
    fn is_mining_pool_domain(&self, _: &str) -> bool {
        false
    }
    fn is_malicious_ip(&self, _: IpAddr) -> bool {
        false
    }
}

/// Простая реализация на `HashSet` — для тестов и небольших пользовательских списков.
#[derive(Debug, Default, Clone)]
pub struct StaticIntel {
    pub mining_pool_ips: HashSet<IpAddr>,
    /// Домены в нижнем регистре, без завершающей точки.
    pub mining_pool_domains: HashSet<String>,
    pub malicious_ips: HashSet<IpAddr>,
}

impl ThreatIntel for StaticIntel {
    fn is_mining_pool_ip(&self, ip: IpAddr) -> bool {
        self.mining_pool_ips.contains(&ip)
    }

    fn is_mining_pool_domain(&self, domain: &str) -> bool {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        // pool.minexmr.com → minexmr.com → com
        let mut rest = domain.as_str();
        loop {
            if self.mining_pool_domains.contains(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, parent)) if parent.contains('.') => rest = parent,
                _ => return false,
            }
        }
    }

    fn is_malicious_ip(&self, ip: IpAddr) -> bool {
        self.malicious_ips.contains(&ip)
    }
}
