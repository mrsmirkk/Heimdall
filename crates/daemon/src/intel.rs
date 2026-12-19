//! Индикаторы угроз в памяти с атомарной подменой.
//!
//! Читатели (скоринг, будущий фаервол) берут снимок через `ArcSwap::load` —
//! без блокировок; `feed_updater` после применения фида строит новый снимок
//! и подменяет его одним `store`.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use heimdall_core::intel::ThreatIntel;

use crate::feed_updater::parse::NetIndicator;
use crate::storage::{category_code, Storage};
use heimdall_core::config::IndicatorCategory;

#[derive(Debug, Default)]
pub struct IntelSnapshot {
    malicious_ips: HashSet<IpAddr>,
    malicious_cidrs: Vec<(IpAddr, u8)>,
    malicious_domains: HashSet<String>,
    pool_ips: HashSet<IpAddr>,
    pool_domains: HashSet<String>,
}

impl IntelSnapshot {
    pub fn len(&self) -> usize {
        self.malicious_ips.len()
            + self.malicious_cidrs.len()
            + self.malicious_domains.len()
            + self.pool_ips.len()
            + self.pool_domains.len()
    }
}

pub struct IntelStore {
    current: ArcSwap<IntelSnapshot>,
    /// Поколение снимка: фаервол подписывается и пересобирает автоблокировки.
    generation: tokio::sync::watch::Sender<u64>,
}

impl Default for IntelStore {
    fn default() -> Self {
        Self { current: ArcSwap::default(), generation: tokio::sync::watch::channel(0).0 }
    }
}

impl IntelStore {
    /// Текущий снимок для скоринга (`&dyn ThreatIntel`).
    pub fn snapshot(&self) -> Arc<IntelSnapshot> {
        self.current.load_full()
    }

    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.generation.subscribe()
    }

    /// Перечитывает индикаторы из SQLite и атомарно подменяет снимок.
    pub async fn reload(&self, storage: &Storage) -> anyhow::Result<()> {
        let rows = storage.load_net_indicators().await?;
        let pool = category_code(IndicatorCategory::MiningPool);
        let snapshot = tokio::task::spawn_blocking(move || {
            let mut s = IntelSnapshot::default();
            for row in rows {
                let Ok(ind) = NetIndicator::parse(&row.value) else { continue };
                let is_pool = row.category == pool;
                match (ind, is_pool) {
                    (NetIndicator::Ip(ip), true) => drop(s.pool_ips.insert(ip)),
                    (NetIndicator::Ip(ip), false) => drop(s.malicious_ips.insert(ip)),
                    (NetIndicator::Domain(d), true) => drop(s.pool_domains.insert(d)),
                    (NetIndicator::Domain(d), false) => drop(s.malicious_domains.insert(d)),
                    // CIDR пулов в фидах не встречаются; считаем их общими блоклистами.
                    (NetIndicator::Cidr { addr, prefix }, _) => s.malicious_cidrs.push((addr, prefix)),
                }
            }
            s
        })
        .await?;
        tracing::info!(indicators = snapshot.len(), "индикаторы загружены в память");
        self.current.store(Arc::new(snapshot));
        self.generation.send_modify(|g| *g += 1);
        Ok(())
    }
}

fn domain_or_parent_in(set: &HashSet<String>, domain: &str) -> bool {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let mut rest = domain.as_str();
    loop {
        if set.contains(rest) {
            return true;
        }
        match rest.split_once('.') {
            Some((_, parent)) if parent.contains('.') => rest = parent,
            _ => return false,
        }
    }
}

fn in_cidr(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let m = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            (u32::from(a) & m) == u32::from(n)
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let m = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            (u128::from(a) & m) == u128::from(n)
        }
        _ => false,
    }
}

impl ThreatIntel for IntelSnapshot {
    fn is_mining_pool_ip(&self, ip: IpAddr) -> bool {
        self.pool_ips.contains(&ip)
    }

    fn is_mining_pool_domain(&self, domain: &str) -> bool {
        domain_or_parent_in(&self.pool_domains, domain)
    }

    fn is_malicious_ip(&self, ip: IpAddr) -> bool {
        // Линейный проход по CIDR приемлем для сотен сетей (ET); при росте —
        // отсортированные диапазоны + бинарный поиск.
        self.malicious_ips.contains(&ip) || self.malicious_cidrs.iter().any(|(n, p)| in_cidr(ip, *n, *p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_matching() {
        let net: IpAddr = "198.51.100.0".parse().unwrap();
        assert!(in_cidr("198.51.100.200".parse().unwrap(), net, 24));
        assert!(!in_cidr("198.51.101.1".parse().unwrap(), net, 24));
        assert!(!in_cidr("2001:db8::1".parse().unwrap(), net, 24));
    }
}
