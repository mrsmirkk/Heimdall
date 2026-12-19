//! Сервис фаервола: правила в SQLite — источник истины, WFP — исполнитель.
//!
//! * при старте ставит все сохранённые правила (сессия WFP динамическая);
//! * после каждого обновления индикаторов пересобирает автоблокировки
//!   выбранных категорий (по умолчанию только C2) одной транзакцией WFP;
//! * без прав администратора работает «вхолостую»: правила сохраняются,
//!   `active = false`, в лог одно предупреждение.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use heimdall_core::config::DaemonConfig;
use heimdall_core::ipc::{FirewallRuleInfo, FirewallRuleOrigin};
use heimdall_core::platform::{Firewall, FirewallHandle};
use tokio::sync::{mpsc, oneshot, watch};

use crate::intel::IntelStore;
use crate::storage::{category_code, Storage};

pub enum FirewallCommand {
    Block { ip: IpAddr, prefix: Option<u8>, reply: oneshot::Sender<anyhow::Result<()>> },
    Unblock { ip: IpAddr, prefix: Option<u8>, reply: oneshot::Sender<anyhow::Result<bool>> },
    List(oneshot::Sender<anyhow::Result<Vec<FirewallRuleInfo>>>),
}

/// `ip` или `ip/prefix` — как хранится в БД; одиночный адрес без суффикса.
pub fn remote_key(ip: IpAddr, prefix: Option<u8>) -> String {
    let max = if ip.is_ipv4() { 32 } else { 128 };
    match prefix {
        Some(p) if p < max => format!("{ip}/{p}"),
        _ => ip.to_string(),
    }
}

fn parse_remote(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, prefix) = match s.split_once('/') {
        Some((ip, p)) => (ip.parse::<IpAddr>().ok()?, p.parse().ok()?),
        None => {
            let ip: IpAddr = s.parse().ok()?;
            (ip, if ip.is_ipv4() { 32 } else { 128 })
        }
    };
    Some((ip, prefix))
}

fn origin_info(origin: &str) -> FirewallRuleOrigin {
    match origin.strip_prefix("feed:") {
        Some(id) => FirewallRuleOrigin::Feed { source_id: id.to_string() },
        None => FirewallRuleOrigin::User,
    }
}

type RuleKey = (String, String); // (remote, origin)

pub struct FirewallService {
    fw: Option<Box<dyn Firewall>>,
    installed: HashMap<RuleKey, FirewallHandle>,
    storage: Storage,
    config: Arc<ArcSwap<DaemonConfig>>,
}

impl FirewallService {
    pub fn new(fw: Option<Box<dyn Firewall>>, storage: Storage, config: Arc<ArcSwap<DaemonConfig>>) -> Self {
        Self { fw, installed: HashMap::new(), storage, config }
    }

    /// Выполняет операцию над WFP в blocking-пуле.
    async fn with_fw<T: Send + 'static>(
        &mut self,
        f: impl FnOnce(&mut dyn Firewall) -> std::io::Result<T> + Send + 'static,
    ) -> Option<std::io::Result<T>> {
        let mut fw = self.fw.take()?;
        let (fw, res) = tokio::task::spawn_blocking(move || {
            let r = f(fw.as_mut());
            (fw, r)
        })
        .await
        .ok()?;
        self.fw = Some(fw);
        Some(res)
    }

    /// Приводит установленные правила к списку из БД.
    async fn reconcile(&mut self) -> anyhow::Result<()> {
        let rows = self.storage.firewall_rules().await?;
        let desired: HashMap<RuleKey, (IpAddr, u8)> = rows
            .into_iter()
            .filter_map(|r| parse_remote(&r.remote).map(|net| ((r.remote, r.origin), net)))
            .collect();
        let remove_keys: Vec<RuleKey> = self.installed.keys().filter(|k| !desired.contains_key(*k)).cloned().collect();
        let add: Vec<(RuleKey, (IpAddr, u8))> =
            desired.into_iter().filter(|(k, _)| !self.installed.contains_key(k)).collect();
        if remove_keys.is_empty() && add.is_empty() {
            return Ok(());
        }
        let remove_handles: Vec<FirewallHandle> = remove_keys.iter().filter_map(|k| self.installed.get(k).cloned()).collect();
        let nets: Vec<(IpAddr, u8)> = add.iter().map(|(_, n)| *n).collect();
        match self.with_fw(move |fw| fw.apply_batch(&nets, &remove_handles)).await {
            None => Ok(()), // WFP недоступен: только БД
            Some(Ok(handles)) => {
                for k in &remove_keys {
                    self.installed.remove(k);
                }
                let added = add.len();
                for ((k, _), h) in add.into_iter().zip(handles) {
                    self.installed.insert(k, h);
                }
                tracing::info!(
                    added,
                    removed = remove_keys.len(),
                    installed = self.installed.len(),
                    "правила фаервола применены"
                );
                Ok(())
            }
            Some(Err(e)) => Err(e.into()),
        }
    }

    async fn sync_feed_rules(&mut self) -> anyhow::Result<()> {
        let cats: Vec<String> =
            self.config.load().firewall.auto_block.iter().map(|c| category_code(*c).to_string()).collect();
        let items = self.storage.block_indicators(cats).await?;
        let rules = items.into_iter().map(|(src, value)| (value, format!("feed:{src}"))).collect();
        self.storage.replace_feed_rules(rules).await?;
        self.reconcile().await
    }

    // `&mut self`: `&Self` через await потребовал бы `Sync` от `dyn Firewall`.
    async fn list(&mut self) -> anyhow::Result<Vec<FirewallRuleInfo>> {
        Ok(self
            .storage
            .firewall_rules()
            .await?
            .into_iter()
            .filter_map(|r| {
                let (remote, prefix) = parse_remote(&r.remote)?;
                Some(FirewallRuleInfo {
                    remote,
                    prefix,
                    origin: origin_info(&r.origin),
                    active: self.installed.contains_key(&(r.remote.clone(), r.origin.clone())),
                    created_at: r.created_at,
                })
            })
            .collect())
    }

    pub async fn run(
        mut self,
        intel: Arc<IntelStore>,
        mut commands: mpsc::Receiver<FirewallCommand>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut generation = intel.subscribe();
        let enabled = self.config.load().firewall.enabled;
        if enabled && let Err(e) = self.sync_feed_rules().await {
            tracing::error!(error = %e, "восстановление правил фаервола");
        }
        loop {
            tokio::select! {
                Ok(()) = generation.changed(), if enabled => {
                    if let Err(e) = self.sync_feed_rules().await {
                        tracing::error!(error = %e, "автоблокировка по фидам");
                    }
                }
                Some(cmd) = commands.recv() => match cmd {
                    FirewallCommand::Block { ip, prefix, reply } => {
                        let res = async {
                            self.storage.insert_firewall_rule(remote_key(ip, prefix), "user".into()).await?;
                            self.reconcile().await
                        }.await;
                        let _ = reply.send(res);
                    }
                    FirewallCommand::Unblock { ip, prefix, reply } => {
                        let res = async {
                            let removed = self.storage.delete_firewall_rule(remote_key(ip, prefix), "user".into()).await?;
                            self.reconcile().await?;
                            Ok(removed)
                        }.await;
                        let _ = reply.send(res);
                    }
                    FirewallCommand::List(reply) => {
                        let _ = reply.send(self.list().await);
                    }
                },
                _ = shutdown.changed() => break,
            }
        }
        // Закрытие хэндла WFP (Drop) снимает все динамические фильтры.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default, Clone)]
    struct FakeFw(Arc<Mutex<Vec<(IpAddr, u8)>>>);
    impl Firewall for FakeFw {
        fn block(&mut self, a: IpAddr, p: u8) -> std::io::Result<FirewallHandle> {
            self.0.lock().unwrap().push((a, p));
            Ok(FirewallHandle(vec![1]))
        }
        fn remove(&mut self, _: &FirewallHandle) -> std::io::Result<()> {
            Ok(())
        }
        fn apply_batch(&mut self, add: &[(IpAddr, u8)], remove: &[FirewallHandle]) -> std::io::Result<Vec<FirewallHandle>> {
            for h in remove {
                self.remove(h)?;
            }
            add.iter().map(|&(a, p)| self.block(a, p)).collect()
        }
    }

    #[test]
    fn remote_keys() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(remote_key(ip, None), "203.0.113.7");
        assert_eq!(remote_key(ip, Some(32)), "203.0.113.7");
        assert_eq!(remote_key("198.51.100.0".parse().unwrap(), Some(24)), "198.51.100.0/24");
        assert_eq!(parse_remote("2001:db8::/32"), Some(("2001:db8::".parse().unwrap(), 32)));
    }

    #[tokio::test]
    async fn user_rule_is_installed_and_listed() {
        let storage = Storage::open_in_memory().unwrap();
        let fake = FakeFw::default();
        let mut svc = FirewallService::new(
            Some(Box::new(fake.clone())),
            storage,
            Arc::new(ArcSwap::from_pointee(DaemonConfig::default())),
        );
        svc.storage.insert_firewall_rule("203.0.113.7".into(), "user".into()).await.unwrap();
        svc.sync_feed_rules().await.unwrap();
        assert_eq!(fake.0.lock().unwrap().as_slice(), &[("203.0.113.7".parse().unwrap(), 32)]);
        let list = svc.list().await.unwrap();
        assert_eq!(list.len(), 1);
        assert!(list[0].active);
        assert_eq!(list[0].origin, FirewallRuleOrigin::User);
    }
}
