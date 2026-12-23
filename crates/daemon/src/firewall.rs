//! Сервис фаервола: правила в SQLite — источник истины, WFP — исполнитель.
//!
//! * при старте ставит все сохранённые правила (сессия WFP динамическая);
//! * после каждого обновления индикаторов пересобирает автоблокировки
//!   выбранных категорий (по умолчанию только C2) одной транзакцией WFP;
//! * без прав администратора работает «вхолостую»: правила сохраняются,
//!   `active = false`, в лог одно предупреждение.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use arc_swap::ArcSwap;
use heimdall_core::config::DaemonConfig;
use heimdall_core::ipc::{FirewallRuleInfo, FirewallRuleOrigin};
use heimdall_core::platform::{Firewall, FirewallHandle};
use tokio::sync::{mpsc, oneshot, watch};

use crate::intel::IntelStore;
use crate::storage::{category_code, Storage};

use heimdall_core::tr;
pub enum FirewallCommand {
    Block { ip: IpAddr, prefix: Option<u8>, reply: oneshot::Sender<anyhow::Result<()>> },
    Unblock { ip: IpAddr, prefix: Option<u8>, reply: oneshot::Sender<anyhow::Result<bool>> },
    BlockApp { path: PathBuf, reply: oneshot::Sender<anyhow::Result<()>> },
    UnblockApp { path: PathBuf, reply: oneshot::Sender<anyhow::Result<bool>> },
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

/// Правило программы хранится в той же колонке `remote` с префиксом.
const APP_PREFIX: &str = "app:";

pub fn app_key(path: &std::path::Path) -> String {
    format!("{APP_PREFIX}{}", path.display())
}

#[derive(Debug, Clone, PartialEq)]
enum Target {
    Net(IpAddr, u8),
    App(PathBuf),
}

fn parse_target(s: &str) -> Option<Target> {
    match s.strip_prefix(APP_PREFIX) {
        Some(p) if !p.is_empty() => Some(Target::App(PathBuf::from(p))),
        Some(_) => None,
        None => parse_remote(s).map(|(ip, p)| Target::Net(ip, p)),
    }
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
        let desired: HashMap<RuleKey, Target> = rows
            .into_iter()
            .filter_map(|r| parse_target(&r.remote).map(|t| ((r.remote, r.origin), t)))
            .collect();
        let remove_keys: Vec<RuleKey> = self.installed.keys().filter(|k| !desired.contains_key(*k)).cloned().collect();
        let mut add: Vec<(RuleKey, Target)> =
            desired.into_iter().filter(|(k, _)| !self.installed.contains_key(k)).collect();
        if remove_keys.is_empty() && add.is_empty() {
            return Ok(());
        }
        // Сначала адреса (одной транзакцией), затем программы — в том же порядке, что и handles.
        add.sort_by_key(|(_, t)| matches!(t, Target::App(_)));
        let remove_handles: Vec<FirewallHandle> = remove_keys.iter().filter_map(|k| self.installed.get(k).cloned()).collect();
        let nets: Vec<(IpAddr, u8)> =
            add.iter().filter_map(|(_, t)| if let Target::Net(ip, p) = t { Some((*ip, *p)) } else { None }).collect();
        let apps: Vec<PathBuf> =
            add.iter().filter_map(|(_, t)| if let Target::App(p) = t { Some(p.clone()) } else { None }).collect();
        let applied = self
            .with_fw(move |fw| {
                let mut handles = fw.apply_batch(&nets, &remove_handles)?;
                for app in &apps {
                    // Файла программы больше нет — правило остаётся в БД, но не ставится.
                    match fw.block_app(app) {
                        Ok(h) => handles.push(h),
                        Err(e) => {
                            tracing::warn!(app = %app.display(), error = %e, "блокировка программы не установлена");
                            handles.push(FirewallHandle::default());
                        }
                    }
                }
                Ok(handles)
            })
            .await;
        match applied {
            None => Ok(()), // WFP недоступен: только БД
            Some(Ok(handles)) => {
                for k in &remove_keys {
                    self.installed.remove(k);
                }
                let added = add.len();
                for ((k, _), h) in add.into_iter().zip(handles) {
                    if !h.0.is_empty() {
                        self.installed.insert(k, h);
                    }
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
                let (remote, prefix, app) = match parse_target(&r.remote)? {
                    Target::Net(ip, p) => (ip, p, None),
                    Target::App(path) => (IpAddr::from([0, 0, 0, 0]), 0, Some(path)),
                };
                Some(FirewallRuleInfo {
                    remote,
                    prefix,
                    app,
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
                    FirewallCommand::BlockApp { path, reply } => {
                        let res = async {
                            self.storage.insert_firewall_rule(app_key(&path), "user".into()).await?;
                            self.reconcile().await?;
                            let key = (app_key(&path), "user".to_string());
                            // Без WFP (нет прав) правило только сохранено — это не ошибка.
                            if self.fw.is_some() && !self.installed.contains_key(&key) {
                                self.storage.delete_firewall_rule(key.0, key.1).await?;
                                anyhow::bail!("{}", tr!("Windows не приняла правило для этой программы", "Windows rejected the rule for this program"));
                            }
                            Ok(())
                        }.await;
                        let _ = reply.send(res);
                    }
                    FirewallCommand::UnblockApp { path, reply } => {
                        let res = async {
                            let removed = self.storage.delete_firewall_rule(app_key(&path), "user".into()).await?;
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

    #[tokio::test]
    async fn app_rules_are_installed_listed_and_removed() {
        #[derive(Default, Clone)]
        struct AppFw(Arc<Mutex<Vec<PathBuf>>>);
        impl Firewall for AppFw {
            fn block(&mut self, _: IpAddr, _: u8) -> std::io::Result<FirewallHandle> {
                Ok(FirewallHandle(vec![1]))
            }
            fn remove(&mut self, _: &FirewallHandle) -> std::io::Result<()> {
                Ok(())
            }
            fn apply_batch(&mut self, add: &[(IpAddr, u8)], _: &[FirewallHandle]) -> std::io::Result<Vec<FirewallHandle>> {
                Ok(add.iter().map(|_| FirewallHandle(vec![1])).collect())
            }
            fn block_app(&mut self, app: &std::path::Path) -> std::io::Result<FirewallHandle> {
                if app.ends_with("missing.exe") {
                    return Err(std::io::ErrorKind::NotFound.into());
                }
                self.0.lock().unwrap().push(app.to_path_buf());
                Ok(FirewallHandle(vec![7, 8, 9, 10]))
            }
        }
        let storage = Storage::open_in_memory().unwrap();
        let fake = AppFw::default();
        let mut svc =
            FirewallService::new(Some(Box::new(fake.clone())), storage, Arc::new(ArcSwap::from_pointee(DaemonConfig::default())));
        let app = PathBuf::from(r"C:\Tools\miner.exe");
        svc.storage.insert_firewall_rule(app_key(&app), "user".into()).await.unwrap();
        svc.storage.insert_firewall_rule("203.0.113.7".into(), "user".into()).await.unwrap();
        svc.storage.insert_firewall_rule(app_key(std::path::Path::new(r"C:\gone\missing.exe")), "user".into()).await.unwrap();
        svc.reconcile().await.unwrap();
        assert_eq!(fake.0.lock().unwrap().as_slice(), std::slice::from_ref(&app));

        let list = svc.list().await.unwrap();
        let rule = list.iter().find(|r| r.app.as_ref() == Some(&app)).unwrap();
        assert!(rule.active);
        let missing = list.iter().find(|r| r.app.as_ref().is_some_and(|p| p.ends_with("missing.exe"))).unwrap();
        assert!(!missing.active, "файла нет — правило сохранено, но не установлено");
        assert!(list.iter().any(|r| r.app.is_none() && r.active));
        assert_eq!(parse_target("app:"), None);
    }
}
