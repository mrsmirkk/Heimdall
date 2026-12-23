//! Фаервол на Windows Filtering Platform (user-mode API, без драйвера).
//!
//! Сессия **динамическая**: все фильтры, провайдер и подслой удаляются ядром,
//! когда демон закрывает хэндл или падает. Правила хранятся в SQLite и
//! заново ставятся при старте. Сбой демона = «fail-open» (сеть работает без
//! блокировок), а не «сеть сломана навсегда остатками правил».
//!
//! Требует прав администратора / SYSTEM (BFE проверяет доступ).

use std::io;
use std::net::IpAddr;

use heimdall_core::platform::{Firewall, FirewallHandle};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FWP_E_FILTER_NOT_FOUND, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmSubLayerAdd0, FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE,
    FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_PROVIDER0, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_EMPTY,
    FWP_MATCH_EQUAL, FWP_UINT32, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

use super::{code_error, wide};

use heimdall_core::i18n::t;
/// Фиксированные ключи — по ним администратор найдёт объекты Heimdall в `netsh wfp show state`.
const PROVIDER_KEY: GUID = GUID::from_u128(0x6b1f_7e5a_3c2d_4e8f_9a01_48e1_6d0a_11d0);
const SUBLAYER_KEY: GUID = GUID::from_u128(0x6b1f_7e5a_3c2d_4e8f_9a01_48e1_6d0a_11d1);

pub struct WfpFirewall {
    engine: HANDLE,
}

// SAFETY: хэндл движка BFE не привязан к потоку; доступ сериализует владелец (`&mut self`).
unsafe impl Send for WfpFirewall {}

fn check(rc: u32) -> io::Result<()> {
    if rc == 0 { Ok(()) } else { Err(code_error(rc)) }
}

/// Отображаемое имя: буфер должен жить, пока структура передаётся в API.
struct Display {
    name: Vec<u16>,
    desc: Vec<u16>,
}

impl Display {
    fn new(name: &str, desc: &str) -> Self {
        Self { name: wide(name), desc: wide(desc) }
    }

    fn data(&mut self) -> FWPM_DISPLAY_DATA0 {
        FWPM_DISPLAY_DATA0 { name: self.name.as_mut_ptr(), description: self.desc.as_mut_ptr() }
    }
}

impl WfpFirewall {
    pub fn open() -> io::Result<Self> {
        let mut disp = Display::new("Heimdall", "Heimdall dynamic session");
        let mut engine: HANDLE = std::ptr::null_mut();
        // SAFETY: структуры инициализированы нулями и заполнены; хэндл закрывается в Drop.
        unsafe {
            let mut session: FWPM_SESSION0 = std::mem::zeroed();
            session.displayData = disp.data();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            check(FwpmEngineOpen0(std::ptr::null(), RPC_C_AUTHN_WINNT, std::ptr::null(), &session, &mut engine))?;
        }
        let fw = Self { engine };
        fw.in_transaction(|fw| fw.register())?;
        Ok(fw)
    }

    fn register(&self) -> io::Result<()> {
        let mut pdisp = Display::new("Heimdall", "Heimdall local security daemon");
        let mut sdisp = Display::new("Heimdall blocklist", t("Блокировки Heimdall (пользователь и фиды C2)", "Heimdall blocks (user and C2 feeds)"));
        let mut provider_key = PROVIDER_KEY;
        // SAFETY: все указатели внутри структур живут до конца блока.
        unsafe {
            let mut provider: FWPM_PROVIDER0 = std::mem::zeroed();
            provider.providerKey = PROVIDER_KEY;
            provider.displayData = pdisp.data();
            check(FwpmProviderAdd0(self.engine, &provider, std::ptr::null_mut()))?;

            let mut sub: FWPM_SUBLAYER0 = std::mem::zeroed();
            sub.subLayerKey = SUBLAYER_KEY;
            sub.displayData = sdisp.data();
            sub.providerKey = &mut provider_key;
            sub.weight = 0x8000;
            check(FwpmSubLayerAdd0(self.engine, &sub, std::ptr::null_mut()))
        }
    }

    fn in_transaction<T>(&self, f: impl FnOnce(&Self) -> io::Result<T>) -> io::Result<T> {
        // SAFETY: движок открыт; транзакция завершается commit или abort.
        unsafe {
            check(FwpmTransactionBegin0(self.engine, 0))?;
            match f(self) {
                Ok(v) => {
                    check(FwpmTransactionCommit0(self.engine))?;
                    Ok(v)
                }
                Err(e) => {
                    FwpmTransactionAbort0(self.engine);
                    Err(e)
                }
            }
        }
    }

    fn add_filter(&self, layer: GUID, cond: &mut FWPM_FILTER_CONDITION0, label: &str) -> io::Result<u64> {
        let mut disp = Display::new(label, "Heimdall block");
        let mut provider_key = PROVIDER_KEY;
        let mut id = 0u64;
        // SAFETY: условие и строки живут до конца вызова; BFE копирует фильтр.
        unsafe {
            let mut f: FWPM_FILTER0 = std::mem::zeroed();
            f.displayData = disp.data();
            f.providerKey = &mut provider_key;
            f.layerKey = layer;
            f.subLayerKey = SUBLAYER_KEY;
            f.weight.r#type = FWP_EMPTY; // вес назначает BFE
            f.numFilterConditions = 1;
            f.filterCondition = cond;
            f.action.r#type = FWP_ACTION_BLOCK;
            check(FwpmFilterAdd0(self.engine, &f, std::ptr::null_mut(), &mut id))?;
        }
        Ok(id)
    }

    /// Фильтры на исходящие (connect) и входящие (recv_accept) соединения.
    fn block_inner(&self, addr: IpAddr, prefix: u8) -> io::Result<FirewallHandle> {
        let label = format!("Heimdall block {addr}/{prefix}");
        let mut ids = Vec::with_capacity(2);
        match addr {
            IpAddr::V4(v4) => {
                let prefix = prefix.min(32);
                let host = u32::from(v4); // WFP ждёт IPv4 в порядке байт хоста
                let mut mask = FWP_V4_ADDR_AND_MASK {
                    addr: host,
                    mask: if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) },
                };
                // SAFETY: объединение заполняется согласно выбранному `type`.
                let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                cond.matchType = FWP_MATCH_EQUAL;
                if prefix == 32 {
                    cond.conditionValue.r#type = FWP_UINT32;
                    cond.conditionValue.Anonymous.uint32 = host;
                } else {
                    cond.conditionValue.r#type = FWP_V4_ADDR_MASK;
                    cond.conditionValue.Anonymous.v4AddrMask = &mut mask;
                }
                for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4] {
                    ids.push(self.add_filter(layer, &mut cond, &label)?);
                }
            }
            IpAddr::V6(v6) => {
                let mut mask = FWP_V6_ADDR_AND_MASK { addr: v6.octets(), prefixLength: prefix.min(128) };
                // SAFETY: см. выше.
                let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                cond.matchType = FWP_MATCH_EQUAL;
                cond.conditionValue.r#type = FWP_V6_ADDR_MASK;
                cond.conditionValue.Anonymous.v6AddrMask = &mut mask;
                for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6] {
                    ids.push(self.add_filter(layer, &mut cond, &label)?);
                }
            }
        }
        Ok(FirewallHandle(ids))
    }

    /// Фильтры по идентификатору приложения (путь в виде NT-устройства) на все
    /// четыре слоя ALE: программа не откроет и не примет ни одного соединения.
    fn block_app_inner(&self, app: &std::path::Path) -> io::Result<FirewallHandle> {
        let label = format!("Heimdall block app {}", app.display());
        let path = wide(&app.to_string_lossy());
        let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // SAFETY: строка завершена нулём; память blob освобождает FwpmFreeMemory0.
        check(unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut blob) })?;
        let mut ids = Vec::with_capacity(4);
        let res = (|| {
            // SAFETY: объединение заполняется согласно `type`; blob жив до освобождения ниже.
            let mut cond: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            cond.matchType = FWP_MATCH_EQUAL;
            cond.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
            cond.conditionValue.Anonymous.byteBlob = blob;
            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ] {
                ids.push(self.add_filter(layer, &mut cond, &label)?);
            }
            Ok(())
        })();
        // SAFETY: blob выделен FwpmGetAppIdFromFileName0.
        unsafe { FwpmFreeMemory0(&mut blob as *mut *mut FWP_BYTE_BLOB as *mut *mut core::ffi::c_void) };
        res.map(|()| FirewallHandle(ids))
    }

    fn remove_inner(&self, handle: &FirewallHandle) -> io::Result<()> {
        for &id in &handle.0 {
            // SAFETY: движок открыт; несуществующий id — не ошибка.
            let rc = unsafe { FwpmFilterDeleteById0(self.engine, id) };
            if rc != 0 && rc != FWP_E_FILTER_NOT_FOUND as u32 {
                return Err(code_error(rc));
            }
        }
        Ok(())
    }
}

impl Firewall for WfpFirewall {
    fn block(&mut self, addr: IpAddr, prefix: u8) -> io::Result<FirewallHandle> {
        self.in_transaction(|fw| fw.block_inner(addr, prefix))
    }

    fn remove(&mut self, handle: &FirewallHandle) -> io::Result<()> {
        self.in_transaction(|fw| fw.remove_inner(handle))
    }

    fn apply_batch(&mut self, add: &[(IpAddr, u8)], remove: &[FirewallHandle]) -> io::Result<Vec<FirewallHandle>> {
        self.in_transaction(|fw| {
            for h in remove {
                fw.remove_inner(h)?;
            }
            add.iter().map(|&(a, p)| fw.block_inner(a, p)).collect()
        })
    }

    fn block_app(&mut self, app: &std::path::Path) -> io::Result<FirewallHandle> {
        self.in_transaction(|fw| fw.block_app_inner(app))
    }
}

impl Drop for WfpFirewall {
    fn drop(&mut self) {
        // SAFETY: хэндл открыт в `open`; закрытие удаляет все динамические объекты.
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Требует прав администратора: `cargo test -p heimdall-daemon wfp -- --ignored`
    /// из повышенной консоли. Ставит и снимает реальные фильтры для документационных
    /// сетей (TEST-NET-3, 2001:db8::/32), которые не маршрутизируются в интернете.
    #[test]
    #[ignore = "нужны права администратора (BFE)"]
    fn installs_and_removes_filters() {
        let mut fw = WfpFirewall::open().expect("FwpmEngineOpen0 (запущено без прав администратора?)");
        let one = fw.block("203.0.113.7".parse().unwrap(), 32).unwrap();
        assert_eq!(one.0.len(), 2, "connect + recv_accept");
        let batch = fw
            .apply_batch(&[("203.0.113.0".parse().unwrap(), 24), ("2001:db8::".parse().unwrap(), 32)], &[one])
            .unwrap();
        assert_eq!(batch.len(), 2);
        assert!(batch.iter().all(|h| h.0.len() == 2 && h.0.iter().all(|&id| id != 0)));
        for h in &batch {
            fw.remove(h).unwrap();
        }
        // Повторное удаление — не ошибка (FWP_E_FILTER_NOT_FOUND).
        fw.remove(&batch[0]).unwrap();

        // Блокировка программы: четыре слоя ALE.
        let notepad = std::path::Path::new(r"C:\Windows\System32\notepad.exe");
        let app = fw.block_app(notepad).unwrap();
        assert_eq!(app.0.len(), 4);
        fw.remove(&app).unwrap();
        assert!(fw.block_app(std::path::Path::new(r"C:\no\such\app.exe")).is_err());
    }
}
