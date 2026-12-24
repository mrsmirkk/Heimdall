//! Состояние брандмауэра Windows для экрана «Сеть и фаервол» и «Главной».
//!
//! Только чтение через `INetFwPolicy2`: права администратора не нужны, и
//! Heimdall ничего в брандмауэре не меняет — его правила живут в WFP.

use heimdall_core::i18n::t;

/// Профиль сети, как его называет Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Domain,
    Private,
    Public,
}

impl Profile {
    pub const ALL: [Profile; 3] = [Profile::Domain, Profile::Private, Profile::Public];

    pub fn title(self) -> &'static str {
        match self {
            Profile::Domain => t("Сеть домена", "Domain network"),
            Profile::Private => t("Частная сеть", "Private network"),
            Profile::Public => t("Общедоступная сеть", "Public network"),
        }
    }

    /// Бит `NET_FW_PROFILE_TYPE2`.
    fn bit(self) -> i32 {
        match self {
            Profile::Domain => 1,
            Profile::Private => 2,
            Profile::Public => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FirewallState {
    /// Включён ли брандмауэр: домен, частная, общедоступная.
    enabled: [bool; 3],
    /// Профили подключённых сейчас сетей (биты `NET_FW_PROFILE_TYPE2`).
    active: i32,
}

impl FirewallState {
    #[cfg(feature = "shots")]
    pub fn sample() -> Self {
        Self { enabled: [true; 3], active: Profile::Private.bit() }
    }

    pub fn enabled(&self, p: Profile) -> bool {
        self.enabled[p as usize]
    }

    pub fn is_active(&self, p: Profile) -> bool {
        self.active & p.bit() != 0
    }

    /// Брандмауэр выключен хотя бы для одной подключённой сети (без сети — для любой).
    pub fn active_off(&self) -> bool {
        let relevant: Vec<Profile> = Profile::ALL.into_iter().filter(|p| self.is_active(*p)).collect();
        if relevant.is_empty() {
            Profile::ALL.iter().any(|p| !self.enabled(*p))
        } else {
            relevant.iter().any(|p| !self.enabled(*p))
        }
    }

    /// Самый важный профиль для короткого статуса: подключённый, иначе общедоступный.
    pub fn primary(&self) -> Profile {
        Profile::ALL.into_iter().rev().find(|p| self.is_active(*p)).unwrap_or(Profile::Public)
    }
}

/// `None` — брандмауэр недоступен (служба остановлена, другой сетевой экран).
#[cfg(windows)]
pub fn query() -> Option<FirewallState> {
    use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwPolicy2, NetFwPolicy2, NET_FW_PROFILE_TYPE2};
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED};

    // SAFETY: COM инициализируется для текущего потока и снимается, только если
    // инициализация удалась; объект политики освобождается раньше CoUninitialize.
    unsafe {
        let init = CoInitializeEx(None, COINIT_MULTITHREADED);
        let state = (|| -> windows::core::Result<FirewallState> {
            let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)?;
            let mut enabled = [false; 3];
            for p in Profile::ALL {
                enabled[p as usize] = policy.get_FirewallEnabled(NET_FW_PROFILE_TYPE2(p.bit()))?.as_bool();
            }
            Ok(FirewallState { enabled, active: policy.CurrentProfileTypes()? })
        })();
        if init.is_ok() {
            CoUninitialize();
        }
        state.ok()
    }
}

#[cfg(not(windows))]
pub fn query() -> Option<FirewallState> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_profile_decides() {
        // Подключена общедоступная сеть, брандмауэр выключен только для домена.
        let s = FirewallState { enabled: [false, true, true], active: 4 };
        assert!(!s.active_off());
        assert_eq!(s.primary(), Profile::Public);
        // Выключен для подключённой частной сети.
        let s = FirewallState { enabled: [true, false, true], active: 2 };
        assert!(s.active_off());
        assert_eq!(s.primary(), Profile::Private);
        // Сетей нет: важен любой выключенный профиль.
        let s = FirewallState { enabled: [true, true, false], active: 0 };
        assert!(s.active_off());
    }
}
