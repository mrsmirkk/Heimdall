//! Быстрая проверка заранее, пока компьютер простаивает. После обновления правил всё надо
//! проверить заново; если это уже сделано, проверка по кнопке занимает секунды.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Сколько минут подряд компьютер должен быть свободен.
const QUIET_MINUTES: u32 = 3;
const FREE_BELOW: f64 = 0.2;
/// Другим программам понадобился процессор: уступаем.
const BUSY_ABOVE: f64 = 0.5;
const EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// Базы, с которыми проверяли: наборы правил и хеши.
pub type Version = (Vec<(String, i64)>, i64);

/// Идущая проверка.
pub struct Running {
    pub cancel: Arc<AtomicBool>,
    /// `true` — дошла до конца.
    pub task: tokio::task::JoinHandle<bool>,
    pub version: Version,
}

#[derive(Debug, PartialEq)]
pub enum Step {
    Wait,
    Start,
    Stop,
}

#[derive(Default)]
pub struct Idle {
    quiet: u32,
    done: Option<(Version, Instant)>,
}

impl Idle {
    /// Раз в минуту: `busy` — доля процессора, занятая другими программами.
    pub fn step(&mut self, allowed: bool, busy: f64, running: bool, version: &Version) -> Step {
        if running {
            self.quiet = 0;
            return if allowed && busy < BUSY_ABOVE { Step::Wait } else { Step::Stop };
        }
        self.quiet = if allowed && busy < FREE_BELOW { self.quiet + 1 } else { 0 };
        let fresh = self.done.as_ref().is_some_and(|(v, at)| v == version && at.elapsed() < EVERY);
        // Без правил проверять рано: они ещё скачиваются.
        if self.quiet < QUIET_MINUTES || fresh || version.0.is_empty() {
            return Step::Wait;
        }
        self.quiet = 0;
        Step::Start
    }

    pub fn finished(&mut self, version: Version) {
        self.done = Some((version, Instant::now()));
    }
}

/// Останавливает проверку и ждёт, пока она запишет уже сделанное.
pub async fn stop(running: Option<Running>) {
    if let Some(r) = running {
        r.cancel.store(true, Ordering::Relaxed);
        let _ = r.task.await;
    }
}

/// Работает от сети. Не узнали — считаем, что да: у настольных компьютеров батареи нет.
#[cfg(windows)]
pub fn on_mains() -> bool {
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    // SAFETY: структура из чисел, указатель на неё действителен.
    unsafe {
        let mut s: SYSTEM_POWER_STATUS = std::mem::zeroed();
        GetSystemPowerStatus(&mut s) == 0 || s.ACLineStatus != 0
    }
}

#[cfg(not(windows))]
pub fn on_mains() -> bool {
    true
}

/// Сколько процессора заняли другие программы между двумя вызовами.
#[derive(Default)]
pub struct Meter {
    last: Option<[u64; 3]>,
}

impl Meter {
    pub fn others(&mut self) -> f64 {
        let Some(now) = times() else { return 1.0 };
        let Some(was) = self.last.replace(now) else { return 1.0 };
        let [idle, total, own] = [0, 1, 2].map(|i| now[i].saturating_sub(was[i]) as f64);
        if total > 0.0 { ((total - idle - own) / total).clamp(0.0, 1.0) } else { 1.0 }
    }
}

/// Простой, всё время процессоров и время этого процесса.
#[cfg(windows)]
fn times() -> Option<[u64; 3]> {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes, GetSystemTimes};

    use crate::win::filetime_u64;
    // SAFETY: структуры из чисел, указатели действительны; псевдохэндл не закрывается.
    unsafe {
        let [mut idle, mut kernel, mut user, mut a, mut b, mut own_k, mut own_u] = std::mem::zeroed();
        if GetSystemTimes(&mut idle, &mut kernel, &mut user) == 0
            || GetProcessTimes(GetCurrentProcess(), &mut a, &mut b, &mut own_k, &mut own_u) == 0
        {
            return None;
        }
        // Время ядра уже включает простой.
        Some([filetime_u64(idle), filetime_u64(kernel) + filetime_u64(user), filetime_u64(own_k) + filetime_u64(own_u)])
    }
}

#[cfg(not(windows))]
fn times() -> Option<[u64; 3]> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_after_quiet_minutes_and_gives_way() {
        let v = |n| (vec![("yara".to_owned(), n)], 0);
        let mut idle = Idle::default();
        let free = |idle: &mut Idle, v: &Version| idle.step(true, 0.05, false, v);
        assert_eq!([free(&mut idle, &v(1)), free(&mut idle, &v(1))], [Step::Wait, Step::Wait]);
        assert_eq!(idle.step(true, 0.9, false, &v(1)), Step::Wait, "занят — отсчёт заново");
        assert_eq!([0; 3].map(|_| free(&mut idle, &v(1))), [Step::Wait, Step::Wait, Step::Start]);
        assert_eq!(idle.step(true, 0.3, true, &v(1)), Step::Wait);
        assert_eq!(idle.step(true, 0.7, true, &v(1)), Step::Stop);
        assert_eq!(idle.step(false, 0.0, true, &v(1)), Step::Stop, "питание от батареи или выключено");

        idle.finished(v(1));
        assert_eq!([0; 4].map(|_| free(&mut idle, &v(1))), [const { Step::Wait }; 4], "уже проверено");
        assert_eq!(free(&mut idle, &v(2)), Step::Start, "обновились правила");
        assert_eq!([0; 4].map(|_| free(&mut idle, &(vec![], 0))), [const { Step::Wait }; 4], "правил ещё нет");
    }

    #[test]
    #[cfg(windows)]
    fn load_of_other_programs_is_a_share() {
        let mut m = Meter::default();
        assert_eq!(m.others(), 1.0, "первый замер ничего не говорит");
        std::thread::sleep(Duration::from_millis(100));
        assert!((0.0..=1.0).contains(&m.others()));
    }
}
