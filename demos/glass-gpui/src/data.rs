//! Выдуманные данные: демка ничего не читает с компьютера.

use crate::icons::Icon;

pub struct Process {
    pub name: &'static str,
    pub publisher: &'static str,
    pub pid: u32,
    pub cpu: f32,
    pub memory: u32,
    pub risk: u32,
}

pub fn processes() -> Vec<Process> {
    const KNOWN: [(&str, &str, u32); 14] = [
        ("explorer.exe", "Microsoft", 2),
        ("firefox.exe", "Mozilla", 4),
        ("svchost.exe", "Microsoft", 0),
        ("steam.exe", "Valve", 6),
        ("code.exe", "Microsoft", 5),
        ("obs64.exe", "OBS Project", 12),
        ("updater.exe", "Нет подписи", 64),
        ("discord.exe", "Discord", 8),
        ("dwm.exe", "Microsoft", 0),
        ("python.exe", "Python Software Foundation", 22),
        ("spotify.exe", "Spotify", 7),
        ("rustc.exe", "Нет подписи", 28),
        ("telegram.exe", "Telegram", 6),
        ("crypt_helper.exe", "Нет подписи", 87),
    ];
    (0..210)
        .map(|i| {
            let (name, publisher, risk) = KNOWN[(i * 5 + i / 14) % KNOWN.len()];
            let wave = ((i * 37 % 101) as f32 / 101.0).powi(4);
            Process { name, publisher, pid: 1180 + i as u32 * 172 % 29_000, cpu: wave * 14.0, memory: 9 + (i as u32 * 97 % 640), risk }
        })
        .collect()
}

#[derive(Clone)]
pub struct Event {
    pub title: &'static str,
    pub detail: &'static str,
    pub when: &'static str,
    pub icon: Icon,
    /// Угроза: единственное, что выделено красным.
    pub alarm: bool,
    /// Нужно решение: в карантин или разрешить.
    pub decide: bool,
}

pub fn events() -> Vec<Event> {
    let e = |title, detail, when, icon, alarm, decide| Event { title, detail, when, icon, alarm, decide };
    vec![
        e("crypt_helper.exe похож на вымогатель", "Правило YARA и опасные секции в файле, риск 87 из 100", "2 минуты назад", Icon::Warning, true, true),
        e("updater.exe добавился в автозагрузку", "Нет подписи, запускается при входе в систему", "час назад", Icon::Flash, false, true),
        e("Базы угроз обновлены", "9068 правил из двух источников", "3 часа назад", Icon::Download, false, false),
        e("Полная проверка завершена", "1 707 886 файлов, угроз нет", "вчера", Icon::Check, false, false),
        e("Блокировка сети снята", "python.exe снова может выходить в интернет", "вчера", Icon::Wifi, false, false),
    ]
}
