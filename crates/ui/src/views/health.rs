//! «Здоровье устройства»: износ батареи, состояние дисков, неполадки устройств
//! и защита ядра от неподписанных драйверов. Данные собирает служба (SMART
//! дисков доступен только ей), интерфейс их только показывает.

use gpui::{div, prelude::*, px, AnyElement, Context, SharedString};
use heimdall_core::health::{BatteryHealth, DeviceHealth, DeviceReport, DiskBus, DiskHealth, DiskMedia, HealthStatus, KernelIntegrity};

use super::protection::{facts, section};
use super::{card_columns, in_columns, MainView};
use crate::app::{now, AppState};
use crate::format;
use crate::icons::Icon;
use crate::theme::{Rgba, ThemeColors};
use crate::widgets::{self, Tone};

use heimdall_core::i18n::t;
use heimdall_core::tr;
/// Ширина полос здоровья: на широком окне полоса во всю карточку читается хуже.
const METER_WIDTH: f32 = 280.;

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let summary = summary_card(c, state, cx).into_any_element();
    let Some(h) = &state.device_health else { return summary };
    let battery = (!h.batteries.is_empty()).then(|| battery_card(c, &h.batteries).into_any_element());
    let disks = disks_card(c, &h.disks).into_any_element();
    let devices = devices_card(c, h.devices.as_ref(), cx).into_any_element();
    let kernel = kernel_card(c, h.kernel, cx).into_any_element();
    let first: Vec<_> = [Some(summary), battery].into_iter().flatten().collect();
    let columns = match card_columns(view.content_w) {
        1 => vec![first.into_iter().chain([disks, devices, kernel]).collect()],
        2 => vec![first.into_iter().chain([devices]).collect(), vec![disks, kernel]],
        _ => vec![first, vec![disks], vec![devices, kernel]],
    };
    in_columns(columns).into_any_element()
}

fn tone(s: HealthStatus) -> Tone {
    match s {
        HealthStatus::Good => Tone::Safe,
        HealthStatus::Caution => Tone::Warn,
        HealthStatus::Bad => Tone::Danger,
        HealthStatus::Unknown => Tone::Neutral,
    }
}

fn status_label(s: HealthStatus) -> &'static str {
    match s {
        HealthStatus::Good => t("Хорошо", "Good"),
        HealthStatus::Caution => t("Внимание", "Attention"),
        HealthStatus::Bad => t("Плохо", "Bad"),
        HealthStatus::Unknown => t("Нет данных", "No data"),
    }
}

/// Полоса уровня (процент уже есть в подписи рядом).
fn meter_row(c: &ThemeColors, percent: u8, color: Rgba) -> gpui::Div {
    div().w(px(METER_WIDTH)).child(widgets::meter(c, percent as f32 / 100.0, color))
}

/// Открывает оснастку или страницу настроек Windows через оболочку
/// (`start` сам запросит повышение прав, если оснастка его требует).
fn open_system(target: &'static str) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = std::process::Command::new("cmd").args(["/c", "start", "", target]).creation_flags(CREATE_NO_WINDOW).spawn();
    }
    #[cfg(not(windows))]
    let _ = target;
}

fn system_link(c: &ThemeColors, id: &'static str, label: &'static str, target: &'static str) -> impl IntoElement {
    widgets::link(c, id, label).on_click(move |_, _, _| open_system(target))
}

// ───────────── Итог ─────────────

/// Что именно требует внимания — для строки итога.
fn issues(h: &DeviceHealth, at_least: HealthStatus) -> Vec<String> {
    let bad = |s: HealthStatus| s == at_least || (at_least == HealthStatus::Caution && s == HealthStatus::Bad);
    let mut v = Vec::new();
    for b in h.batteries.iter().filter(|b| bad(b.status())) {
        v.push(tr!("батарея {}", "battery {}", b.name));
    }
    for d in h.disks.iter().filter(|d| bad(d.assess().status)) {
        v.push(tr!("диск {}", "disk {}", d.model));
    }
    if h.devices.as_ref().is_some_and(|d| bad(d.status())) {
        v.push(t("устройства", "devices").into());
    }
    if h.kernel.is_some_and(|k| bad(k.status())) {
        v.push(t("защита ядра", "kernel protection").into());
    }
    v
}

fn summary_card(c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> impl IntoElement {
    let health = state.device_health.as_ref();
    let summary = health.map_or(HealthStatus::Unknown, DeviceHealth::summary);
    let (lead, mut lines) = match health {
        None => (
            t("Идёт первая проверка…", "Running the first check…").to_string(),
            vec![t("Служба проверяет батарею, диски и драйверы через несколько секунд после запуска.", "The service checks the battery, disks and drivers a few seconds after it starts.").to_string()],
        ),
        Some(h) => {
            let lead = match summary {
                HealthStatus::Bad => tr!("Обнаружены неисправности: {}.", "Problems found: {}.", issues(h, HealthStatus::Bad).join(", ")),
                HealthStatus::Caution => tr!("Есть на что обратить внимание: {}.", "Worth a look: {}.", issues(h, HealthStatus::Caution).join(", ")),
                HealthStatus::Good => t("Проблем не обнаружено.", "No problems found.").to_string(),
                HealthStatus::Unknown => t("Сведений о состоянии нет.", "No health information.").to_string(),
            };
            (
                lead,
                vec![tr!(
                    "Последняя проверка: {} · служба проверяет сама каждые 15 минут", "Last check: {} · the service checks every 15 minutes",
                    format::when(h.collected_at, now())
                )],
            )
        }
    };
    if let Some(h) = health {
        lines.extend(h.problems.iter().map(|p| tr!("Не удалось проверить: {p}", "Could not check: {p}")));
    }
    let refreshing = state.health_refreshing;
    let button = widgets::small_button_icon(
        c,
        "health-refresh",
        Icon::Refresh,
        if refreshing { t("Проверяю…", "Checking…") } else { t("Проверить сейчас", "Check now") },
        Tone::Neutral,
    )
    .when(!refreshing, |b| b.on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.refresh_device_health(cx)))));
    section(c, Icon::HeartPulse, tone(summary), t("Отчёт о работоспособности", "Health report"))
        .child(facts(c, lead, lines))
        .child(div().flex().child(button))
}

// ───────────── Батарея ─────────────

fn battery_card(c: &ThemeColors, batteries: &[BatteryHealth]) -> impl IntoElement {
    let worst = batteries.iter().fold(HealthStatus::Unknown, |s, b| s.worst(b.status()));
    let mut card = section(c, Icon::Battery, tone(worst), if batteries.len() > 1 { t("Батареи", "Batteries") } else { t("Батарея", "Battery") });
    for (i, b) in batteries.iter().enumerate() {
        card = card.when(i > 0, |d| d.child(div().h(px(1.)).bg(c.border_subtle))).child(battery_block(c, b));
    }
    card.child(widgets::muted(c, t("Здоровье — полная ёмкость относительно заводской. Ниже 80% батарея садится заметно быстрее.", "Health is the full charge capacity relative to the design capacity. Below 80% the battery drains noticeably faster.")))
}

fn battery_block(c: &ThemeColors, b: &BatteryHealth) -> impl IntoElement {
    let status = b.status();
    let lead = match (b.health_percent(), status) {
        (Some(p), HealthStatus::Bad) => tr!("Здоровье батареи: {p}% — батарея изношена", "Battery health: {p}%, the battery is worn out"),
        (Some(p), HealthStatus::Caution) => tr!("Здоровье батареи: {p}% — заметный износ", "Battery health: {p}%, noticeable wear"),
        (Some(p), _) => tr!("Здоровье батареи: {p}%", "Battery health: {p}%"),
        (None, _) => t("Драйвер батареи не сообщает ёмкость", "The battery driver does not report capacity").to_string(),
    };
    let mut lines = Vec::new();
    if b.designed_capacity > 0 && b.full_capacity > 0 {
        lines.push(if b.relative {
            tr!("Ёмкость: {} из {} условных единиц", "Capacity: {} of {} relative units", format::count(b.full_capacity as u64), format::count(b.designed_capacity as u64))
        } else {
            tr!("Ёмкость: {:.1} из {:.1} Вт·ч", "Capacity: {:.1} of {:.1} Wh", b.full_capacity as f64 / 1000.0, b.designed_capacity as f64 / 1000.0)
        });
    }
    lines.push(match b.cycle_count {
        Some(n) => tr!("Циклов заряда: {}", "Charge cycles: {}", format::count(n as u64)),
        None => t("Циклы заряда: прошивка батареи их не сообщает", "Charge cycles: not reported by the battery firmware").to_string(),
    });
    if let Some(charge) = b.charge_percent {
        let power = match (b.on_ac, b.charging) {
            (_, Some(true)) => t(" · заряжается", " · charging"),
            (Some(true), _) => t(" · от сети", " · on AC power"),
            (Some(false), _) => t(" · от батареи", " · on battery"),
            _ => "",
        };
        lines.push(tr!("Заряд: {charge}%{power}", "Charge: {charge}%{power}"));
    }
    let about: Vec<&str> = [Some(b.name.as_str()), b.manufacturer.as_deref(), b.chemistry.as_deref()].into_iter().flatten().collect();
    lines.push(about.join(" · "));

    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(facts(c, lead, Vec::new()))
        .children(b.health_percent().map(|p| meter_row(c, p, tone(status).color(c)).mb_1()))
        .child(div().flex().flex_col().gap(px(1.)).children(lines.into_iter().map(|l| widgets::muted(c, l))))
}

// ───────────── Диски ─────────────

fn disks_card(c: &ThemeColors, disks: &[DiskHealth]) -> impl IntoElement {
    let worst = disks.iter().fold(HealthStatus::Unknown, |s, d| s.worst(d.assess().status));
    let mut card = section(c, Icon::HardDrive, tone(worst), if disks.len() == 1 { t("Диск", "Disk") } else { t("Диски", "Disks") });
    if disks.is_empty() {
        return card.child(widgets::muted(c, t("Физические диски не найдены.", "No physical disks found.")));
    }
    for (i, d) in disks.iter().enumerate() {
        card = card.when(i > 0, |x| x.child(div().h(px(1.)).bg(c.border_subtle))).child(disk_block(c, d));
    }
    card
}

fn bus_label(b: DiskBus) -> &'static str {
    match b {
        DiskBus::Nvme => "NVMe",
        DiskBus::Sata => "SATA",
        DiskBus::Usb => "USB",
        DiskBus::Sas => "SAS",
        DiskBus::Raid => "RAID",
        DiskBus::Virtual => t("виртуальный", "virtual"),
        DiskBus::Other => t("другой", "other"),
    }
}

fn disk_block(c: &ThemeColors, d: &DiskHealth) -> impl IntoElement {
    let a = d.assess();
    let media = match d.media {
        DiskMedia::Ssd => " SSD",
        DiskMedia::Hdd => " HDD",
        DiskMedia::Unknown => "",
    };
    let mut kind = format!("{}{media}", bus_label(d.bus));
    if d.size_bytes > 0 {
        kind.push_str(&format!(" · {}", format::disk_size(d.size_bytes)));
    }
    let header = div()
        .flex()
        .items_center()
        .gap_2()
        .child(div().text_sm().font_weight(gpui::FontWeight::MEDIUM).text_color(c.text_primary).child(d.model.clone()))
        .child(div().text_sm().text_color(c.text_muted).child(kind))
        .child(div().flex_1())
        .child(widgets::badge(c, tone(a.status), status_label(a.status)));

    let mut details = Vec::new();
    if let Some(s) = &d.smart {
        if let Some(t) = s.temperature_c {
            details.push(tr!("температура {t} °C", "temperature {t} °C"));
        }
        if let Some(h) = s.power_on_hours {
            details.push(tr!("наработка {} ч", "power-on {} h", format::count(h)));
        }
        if let Some(w) = s.bytes_written.filter(|&w| w > 0) {
            details.push(tr!("записано {}", "written {}", format::disk_size(w)));
        }
        if let Some(n) = s.power_cycles {
            details.push(tr!("включений {}", "power cycles {}", format::count(n)));
        }
    }

    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(header)
        .children(a.health_percent.map(|p| {
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(div().w(px(150.)).flex_shrink_0().whitespace_nowrap().text_sm().text_color(c.text_primary).child(tr!("Ресурс записи: {p}%", "Write endurance: {p}%")))
                .child(meter_row(c, p, tone(a.status).color(c)))
        }))
        .when(!details.is_empty(), |x| x.child(widgets::muted(c, capitalize(&details.join(" · ")))))
        .children(a.reasons.iter().map(|r| div().text_sm().text_color(tone(a.status).color(c)).child(capitalize(r))))
        .children(d.smart_note.as_ref().map(|n| widgets::muted(c, tr!("Состояние: {n}", "Status: {n}"))))
}

fn capitalize(s: &str) -> String {
    let mut ch = s.chars();
    ch.next().map(|f| f.to_uppercase().chain(ch).collect()).unwrap_or_default()
}

// ───────────── Устройства ─────────────

fn devices_card(c: &ThemeColors, devices: Option<&DeviceReport>, cx: &Context<MainView>) -> impl IntoElement {
    let _ = cx;
    let Some(dev) = devices else {
        return section(c, Icon::Cpu, Tone::Neutral, t("Устройства и драйверы", "Devices and drivers")).child(widgets::muted(c, t("Список устройств получить не удалось.", "Could not get the device list.")));
    };
    let faulty: Vec<_> = dev.faulty().collect();
    let lead = if faulty.is_empty() {
        t("С драйверами всё в порядке.", "Drivers are fine.").to_string()
    } else {
        tr!("Неполадки устройств: {}", "Device problems: {}", faulty.len())
    };
    let rows = faulty.iter().map(|p| {
        div()
            .flex()
            .items_start()
            .gap_2()
            .text_sm()
            .child(div().pt(px(6.)).child(widgets::dot(c.status_warn, 7.)))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .child(div().text_color(c.text_primary).child(p.name.clone()))
                    .child(div().text_color(c.text_muted).child(tr!("Код {}: {}", "Code {}: {}", p.code, p.description()))),
            )
    });
    let disabled: Vec<&str> = dev.disabled().map(|p| p.name.as_str()).collect();
    let disabled_line = (!disabled.is_empty()).then(|| {
        let shown = disabled.iter().take(4).copied().collect::<Vec<_>>().join(", ");
        let more = disabled.len().saturating_sub(4);
        let tail = if more > 0 { tr!(" и ещё {more}", " and {more} more") } else { String::new() };
        widgets::muted(c, tr!("Отключены вручную: {shown}{tail}", "Disabled manually: {shown}{tail}"))
    });
    section(c, Icon::Cpu, tone(dev.status()), t("Устройства и драйверы", "Devices and drivers"))
        .child(facts(c, lead, vec![tr!("Проверено подключённых устройств: {}", "Connected devices checked: {}", format::count(dev.checked as u64))]))
        .when(!faulty.is_empty(), |d| d.child(div().flex().flex_col().gap_2().children(rows)))
        .children(disabled_line)
        .child(div().flex().child(system_link(c, "health-devmgmt", t("Открыть Диспетчер устройств", "Open Device Manager"), "devmgmt.msc")))
}

// ───────────── Защита ядра ─────────────

fn kernel_card(c: &ThemeColors, kernel: Option<KernelIntegrity>, cx: &Context<MainView>) -> impl IntoElement {
    let _ = cx;
    let Some(k) = kernel else {
        return section(c, Icon::ShieldCheck, Tone::Neutral, t("Защита ядра", "Kernel protection")).child(widgets::muted(c, t("Состояние проверки драйверов получить не удалось.", "Could not get the driver verification status.")));
    };
    let status = k.status();
    let (tone, lead) = match status {
        HealthStatus::Bad => (Tone::Danger, t("Защита ядра ослаблена: ядро может загрузить драйвер без настоящей подписи.", "Kernel protection is weakened: the kernel can load a driver without a genuine signature.")),
        _ if !k.memory_integrity => (Tone::Info, t("Драйверы проверяются. Рекомендуется включить «Целостность памяти».", "Drivers are verified. Turning on Memory integrity is recommended.")),
        _ => (Tone::Safe, t("Действий не требуется.", "No action needed.")),
    };
    // (подпись, включено, «включено» — это хорошо)
    let option = |label: &'static str, on: bool, good_on: bool| {
        let good = on == good_on;
        let color = if good { c.status_safe } else if good_on { c.text_muted } else { c.status_danger };
        div()
            .flex()
            .items_center()
            .gap_2()
            .text_sm()
            .child(widgets::dot(color, 7.))
            .child(div().text_color(c.text_primary).child(label))
            .child(div().text_color(c.text_muted).child(if on { t("вкл", "on") } else { t("выкл", "off") }))
    };
    section(c, Icon::ShieldCheck, tone, t("Защита ядра", "Kernel protection"))
        .child(facts(c, SharedString::from(lead), Vec::new()))
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(option(t("Проверка подписи драйверов", "Driver signature enforcement"), k.code_integrity, true))
                .child(option(t("Тестовый режим подписи", "Test signing mode"), k.test_signing, false))
                .child(option(t("Отладка ядра", "Kernel debugging"), k.debug_mode, false))
                .child(option(t("Целостность памяти", "Memory integrity"), k.memory_integrity, true)),
        )
        .when(!k.memory_integrity, |d| {
            d.child(widgets::muted(
                c,
                t("«Целостность памяти» не даёт загрузиться уязвимым и неподписанным драйверам. \
                 Перед включением Windows проверит, совместимы ли установленные драйверы.", "Memory integrity stops vulnerable and unsigned drivers from loading. Before turning it on, Windows checks whether installed drivers are compatible."),
            ))
        })
        .child(div().flex().child(system_link(c, "health-coreiso", t("Изоляция ядра в «Безопасности Windows»", "Core isolation in Windows Security"), "windowsdefender://coreisolation")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use heimdall_core::health::{ci_option, DeviceProblem};
    use heimdall_core::time::Timestamp;

    #[test]
    fn issues_name_the_problem_areas() {
        let mut h = DeviceHealth::empty(Timestamp(0));
        h.devices = Some(DeviceReport {
            checked: 3,
            problems: vec![DeviceProblem { name: "GPU".into(), class: None, code: 43, instance_id: "x".into() }],
        });
        h.kernel = Some(KernelIntegrity::from_options(ci_option::ENABLED | ci_option::TESTSIGN));
        assert_eq!(issues(&h, HealthStatus::Bad), vec!["защита ядра".to_string()]);
        assert_eq!(issues(&h, HealthStatus::Caution), vec!["устройства".to_string(), "защита ядра".to_string()]);
    }
}
