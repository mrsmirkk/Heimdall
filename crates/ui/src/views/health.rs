//! «Здоровье устройства»: износ батареи, состояние дисков, неполадки устройств
//! и защита ядра от неподписанных драйверов. Данные собирает служба (SMART
//! дисков доступен только ей), интерфейс их только показывает.

use gpui::{div, prelude::*, px, AnyElement, Context, SharedString};
use heimdall_core::health::{BatteryHealth, DeviceHealth, DeviceReport, DiskBus, DiskHealth, DiskMedia, HealthStatus, KernelIntegrity};

use super::protection::{facts, section};
use super::MainView;
use crate::app::{now, AppState};
use crate::format;
use crate::icons::Icon;
use crate::theme::{Rgba, ThemeColors};
use crate::widgets::{self, Tone};

/// Ширина полос здоровья: на широком окне полоса во всю карточку читается хуже.
const METER_WIDTH: f32 = 280.;

pub fn render(_view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let mut page = div()
        .id("health")
        .flex()
        .flex_col()
        .gap_3()
        .size_full()
        .overflow_y_scroll()
        .child(summary_card(c, state, cx));
    if let Some(h) = &state.device_health {
        if !h.batteries.is_empty() {
            page = page.child(battery_card(c, &h.batteries));
        }
        page = page.child(disks_card(c, &h.disks)).child(devices_card(c, h.devices.as_ref(), cx)).child(kernel_card(c, h.kernel, cx));
    }
    page.into_any_element()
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
        HealthStatus::Good => "Хорошо",
        HealthStatus::Caution => "Внимание",
        HealthStatus::Bad => "Плохо",
        HealthStatus::Unknown => "Нет данных",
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
        v.push(format!("батарея {}", b.name));
    }
    for d in h.disks.iter().filter(|d| bad(d.assess().status)) {
        v.push(format!("диск {}", d.model));
    }
    if h.devices.as_ref().is_some_and(|d| bad(d.status())) {
        v.push("устройства".into());
    }
    if h.kernel.is_some_and(|k| bad(k.status())) {
        v.push("защита ядра".into());
    }
    v
}

fn summary_card(c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> impl IntoElement {
    let health = state.device_health.as_ref();
    let summary = health.map_or(HealthStatus::Unknown, DeviceHealth::summary);
    let (lead, mut lines) = match health {
        None => (
            "Идёт первая проверка…".to_string(),
            vec!["Служба проверяет батарею, диски и драйверы через несколько секунд после запуска.".to_string()],
        ),
        Some(h) => {
            let lead = match summary {
                HealthStatus::Bad => format!("Обнаружены неисправности: {}.", issues(h, HealthStatus::Bad).join(", ")),
                HealthStatus::Caution => format!("Есть на что обратить внимание: {}.", issues(h, HealthStatus::Caution).join(", ")),
                HealthStatus::Good => "Проблем не обнаружено.".to_string(),
                HealthStatus::Unknown => "Сведений о состоянии нет.".to_string(),
            };
            (
                lead,
                vec![format!(
                    "Последняя проверка: {} · служба проверяет сама каждые 15 минут",
                    format::when(h.collected_at, now())
                )],
            )
        }
    };
    if let Some(h) = health {
        lines.extend(h.problems.iter().map(|p| format!("Не удалось проверить: {p}")));
    }
    let refreshing = state.health_refreshing;
    let button = widgets::small_button_icon(
        c,
        "health-refresh",
        Icon::Refresh,
        if refreshing { "Проверяю…" } else { "Проверить сейчас" },
        Tone::Neutral,
    )
    .when(!refreshing, |b| b.on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.refresh_device_health(cx)))));
    section(c, Icon::HeartPulse, tone(summary), "Отчёт о работоспособности")
        .child(facts(c, lead, lines))
        .child(div().flex().child(button))
}

// ───────────── Батарея ─────────────

fn battery_card(c: &ThemeColors, batteries: &[BatteryHealth]) -> impl IntoElement {
    let worst = batteries.iter().fold(HealthStatus::Unknown, |s, b| s.worst(b.status()));
    let mut card = section(c, Icon::Battery, tone(worst), if batteries.len() > 1 { "Батареи" } else { "Батарея" });
    for (i, b) in batteries.iter().enumerate() {
        card = card.when(i > 0, |d| d.child(div().h(px(1.)).bg(c.border_subtle))).child(battery_block(c, b));
    }
    card.child(widgets::muted(c, "Здоровье — полная ёмкость относительно заводской. Ниже 80% батарея садится заметно быстрее."))
}

fn battery_block(c: &ThemeColors, b: &BatteryHealth) -> impl IntoElement {
    let status = b.status();
    let lead = match (b.health_percent(), status) {
        (Some(p), HealthStatus::Bad) => format!("Здоровье батареи: {p}% — батарея изношена"),
        (Some(p), HealthStatus::Caution) => format!("Здоровье батареи: {p}% — заметный износ"),
        (Some(p), _) => format!("Здоровье батареи: {p}%"),
        (None, _) => "Драйвер батареи не сообщает ёмкость".to_string(),
    };
    let mut lines = Vec::new();
    if b.designed_capacity > 0 && b.full_capacity > 0 {
        lines.push(if b.relative {
            format!("Ёмкость: {} из {} условных единиц", format::count(b.full_capacity as u64), format::count(b.designed_capacity as u64))
        } else {
            format!("Ёмкость: {:.1} из {:.1} Вт·ч", b.full_capacity as f64 / 1000.0, b.designed_capacity as f64 / 1000.0)
        });
    }
    lines.push(match b.cycle_count {
        Some(n) => format!("Циклов заряда: {}", format::count(n as u64)),
        None => "Циклы заряда: прошивка батареи их не сообщает".to_string(),
    });
    if let Some(charge) = b.charge_percent {
        let power = match (b.on_ac, b.charging) {
            (_, Some(true)) => " · заряжается",
            (Some(true), _) => " · от сети",
            (Some(false), _) => " · от батареи",
            _ => "",
        };
        lines.push(format!("Заряд: {charge}%{power}"));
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
    let mut card = section(c, Icon::HardDrive, tone(worst), if disks.len() == 1 { "Диск" } else { "Диски" });
    if disks.is_empty() {
        return card.child(widgets::muted(c, "Физические диски не найдены."));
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
        DiskBus::Virtual => "виртуальный",
        DiskBus::Other => "другой",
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
            details.push(format!("температура {t} °C"));
        }
        if let Some(h) = s.power_on_hours {
            details.push(format!("наработка {} ч", format::count(h)));
        }
        if let Some(w) = s.bytes_written.filter(|&w| w > 0) {
            details.push(format!("записано {}", format::disk_size(w)));
        }
        if let Some(n) = s.power_cycles {
            details.push(format!("включений {}", format::count(n)));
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
                .child(div().w(px(150.)).flex_shrink_0().whitespace_nowrap().text_sm().text_color(c.text_primary).child(format!("Ресурс записи: {p}%")))
                .child(meter_row(c, p, tone(a.status).color(c)))
        }))
        .when(!details.is_empty(), |x| x.child(widgets::muted(c, capitalize(&details.join(" · ")))))
        .children(a.reasons.iter().map(|r| div().text_sm().text_color(tone(a.status).color(c)).child(capitalize(r))))
        .children(d.smart_note.as_ref().map(|n| widgets::muted(c, format!("Состояние: {n}"))))
}

fn capitalize(s: &str) -> String {
    let mut ch = s.chars();
    ch.next().map(|f| f.to_uppercase().chain(ch).collect()).unwrap_or_default()
}

// ───────────── Устройства ─────────────

fn devices_card(c: &ThemeColors, devices: Option<&DeviceReport>, cx: &Context<MainView>) -> impl IntoElement {
    let _ = cx;
    let Some(dev) = devices else {
        return section(c, Icon::Cpu, Tone::Neutral, "Устройства и драйверы").child(widgets::muted(c, "Список устройств получить не удалось."));
    };
    let faulty: Vec<_> = dev.faulty().collect();
    let lead = if faulty.is_empty() {
        "С драйверами всё в порядке.".to_string()
    } else {
        format!("Неполадки устройств: {}", faulty.len())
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
                    .child(div().text_color(c.text_muted).child(format!("Код {}: {}", p.code, p.description()))),
            )
    });
    let disabled: Vec<&str> = dev.disabled().map(|p| p.name.as_str()).collect();
    let disabled_line = (!disabled.is_empty()).then(|| {
        let shown = disabled.iter().take(4).copied().collect::<Vec<_>>().join(", ");
        let more = disabled.len().saturating_sub(4);
        let tail = if more > 0 { format!(" и ещё {more}") } else { String::new() };
        widgets::muted(c, format!("Отключены вручную: {shown}{tail}"))
    });
    section(c, Icon::Cpu, tone(dev.status()), "Устройства и драйверы")
        .child(facts(c, lead, vec![format!("Проверено подключённых устройств: {}", format::count(dev.checked as u64))]))
        .when(!faulty.is_empty(), |d| d.child(div().flex().flex_col().gap_2().children(rows)))
        .children(disabled_line)
        .child(div().flex().child(system_link(c, "health-devmgmt", "Открыть Диспетчер устройств", "devmgmt.msc")))
}

// ───────────── Защита ядра ─────────────

fn kernel_card(c: &ThemeColors, kernel: Option<KernelIntegrity>, cx: &Context<MainView>) -> impl IntoElement {
    let _ = cx;
    let Some(k) = kernel else {
        return section(c, Icon::ShieldCheck, Tone::Neutral, "Защита ядра").child(widgets::muted(c, "Состояние проверки драйверов получить не удалось."));
    };
    let status = k.status();
    let (t, lead) = match status {
        HealthStatus::Bad => (Tone::Danger, "Защита ядра ослаблена: ядро может загрузить драйвер без настоящей подписи."),
        _ if !k.memory_integrity => (Tone::Info, "Драйверы проверяются. Рекомендуется включить «Целостность памяти»."),
        _ => (Tone::Safe, "Действий не требуется."),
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
            .child(div().text_color(c.text_muted).child(if on { "вкл" } else { "выкл" }))
    };
    section(c, Icon::ShieldCheck, t, "Защита ядра")
        .child(facts(c, SharedString::from(lead), Vec::new()))
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(option("Проверка подписи драйверов", k.code_integrity, true))
                .child(option("Тестовый режим подписи", k.test_signing, false))
                .child(option("Отладка ядра", k.debug_mode, false))
                .child(option("Целостность памяти", k.memory_integrity, true)),
        )
        .when(!k.memory_integrity, |d| {
            d.child(widgets::muted(
                c,
                "«Целостность памяти» не даёт загрузиться уязвимым и неподписанным драйверам. \
                 Перед включением Windows проверит, совместимы ли установленные драйверы.",
            ))
        })
        .child(div().flex().child(system_link(c, "health-coreiso", "Изоляция ядра в «Безопасности Windows»", "windowsdefender://coreisolation")))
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
