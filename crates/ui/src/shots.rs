//! `heimdall --shots <папка>` (сборка с `--features shots`): снимки всех экранов из скрытого
//! окна на выдуманных данных. Со службой не связывается, настройки пользователя не читает и
//! не пишет — нужен, чтобы сравнить вид в разных темах и размерах.

use std::path::PathBuf;
use std::time::Duration;

use gpui::{App, AppContext as _, AsyncApp, Bounds, Entity, Modifiers, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PlatformInput, WindowBounds, WindowHandle, WindowOptions, point, px, size};
use heimdall_core::alert::{AlertAction, AlertKind, DedupKey, SecurityAlert, Severity};
use heimdall_core::baseline::{AutorunEntry, AutorunItem, AutorunLocation, BaselineDiff};
use heimdall_core::config::{DaemonConfig, GlassMode, UiConfig};
use heimdall_core::i18n::{self, Lang, t};
use heimdall_core::health::{BatteryHealth, DeviceHealth, DeviceReport, DiskBus, DiskHealth, DiskMedia, KernelIntegrity, SmartData, SmartSource};
use heimdall_core::ipc::{DaemonResourceUsage, DaemonStatus, FeedStatus, FilesIntegrity, FirewallRuleInfo, FirewallRuleOrigin, ProcessDetails, ProcessEventSource, ProcessRow, RealtimeStatus, SelfProtectionStatus, VtStatus};
use heimdall_core::network::{ConnectionState, NetworkEvent, Protocol};
use heimdall_core::process::{ProcessInfo, SignatureStatus};
use heimdall_core::quarantine::QuarantineEntry;
use heimdall_core::scan::{ModuleResult, ModuleState, ModuleVerdict, MultiScanReport, ScanJobState, ScanJobStatus, ScanModule, ScanTarget, ScannerModuleInfo};
use heimdall_core::scoring::{RiskAssessment, RiskLevel, RuleCategory, RuleHit};
use heimdall_core::theme::{ThemeFamily, ThemeMode};
use heimdall_core::time::Timestamp;
use heimdall_core::Sha256;
use uuid::Uuid;

use crate::app::{AppState, Connection, LoadSample, Screen};
use crate::glass::Color;
use crate::theme::ThemeRegistry;
use crate::views::{Confirm, MainView};

struct Tour<'a> {
    window: WindowHandle<MainView>,
    state: Entity<AppState>,
    cx: &'a mut AsyncApp,
    dir: PathBuf,
}

impl Tour<'_> {
    fn frame(&mut self, event: Option<PlatformInput>) {
        let handle: gpui::AnyWindowHandle = self.window.into();
        if let Some(event) = event {
            handle.update(self.cx, |_, window, cx| _ = window.dispatch_event(event, cx)).expect("окно открыто");
        }
        handle
            .update(self.cx, |_, window, cx| {
                window.refresh();
                window.draw(cx).clear(cx);
            })
            .expect("окно открыто");
    }

    fn point_at(&mut self, x: f32, y: f32) {
        self.frame(Some(PlatformInput::MouseMove(MouseMoveEvent { position: point(px(x), px(y)), pressed_button: None, modifiers: Modifiers::default() })));
    }

    fn click(&mut self, x: f32, y: f32) {
        let (position, button, modifiers) = (point(px(x), px(y)), MouseButton::Left, Modifiers::default());
        self.point_at(x, y);
        self.frame(Some(PlatformInput::MouseDown(MouseDownEvent { button, position, modifiers, click_count: 1, first_mouse: false })));
        self.frame(Some(PlatformInput::MouseUp(MouseUpEvent { button, position, modifiers, click_count: 1 })));
        self.point_at(1.0, 1.0);
    }

    fn wheel(&mut self, x: f32, y: f32, down: f32) {
        self.point_at(x, y);
        let delta = gpui::ScrollDelta::Pixels(point(px(0.0), px(-down)));
        self.frame(Some(PlatformInput::Scroll(gpui::ScrollEvent { position: point(px(x), px(y)), delta, ..Default::default() })));
    }

    /// Ждёт по настоящим часам: пружины и фон считают время сами.
    async fn wait(&mut self, ms: u64) {
        let until = std::time::Instant::now() + Duration::from_millis(ms);
        while std::time::Instant::now() < until {
            self.frame(None);
            self.cx.background_executor().timer(Duration::from_millis(8)).await;
        }
    }

    fn state<R>(&mut self, f: impl FnOnce(&mut AppState) -> R) -> R {
        self.state.update(self.cx, |s, cx| {
            let r = f(s);
            cx.notify();
            r
        })
    }

    async fn size(&mut self, w: f32, h: f32) {
        self.window.update(self.cx, |_, window, _| window.resize(size(px(w), px(h)))).expect("окно открыто");
        self.wait(500).await;
    }

    fn picture(&mut self) -> image::RgbaImage {
        self.window.update(self.cx, |_, window, _| window.render_to_image()).expect("окно открыто").expect("снимок")
    }

    async fn shot(&mut self, name: &str) {
        self.wait(350).await;
        let image = self.picture();
        image.save(self.dir.join(format!("{name}.png"))).expect("запись снимка");
    }

    async fn screens(&mut self, prefix: &str) {
        for (i, screen) in Screen::ALL.into_iter().enumerate() {
            self.state(|s| s.screen = screen);
            self.shot(&format!("{prefix}-{i:02}-{screen:?}")).await;
        }
    }

    async fn states(&mut self) {
        self.screens("a").await;

        // Состояния поверх экранов.
        self.state(|s| {
            s.screen = Screen::Processes;
            s.selected_pid = Some(7312);
            s.details = Some(details());
        });
        self.shot("b-details").await;
        // Вопрос поверх списка, затем строка под указателем.
        self.window
            .update(self.cx, |v, _, cx| {
                v.confirm = Some(Confirm::Kill { pid: 7312, name: "updater.exe".into(), alert_id: None });
                cx.notify();
            })
            .expect("окно открыто");
        self.wait(130).await;
        self.picture().save(self.dir.join("b-confirm-rising.png")).expect("запись снимка");
        self.wait(700).await;
        self.shot("b-confirm").await;
        self.window.update(self.cx, |v, _, _| v.confirm = None).expect("окно открыто");
        self.wait(700).await;
        self.state(|s| s.set_notice(t("Процесс завершён", "Process ended"), false));
        self.wheel(450.0, 500.0, 60.0);
        self.shot("b-scrolled-details").await;
        self.state(|s| s.notice = None);
        self.state(|s| (s.selected_pid, s.details, s.ui_config.theme.mode) = (None, None, ThemeMode::Light));
        self.wait(350).await;
        self.wheel(560.0, 360.0, 175.0);
        self.wait(100).await;
        let image = self.picture();
        image.save(self.dir.join("b-hover.png")).expect("запись снимка");
        self.state(|s| s.ui_config.theme.mode = ThemeMode::Dark);
        self.shot("b-scrolled").await;
        self.wheel(560.0, 360.0, -900.0);
        self.state(|s| (s.selected_pid, s.details, s.screen) = (None, None, Screen::Overview));
        self.state(|s| s.scan_job = Some(job(ScanJobState::Running, 63_000)));
        self.shot("b-scan").await;
        self.state(|s| (s.scan_job, s.connection) = (None, Connection::Offline));
        self.shot("b-offline").await;
        self.state(|s| s.connection = Connection::Online { daemon_version: heimdall_core::CORE_VERSION.into() });

        self.state(|s| s.screen = Screen::Events);
        self.wait(350).await;
        self.click(498.0, 179.0);
        self.shot("b-dialog").await;
        self.click(1170.0, 750.0);
        self.wait(100).await;
        self.state(|s| s.screen = Screen::Settings);
        for (i, down) in [560.0, 560.0, 560.0, 560.0].into_iter().enumerate() {
            self.wheel(700.0, 400.0, down);
            self.shot(&format!("b-settings-{i}")).await;
        }

        // Бегунок меню и выключатель в движении.
        self.click(120.0, 330.0);
        self.shot("b-after-click").await;
    }

    /// «Защита от угроз»: все состояния и переходы.
    async fn protection(&mut self) {
        let done = |findings: u64, state: ScanJobState| {
            let mut j = job(state, 14_622);
            (j.findings_total, j.inside, j.total) = (findings as _, 261_705, Some(14_634));
            j
        };
        self.state(|s| s.screen = Screen::Protection);
        self.shot("p-first").await;
        self.state(|s| {
            s.scan_job = Some(done(0, ScanJobState::Completed));
            s.scan_history = vec![done(0, ScanJobState::Completed); 7];
        });
        self.shot("p-safe").await;
        for (x, y, screen) in [(372.0, 557.0, Screen::ScanHistory), (690.0, 557.0, Screen::Quarantine), (1020.0, 557.0, Screen::Events), (480.0, 730.0, Screen::Settings)] {
            self.click(x, y);
            assert_eq!(self.state(|s| s.screen), screen, "нажатие в {x}, {y}");
            self.state(|s| s.screen = Screen::Protection);
            self.wait(700).await;
        }
        self.scan_menu().await;
        self.wheel(700.0, 400.0, 900.0);
        self.shot("p-safe-end").await;
        self.wheel(700.0, 400.0, -900.0);
        self.state(|s| s.scan_job = Some(job(ScanJobState::Running, 63_000)));
        self.shot("p-running").await;
        self.state(|s| {
            s.scan_job = Some(done(3, ScanJobState::Cancelled));
            let st = s.status.as_mut().expect("состояние");
            st.realtime.enabled = false;
            st.feeds[1].last_error = Some(t("источник не отвечает", "the source does not respond").into());
            (st.vt.enabled, st.vt.key_set, st.vt.requests_today, st.vt.daily_limit) = (true, true, 12, 500);
        });
        self.shot("p-off").await;
        self.wheel(700.0, 400.0, 900.0);
        self.shot("p-off-end").await;
        self.wheel(700.0, 400.0, -900.0);
        self.state(|s| {
            s.alerts[2].acknowledged = false;
            s.scan_job = Some(done(1, ScanJobState::Failed { message: t("диск отключён", "the disk was removed").into() }));
        });
        self.state(|s| s.ui_config.theme.mode = ThemeMode::Light);
        self.shot("p-threat-light").await;
        self.state(|s| {
            (s.alerts[2].acknowledged, s.ui_config.theme.mode) = (true, ThemeMode::Dark);
            s.status.as_mut().expect("состояние").realtime.enabled = true;
            s.scan_job = Some(done(0, ScanJobState::Completed));
        });
        for (w, h, name) in [(720.0, 520.0, "s"), (980.0, 700.0, "m"), (1900.0, 1000.0, "l")] {
            self.size(w, h).await;
            self.shot(&format!("p-size-{name}")).await;
            self.wheel(w * 0.6, h * 0.6, 430.0);
            self.shot(&format!("p-size-{name}-2")).await;
            self.wheel(w * 0.6, h * 0.6, -900.0);
        }
        self.size(1180.0, 760.0).await;
        self.state(|s| s.ui_config.glass = GlassMode::Off);
        self.shot("p-solid").await;
        self.state(|s| (s.ui_config.glass, s.status, s.scan_job) = (GlassMode::Clear, None, None));
        self.shot("p-unknown").await;
        self.state(|s| s.status = sample().status);
    }

    /// Меню «Параметры проверки»: движение, вид на разном фоне, выбор и закрытие. Пункты «файл»
    /// и «папка» не нажимаются: они открыли бы настоящее окно Windows.
    async fn scan_menu(&mut self) {
        const BUTTON: (f32, f32) = (740.0, 242.0);
        const MORE: (f32, f32) = (740.0, 433.0);
        for (mode, name) in [(ThemeMode::Dark, "dark"), (ThemeMode::Light, "light")] {
            self.state(|s| s.ui_config.theme.mode = mode);
            self.wait(900).await;
            self.click(BUTTON.0, BUTTON.1);
            self.strip_at(&format!("q-open-{name}"), (460, 190, 520, 320), 35).await;
            self.shot(&format!("q-{name}")).await;
            // Капля под указателем появляется и перетекает к последней строке.
            self.point_at(MORE.0, 258.0);
            self.strip_at(&format!("q-drop-{name}"), (460, 190, 520, 320), 60).await;
            self.point_at(MORE.0, MORE.1);
            self.strip_at(&format!("q-move-{name}"), (460, 190, 520, 320), 30).await;
            self.click(300.0, 700.0);
            self.strip_at(&format!("q-close-{name}"), (460, 190, 520, 320), 25).await;
        }
        self.state(|s| s.ui_config.theme.mode = ThemeMode::Dark);
        self.wait(900).await;
        // Закрытие: щелчок мимо не доходит до плитки, Esc.
        for close in ["outside", "escape"] {
            self.click(BUTTON.0, BUTTON.1);
            self.wait(700).await;
            match close {
                "outside" => self.click(372.0, 557.0),
                _ => self.escape(),
            }
            self.wait(700).await;
            assert_eq!(self.state(|s| s.screen), Screen::Protection, "щелчок прошёл сквозь меню: {close}");
            self.click(MORE.0, MORE.1);
            assert_eq!(self.state(|s| s.screen), Screen::Protection, "меню не закрылось: {close}");
        }
        for (y, name) in [(258.0, "полная"), (MORE.1, "страница")] {
            self.click(BUTTON.0, BUTTON.1);
            self.wait(700).await;
            self.point_at(MORE.0, y);
            self.shot(if y < 300.0 { "q-hover-full" } else { "q-hover-more" }).await;
            self.click(MORE.0, y);
            assert_eq!(self.state(|s| s.screen), Screen::Scanner, "пункт «{name}»");
            self.state(|s| s.screen = Screen::Protection);
            self.wait(700).await;
            // Службы в обходе нет: сообщение об этом сдвинуло бы страницу.
            self.state(|s| s.notice = None);
            self.wait(100).await;
        }
        // Меню закрывается при изменении размера окна и помещается в самое маленькое.
        self.click(BUTTON.0, BUTTON.1);
        self.wait(600).await;
        self.size(720.0, 520.0).await;
        self.shot("q-resized").await;
        let at = self.window.update(self.cx, |v, _, _| v.scan_menu.button_at()).expect("окно открыто");
        self.click(at.x.into(), at.y.into());
        self.shot("q-small").await;
        self.escape();
        self.size(1180.0, 760.0).await;
        for (glass, name) in [(GlassMode::Dense, "q-dense"), (GlassMode::Off, "q-solid")] {
            self.state(|s| s.ui_config.glass = glass);
            self.wait(500).await;
            self.click(BUTTON.0, BUTTON.1);
            self.shot(name).await;
            self.escape();
            self.wait(700).await;
        }
        self.state(|s| s.ui_config.glass = GlassMode::Clear);
        self.wait(500).await;
    }

    fn escape(&mut self) {
        self.frame(Some(PlatformInput::KeyDown(gpui::KeyDownEvent { keystroke: gpui::Keystroke::parse("escape").expect("клавиша"), is_held: false, prefer_character_input: false })));
    }

    /// Часть окна (x, y, ширина, высота) в восьми кадрах подряд, по четыре в ряд.
    async fn strip_at(&mut self, name: &str, (x, y, w, h): (u32, u32, u32, u32), every: u64) {
        let mut sheet = image::RgbaImage::new(4 * (w + 8), 2 * (h + 8));
        for i in 0..8 {
            self.wait(every).await;
            let part = image::imageops::crop_imm(&self.picture(), x, y, w, h).to_image();
            image::imageops::replace(&mut sheet, &part, i64::from(i % 4 * (w + 8)), i64::from(i / 4 * (h + 8)));
        }
        sheet.save(self.dir.join(format!("{name}.png"))).expect("запись снимка");
    }

    /// Боковое меню: кадры движения на одном листе и проверка, что по нему можно ходить.
    async fn menu(&mut self) {
        for (mode, name) in [(ThemeMode::Dark, "dark"), (ThemeMode::Light, "light")] {
            self.state(|s| (s.ui_config.theme.mode, s.screen) = (mode, Screen::Overview));
            self.wait(900).await;
            self.click(120.0, 354.0);
            self.strip(&format!("m-far-{name}"), 236).await;
            self.click(120.0, 312.0);
            self.strip(&format!("m-near-{name}"), 236).await;
            self.click(120.0, 716.0);
            self.strip(&format!("m-settings-{name}"), 236).await;
            // Свернуть и развернуть. Не щелчком по кнопке: она записала бы настройки пользователя.
            self.state(|s| s.ui_config.sidebar_collapsed = true);
            self.strip(&format!("m-close-{name}"), 236).await;
            self.click(44.0, 228.0);
            self.strip(&format!("m-small-{name}"), 236).await;
            self.state(|s| s.ui_config.sidebar_collapsed = false);
            self.strip(&format!("m-open-{name}"), 236).await;
        }
        self.state(|s| s.ui_config.theme.mode = ThemeMode::Dark);
        self.point_at(120.0, 186.0);
        self.shot("m-hover").await;
        for collapsed in [false, true] {
            self.state(|s| s.ui_config.sidebar_collapsed = collapsed);
            self.wait(900).await;
            for (y, screen) in [(144.0, Screen::Protection), (270.0, Screen::Network), (716.0, Screen::Settings), (102.0, Screen::Overview)] {
                self.click(44.0, y);
                assert_eq!(self.state(|s| s.screen), screen, "меню свёрнуто: {collapsed}");
                // Следующий щелчок — не дожидаясь конца движения.
                self.wait(60).await;
            }
        }
        self.state(|s| s.ui_config.sidebar_collapsed = false);
        self.wait(900).await;
    }

    /// Левый край окна в семи кадрах подряд.
    async fn strip(&mut self, name: &str, width: u32) {
        let mut sheet = image::RgbaImage::new(7 * (width + 8), 760);
        for i in 0..7 {
            self.wait(if i < 5 { 45 } else { 260 }).await;
            let part = image::imageops::crop_imm(&self.picture(), 0, 0, width, 760).to_image();
            image::imageops::replace(&mut sheet, &part, i64::from(i * (width + 8)), 0);
        }
        sheet.save(self.dir.join(format!("{name}.png"))).expect("запись снимка");
    }

    fn ask(&mut self, q: Confirm) {
        self.window
            .update(self.cx, |v, _, cx| {
                v.confirm = Some(q);
                cx.notify();
            })
            .expect("окно открыто");
    }

    fn asking(&mut self) -> bool {
        self.window.update(self.cx, |v, _, _| v.confirm.is_some()).expect("окно открыто")
    }

    /// Насколько прокручен список процессов.
    fn scrolled(&mut self) -> f32 {
        self.window.update(self.cx, |v, _, _| -f32::from(v.process_scroll.handle.0.borrow().base_handle.offset().y)).expect("окно открыто")
    }

    fn drag(&mut self, x: f32, from: f32, to: f32) {
        let (button, modifiers) = (MouseButton::Left, Modifiers::default());
        self.point_at(x, from);
        self.frame(Some(PlatformInput::MouseDown(MouseDownEvent { button, position: point(px(x), px(from)), modifiers, click_count: 1, first_mouse: false })));
        self.frame(Some(PlatformInput::MouseMove(MouseMoveEvent { position: point(px(x), px(to)), pressed_button: Some(button), modifiers })));
        self.frame(Some(PlatformInput::MouseUp(MouseUpEvent { button, position: point(px(x), px(to)), modifiers, click_count: 1 })));
    }

    /// Поведение вопроса и парящей панели: мышь и клавиши — как у пользователя.
    async fn behavior(&mut self) {
        self.state(|s| s.screen = Screen::Processes);
        self.wait(400).await;
        let kill = || Confirm::Kill { pid: 7312, name: "updater.exe".into(), alert_id: None };
        // Середина окна 590, ручка вопроса — y = 563, кнопка отмены — (482, 710).
        self.ask(kill());
        self.wait(900).await;
        self.drag(590.0, 563.0, 580.0);
        assert!(self.asking(), "закрылось от лёгкого движения");
        self.wait(500).await;
        self.click(590.0, 620.0);
        assert!(self.asking(), "закрылось от щелчка по самому окну");
        self.drag(590.0, 563.0, 700.0);
        assert!(!self.asking(), "не закрылось, когда стянули вниз");
        self.wait(700).await;
        for close in ["cancel", "outside", "escape"] {
            self.ask(kill());
            self.wait(900).await;
            match close {
                "cancel" => self.click(482.0, 710.0),
                "outside" => self.click(900.0, 300.0),
                _ => self.escape(),
            }
            assert!(!self.asking(), "не закрылось: {close}");
            assert_eq!(self.state(|s| s.selected_pid), None, "щелчок прошёл сквозь вопрос: {close}");
            self.wait(700).await;
        }

        // Колесо над панелью крутит список, щелчок сквозь неё не проходит.
        self.wheel(450.0, 172.0, 150.0);
        self.wait(100).await;
        assert!((self.scrolled() - 150.0).abs() < 1.0, "колесо над панелью: {}", self.scrolled());
        self.click(690.0, 172.0);
        assert_eq!(self.state(|s| s.selected_pid), None, "щелчок прошёл сквозь панель");
        self.click(400.0, 300.0);
        assert!(self.state(|s| s.selected_pid).is_some(), "строка не выбирается");
        self.state(|s| s.selected_pid = None);
        // Другой уровень риска показывается с начала.
        self.click(790.0, 133.0);
        self.wait(400).await;
        assert_eq!(self.scrolled(), 0.0, "после фильтра");
        self.shot("c-few").await;
        self.click(1085.0, 133.0);
        self.wheel(450.0, 400.0, 9000.0);
        self.shot("c-end").await;
        self.wheel(450.0, 400.0, -9000.0);
        self.click(726.0, 133.0);

        // Длинные тексты, в том числе в самом маленьком окне.
        let path = std::path::PathBuf::from(r"C:\Users\user\AppData\Local\Programs\Example Software\Updates\2026-12-25\packages\example-software-updater-setup.exe");
        let mut entry = autorun("ExampleSync", 0, None, false, false).entry;
        entry.command = format!("\"{}\" --background --config \"{}\"", path.display(), path.display());
        let questions = [
            ("autorun", Confirm::DeleteAutorun { entry: Box::new(entry) }),
            ("quarantine", Confirm::Quarantine { path: path.clone(), alert_id: None }),
            ("upload", Confirm::VtSubmit { path }),
            ("baseline", Confirm::AcceptBaseline { changes: 13 }),
        ];
        for (w, h, size) in [(1180.0, 760.0, "l"), (720.0, 520.0, "s")] {
            self.size(w, h).await;
            for (name, q) in &questions {
                self.ask(q.clone());
                self.wait(900).await;
                self.shot(&format!("c-{size}-{name}")).await;
            }
            self.window.update(self.cx, |v, _, _| v.confirm = None).expect("окно открыто");
            self.wait(700).await;
        }
        self.state(|s| s.ui_config.glass = GlassMode::Off);
        self.ask(kill());
        self.wait(900).await;
        self.wheel(300.0, 100.0, 60.0);
        self.shot("c-solid").await;
        self.window.update(self.cx, |v, _, _| v.confirm = None).expect("окно открыто");
        self.state(|s| s.ui_config.glass = GlassMode::Clear);
        self.size(1180.0, 760.0).await;
    }

    fn drop_file(&mut self, event: gpui::FileDropEvent) {
        self.frame(Some(PlatformInput::FileDrop(event)));
    }

    /// Страница проверки: покой, ход, итоги, отчёт, бросание файла, размеры.
    async fn scanner(&mut self) {
        let of = |target: ScanTarget, state: ScanJobState, minutes: u64| {
            let mut j = job(state, 14_622);
            (j.target, j.inside, j.started_at) = (target, 261_705, ago(3 + minutes));
            j
        };
        let clean = |mut j: ScanJobStatus| {
            (j.unchecked_total, j.skipped) = (0, 0);
            j.unchecked_archives.clear();
            j
        };
        self.state(|s| {
            s.screen = Screen::Scanner;
            s.scan_history = vec![of(ScanTarget::Quick, ScanJobState::Completed, 1), of(ScanTarget::Full, ScanJobState::Completed, 39)];
        });
        self.shot("s-first").await;
        // Плитки запускают проверку: службы нет, поэтому виден отказ.
        for (x, name) in [(480.0, "быстрая"), (900.0, "полная")] {
            self.state(|s| s.notice = None);
            self.wait(100).await;
            self.click(x, 160.0);
            self.wait(300).await;
            assert!(self.state(|s| s.notice.is_some()), "плитка «{name}»");
        }
        self.state(|s| s.notice = None);
        self.wait(100).await;
        // Файл над окном и брошенный мимо рамки.
        let at = |x: f32, y: f32| point(px(x), px(y));
        let file = || gpui::ExternalPaths([PathBuf::from(r"C:\no-such-folder\sample.bin")].into_iter().collect());
        self.drop_file(gpui::FileDropEvent::Entered { position: at(700.0, 300.0), paths: file() });
        self.shot("s-drop-over").await;
        self.drop_file(gpui::FileDropEvent::Exited);
        self.shot("s-drop-left").await;
        self.drop_file(gpui::FileDropEvent::Entered { position: at(700.0, 300.0), paths: file() });
        self.drop_file(gpui::FileDropEvent::Submit { position: at(1000.0, 60.0) });
        assert!(self.state(|s| s.notice.is_some()), "брошенный файл ушёл на проверку");
        // Отказ приходит не сразу: дождаться его, чтобы не принять за ответ на следующее.
        self.wait(500).await;
        self.state(|s| s.notice = None);
        let two = gpui::ExternalPaths([PathBuf::from("a"), PathBuf::from("b")].into_iter().collect());
        self.drop_file(gpui::FileDropEvent::Entered { position: at(700.0, 300.0), paths: two });
        self.drop_file(gpui::FileDropEvent::Submit { position: at(700.0, 300.0) });
        self.wait(300).await;
        let text = self.state(|s| s.notice.as_ref().map(|n| n.text.to_string())).unwrap_or_default();
        assert_eq!(text, t("За один раз можно проверить один файл или одну папку", "Drop one file or one folder at a time"));
        self.shot("s-drop-two").await;

        self.state(|s| (s.notice, s.scan_job) = (None, Some(clean(of(ScanTarget::Quick, ScanJobState::Completed, 1)))));
        self.shot("s-clean").await;
        self.state(|s| s.scan_job = Some(of(ScanTarget::Quick, ScanJobState::Cancelled, 0)));
        self.shot("s-stopped").await;
        self.window.update(self.cx, |v, _, cx| { (v.scanner.details, v.scanner.info) = (true, true); cx.notify(); }).expect("окно открыто");
        self.shot("s-details").await;
        self.wheel(700.0, 400.0, 1500.0);
        self.shot("s-details-end").await;
        self.wheel(700.0, 400.0, -1500.0);
        self.window.update(self.cx, |v, _, cx| { (v.scanner.details, v.scanner.info) = (false, false); cx.notify(); }).expect("окно открыто");

        let mut collecting = of(ScanTarget::Full, ScanJobState::Collecting, 0);
        (collecting.total, collecting.listed, collecting.scanned, collecting.skipped) = (None, 41_200, 3_050, 0);
        self.state(|s| s.scan_job = Some(collecting));
        self.shot("s-collecting").await;
        let mut running = job(ScanJobState::Running, 63_000);
        running.target = ScanTarget::Full;
        self.state(|s| s.scan_job = Some(running.clone()));
        self.wait(800).await;
        self.shot("s-running").await;
        self.state(|s| s.ui_config.theme.mode = ThemeMode::Light);
        self.shot("s-running-light").await;

        // Находка и отчёт по файлу.
        let report = |hit: bool| MultiScanReport {
            sha256: hash(7),
            size: 412_000,
            scanned_at: ago(1),
            results: vec![
                ModuleResult { module: ScanModule::HashDatabase, verdict: ModuleVerdict::Clean, db_version: None },
                ModuleResult {
                    module: ScanModule::Yara,
                    verdict: if hit { ModuleVerdict::Detected { name: "Example_Test_Rule".into(), details: vec![] } } else { ModuleVerdict::Clean },
                    db_version: None,
                },
            ],
            entropy: Some(6.4),
            archive: None,
            genuine: false,
        };
        let mut found = of(ScanTarget::Path(r"D:\Downloads".into()), ScanJobState::Completed, 2);
        found.findings = vec![heimdall_core::scan::ScanFinding { path: r"D:\Downloads\setup_free.exe".into(), report: report(true) }];
        found.findings_total = 1;
        self.state(|s| s.scan_job = Some(found));
        self.shot("s-found-light").await;
        self.state(|s| {
            s.scan_job = Some(clean(of(ScanTarget::Quick, ScanJobState::Completed, 1)));
            s.file_report = Some((r"C:\Users\user\Downloads\notes.zip".into(), report(false)));
        });
        self.shot("s-report-light").await;
        self.state(|s| (s.ui_config.theme.mode, s.file_report) = (ThemeMode::Dark, None));

        for (w, h, name) in [(720.0, 520.0, "s"), (980.0, 700.0, "m"), (1900.0, 1000.0, "l")] {
            self.size(w, h).await;
            self.state(|s| s.scan_job = Some(of(ScanTarget::Quick, ScanJobState::Cancelled, 0)));
            self.shot(&format!("s-size-{name}")).await;
            self.wheel(w * 0.6, h * 0.6, 900.0);
            self.shot(&format!("s-size-{name}-2")).await;
            self.wheel(w * 0.6, h * 0.6, -900.0);
            self.state(|s| s.scan_job = Some(running.clone()));
            self.shot(&format!("s-size-{name}-run")).await;
        }
        self.size(1180.0, 760.0).await;
        for (mode, name) in [(GlassMode::Dense, "dense"), (GlassMode::Off, "solid")] {
            self.state(|s| (s.ui_config.glass, s.scan_job) = (mode, Some(of(ScanTarget::Quick, ScanJobState::Cancelled, 0))));
            self.shot(&format!("s-{name}")).await;
            self.state(|s| s.scan_job = Some(running.clone()));
            self.shot(&format!("s-{name}-run")).await;
        }
        self.state(|s| (s.ui_config.glass, s.scan_job) = (GlassMode::Clear, None));
    }

    /// Страница проверки во всех темах, по листу на светлые и тёмные.
    async fn scanner_themes(&mut self) {
        self.state(|s| (s.screen, s.scan_job) = (Screen::Scanner, Some(job(ScanJobState::Cancelled, 14_622))));
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let mut sheet = image::RgbaImage::new(4 * 600, 4 * 390);
            for (i, family) in (0..).zip(ThemeFamily::ALL) {
                self.state(|s| (s.ui_config.theme.family, s.ui_config.theme.mode) = (family, mode));
                self.wait(450).await;
                let small = image::imageops::resize(&self.picture(), 590, 380, image::imageops::FilterType::Triangle);
                image::imageops::replace(&mut sheet, &small, i % 4 * 600, i / 4 * 390);
            }
            sheet.save(self.dir.join(format!("themes-scanner-{mode:?}.png"))).expect("запись снимка");
        }
    }

    /// Вкладка «Брандмауэр Windows»: состояния, вопрос, размеры и светлая тема. Включать и
    /// менять ничего не нажимаем: за переключателями настоящий брандмауэр компьютера.
    async fn firewall(&mut self) {
        use crate::firewall::{Change, FirewallState, Profile, Request};
        use crate::views::network::Tab;
        // Событие о чужом изменении: кнопка ведёт к плиткам сетей.
        let first = self.state(|s| {
            s.screen = Screen::Events;
            s.selected_alert.replace(s.alerts[3].id)
        });
        self.wait(400).await;
        self.shot("fw-event").await;
        self.size(720.0, 620.0).await;
        self.shot("fw-event-s").await;
        self.size(1180.0, 760.0).await;
        self.state(|s| (s.selected_alert, s.screen) = (first, Screen::Network));
        self.shot("fw-connections").await;
        self.window.update(self.cx, |v, _, cx| { v.network_tab = Tab::Firewall; cx.notify(); }).expect("окно открыто");
        self.wait(500).await;
        self.shot("fw").await;
        // Плитка общедоступной сети ведёт на её страницу.
        self.click(1000.0, 400.0);
        self.wait(500).await;
        assert_eq!(self.state(|s| s.screen), Screen::Firewall(Profile::Public), "плитка не открыла страницу");
        self.shot("fw-page-public").await;
        self.state(|s| {
            s.screen = Screen::Firewall(Profile::Private);
            s.firewall = Some(Some(FirewallState::sample().with(Profile::Private, Change::Enabled(false))));
            s.firewall_pending = Some(Request::Profile(Profile::Private, Change::Enabled(true)));
        });
        self.wait(500).await;
        self.shot("fw-page-off-pending").await;
        self.state(|s| (s.firewall_pending, s.screen, s.ui_config.theme.mode) = (None, Screen::Network, ThemeMode::Light));
        self.wait(500).await;
        self.shot("fw-light").await;
        self.state(|s| (s.firewall, s.screen) = (Some(Some(FirewallState::sample())), Screen::Firewall(Profile::Private)));
        self.wait(500).await;
        self.shot("fw-page-light").await;
        self.window.update(self.cx, |v, _, _| v.confirm = Some(Confirm::FirewallOff { profile: Profile::Private })).expect("окно открыто");
        self.wait(900).await;
        self.shot("fw-question").await;
        self.window.update(self.cx, |v, _, _| v.confirm = None).expect("окно открыто");
        self.state(|s| (s.firewall, s.screen, s.ui_config.theme.mode) = (Some(None), Screen::Network, ThemeMode::Dark));
        self.wait(700).await;
        self.shot("fw-unavailable").await;
        self.state(|s| s.firewall = Some(Some(FirewallState::sample())));
        for (w, h, name) in [(720.0, 520.0, "s"), (980.0, 640.0, "m"), (1900.0, 1000.0, "l")] {
            self.size(w, h).await;
            self.shot(&format!("fw-{name}")).await;
            self.state(|s| s.screen = Screen::Firewall(Profile::Private));
            self.wait(300).await;
            self.shot(&format!("fw-page-{name}")).await;
            self.wheel(w * 0.6, h - 60.0, 2000.0);
            self.shot(&format!("fw-page-{name}-end")).await;
            self.state(|s| s.screen = Screen::Network);
        }
        self.size(1180.0, 760.0).await;
        self.state(|s| s.ui_config.glass = GlassMode::Off);
        self.shot("fw-solid").await;
        self.state(|s| s.screen = Screen::Firewall(Profile::Private));
        self.wait(300).await;
        self.shot("fw-page-solid").await;
        self.state(|s| s.ui_config.glass = GlassMode::Clear);
        // Список развёрнут, одна программа ждёт ответа на запрос прав.
        self.window.update(self.cx, |v, _, _| v.firewall_closed_shown = true).expect("окно открыто");
        self.state(|s| {
            let app = s.firewall_apps.as_ref().and_then(|l| l.apps.iter().find(|a| a.name() == "game.exe")).expect("пример").path.clone();
            s.firewall_pending = Some(Request::App { path: app, network: Profile::Private, allow: false });
        });
        self.wait(500).await;
        self.shot("fw-page-all").await;
        self.wheel(800.0, 700.0, 2000.0);
        self.shot("fw-page-all-end").await;
        self.state(|s| (s.firewall_pending, s.screen) = (None, Screen::Network));
        self.window.update(self.cx, |v, _, _| (v.confirm, v.firewall_closed_shown) = (Some(Confirm::FirewallRemoveMissing { programs: 6 }), false)).expect("окно открыто");
        self.wait(900).await;
        self.shot("fw-leftovers").await;
        self.window.update(self.cx, |v, _, _| v.confirm = None).expect("окно открыто");
        self.state(|s| {
            s.firewall_signatures.clear();
            s.screen = Screen::Firewall(Profile::Public);
        });
        self.wait(700).await;
        self.shot("fw-page-loading").await;
        self.state(firewall_apps);
        self.state(|s| s.screen = Screen::Network);
        self.window.update(self.cx, |v, _, _| v.network_tab = Tab::Connections).expect("окно открыто");
    }

    async fn sizes(&mut self) {
        for (w, h, name) in [(720.0, 520.0, "s"), (980.0, 640.0, "m"), (1900.0, 1000.0, "l")] {
            self.size(w, h).await;
            self.screens(name).await;
        }
        self.size(1180.0, 760.0).await;
    }

    /// Развёрнутое окно: страница занимает его целиком, ползунок стоит у края окна.
    async fn wide(&mut self) {
        for (w, h) in [(1536.0, 816.0), (1920.0, 1000.0), (2560.0, 1360.0), (3440.0, 1360.0)] {
            self.size(w, h).await;
            for (i, screen) in Screen::ALL.into_iter().enumerate() {
                self.state(|s| s.screen = screen);
                self.wait(200).await;
                let page = self.window.update(self.cx, |v, _, _| v.page_scroll.get(&screen).map(|p| p.handle.bounds())).expect("окно открыто");
                if let Some(page) = page.filter(|p| p.size.width > px(0.0)) {
                    assert!((f32::from(page.right()) - w).abs() < 12.0, "{screen:?} в окне {w}: страница кончается на {:?}", page.right());
                }
                self.shot(&format!("w{w}-{i:02}-{screen:?}")).await;
                if screen == Screen::Settings {
                    self.wheel(w * 0.5, h * 0.5, 420.0);
                    self.shot(&format!("w{w}-{i:02}-{screen:?}-mid")).await;
                }
                self.wheel(w * 0.5, h * 0.5, 4000.0);
                if matches!(screen, Screen::Settings | Screen::Health | Screen::Protection | Screen::Overview) {
                    self.shot(&format!("w{w}-{i:02}-{screen:?}-end")).await;
                }
                self.wheel(w * 0.5, h * 0.5, -4000.0);
            }
        }
        self.size(1180.0, 760.0).await;
    }

    /// Снимки для README: `docs/screenshots`.
    async fn readme(&mut self) {
        self.size(1280.0, 800.0).await;
        self.point_at(700.0, 4.0);
        self.state(|s| s.scan_job = Some(job(ScanJobState::Completed, 98_000)));
        let pages = [
            (Screen::Protection, "protection"),
            (Screen::Scanner, "scanner"),
            (Screen::Events, "events"),
            (Screen::Firewall(crate::firewall::Profile::Private), "firewall"),
            (Screen::Health, "health"),
        ];
        for (screen, name) in pages {
            self.state(|s| s.screen = screen);
            self.wait(900).await;
            let image = self.picture();
            self.photo(name, image);
        }
        self.state(|s| (s.screen, s.selected_pid, s.details) = (Screen::Processes, Some(7312), Some(details())));
        self.wait(900).await;
        let image = self.picture();
        self.photo("processes", image);
        // Спокойное состояние: всё просмотрено, автозагрузка не менялась.
        self.state(|s| {
            (s.selected_pid, s.details, s.screen) = (None, None, Screen::Overview);
            s.alerts.iter_mut().for_each(|a| a.acknowledged = true);
            if let Some(st) = s.status.as_mut() {
                (st.unacknowledged_alerts, st.baseline_changes, st.realtime.threats) = (0, 0, 0);
            }
            s.baseline.clear();
        });
        self.wait(900).await;
        let image = self.picture();
        self.photo("home", image);
        let (w, h, gap) = (600, 375, 12);
        let mut sheet = image::RgbaImage::from_pixel(3 * w + 2 * gap, 2 * h + gap, image::Rgba([128, 128, 132, 255]));
        let picked = [
            (ThemeFamily::RosePine, ThemeMode::Dark),
            (ThemeFamily::Nord, ThemeMode::Dark),
            (ThemeFamily::Gruvbox, ThemeMode::Dark),
            (ThemeFamily::Default, ThemeMode::Light),
            (ThemeFamily::Catppuccin, ThemeMode::Light),
            (ThemeFamily::Everforest, ThemeMode::Light),
        ];
        for (i, theme) in (0..).zip(picked) {
            self.state(|s| (s.ui_config.theme.family, s.ui_config.theme.mode) = theme);
            self.wait(900).await;
            let small = image::imageops::resize(&self.picture(), w, h, image::imageops::FilterType::Lanczos3);
            image::imageops::replace(&mut sheet, &small, (i % 3 * (w + gap)).into(), (i / 3 * (h + gap)).into());
        }
        self.photo("themes", sheet);
    }

    /// Снимок в JPEG: из-за плавного фона PNG вышел бы в несколько раз больше.
    fn photo(&self, name: &str, image: image::RgbaImage) {
        let file = std::fs::File::create(self.dir.join(format!("{name}.jpg"))).expect("файл снимка");
        let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(std::io::BufWriter::new(file), 92);
        image::DynamicImage::from(image).to_rgb8().write_with_encoder(encoder).expect("запись снимка");
    }

    async fn solid(&mut self) {
        self.state(|s| s.ui_config.glass = GlassMode::Dense);
        for screen in [Screen::Overview, Screen::Processes, Screen::Settings] {
            self.state(|s| s.screen = screen);
            self.shot(&format!("dense-{screen:?}")).await;
        }
        self.state(|s| s.ui_config.glass = GlassMode::Off);
        self.screens("solid").await;
        // Видеокарта отказалась от стекла: тот же вид и пояснение в настройках.
        self.state(|s| (s.ui_config.glass, s.screen) = (GlassMode::Clear, Screen::Settings));
        gpui::set_glass_ready(false);
        self.wheel(700.0, 400.0, 560.0);
        self.shot("no-glass").await;
        assert!(!self.cx.update(|cx| crate::widgets::colors(cx).glass), "стекло осталось включённым");
        gpui::set_glass_ready(true);
        self.state(|s| s.ui_config.glass = GlassMode::Clear);
    }

    async fn themes(&mut self) {
        // Все темы: главная и процессы на одном листе.
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let mut sheet = image::RgbaImage::new(4 * 600, 7 * 390);
            for (i, family) in ThemeFamily::ALL.into_iter().enumerate() {
                self.state(|s| (s.ui_config.theme.family, s.ui_config.theme.mode) = (family, mode));
                for (k, screen) in [Screen::Overview, Screen::Processes].into_iter().enumerate() {
                    self.state(|s| s.screen = screen);
                    self.wait(450).await;
                    let small = image::imageops::resize(&self.picture(), 590, 380, image::imageops::FilterType::Triangle);
                    image::imageops::replace(&mut sheet, &small, ((i % 2 * 2 + k) * 600) as i64, (i / 2 * 390) as i64);
                }
            }
            sheet.save(self.dir.join(format!("themes-{mode:?}.png"))).expect("запись снимка");
        }
        // И выпадающее меню над карточкой.
        self.state(|s| (s.screen, s.scan_job) = (Screen::Protection, Some(job(ScanJobState::Completed, 98_000))));
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let mut sheet = image::RgbaImage::new(4 * 500, 4 * 300);
            for (i, family) in (0..).zip(ThemeFamily::ALL) {
                self.state(|s| (s.ui_config.theme.family, s.ui_config.theme.mode) = (family, mode));
                self.wait(450).await;
                self.click(740.0, 242.0);
                self.wait(700).await;
                let part = image::imageops::crop_imm(&self.picture(), 470, 195, 492, 292).to_image();
                image::imageops::replace(&mut sheet, &part, i % 4 * 500, i / 4 * 300);
                self.escape();
            }
            sheet.save(self.dir.join(format!("themes-menu-{mode:?}.png"))).expect("запись снимка");
        }
    }
}

/// `part` — только часть снимков: `icons`, `states`, `protection`, `scanner`, `scanner-themes`, `menu`, `firewall`, `behavior`, `sizes`, `wide`, `readme`, `solid` или `themes`. Части можно
/// снимать одновременно. Язык, если не указан, — как у клиента: по языку Windows.
pub fn take(dir: PathBuf, part: Option<String>, lang: Option<Lang>) {
    // `live` — видимое окно для замера нагрузки, данные меняются раз в две секунды;
    // `live-solid` — то же без стекла, `live-still` — данные не меняются.
    let live = part.as_deref().is_some_and(|p| p.starts_with("live"));
    let (solid, still) = (part.as_deref() == Some("live-solid"), part.as_deref() == Some("live-still"));
    // Меняет данные и размер окна, поэтому только по имени.
    let part_is_readme = part.as_deref() == Some("readme");
    let want = move |name: &str| part.as_deref().is_none_or(|p| p == name);
    std::fs::create_dir_all(&dir).expect("папка снимков");
    i18n::set(lang.unwrap_or_else(|| i18n::detect_system(true)));
    gpui_platform::application().with_assets(crate::icons::Assets).run(move |cx: &mut App| {
        let state = cx.new(|_| sample());
        let bounds = Bounds::centered(None, size(px(1180.0), px(760.0)), cx);
        let options = WindowOptions { window_bounds: Some(WindowBounds::Windowed(bounds)), show: live, focus: false, ..Default::default() };
        let opening = cx.open_window(options, {
            let state = state.clone();
            move |window, cx| cx.new(|cx| MainView::new(state, window, cx))
        });
        let icons = cx.open_window(WindowOptions { show: false, focus: false, ..Default::default() }, |_, cx| cx.new(|_| IconSheet));
        cx.spawn(async move |cx| {
            let icons = icons.await.expect("окно");
            icons.update(cx, |_, window, _| window.resize(size(px(1180.0), px(760.0)))).expect("окно открыто");
            let window = opening.await.expect("окно");
            let mut t = Tour { window, state, cx, dir };
            if live {
                if solid {
                    t.state(|s| s.ui_config.glass = GlassMode::Off);
                }
                if still {
                    return;
                }
                loop {
                    t.cx.background_executor().timer(Duration::from_secs(2)).await;
                    t.state(|s| s.load.rotate_left(1));
                }
            }
            t.size(1180.0, 760.0).await;
            if want("icons") {
                t.cx.background_executor().timer(Duration::from_millis(300)).await;
                gpui::AnyWindowHandle::from(icons).update(t.cx, |_, window, cx| window.draw(cx).clear(cx)).expect("окно открыто");
                let image = icons.update(t.cx, |_, window, _| window.render_to_image()).expect("окно открыто").expect("снимок");
                image.save(t.dir.join("icons.png")).expect("запись снимка");
            }
            if want("states") {
                t.states().await;
            }
            if want("protection") {
                t.protection().await;
            }
            if want("scanner") {
                t.scanner().await;
            }
            if want("scanner-themes") {
                t.scanner_themes().await;
            }
            if want("menu") {
                t.menu().await;
            }
            if want("firewall") {
                t.firewall().await;
            }
            if want("behavior") {
                t.behavior().await;
            }
            if want("sizes") {
                t.sizes().await;
            }
            if want("wide") {
                t.wide().await;
            }
            if part_is_readme {
                t.readme().await;
            }
            if want("solid") {
                t.solid().await;
            }
            if want("themes") {
                t.themes().await;
            }
            t.cx.update(|cx| cx.quit());
        })
        .detach();
    });
}

fn ago(minutes: u64) -> Timestamp {
    Timestamp::from_millis(Timestamp::now().as_millis() - minutes as i64 * 60_000)
}

fn hash(n: u8) -> Sha256 {
    Sha256::from_slice(&[n.wrapping_mul(37).wrapping_add(11); 32]).expect("32 байта")
}

fn signed(by: &str) -> SignatureStatus {
    SignatureStatus::Valid { signer: by.into() }
}

fn job(state: ScanJobState, scanned: u64) -> ScanJobStatus {
    let active = state.is_active();
    ScanJobStatus {
        id: Uuid::new_v4(),
        target: ScanTarget::Quick,
        state,
        started_at: ago(4),
        finished_at: (!active).then(|| ago(3)),
        scanned,
        total: Some(98_000),
        listed: 98_000,
        skipped: 12,
        skipped_files: vec![(r"C:\ProgramData\Example\lock.db".into(), t("файл занят", "File is in use").into())],
        current: active.then(|| r"C:\Program Files\Example\bin\library.dll".into()),
        findings: Vec::new(),
        findings_total: 0,
        unchecked_archives: vec![(r"D:\Archive\backup.7z".into(), t("архив защищён паролем", "The archive is password protected").into())],
        unchecked_total: 1,
        notes: Vec::new(),
        notes_total: 0,
        inside: 2_400,
        unchanged: 41_000,
        genuine: 18_000,
    }
}

/// Выдуманные программы брандмауэра с подписями.
fn firewall_apps(s: &mut AppState) {
    use crate::firewall::Profile::{Domain, Private, Public};
    use crate::firewall::apps::{FirewallApp, FirewallApps, Presence};
    let signed = |who: &str| SignatureStatus::Valid { signer: who.into() };
    let all = [Domain, Private, Public];
    let present = [
        (r"C:\Program Files\Example\browser.exe", &all[1..], signed("Example Software Ltd.")),
        (r"C:\Program Files\Sample Media\cast.exe", &all[..], signed("Sample Media GmbH")),
        (r"C:\Users\user\AppData\Local\Programs\chat\chat.exe", &all[2..], signed("Example Software Ltd.")),
        (r"D:\Games\Sample Game\game.exe", &all[..], SignatureStatus::Unsigned),
        (r"C:\Users\user\AppData\Local\Temp\updater.exe", &all[2..], SignatureStatus::Unsigned),
        (r"C:\Program Files\Example\launcher.exe", &all[..0], signed("Example Software Ltd.")),
        (r"C:\Tools\old-player.exe", &all[1..2], SignatureStatus::Invalid { reason: format!("{} (0x800B0101)", t("сертификат просрочен", "certificate expired")) }),
        (r"C:\Program Files\Sample Media\player.exe", &all[1..2], signed("Sample Media GmbH")),
        (r"C:\Program Files\Example\sync.exe", &all[..], signed("Example Software Ltd.")),
        (r"D:\Tools\torrent.exe", &all[2..], SignatureStatus::Unsigned),
        (r"C:\Program Files\Sample Media\visualizer.exe", &all[1..2], signed("Sample Media GmbH")),
    ];
    let mut apps = Vec::new();
    for (path, networks, signature) in present {
        s.firewall_signatures.insert((path.into(), None), signature);
        apps.push(FirewallApp::sample(path, networks, Presence::Present));
    }
    for i in 0..6 {
        let name = ["webview.exe", "webview.exe", "webview.exe", "old-game.exe", "editor.exe", "webview.exe"][i];
        apps.push(FirewallApp::sample(&format!(r"C:\Old\{i}\{name}"), &all, Presence::Missing));
    }
    s.firewall_apps = Some(FirewallApps { apps });
}

fn process(pid: u32, name: &str, signer: Option<&str>, cpu: f32, mb: u64, connections: u32, risk: u32) -> ProcessRow {
    let mut info = ProcessInfo::new(pid, name);
    info.exe_path = Some(format!(r"C:\Program Files\{}\{name}", name.trim_end_matches(".exe")).into());
    info.user = Some(r"PC\user".into());
    info.started_at = Some(ago(95));
    info.cpu_percent = cpu;
    info.memory_bytes = mb << 20;
    info.thread_count = 24;
    info.signature = signer.map_or(SignatureStatus::Unsigned, signed);
    info.sha256 = Some(hash(pid as u8));
    info.net_rx_bps = connections as u64 * 21_000;
    info.net_tx_bps = connections as u64 * 3_000;
    ProcessRow { info, connection_count: connections, risk_score: risk }
}

fn connection(pid: u32, remote: &str, port: u16, host: Option<&str>) -> NetworkEvent {
    NetworkEvent {
        pid,
        protocol: Protocol::Tcp,
        local: "192.0.2.10:50123".parse().expect("адрес"),
        remote: Some(format!("{remote}:{port}").parse().expect("адрес")),
        state: ConnectionState::Established,
        first_seen: ago(7),
        remote_host: host.map(Into::into),
    }
}

fn details() -> ProcessDetails {
    let mut info = process(7312, "updater.exe", None, 34.0, 212, 2, 85).info;
    info.exe_path = Some(r"C:\Users\user\AppData\Local\Temp\updater.exe".into());
    info.cmdline = Some(r"updater.exe --pool stratum+tcp://198.51.100.7:3333 --threads 6".into());
    ProcessDetails {
        info,
        connections: vec![connection(7312, "198.51.100.7", 3333, None), connection(7312, "203.0.113.20", 443, Some("cdn.example.net"))],
        assessment: RiskAssessment {
            pid: 7312,
            total: 85,
            level: RiskLevel::Critical,
            hits: vec![
                RuleHit::new("path.temp", RuleCategory::Masquerade, 30, t("Запущен из временной папки", "Started from a temporary folder")),
                RuleHit::new("sig.none", RuleCategory::Signature, 20, t("Нет цифровой подписи", "No digital signature")),
                RuleHit::new("net.pool", RuleCategory::ThreatIntel, 35, t("Соединение с адресом из списка угроз", "Connection to an address on a threat list")),
            ],
            miner: None,
        },
        scan: None,
        vt: None,
    }
}

fn autorun(name: &str, class: usize, signer: Option<&str>, disabled: bool, missing: bool) -> AutorunItem {
    let location = match class {
        0 => AutorunLocation::Registry { key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into() },
        1 => AutorunLocation::StartupFolder { path: r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp".into() },
        2 => AutorunLocation::ScheduledTask,
        _ => AutorunLocation::Service,
    };
    let path = format!(r"C:\Program Files\{name}\{name}.exe");
    AutorunItem {
        entry: AutorunEntry {
            location,
            name: name.into(),
            command: format!("\"{path}\" --background"),
            image_path: Some(path),
            sha256: None,
            signature: signer.map_or(SignatureStatus::Unsigned, signed),
            disabled,
        },
        missing,
        owner_sid: None,
    }
}

fn sample() -> AppState {
    let mut s = AppState::offline(UiConfig::default(), ThemeRegistry::default());
    s.connection = Connection::Online { daemon_version: heimdall_core::CORE_VERSION.into() };
    let config = DaemonConfig::default();
    s.status = Some(DaemonStatus {
        daemon_version: heimdall_core::CORE_VERSION.into(),
        protection_active: true,
        started_at: ago(600),
        resources: DaemonResourceUsage { cpu_percent: 0.4, memory_bytes: 96 << 20, disk_bytes: 210 << 20 },
        feeds: config
            .feeds
            .sources
            .iter()
            .map(|f| FeedStatus { source_id: f.id.clone(), last_success: Some(ago(42)), last_checked: Some(ago(42)), item_count: 12_430, last_error: None })
            .collect(),
        unacknowledged_alerts: 2,
        baseline_changes: 1,
        quarantine_items: 2,
        vt: VtStatus::default(),
        realtime: RealtimeStatus { enabled: true, process_events: Some(ProcessEventSource::Etw), watched_folders: 6, files_scanned: 18_204, threats: 1, last_detection: Some(ago(130)), problems: Vec::new() },
        self_protection: SelfProtectionStatus { enabled: true, supported: true, service_locked: true, process_locked: true, files: FilesIntegrity::Ok, ..Default::default() },
    });
    s.daemon_config = Some(config);

    let alert = |severity, kind, title: &str, text: &str, minutes, read| {
        let mut a = SecurityAlert::new(severity, kind, title, DedupKey::Custom(title.into()), ago(minutes));
        a.details = text.into();
        a.acknowledged = read;
        a
    };
    s.alerts = vec![
        alert(Severity::Warning, AlertKind::MaliciousConnection, t("updater.exe соединяется с адресом из списка угроз", "updater.exe connects to an address on a threat list"), t("198.51.100.7:3333 · список «Feodo Tracker»", "198.51.100.7:3333 · Feodo Tracker list"), 3, false),
        alert(Severity::Warning, AlertKind::AutorunChanged, t("Новая программа в автозагрузке", "New program at startup"), t("ExampleSync добавлена в HKCU\\…\\Run", "ExampleSync was added to HKCU\\…\\Run"), 48, false),
        alert(Severity::Critical, AlertKind::YaraMatch, t("Файл помещён в карантин", "File moved to quarantine"), r"C:\Users\user\Downloads\setup_free.exe", 130, true),
        alert(
            Severity::Warning,
            AlertKind::Firewall,
            t("Программе открыт доступ из сети: helper.exe", "A program can now accept incoming connections: helper.exe"),
            t(
                "C:\\Users\\user\\AppData\\Local\\Temp\\helper.exe\nСети: все. Файл: без подписи\nКто изменил: C:\\Users\\user\\Downloads\\setup.exe\nЕсли вы этого не ожидали, закройте доступ на странице сети.",
                "C:\\Users\\user\\AppData\\Local\\Temp\\helper.exe\nNetworks: all. File: unsigned\nChanged by: C:\\Users\\user\\Downloads\\setup.exe\nIf you did not expect this, remove the access on the network page.",
            ),
            160,
            true,
        ),
        alert(Severity::Info, AlertKind::FeedUpdate, t("Базы обновлены", "Databases updated"), t("Добавлено 312 записей", "312 entries added"), 200, true),
        alert(Severity::Info, AlertKind::DeviceHealth, t("Диск в порядке", "The disk is healthy"), t("Ресурс 97 %, 41 °C", "97% life left, 41 °C"), 700, true),
        alert(Severity::Warning, AlertKind::SelfProtection, t("Попытка остановить службу", "Attempt to stop the service"), t("Запрос отклонён", "The request was denied"), 1500, true),
    ];
    for (action, i) in [(AlertAction::Kill, 0), (AlertAction::Block, 0), (AlertAction::Allow, 1)] {
        s.alerts[i].actions.push(action);
    }
    s.alerts[0].pid = Some(7312);
    s.selected_alert = Some(s.alerts[0].id);

    s.processes = vec![process(7312, "updater.exe", None, 34.0, 212, 2, 85), process(5120, "example-sync.exe", None, 1.2, 88, 1, 35)];
    let names = ["browser", "editor", "mail", "player", "terminal", "notes", "messenger", "cloud", "printer", "audio", "search", "widgets", "indexer", "runtime", "shell", "input"];
    for (i, name) in names.into_iter().enumerate() {
        let signer = ["Example Software Ltd.", "Microsoft Windows", "Sample Media GmbH", "Microsoft Corporation"][i % 4];
        s.processes.push(process(1200 + i as u32 * 164, &format!("{name}.exe"), Some(signer), 11.0 / (i * i + 1) as f32, 1900 / (i as u64 * 2 + 1), (i as u32 * 5) % 7, if i == 3 { 15 } else { 0 }));
    }
    s.processes[7].info.signature = SignatureStatus::Invalid { reason: String::new() };
    s.processes[9].info.signature = SignatureStatus::Unknown;
    s.load = (0..90)
        .map(|i| {
            let t = i as f32;
            LoadSample { cpu: 22.0 + 12.0 * (t * 0.21).sin() + 7.0 * (t * 0.57).cos(), processes: 240 + (i as u32 % 9), connections: 40 + (i as u32 * 7) % 23 }
        })
        .collect();

    s.connections = vec![connection(7312, "198.51.100.7", 3333, None), connection(1200, "203.0.113.20", 443, Some("cdn.example.net")), connection(1364, "203.0.113.44", 443, Some("api.example.com"))];
    s.connections.extend((0..14).map(|i| connection(1200 + (i % 8) * 164, &format!("203.0.113.{}", 60 + i), 443, Some("example.org"))));
    s.rules = vec![FirewallRuleInfo { remote: "198.51.100.0".parse().expect("адрес"), prefix: 24, app: None, origin: FirewallRuleOrigin::User, active: true, created_at: ago(90) }];
    s.firewall = Some(Some(crate::firewall::FirewallState::sample()));
    firewall_apps(&mut s);
    s.freeze_firewall();

    s.baseline = vec![BaselineDiff::Added { entry: autorun("ExampleSync", 0, None, false, false).entry, detected_at: ago(48) }];
    let mut items = vec![autorun("ExampleSync", 0, None, false, false), autorun("OldTool", 2, None, false, true)];
    items.extend(["Cloud", "Messenger", "Audio", "Updater", "Printer", "Notes", "Player", "Backup", "Keyboard", "Mouse", "Display", "Search"].into_iter().enumerate().map(|(i, n)| autorun(n, i % 4, Some("Example Software Ltd."), i % 5 == 3, false)));
    s.autorun = Some(items);

    s.scan_history = vec![job(ScanJobState::Completed, 98_000), job(ScanJobState::Completed, 97_400), job(ScanJobState::Cancelled, 12_000)];
    s.scanner_info = [
        (ScanModule::HashDatabase, ModuleState::Ready { detail: t("12 430 хешей", "12,430 hashes").into() }),
        (ScanModule::Yara, ModuleState::Ready { detail: t("5 120 правил из 3 наборов", "5,120 rules from 3 sets").into() }),
        (ScanModule::StaticPe, ModuleState::Ready { detail: t("готов", "ready").into() }),
        (ScanModule::ClamAv, ModuleState::Unavailable { reason: t("ClamAV не установлен", "ClamAV is not installed").into() }),
    ]
    .into_iter()
    .map(|(module, state)| ScannerModuleInfo { module, state })
    .collect();

    let mut health = DeviceHealth::empty(ago(12));
    health.batteries = vec![BatteryHealth {
        name: "Primary".into(),
        manufacturer: Some("Example".into()),
        chemistry: Some("LIon".into()),
        designed_capacity: 56_000,
        full_capacity: 47_800,
        relative: false,
        cycle_count: Some(212),
        charge_percent: Some(81),
        on_ac: Some(true),
        charging: Some(false),
    }];
    health.disks = vec![DiskHealth {
        index: 0,
        model: "Example NVMe 1TB".into(),
        bus: DiskBus::Nvme,
        media: DiskMedia::Ssd,
        size_bytes: 1_000_204_886_016,
        removable: false,
        smart: Some(SmartData { source: Some(SmartSource::Nvme), life_remaining: Some(97), temperature_c: Some(41), power_on_hours: Some(2_310), power_cycles: Some(840), available_spare: Some(100), spare_threshold: Some(10), bytes_written: Some(18 << 40), ..Default::default() }),
        smart_note: None,
        stale: false,
    }];
    health.devices = Some(DeviceReport { checked: 184, problems: Vec::new() });
    health.kernel = Some(KernelIntegrity { code_integrity: true, test_signing: false, debug_mode: false, memory_integrity: true });
    s.device_health = Some(health);

    s.quarantine = [("setup_free.exe", 1), ("keygen.exe", 2)]
        .into_iter()
        .map(|(name, n)| QuarantineEntry {
            id: Uuid::new_v4(),
            original_path: format!(r"C:\Users\user\Downloads\{name}").into(),
            sha256: hash(n),
            size: 2_400_000 * n as u64,
            quarantined_at: ago(130 * n as u64),
            reason: t("Правило YARA: Example_Trojan", "YARA rule: Example_Trojan").into(),
            alert_id: None,
            quarantined_by: Some(r"PC\user".into()),
            restored_at: None,
        })
        .collect();
    s
}

/// Все иконки в размерах, в которых они встречаются, на тёмном и на светлом.
struct IconSheet;

impl gpui::Render for IconSheet {
    fn render(&mut self, _: &mut gpui::Window, _: &mut gpui::Context<Self>) -> impl gpui::IntoElement {
        use gpui::{ParentElement as _, Styled as _, div};
        let half = |back: u32, front: u32| {
            let (back, front) = (crate::theme::Rgba::from(Color::hex(back)), crate::theme::Rgba::from(Color::hex(front)));
            div().flex().flex_wrap().content_start().w(px(590.0)).h_full().p_4().gap_4().bg(back).children(crate::icons::Icon::ALL.iter().map(|&i| {
                div().flex().items_end().gap_2().w(px(122.0)).h(px(48.0)).children([44.0, 24.0, 18.0, 14.0].map(|size| crate::icons::icon(i, size, front)))
            }))
        };
        div().flex().size_full().child(half(0x1B1C21, 0xF2F2F5)).child(half(0xF4F4F7, 0x3A4BD8))
    }
}
