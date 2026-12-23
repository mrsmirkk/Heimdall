//! Окно установки и удаления — в той же теме, что и основной интерфейс.
//!
//! Работает с правами пользователя. Кнопка «Установить»/«Удалить» запускает
//! рабочий процесс через запрос UAC и ждёт его кода возврата.

use std::time::Duration;

use gpui::{
    div, prelude::*, px, relative, Animation, AnimationExt, App, Bounds, Context, SharedString, Subscription,
    TitlebarOptions, Window, WindowBounds, WindowOptions, size,
};
use heimdall_core::config::UiConfig;

use super::{code, Mode, Options, UI_EXE};
use crate::icons::{icon, Icon};
use crate::theme::{Appearance, ThemeColors, ThemeRegistry};
use crate::widgets::{self, Colors, Tone};

use heimdall_core::i18n::t;
use heimdall_core::tr;
enum Stage {
    Ready { notice: Option<&'static str> },
    Working,
    Done(i32),
}

pub struct SetupView {
    mode: Mode,
    stage: Stage,
    opts: Options,
    /// Открыть Heimdall после установки.
    launch: bool,
    themes: ThemeRegistry,
    config: UiConfig,
    appearance: Appearance,
    _subs: Vec<Subscription>,
}

fn appearance_of(window: &Window) -> Appearance {
    match window.appearance() {
        gpui::WindowAppearance::Dark | gpui::WindowAppearance::VibrantDark => Appearance::Dark,
        _ => Appearance::Light,
    }
}

pub fn run(mode: Mode, config: UiConfig, themes: ThemeRegistry) {
    gpui_platform::application().with_assets(crate::icons::Assets).run(move |cx: &mut App| {
        let title = match mode {
            Mode::Install { .. } => t("Установка Heimdall", "Install Heimdall"),
            Mode::Uninstall => t("Удаление Heimdall", "Uninstall Heimdall"),
        };
        let bounds = Bounds::centered(None, size(px(640.), px(540.)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions { title: Some(title.into()), ..Default::default() }),
            is_resizable: false,
            ..Default::default()
        };
        let opening = cx.open_window(options, move |window, cx| {
            let view = cx.new(|cx| SetupView::new(mode, config, themes, window, cx));
            window.activate_window();
            view
        });
        cx.spawn(async move |cx| {
            if opening.await.is_err() {
                cx.update(|cx| cx.quit());
            }
        })
        .detach();
    });
}

impl SetupView {
    fn new(mode: Mode, config: UiConfig, themes: ThemeRegistry, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let subs = vec![cx.observe_window_appearance(window, |this, window, cx| {
            this.appearance = appearance_of(window);
            this.sync_theme(cx);
            cx.notify();
        })];
        let mut view = Self {
            mode,
            stage: Stage::Ready { notice: None },
            opts: Options::default(),
            launch: true,
            themes,
            config,
            appearance: appearance_of(window),
            _subs: subs,
        };
        #[cfg(debug_assertions)]
        view.preview();
        view.sync_theme(cx);
        view
    }

    /// Отладка вёрстки без UAC: `HEIMDALL_SETUP_PREVIEW=working|<код возврата>`.
    #[cfg(debug_assertions)]
    fn preview(&mut self) {
        match std::env::var("HEIMDALL_SETUP_PREVIEW").as_deref() {
            Ok("working") => self.stage = Stage::Working,
            Ok("cancelled") => self.stage = Stage::Ready { notice: Some(code::describe(code::CANCELLED)) },
            Ok(c) => {
                if let Ok(c) = c.parse() {
                    self.stage = Stage::Done(c);
                }
            }
            Err(_) => {}
        }
    }

    fn sync_theme(&mut self, cx: &mut Context<Self>) {
        let colors = self.themes.resolve(&self.config.theme, self.appearance).colors.for_ui();
        cx.set_global(Colors(colors));
    }

    fn installing(&self) -> bool {
        matches!(self.mode, Mode::Install { .. })
    }

    fn start(&mut self, cx: &mut Context<Self>) {
        self.stage = Stage::Working;
        cx.notify();
        let action = if self.installing() { "install" } else { "uninstall" };
        let opts = Options { parent: Some(std::process::id()), ..self.opts.clone() };
        cx.spawn(async move |this, cx| {
            let result = cx.background_executor().spawn(async move { super::run_worker(action, &opts) }).await;
            let _ = this.update(cx, |v, cx| v.finished(result, cx));
        })
        .detach();
    }

    fn finished(&mut self, result: i32, cx: &mut Context<Self>) {
        self.stage = if result == code::CANCELLED {
            Stage::Ready { notice: Some(code::describe(code::CANCELLED)) }
        } else {
            Stage::Done(result)
        };
        // Личные настройки интерфейса — в профиле пользователя: их удаляет окно, а не
        // повышенный процесс (он не знает, чей это профиль).
        if !self.installing() && ok(result) && !self.opts.keep_data {
            let _ = std::fs::remove_dir_all(crate::config::config_dir());
        }
        cx.notify();
    }

    fn close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.installing()
            && self.launch
            && matches!(self.stage, Stage::Done(c) if ok(c) || c == code::SERVICE_START)
            && let Ok(dir) = super::install_dir()
        {
            // Окно установки работает без повышения — интерфейс тоже запустится обычным.
            let _ = std::process::Command::new(dir.join(UI_EXE)).current_dir(&dir).spawn();
        }
        window.remove_window();
        cx.quit();
    }
}

fn ok(code: i32) -> bool {
    code == code::OK || code == code::REBOOT
}

// ───────────── Вёрстка ─────────────

impl Render for SetupView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = widgets::colors(cx);
        let (tone, ic, title, subtitle) = self.header();
        let body = match self.stage {
            Stage::Ready { notice } => self.ready(&c, notice, cx).into_any_element(),
            Stage::Working => self.working(&c).into_any_element(),
            Stage::Done(result) => self.done(&c, result, cx).into_any_element(),
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .font_family(crate::views::UI_FONT)
            .bg(c.bg_base)
            .text_color(c.text_primary)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_4()
                    .px_8()
                    .pt_8()
                    .pb_5()
                    .child(icon(ic, 48., tone.color(&c)))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(div().text_size(px(24.)).font_weight(gpui::FontWeight::SEMIBOLD).child(title))
                            .child(div().text_sm().text_color(c.text_muted).child(subtitle)),
                    ),
            )
            .child(div().flex().flex_col().flex_1().min_h_0().px_8().gap_4().child(body))
            .child(self.footer(&c, cx))
    }
}

impl SetupView {
    fn header(&self) -> (Tone, Icon, SharedString, SharedString) {
        let version = env!("CARGO_PKG_VERSION");
        match (&self.mode, &self.stage) {
            (_, Stage::Done(c)) if !ok(*c) && *c != code::SERVICE_START => (
                Tone::Danger,
                Icon::ShieldAlert,
                if self.installing() { t("Установка не завершена", "Installation not completed") } else { t("Удаление не завершено", "Uninstall not completed") }.into(),
                code::describe(*c).into(),
            ),
            (Mode::Install { .. }, Stage::Done(c)) if *c == code::SERVICE_START => {
                (Tone::Warn, Icon::ShieldAlert, t("Heimdall установлен", "Heimdall is installed").into(), code::describe(*c).into())
            }
            (Mode::Install { .. }, Stage::Done(_)) => {
                (Tone::Safe, Icon::ShieldCheck, t("Heimdall установлен", "Heimdall is installed").into(), tr!("Версия {version} · защита работает", "Version {version} · protection is running").into())
            }
            (Mode::Uninstall, Stage::Done(_)) => {
                (Tone::Neutral, Icon::Shield, t("Heimdall удалён", "Heimdall is uninstalled").into(), t("Служба защиты остановлена и удалена", "The protection service is stopped and removed").into())
            }
            (Mode::Install { installed: Some(old) }, _) if old.as_str() == version => {
                (Tone::Accent, Icon::Shield, t("Переустановка Heimdall", "Reinstall Heimdall").into(), tr!("Версия {version} уже установлена", "Version {version} is already installed").into())
            }
            (Mode::Install { installed: Some(old) }, _) => {
                (Tone::Accent, Icon::Shield, t("Обновление Heimdall", "Update Heimdall").into(), tr!("Версия {old} → {version}", "Version {old} → {version}").into())
            }
            (Mode::Install { installed: None }, _) => {
                (Tone::Accent, Icon::Shield, t("Установка Heimdall", "Install Heimdall").into(), tr!("Версия {version}", "Version {version}").into())
            }
            (Mode::Uninstall, _) => (
                Tone::Danger,
                Icon::Trash,
                t("Удаление Heimdall", "Uninstall Heimdall").into(),
                tr!("Версия {}", "Version {}", super::installed_version().unwrap_or_else(|| version.into())).into(),
            ),
        }
    }

    fn ready(&self, c: &ThemeColors, notice: Option<&'static str>, cx: &Context<Self>) -> impl IntoElement {
        let notice = notice.map(|n| {
            div()
                .flex()
                .items_center()
                .gap_2()
                .text_sm()
                .text_color(c.status_warn)
                .child(icon(Icon::AlertTriangle, 15., c.status_warn))
                .child(n)
        });
        if !self.installing() {
            let keep = self.opts.keep_data;
            return div()
                .flex()
                .flex_col()
                .gap_4()
                .child(paragraph(
                    c,
                    t("Будут удалены служба защиты, программа, ярлык в меню «Пуск» и автозапуск. \
                     Правила фаервола Heimdall действуют только пока работает служба — они снимутся вместе с ней.", "The protection service, the program, the Start menu shortcut and autostart will be removed. Heimdall firewall rules exist only while the service runs, so they go away with it."),
                ))
                .child(
                    widgets::card(c).child(
                        widgets::switch_row(
                            c,
                            "keep-data",
                            t("Сохранить карантин, базы и настройки службы", "Keep quarantine, databases and service settings"),
                            Some(data_hint(keep).into()),
                            keep,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.opts.keep_data = !this.opts.keep_data;
                            cx.notify();
                        })),
                    ),
                )
                .children(notice);
        }

        let dir = super::install_dir().map(|d| d.display().to_string()).unwrap_or_else(|_| r"C:\Program Files\Heimdall".into());
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(paragraph(
                c,
                t("Бесплатная защита с открытым кодом: без рекламы, скрытой телеметрии и фоновой отправки файлов. \
                 Всё работает на этом компьютере; решения об угрозах принимаете вы.", "Free open-source protection: no ads, no hidden telemetry, no background file uploads. Everything runs on this computer; you make the decisions about threats."),
            ))
            .child(
                widgets::card(c)
                    .child(widgets::field_w(c, t("Папка", "Folder"), dir, 76.))
                    .child(widgets::field_w(c, t("Служба", "Service"), t("Heimdall — от имени системы, вместе с Windows", "Heimdall: runs as the system, starts with Windows"), 76.))
                    .child(widgets::divider(c))
                    .child(
                        widgets::switch_row(
                            c,
                            "autostart",
                            t("Запускать Heimdall при входе в Windows", "Start Heimdall when I sign in to Windows"),
                            Some(t("Значок в области уведомлений и уведомления об угрозах", "Notification area icon and threat notifications").into()),
                            self.opts.autostart,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.opts.autostart = !this.opts.autostart;
                            cx.notify();
                        })),
                    )
                    .child(
                        widgets::switch_row(c, "shortcut", t("Ярлык в меню «Пуск»", "Start menu shortcut"), None, self.opts.shortcut).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.opts.shortcut = !this.opts.shortcut;
                                cx.notify();
                            }),
                        ),
                    ),
            )
            .children(notice)
    }

    fn working(&self, c: &ThemeColors) -> impl IntoElement {
        let text = if self.installing() { t("Устанавливаем службу и программу…", "Installing the service and the program…") } else { t("Останавливаем службу и удаляем файлы…", "Stopping the service and removing files…") };
        let accent = c.accent;
        div()
            .flex()
            .flex_col()
            .gap_3()
            .pt_4()
            .child(div().text_sm().child(text))
            .child(
                div()
                    .relative()
                    .h(px(4.))
                    .w_full()
                    .rounded_full()
                    .overflow_hidden()
                    .bg(c.border_subtle)
                    .child(
                        div()
                            .absolute()
                            .top_0()
                            .h_full()
                            .w(relative(0.3))
                            .rounded_full()
                            .bg(accent)
                            .with_animation(
                                "progress",
                                Animation::new(Duration::from_millis(1400)).repeat(),
                                |el, t| el.left(relative(t * 1.3 - 0.3)),
                            ),
                    ),
            )
            .child(widgets::muted(c, t("Если Windows спросит разрешение на изменения — подтвердите его: службе нужны права администратора.", "If Windows asks for permission to make changes, confirm it: the service needs administrator rights.")))
    }

    fn done(&self, c: &ThemeColors, result: i32, cx: &Context<Self>) -> impl IntoElement {
        let mut body = div().flex().flex_col().gap_4();
        let log = super::install_dir().map(|d| d.join("setup.log").display().to_string()).unwrap_or_default();
        match (&self.mode, result) {
            (Mode::Install { .. }, r) if ok(r) || r == code::SERVICE_START => {
                body = body.child(paragraph(
                    c,
                    if r == code::SERVICE_START {
                        t("Программа установлена, но служба защиты не запустилась. Попробуйте перезагрузить компьютер; \
                         если не поможет — подробности в журнале установки.", "The program is installed, but the protection service did not start. Try restarting the computer; if that does not help, see the setup log for details.")
                    } else {
                        t("Служба защиты запущена и будет стартовать вместе с Windows. Интерфейс работает \
                         без прав администратора и подключается к службе сам.", "The protection service is running and will start with Windows. The interface runs without administrator rights and connects to the service by itself.")
                    },
                ));
                if r == code::SERVICE_START {
                    body = body.child(widgets::field_w(c, t("Журнал", "Log"), log, 76.));
                }
                body = body.child(
                    widgets::card(c).child(
                        widgets::switch_row(c, "launch", t("Открыть Heimdall", "Open Heimdall"), None, self.launch).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.launch = !this.launch;
                                cx.notify();
                            },
                        )),
                    ),
                );
            }
            (Mode::Uninstall, r) if ok(r) => {
                body = body.child(paragraph(
                    c,
                    if self.opts.keep_data {
                        t("Программа удалена. Карантин, базы и настройки службы сохранены — при переустановке они подхватятся.", "The program is removed. Quarantine, databases and service settings are kept and will be picked up on reinstall.")
                    } else {
                        t("Программа, карантин, базы и настройки удалены.", "The program, quarantine, databases and settings are removed.")
                    },
                ));
                if r == code::REBOOT {
                    body = body.child(widgets::muted(c, t("Несколько занятых файлов удалятся при следующей перезагрузке.", "A few files in use will be removed at the next restart.")));
                }
            }
            (Mode::Install { .. }, _) => {
                body = body
                    .child(paragraph(c, t("Изменения, которые успели произойти, не мешают повторной попытке.", "Changes made so far do not prevent another attempt.")))
                    .child(widgets::field_w(c, t("Журнал", "Log"), log, 76.));
            }
            (Mode::Uninstall, _) => {
                body = body.child(paragraph(c, t("Попробуйте ещё раз. Если служба не останавливается, перезагрузите компьютер и повторите удаление.", "Try again. If the service does not stop, restart the computer and uninstall again.")));
            }
        }
        body
    }

    fn footer(&self, c: &ThemeColors, cx: &Context<Self>) -> impl IntoElement {
        let bar = div()
            .flex()
            .flex_shrink_0()
            .items_center()
            .justify_end()
            .gap_2()
            .px_8()
            .py_4()
            .border_t_1()
            .border_color(c.border_subtle)
            .bg(c.bg_surface);
        let close = |label: &'static str, tone: Tone| {
            widgets::button(c, "close", label, tone).on_click(cx.listener(|this, _, window, cx| this.close(window, cx)))
        };
        match self.stage {
            Stage::Ready { .. } => {
                let main = if self.installing() {
                    let label = match &self.mode {
                        Mode::Install { installed: Some(_) } => t("Обновить", "Update"),
                        _ => t("Установить", "Install"),
                    };
                    widgets::button_solid(c, "go", label, Tone::Accent)
                } else {
                    widgets::button_solid(c, "go", t("Удалить", "Uninstall"), Tone::Danger)
                };
                bar.child(close(t("Отмена", "Cancel"), Tone::Neutral))
                    .child(main.on_click(cx.listener(|this, _, _, cx| this.start(cx))))
            }
            Stage::Working => bar.child(widgets::button(c, "wait", t("Подождите…", "Please wait…"), Tone::Neutral).opacity(0.6)),
            Stage::Done(r) if ok(r) || (self.installing() && r == code::SERVICE_START) => {
                bar.child(close(t("Готово", "Done"), Tone::Accent))
            }
            Stage::Done(_) => bar.child(close(t("Закрыть", "Close"), Tone::Neutral)).child(
                widgets::button_solid(c, "retry", t("Повторить", "Retry"), Tone::Accent).on_click(cx.listener(|this, _, _, cx| {
                    this.stage = Stage::Ready { notice: None };
                    cx.notify();
                })),
            ),
        }
    }
}

fn paragraph(c: &ThemeColors, text: &'static str) -> impl IntoElement {
    div().text_sm().text_color(c.text_primary).line_height(relative(1.45)).child(text)
}

fn data_hint(keep: bool) -> &'static str {
    if keep {
        t(r"C:\ProgramData\Heimdall — подхватятся при переустановке", r"C:\ProgramData\Heimdall: picked up on reinstall")
    } else {
        t("Файлы в карантине будут удалены безвозвратно", "Quarantined files will be deleted permanently")
    }
}
