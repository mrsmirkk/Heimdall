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
            Mode::Install { .. } => "Установка Heimdall",
            Mode::Uninstall => "Удаление Heimdall",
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
                if self.installing() { "Установка не завершена" } else { "Удаление не завершено" }.into(),
                code::describe(*c).into(),
            ),
            (Mode::Install { .. }, Stage::Done(c)) if *c == code::SERVICE_START => {
                (Tone::Warn, Icon::ShieldAlert, "Heimdall установлен".into(), code::describe(*c).into())
            }
            (Mode::Install { .. }, Stage::Done(_)) => {
                (Tone::Safe, Icon::ShieldCheck, "Heimdall установлен".into(), format!("Версия {version} · защита работает").into())
            }
            (Mode::Uninstall, Stage::Done(_)) => {
                (Tone::Neutral, Icon::Shield, "Heimdall удалён".into(), "Служба защиты остановлена и удалена".into())
            }
            (Mode::Install { installed: Some(old) }, _) if old.as_str() == version => {
                (Tone::Accent, Icon::Shield, "Переустановка Heimdall".into(), format!("Версия {version} уже установлена").into())
            }
            (Mode::Install { installed: Some(old) }, _) => {
                (Tone::Accent, Icon::Shield, "Обновление Heimdall".into(), format!("Версия {old} → {version}").into())
            }
            (Mode::Install { installed: None }, _) => {
                (Tone::Accent, Icon::Shield, "Установка Heimdall".into(), format!("Версия {version}").into())
            }
            (Mode::Uninstall, _) => (
                Tone::Danger,
                Icon::Trash,
                "Удаление Heimdall".into(),
                format!("Версия {}", super::installed_version().unwrap_or_else(|| version.into())).into(),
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
                    "Будут удалены служба защиты, программа, ярлык в меню «Пуск» и автозапуск. \
                     Правила фаервола Heimdall действуют только пока работает служба — они снимутся вместе с ней.",
                ))
                .child(
                    widgets::card(c).child(
                        widgets::switch_row(
                            c,
                            "keep-data",
                            "Сохранить карантин, базы и настройки службы",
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
                "Бесплатная защита с открытым кодом: без рекламы, скрытой телеметрии и фоновой отправки файлов. \
                 Всё работает на этом компьютере; решения об угрозах принимаете вы.",
            ))
            .child(
                widgets::card(c)
                    .child(widgets::field_w(c, "Папка", dir, 76.))
                    .child(widgets::field_w(c, "Служба", "Heimdall — от имени системы, вместе с Windows", 76.))
                    .child(widgets::divider(c))
                    .child(
                        widgets::switch_row(
                            c,
                            "autostart",
                            "Запускать Heimdall при входе в Windows",
                            Some("Значок в области уведомлений и уведомления об угрозах".into()),
                            self.opts.autostart,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.opts.autostart = !this.opts.autostart;
                            cx.notify();
                        })),
                    )
                    .child(
                        widgets::switch_row(c, "shortcut", "Ярлык в меню «Пуск»", None, self.opts.shortcut).on_click(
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
        let text = if self.installing() { "Устанавливаем службу и программу…" } else { "Останавливаем службу и удаляем файлы…" };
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
            .child(widgets::muted(c, "Если Windows спросит разрешение на изменения — подтвердите его: службе нужны права администратора."))
    }

    fn done(&self, c: &ThemeColors, result: i32, cx: &Context<Self>) -> impl IntoElement {
        let mut body = div().flex().flex_col().gap_4();
        let log = super::install_dir().map(|d| d.join("setup.log").display().to_string()).unwrap_or_default();
        match (&self.mode, result) {
            (Mode::Install { .. }, r) if ok(r) || r == code::SERVICE_START => {
                body = body.child(paragraph(
                    c,
                    if r == code::SERVICE_START {
                        "Программа установлена, но служба защиты не запустилась. Попробуйте перезагрузить компьютер; \
                         если не поможет — подробности в журнале установки."
                    } else {
                        "Служба защиты запущена и будет стартовать вместе с Windows. Интерфейс работает \
                         без прав администратора и подключается к службе сам."
                    },
                ));
                if r == code::SERVICE_START {
                    body = body.child(widgets::field_w(c, "Журнал", log, 76.));
                }
                body = body.child(
                    widgets::card(c).child(
                        widgets::switch_row(c, "launch", "Открыть Heimdall", None, self.launch).on_click(cx.listener(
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
                        "Программа удалена. Карантин, базы и настройки службы сохранены — при переустановке они подхватятся."
                    } else {
                        "Программа, карантин, базы и настройки удалены."
                    },
                ));
                if r == code::REBOOT {
                    body = body.child(widgets::muted(c, "Несколько занятых файлов удалятся при следующей перезагрузке."));
                }
            }
            (Mode::Install { .. }, _) => {
                body = body
                    .child(paragraph(c, "Изменения, которые успели произойти, не мешают повторной попытке."))
                    .child(widgets::field_w(c, "Журнал", log, 76.));
            }
            (Mode::Uninstall, _) => {
                body = body.child(paragraph(c, "Попробуйте ещё раз. Если служба не останавливается, перезагрузите компьютер и повторите удаление."));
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
                        Mode::Install { installed: Some(_) } => "Обновить",
                        _ => "Установить",
                    };
                    widgets::button_solid(c, "go", label, Tone::Accent)
                } else {
                    widgets::button_solid(c, "go", "Удалить", Tone::Danger)
                };
                bar.child(close("Отмена", Tone::Neutral))
                    .child(main.on_click(cx.listener(|this, _, _, cx| this.start(cx))))
            }
            Stage::Working => bar.child(widgets::button(c, "wait", "Подождите…", Tone::Neutral).opacity(0.6)),
            Stage::Done(r) if ok(r) || (self.installing() && r == code::SERVICE_START) => {
                bar.child(close("Готово", Tone::Accent))
            }
            Stage::Done(_) => bar.child(close("Закрыть", Tone::Neutral)).child(
                widgets::button_solid(c, "retry", "Повторить", Tone::Accent).on_click(cx.listener(|this, _, _, cx| {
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
        r"C:\ProgramData\Heimdall — подхватятся при переустановке"
    } else {
        "Файлы в карантине будут удалены безвозвратно"
    }
}
