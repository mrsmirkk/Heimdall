//! Главное окно: сайдбар, шапка и экраны.
//!
//! Данные живут в [`AppState`]; здесь — только состояние интерфейса
//! (фильтры, поля ввода, подтверждения), которое не жалко потерять при закрытии окна.

mod autorun;
mod inspector;
mod network;
mod overview;
mod processes;
mod quarantine;
mod scanner;
mod settings;

use gpui::{
    div, prelude::*, px, AnyElement, Context, Entity, FocusHandle, SharedString, Subscription, Window,
};
use heimdall_core::theme::Appearance;

use crate::app::{AppState, Connection, Screen};
use crate::theme::ThemeColors;
use crate::widgets::{self, Colors, TextField, Tone};

#[cfg(target_os = "windows")]
const UI_FONT: &str = "Segoe UI";
#[cfg(not(target_os = "windows"))]
const UI_FONT: &str = "Inter";

/// Действие, которое ждёт подтверждения пользователя.
#[derive(Debug, Clone, PartialEq)]
pub enum Confirm {
    Kill { pid: u32, name: String },
    AcceptBaseline { changes: usize },
    Quarantine { path: std::path::PathBuf, alert_id: Option<uuid::Uuid> },
    Restore { id: uuid::Uuid, path: std::path::PathBuf },
    DeleteQuarantine { id: uuid::Uuid, name: String },
    VtSubmit { path: std::path::PathBuf },
    Sandbox { path: std::path::PathBuf, sha256: heimdall_core::Sha256 },
}

pub struct MainView {
    pub state: Entity<AppState>,
    focus: FocusHandle,
    appearance: Appearance,
    pub confirm: Option<Confirm>,
    pub process_filter: Entity<TextField>,
    pub process_sort: processes::Sort,
    pub network_tab: network::Tab,
    pub block_input: Entity<TextField>,
    pub scan_path: Entity<TextField>,
    pub settings: settings::SettingsFields,
    _subscriptions: Vec<Subscription>,
}

fn appearance_of(window: &Window) -> Appearance {
    match window.appearance() {
        gpui::WindowAppearance::Dark | gpui::WindowAppearance::VibrantDark => Appearance::Dark,
        _ => Appearance::Light,
    }
}

impl MainView {
    pub fn new(state: Entity<AppState>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let process_filter = cx.new(|cx| TextField::new(cx, "Фильтр: имя, PID, путь, пользователь", false));
        let block_input = cx.new(|cx| TextField::new(cx, "IP или подсеть, напр. 203.0.113.7 или 198.51.100.0/24", false));
        let scan_path = cx.new(|cx| TextField::new(cx, r"Путь к файлу или папке, напр. C:\Users\Имя\Downloads", false));
        let settings = settings::SettingsFields::new(&state, cx);

        let subs = vec![
            cx.observe(&state, |this, state, cx| {
                this.settings.sync(&state, cx);
                this.sync_theme(cx);
                cx.notify();
            }),
            cx.observe(&process_filter, |_, _, cx| cx.notify()),
            cx.observe_window_appearance(window, |this, window, cx| {
                this.appearance = appearance_of(window);
                this.sync_theme(cx);
                cx.notify();
            }),
            cx.on_release(|this, cx| {
                this.state.update(cx, |s, cx| s.window_closed(cx));
            }),
        ];

        let mut view = Self {
            state,
            focus: cx.focus_handle(),
            appearance: appearance_of(window),
            confirm: None,
            process_filter,
            process_sort: processes::Sort::Risk,
            network_tab: network::Tab::Connections,
            block_input,
            scan_path,
            settings,
            _subscriptions: subs,
        };
        view.sync_theme(cx);
        view
    }

    fn sync_theme(&mut self, cx: &mut Context<Self>) {
        let colors = self.state.read(cx).theme(self.appearance).colors;
        if cx.try_global::<Colors>().map(|c| c.0) != Some(colors) {
            cx.set_global(Colors(colors));
        }
    }

    fn sidebar(&self, c: &ThemeColors, state: &AppState, cx: &Context<Self>) -> impl IntoElement {
        let unread = state.status.as_ref().map(|s| s.unacknowledged_alerts).unwrap_or(0);
        let baseline = state.status.as_ref().map(|s| s.baseline_changes).unwrap_or(0);
        let hover = c.bg_hover();
        div()
            .flex()
            .flex_col()
            .w(px(210.))
            .flex_shrink_0()
            .h_full()
            .bg(c.bg_base)
            .border_r_1()
            .border_color(c.border_subtle)
            .p_3()
            .gap_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_2()
                    .pb_4()
                    .child(div().size(px(10.)).rounded_full().bg(c.accent))
                    .child(div().text_lg().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child("Heimdall")),
            )
            .children(Screen::ALL.into_iter().map(|screen| {
                let selected = state.screen == screen;
                let counter = match screen {
                    Screen::Overview => unread,
                    Screen::Autorun => baseline,
                    _ => 0,
                };
                div()
                    .id(SharedString::from(format!("nav-{screen:?}")))
                    .flex()
                    .items_center()
                    .justify_between()
                    .px_3()
                    .py(px(7.))
                    .rounded_md()
                    .text_sm()
                    .cursor_pointer()
                    .when(selected, |d| d.bg(c.bg_selected()).text_color(c.text_primary))
                    .when(!selected, |d| d.text_color(c.text_muted).hover(move |s| s.bg(hover)))
                    .child(screen.title())
                    .when(counter > 0, |d| d.child(widgets::badge(c, Tone::Warn, counter.to_string())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.confirm = None;
                        this.state.update(cx, |s, cx| s.navigate(screen, cx));
                    }))
            }))
            .child(div().flex_1())
            .child(connection_line(c, &state.connection))
    }

    fn notice_bar(&self, c: &ThemeColors, state: &AppState, cx: &Context<Self>) -> Option<AnyElement> {
        let notice = state.notice.as_ref()?;
        let tone = if notice.error { Tone::Danger } else { Tone::Safe };
        let color = tone.color(c);
        Some(
            div()
                .flex()
                .items_center()
                .gap_3()
                .px_4()
                .py_2()
                .rounded_md()
                .bg(color.with_alpha(0.12))
                .border_1()
                .border_color(color.with_alpha(0.4))
                .child(div().flex_1().min_w_0().text_sm().text_color(c.text_primary).child(notice.text.clone()))
                .child(
                    widgets::button(c, "notice-close", "Скрыть", Tone::Neutral)
                        .on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.dismiss_notice(cx)))),
                )
                .into_any_element(),
        )
    }

    fn confirm_bar(&self, c: &ThemeColors, cx: &Context<Self>) -> Option<AnyElement> {
        let confirm = self.confirm.clone()?;
        let (text, action) = match &confirm {
            Confirm::Kill { pid, name } => (
                format!("Завершить «{name}» (PID {pid})? Несохранённые данные процесса будут потеряны."),
                "Завершить",
            ),
            Confirm::AcceptBaseline { changes } => (
                format!(
                    "Принять текущую автозагрузку как эталон? {changes} изменений перестанут считаться новыми. \
                     Делайте это, только если все изменения вам знакомы."
                ),
                "Принять",
            ),
            Confirm::Quarantine { path, .. } => (
                format!(
                    "Переместить в карантин {}? Файл будет удалён с этого места и сохранён в зашифрованном виде; \
                     его можно будет восстановить.",
                    path.display()
                ),
                "В карантин",
            ),
            Confirm::Restore { path, .. } => (
                format!(
                    "Восстановить {}? Если файл вредоносный, он снова сможет навредить. \
                     Восстанавливайте, только если уверены, что это ложная тревога.",
                    path.display()
                ),
                "Восстановить",
            ),
            Confirm::DeleteQuarantine { name, .. } => (
                format!("Удалить «{name}» из карантина навсегда? Восстановить его будет нельзя."),
                "Удалить навсегда",
            ),
            Confirm::VtSubmit { path } => (
                format!(
                    "Отправить содержимое {} в VirusTotal? Файл станет доступен исследователям VirusTotal \
                     и его клиентам. Не отправляйте документы с личными или рабочими данными. \
                     Путь и имя файла не передаются.",
                    path.display()
                ),
                "Отправить",
            ),
            Confirm::Sandbox { path, .. } => (
                format!(
                    "Запустить {} в Песочнице Windows? Сеть, буфер обмена и устройства отключены, файл \
                     смонтирован только для чтения; всё внутри исчезнет после закрытия окна. \
                     Поведение не записывается автоматически — наблюдайте в окне песочницы.",
                    path.display()
                ),
                "Запустить",
            ),
        };
        Some(
            div()
                .flex()
                .items_center()
                .gap_3()
                .px_4()
                .py_2()
                .rounded_md()
                .bg(c.status_warn.with_alpha(0.12))
                .border_1()
                .border_color(c.status_warn.with_alpha(0.5))
                .child(div().flex_1().min_w_0().text_sm().text_color(c.text_primary).child(text))
                .child(widgets::button(c, "confirm-yes", action, Tone::Danger).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.confirm = None;
                        match &confirm {
                            Confirm::Kill { pid, .. } => {
                                let pid = *pid;
                                this.state.update(cx, |s, cx| {
                                    s.process_action(pid, heimdall_core::ipc::ProcessAction::Kill, cx)
                                })
                            }
                            Confirm::AcceptBaseline { .. } => this.state.update(cx, |s, cx| s.accept_baseline(cx)),
                            Confirm::Quarantine { path, alert_id } => {
                                let (path, alert_id) = (path.clone(), *alert_id);
                                this.state.update(cx, |s, cx| s.quarantine_file(path, alert_id, cx))
                            }
                            Confirm::Restore { id, .. } => {
                                let id = *id;
                                this.state.update(cx, |s, cx| s.restore_quarantine(id, cx))
                            }
                            Confirm::DeleteQuarantine { id, .. } => {
                                let id = *id;
                                this.state.update(cx, |s, cx| s.delete_quarantine(id, cx))
                            }
                            Confirm::Sandbox { path, sha256 } => {
                                let (path, sha256) = (path.clone(), *sha256);
                                this.state.update(cx, |s, cx| s.run_in_sandbox(path, sha256, cx))
                            }
                            Confirm::VtSubmit { path } => {
                                let path = path.clone();
                                this.state.update(cx, |s, cx| s.vt_submit(path, cx))
                            }
                        }
                        cx.notify();
                    },
                )))
                .child(widgets::button(c, "confirm-no", "Отмена", Tone::Neutral).on_click(cx.listener(|this, _, _, cx| {
                    this.confirm = None;
                    cx.notify();
                })))
                .into_any_element(),
        )
    }
}

fn connection_line(c: &ThemeColors, conn: &Connection) -> impl IntoElement {
    let (tone, text): (Tone, SharedString) = match conn {
        Connection::Connecting => (Tone::Neutral, "Подключение к службе…".into()),
        Connection::Online { daemon_version } => (Tone::Safe, format!("Служба {daemon_version}").into()),
        Connection::Offline => (Tone::Danger, "Служба недоступна".into()),
    };
    div()
        .flex()
        .items_center()
        .gap_2()
        .px_2()
        .text_xs()
        .text_color(c.text_muted)
        .child(div().size(px(8.)).rounded_full().bg(tone.color(c)))
        .child(text)
}

impl Render for MainView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let cx: &Context<Self> = cx;
        let c = widgets::colors(cx);
        let state = self.state.clone();
        let state = state.read(cx);
        let screen = state.screen;

        let body: AnyElement = if state.connection == Connection::Offline && screen != Screen::Settings {
            offline_screen(&c)
        } else {
            match screen {
                Screen::Overview => overview::render(self, &c, state, cx),
                Screen::Processes => processes::render(self, &c, state, cx),
                Screen::Network => network::render(self, &c, state, cx),
                Screen::Autorun => autorun::render(self, &c, state, cx),
                Screen::Settings => settings::render(self, &c, state, cx),
                Screen::Scanner => scanner::render(self, &c, state, cx),
                Screen::Quarantine => quarantine::render(self, &c, state, cx),
            }
        };

        let sidebar = self.sidebar(&c, state, cx);
        let notice = self.notice_bar(&c, state, cx);
        let confirm = self.confirm_bar(&c, cx);

        div()
            .track_focus(&self.focus)
            .flex()
            .size_full()
            .font_family(UI_FONT)
            .bg(c.bg_base)
            .text_color(c.text_primary)
            .child(sidebar)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .p_5()
                    .gap_3()
                    .child(div().text_2xl().font_weight(gpui::FontWeight::SEMIBOLD).child(screen.title()))
                    .children(confirm)
                    .children(notice)
                    .child(div().flex().flex_col().flex_1().min_h_0().child(body)),
            )
    }
}

fn offline_screen(c: &ThemeColors) -> AnyElement {
    widgets::card(c)
        .child(widgets::heading(c, "Служба Heimdall недоступна"))
        .child(widgets::muted(
            c,
            "Интерфейс не нашёл службу heimdalld. Проверьте, что она установлена и запущена \
             (services.msc → Heimdall). Подключение повторяется автоматически каждые несколько секунд.",
        ))
        .into_any_element()
}
