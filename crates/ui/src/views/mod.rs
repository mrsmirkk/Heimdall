//! Главное окно: сайдбар, шапка и экраны.
//!
//! Данные живут в [`AppState`]; здесь — только состояние интерфейса
//! (фильтры, поля ввода, подтверждения), которое не жалко потерять при закрытии окна.

mod autorun;
mod events;
mod feeds;
mod health;
mod inspector;
mod network;
mod overview;
mod processes;
mod protection;
mod quarantine;
mod scanner;
mod settings;

use gpui::{
    div, prelude::*, px, AnyElement, Context, Entity, FocusHandle, SharedString, Subscription, Window,
};
use heimdall_core::theme::Appearance;

use crate::app::{AppState, Connection, Screen};
use crate::icons::{icon, Icon};
use crate::theme::{Rgba, ThemeColors};
use crate::widgets::{self, Colors, TextField, Tone};

use heimdall_core::i18n::t;
use heimdall_core::tr;
#[cfg(target_os = "windows")]
pub const UI_FONT: &str = "Segoe UI";
#[cfg(not(target_os = "windows"))]
pub const UI_FONT: &str = "Inter";

/// Действие, которое ждёт подтверждения пользователя.
#[derive(Debug, Clone, PartialEq)]
pub enum Confirm {
    /// `alert_id` — тревога о замороженном процессе: после завершения она прочитана.
    Kill { pid: u32, name: String, alert_id: Option<uuid::Uuid> },
    AcceptBaseline { changes: usize },
    DeleteAutorun { entry: Box<heimdall_core::AutorunEntry> },
    DeleteFeed { id: String, name: String },
    BlockApp { path: std::path::PathBuf, name: String },
    Quarantine { path: std::path::PathBuf, alert_id: Option<uuid::Uuid> },
    Restore { id: uuid::Uuid, path: std::path::PathBuf },
    DeleteQuarantine { id: uuid::Uuid, name: String },
    VtSubmit { path: std::path::PathBuf },
    Sandbox { path: std::path::PathBuf, sha256: heimdall_core::Sha256 },
}

/// Какую историю очистить.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearTarget {
    Alerts,
    ScanHistory,
    AutorunHistory,
}

impl ClearTarget {
    fn title(self) -> &'static str {
        match self {
            ClearTarget::Alerts => t("Очистить историю событий?", "Clear event history?"),
            ClearTarget::ScanHistory => t("Очистить историю проверок?", "Clear scan history?"),
            ClearTarget::AutorunHistory => t("Очистить историю автозагрузки?", "Clear autorun history?"),
        }
    }

    fn detail(self) -> &'static str {
        match self {
            ClearTarget::Alerts => {
                t("Все события будут удалены без возможности восстановления. В журнале останется запись \
                 об очистке с вашей учётной записью: стереть историю незаметно нельзя.", "All events will be deleted permanently. The log keeps a record of the clearing with your account: history cannot be erased unnoticed.")
            }
            ClearTarget::ScanHistory => {
                t("Итоги всех завершённых проверок будут удалены без возможности восстановления. \
                 Идущая проверка продолжится.", "Results of all finished scans will be deleted permanently. A running scan will continue.")
            }
            ClearTarget::AutorunHistory => {
                t("Показанные изменения автозагрузки будут скрыты. Эталон не меняется: если запись \
                 изменится снова, изменение появится. В журнале событий останется запись об очистке.", "The shown autorun changes will be hidden. The baseline does not change: if an entry changes again, the change will show up. The event log keeps a record of the clearing.")
            }
        }
    }
}

/// Окно подтверждения очистки: «Больше не спрашивать» выключает его в настройках.
pub struct ClearDialog {
    pub target: ClearTarget,
    pub dont_ask: bool,
}

pub struct MainView {
    pub state: Entity<AppState>,
    focus: FocusHandle,
    appearance: Appearance,
    pub confirm: Option<Confirm>,
    pub clear_dialog: Option<ClearDialog>,
    pub process_filter: Entity<TextField>,
    pub process_view: processes::View,
    pub network_tab: network::Tab,
    pub connections_scroll: widgets::ListScroll,
    pub process_scroll: widgets::ListScroll,
    pub block_input: Entity<TextField>,
    pub scan_path: Entity<TextField>,
    pub settings: settings::SettingsFields,
    pub events: events::EventsUi,
    pub autorun: autorun::AutorunUi,
    pub feeds: feeds::FeedsUi,
    /// Прокрутка страниц из карточек — своя у каждого экрана, с ползунком.
    page_scroll: std::collections::HashMap<Screen, widgets::DivScroll>,
    /// Ширина области страницы в последнем кадре (для адаптивной вёрстки).
    pub content_w: f32,
    /// Высота окна в последнем кадре.
    pub viewport_h: f32,
    /// Узкое окно: меню свёрнуто само; `true` — пользователь раскрыл его кнопкой.
    narrow_menu: bool,
    narrow: bool,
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
        let process_filter = cx.new(|cx| TextField::new(cx, ("Фильтр: имя, PID, путь, пользователь", "Filter: name, PID, path, user"), false));
        let block_input = cx.new(|cx| TextField::new(cx, ("IP или подсеть, напр. 203.0.113.7 или 198.51.100.0/24", "IP or subnet, e.g. 203.0.113.7 or 198.51.100.0/24"), false));
        let scan_path = cx.new(|cx| TextField::new(cx, (r"Путь к файлу или папке, напр. C:\Users\Имя\Downloads", r"Path to a file or folder, e.g. C:\Users\Name\Downloads"), false));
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

        events::start_auto_read(window, cx);

        let mut view = Self {
            state,
            focus: cx.focus_handle(),
            appearance: appearance_of(window),
            confirm: None,
            clear_dialog: None,
            process_filter,
            process_view: processes::View::default(),
            network_tab: network::Tab::Connections,
            connections_scroll: Default::default(),
            process_scroll: Default::default(),
            block_input,
            scan_path,
            events: events::EventsUi::default(),
            autorun: autorun::AutorunUi::default(),
            feeds: feeds::FeedsUi::new(cx),
            page_scroll: Screen::ALL.iter().map(|s| (*s, widgets::DivScroll::default())).collect(),
            content_w: 900.,
            viewport_h: 760.,
            narrow_menu: false,
            narrow: false,
            settings,
            _subscriptions: subs,
        };
        view.sync_theme(cx);
        view
    }

    fn sync_theme(&mut self, cx: &mut Context<Self>) {
        let colors = self.state.read(cx).theme(self.appearance).colors.for_ui();
        if cx.try_global::<Colors>().map(|c| c.0) != Some(colors) {
            cx.set_global(Colors(colors));
        }
    }

    fn sidebar(&self, c: &ThemeColors, state: &AppState, cx: &Context<Self>) -> impl IntoElement {
        let unread = state.status.as_ref().map(|s| s.unacknowledged_alerts).unwrap_or(0);
        let baseline = state.status.as_ref().map(|s| s.baseline_changes).unwrap_or(0);
        let quarantined = state.status.as_ref().map(|s| s.quarantine_items).unwrap_or(0);
        let collapsed = self.sidebar_collapsed(state);
        let hover = c.bg_hover();
        let toggle = widgets::ghost_icon_button(c, "sidebar-toggle", Icon::Menu, 40.)
            .tooltip(tip(c, if collapsed { t("Развернуть меню", "Expand menu") } else { t("Свернуть меню", "Collapse menu") }))
            .on_click(cx.listener(move |this, _, _, cx| {
                if this.narrow {
                    // В узком окне раскрытие временное и настройку не трогает.
                    this.narrow_menu = !this.narrow_menu;
                    cx.notify();
                } else {
                    this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.sidebar_collapsed = !collapsed))
                }
            }));
        let nav_item = |screen: Screen| {
                // Подстраницы («Сканер», «Карантин») подсвечивают свой раздел.
                let selected = state.screen == screen || state.screen.parent() == Some(screen);
                let (counter, tone) = match screen {
                    Screen::Events => (unread, Tone::Danger),
                    Screen::Autorun => (baseline, Tone::Warn),
                    Screen::Protection => (quarantined, Tone::Neutral),
                    _ => (0, Tone::Neutral),
                };
                let fg = if selected { c.text_primary } else { c.text_muted };
                let text_hover = c.text_primary;
                let glyph = div()
                    .relative()
                    .flex_shrink_0()
                    .child(icon(screen_icon(screen), 18., fg))
                    // Свёрнутое меню: счётчик — точкой на углу иконки.
                    .when(collapsed && counter > 0 && tone != Tone::Neutral, |d| {
                        d.child(
                            div()
                                .absolute()
                                .top(px(-3.))
                                .right(px(-4.))
                                .size(px(9.))
                                .rounded_full()
                                .bg(tone.color(c))
                                .border_2()
                                .border_color(if selected { c.bg_active() } else { c.bg_base }),
                        )
                    });
                let mut item = div()
                    .id(SharedString::from(format!("nav-{screen:?}")))
                    .relative()
                    .flex()
                    .items_center()
                    .gap_3()
                    .h(px(40.))
                    .px(px(11.))
                    .rounded(px(widgets::RADIUS_CONTROL))
                    .text_sm()
                    .whitespace_nowrap()
                    .cursor_pointer()
                    .text_color(fg)
                    .when(selected, |d| {
                        d.bg(c.bg_active()).font_weight(gpui::FontWeight::SEMIBOLD).child(
                            div().absolute().left(px(0.)).top(px(11.)).w(px(3.)).h(px(18.)).rounded_full().bg(c.accent),
                        )
                    })
                    .when(!selected, |d| d.hover(move |s| s.bg(hover).text_color(text_hover)))
                    .child(glyph)
                    .when(!collapsed, |d| {
                        d.child(div().flex_1().child(screen.title()))
                            .when(counter > 0, |d| d.child(counter_pill(c, counter, tone, selected)))
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.confirm = None;
                        this.narrow_menu = false;
                        this.state.update(cx, |s, cx| s.navigate(screen, cx));
                    }));
                if collapsed {
                    let label = if counter > 0 { format!("{} · {counter}", screen.title()) } else { screen.title().to_string() };
                    item = item.tooltip(tip(c, label));
                }
                item
            };
        div()
            .flex()
            .flex_col()
            .w(px(if collapsed { SIDEBAR_COLLAPSED } else { SIDEBAR_EXPANDED }))
            .flex_shrink_0()
            .h_full()
            .overflow_hidden()
            .bg(c.bg_base)
            .border_r_1()
            .border_color(c.border_subtle)
            .px_3()
            .pt_3()
            .pb_3()
            .gap(px(2.))
            // Как в Defender: «гамбургер» сверху, рядом — название, когда меню развёрнуто.
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .pb_4()
                    .child(toggle)
                    .when(!collapsed, |d| {
                        d.child(gpui::img(app_logo()).size(px(22.)).flex_shrink_0())
                            .child(div().text_base().font_weight(gpui::FontWeight::BOLD).text_color(c.text_primary).child("Heimdall"))
                    }),
            )
            .children(Screen::ALL.into_iter().filter(|s| *s != Screen::Settings && s.parent().is_none()).map(nav_item))
            // «Настройки» — внизу меню, как в «Безопасности Windows».
            .child(div().flex_1())
            .child(nav_item(Screen::Settings))
    }

    fn sidebar_collapsed(&self, state: &AppState) -> bool {
        if self.narrow { !self.narrow_menu } else { state.ui_config.sidebar_collapsed }
    }

    /// Узкая область страницы: панели подробностей открываются вместо списка,
    /// а не рядом с ним.
    pub fn stacked(&self) -> bool {
        self.content_w < STACK_BELOW
    }

    /// Кнопка «Очистить историю»: окно подтверждения или, если оно выключено
    /// в настройках, очистка сразу.
    pub fn request_clear(&mut self, target: ClearTarget, cx: &mut Context<Self>) {
        if self.state.read(cx).ui_config.confirm_clear_history {
            self.clear_dialog = Some(ClearDialog { target, dont_ask: false });
            cx.notify();
        } else {
            self.run_clear(target, cx);
        }
    }

    fn run_clear(&mut self, target: ClearTarget, cx: &mut Context<Self>) {
        self.state.update(cx, |s, cx| match target {
            ClearTarget::Alerts => s.clear_alerts(cx),
            ClearTarget::ScanHistory => s.clear_scan_history(cx),
            ClearTarget::AutorunHistory => s.clear_autorun_history(cx),
        });
    }

    /// Модальное окно поверх всего интерфейса: затемнение, по центру — вопрос.
    fn clear_modal(&self, c: &ThemeColors, cx: &Context<Self>) -> Option<AnyElement> {
        let dialog = self.clear_dialog.as_ref()?;
        let (target, dont_ask) = (dialog.target, dialog.dont_ask);
        let check_hover = c.bg_hover();
        let checkbox = div()
            .id("clear-dont-ask")
            .flex()
            .items_center()
            .gap_2()
            .px_1()
            .py(px(2.))
            .rounded(px(4.))
            .cursor_pointer()
            .hover(move |s| s.bg(check_hover))
            .child(
                div()
                    .size(px(16.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(4.))
                    .border_1()
                    .border_color(if dont_ask { c.accent } else { c.border_subtle.mix(c.text_muted, 0.5) })
                    .when(dont_ask, |d| d.bg(c.accent).child(icon(Icon::Check, 12., widgets::on_accent(c)))),
            )
            .child(div().text_sm().text_color(c.text_primary).child(t("Больше не спрашивать", "Do not ask again")))
            .on_click(cx.listener(|this, _, _, cx| {
                if let Some(d) = this.clear_dialog.as_mut() {
                    d.dont_ask = !d.dont_ask;
                }
                cx.notify();
            }));
        let card = div()
            .id("clear-dialog")
            .w(px(440.))
            .flex()
            .flex_col()
            .gap_4()
            .p_6()
            .rounded(px(widgets::RADIUS_CARD + 2.))
            .bg(c.bg_surface)
            .border_1()
            .border_color(c.border_subtle)
            .shadow_lg()
            // Щелчок по окну не должен закрывать его, как щелчок по затемнению.
            .on_click(|_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .flex()
                    .items_start()
                    .gap_3()
                    .child(icon(Icon::AlertTriangle, 22., c.status_warn))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .flex_1()
                            .min_w_0()
                            .child(div().text_lg().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(target.title()))
                            .child(div().text_sm().text_color(c.text_muted).child(target.detail())),
                    ),
            )
            .child(div().pl(px(34.)).child(checkbox))
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(widgets::button(c, "clear-cancel", t("Отмена", "Cancel"), Tone::Neutral).on_click(cx.listener(|this, _, _, cx| {
                        this.clear_dialog = None;
                        cx.notify();
                    })))
                    .child(widgets::button_solid(c, "clear-yes", t("Очистить", "Clear"), Tone::Danger).on_click(cx.listener(
                        move |this, _, _, cx| {
                            this.clear_dialog = None;
                            if dont_ask {
                                this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.confirm_clear_history = false));
                            }
                            this.run_clear(target, cx);
                            cx.notify();
                        },
                    ))),
            );
        Some(
            div()
                .id("clear-backdrop")
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(gpui::black().opacity(0.55))
                .occlude()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.clear_dialog = None;
                    cx.notify();
                }))
                .child(card)
                .into_any_element(),
        )
    }

    fn notice_bar(&self, c: &ThemeColors, state: &AppState, cx: &Context<Self>) -> Option<AnyElement> {
        let notice = state.notice.as_ref()?;
        let (tone, ic) = if notice.error { (Tone::Danger, Icon::XCircle) } else { (Tone::Safe, Icon::CheckCircle) };
        let color = tone.color(c);
        let hover = c.bg_active();
        Some(
            banner(c, color)
                .child(icon(ic, 18., color))
                .child(div().flex_1().min_w_0().text_sm().text_color(c.text_primary).child(notice.text.clone()))
                .child(
                    div()
                        .id("notice-close")
                        .flex()
                        .items_center()
                        .justify_center()
                        .size(px(28.))
                        .rounded(px(widgets::RADIUS_CONTROL))
                        .cursor_pointer()
                        .hover(move |s| s.bg(hover))
                        .child(icon(Icon::X, 16., c.text_muted))
                        .on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.dismiss_notice(cx)))),
                )
                .into_any_element(),
        )
    }

    fn confirm_bar(&self, c: &ThemeColors, cx: &Context<Self>) -> Option<AnyElement> {
        let confirm = self.confirm.clone()?;
        // Вопрос — заголовком, объект (путь, процесс) — отдельной строкой, последствия — мелко.
        let (title, subject, detail, action): (&str, Option<String>, String, &str) = match &confirm {
            Confirm::Kill { pid, name, .. } => (
                t("Завершить процесс?", "End the process?"),
                Some(format!("{name} (PID {pid})")),
                t("Несохранённые данные процесса будут потеряны.", "Unsaved data of the process will be lost.").into(),
                t("Завершить", "End"),
            ),
            Confirm::AcceptBaseline { changes } => (
                t("Принять текущую автозагрузку как эталон?", "Accept the current autorun as the baseline?"),
                None,
                tr!(
                    "{changes} изменений перестанут считаться новыми. Делайте это, только если все изменения вам знакомы.", "{changes} changes will no longer count as new. Do this only if you recognize all of them."
                ),
                t("Принять", "Accept"),
            ),
            Confirm::DeleteAutorun { entry } => (
                t("Убрать из автозагрузки?", "Remove from autorun?"),
                Some(crate::format::task_leaf(entry.display_name()).to_owned()),
                tr!(
                    "Команда: {}. Запись будет удалена, и программа перестанет запускаться сама. Программа при этом \
                     не удаляется. Чтобы только приостановить запуск, лучше выключите запись.", "Command: {}. The entry will be deleted and the program will stop starting by itself. The program itself is not removed. To only pause it, disable the entry instead.",
                    entry.command
                ),
                t("Убрать", "Remove"),
            ),
            Confirm::BlockApp { path, name } => (
                t("Заблокировать сеть программы?", "Block network access for the program?"),
                Some(name.clone()),
                tr!(
                    "{}: все входящие и исходящие соединения будут запрещены, в том числе после перезапуска. \
                     Снять блокировку можно здесь же или во вкладке «Сеть и фаервол» › «Правила».", "{}: all incoming and outgoing connections will be blocked, including after a restart. You can remove the block here or in Network and firewall › Rules.",
                    path.display()
                ),
                t("Заблокировать", "Block"),
            ),
            Confirm::DeleteFeed { name, .. } => (
                t("Удалить источник?", "Delete the source?"),
                Some(name.clone()),
                t("Источник перестанет обновляться, а загруженные из него записи будут удалены из базы.", "The source will stop updating, and the records loaded from it will be removed from the database.").to_owned(),
                t("Удалить", "Delete"),
            ),
            Confirm::Quarantine { path, .. } => (
                t("Переместить в карантин?", "Move to quarantine?"),
                Some(path.display().to_string()),
                t("Файл будет удалён с этого места и сохранён в зашифрованном виде; его можно будет восстановить.", "The file will be removed from this place and stored encrypted; it can be restored.").into(),
                t("В карантин", "Quarantine"),
            ),
            Confirm::Restore { path, .. } => (
                t("Восстановить файл из карантина?", "Restore the file from quarantine?"),
                Some(path.display().to_string()),
                t("Если файл вредоносный, он снова сможет навредить. Восстанавливайте, только если уверены, что это ложная тревога.", "If the file is malicious, it can do harm again. Restore it only if you are sure this is a false alarm.")
                    .into(),
                t("Восстановить", "Restore"),
            ),
            Confirm::DeleteQuarantine { name, .. } => (
                t("Удалить из карантина навсегда?", "Delete from quarantine permanently?"),
                Some(name.clone()),
                t("Восстановить файл будет нельзя.", "The file cannot be restored.").into(),
                t("Удалить навсегда", "Delete permanently"),
            ),
            Confirm::VtSubmit { path } => (
                t("Отправить файл в VirusTotal?", "Upload the file to VirusTotal?"),
                Some(path.display().to_string()),
                t("Файл станет доступен исследователям VirusTotal и его клиентам. Не отправляйте документы с личными \
                 или рабочими данными. Путь и имя файла не передаются.", "The file becomes available to VirusTotal researchers and customers. Do not upload documents with personal or work data. The file path and name are not sent.")
                    .into(),
                t("Отправить", "Upload"),
            ),
            Confirm::Sandbox { path, .. } => (
                t("Запустить в Песочнице Windows?", "Run in Windows Sandbox?"),
                Some(path.display().to_string()),
                t("Сеть, буфер обмена и устройства отключены, файл смонтирован только для чтения; всё внутри исчезнет \
                 после закрытия окна. Поведение не записывается автоматически — наблюдайте в окне песочницы.", "Network, clipboard and devices are disabled, and the file is mounted read-only; everything inside disappears when the window closes. Behavior is not recorded automatically: watch it in the sandbox window.")
                    .into(),
                t("Запустить", "Run"),
            ),
        };
        let text = div()
            .flex()
            .flex_col()
            .gap(px(2.))
            .child(div().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(title))
            .children(subject.map(|s| {
                if widgets::looks_like_path(&s) {
                    widgets::path_line(c, s).font_family(widgets::MONO_FONT).text_color(c.text_primary)
                } else {
                    div().text_sm().text_color(c.text_primary).child(s)
                }
            }))
            .child(div().text_xs().text_color(c.text_muted).child(detail));
        Some(
            banner(c, c.status_warn)
                .child(icon(Icon::AlertTriangle, 18., c.status_warn))
                .child(div().flex_1().min_w_0().child(text))
                .child(widgets::button_solid(c, "confirm-yes", action, Tone::Danger).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.confirm = None;
                        match &confirm {
                            Confirm::Kill { pid, alert_id, .. } => {
                                let (pid, alert_id) = (*pid, *alert_id);
                                this.state.update(cx, |s, cx| {
                                    s.process_action(pid, heimdall_core::ipc::ProcessAction::Kill, cx);
                                    if let Some(id) = alert_id {
                                        s.acknowledge(id, cx);
                                    }
                                })
                            }
                            Confirm::AcceptBaseline { .. } => this.state.update(cx, |s, cx| s.accept_baseline(cx)),
                            Confirm::DeleteAutorun { entry } => {
                                let entry = entry.clone();
                                this.state.update(cx, |s, cx| s.edit_autorun(&entry, heimdall_core::AutorunAction::Delete, cx))
                            }
                            Confirm::BlockApp { path, .. } => {
                                let path = path.clone();
                                this.state.update(cx, |s, cx| s.block_app(path, cx))
                            }
                            Confirm::DeleteFeed { id, .. } => {
                                let id = id.clone();
                                this.state.update(cx, |s, cx| s.remove_feed(id, cx))
                            }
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
                .child(widgets::button(c, "confirm-no", t("Отмена", "Cancel"), Tone::Neutral).on_click(cx.listener(|this, _, _, cx| {
                    this.confirm = None;
                    cx.notify();
                })))
                .into_any_element(),
        )
    }
}

const SIDEBAR_EXPANDED: f32 = 236.;
/// Отступ страницы слева и справа (`px_8`).
const PAGE_PAD_X: f32 = 32.;
/// Окно уже этого — меню сворачивается само.
const NARROW_BELOW: f32 = 1100.;
/// Область страницы уже этого — подробности открываются вместо списка.
const STACK_BELOW: f32 = 760.;
pub const MIN_WINDOW_W: f32 = 720.;
pub const MIN_WINDOW_H: f32 = 520.;

/// Страницы из карточек в широком окне не тянутся во всю ширину; таблицы — тянутся.
fn screen_max_width(screen: Screen) -> Option<f32> {
    match screen {
        Screen::Processes | Screen::Network | Screen::Events | Screen::Autorun => None,
        _ => Some(1180.),
    }
}
/// Ширина свёрнутого меню: отступы 12 + кнопка 40 + 12.
const SIDEBAR_COLLAPSED: f32 = 65.;

/// Всплывающая подсказка (для свёрнутого меню).
pub(crate) fn tip(c: &ThemeColors, text: impl Into<SharedString>) -> impl Fn(&mut gpui::Window, &mut gpui::App) -> gpui::AnyView + 'static {
    let text = text.into();
    let colors = *c;
    move |_, cx| cx.new(|_| Tip { text: text.clone(), colors }).into()
}

struct Tip {
    text: SharedString,
    colors: ThemeColors,
}

impl Render for Tip {
    fn render(&mut self, _: &mut gpui::Window, _: &mut Context<Self>) -> impl IntoElement {
        let c = &self.colors;
        div()
            .px_2()
            .py_1()
            .rounded(px(widgets::RADIUS_CONTROL))
            .bg(c.bg_elevated)
            .border_1()
            .border_color(c.border_subtle)
            .shadow_md()
            .text_xs()
            .text_color(c.text_primary)
            .child(self.text.clone())
    }
}

/// Счётчик в навигации: число приглушённым текстом; если требует внимания —
/// цветная точка перед ним. Без заливок, чтобы меню оставалось спокойным.
fn counter_pill(c: &ThemeColors, n: u32, tone: Tone, selected: bool) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .gap(px(6.))
        .text_xs()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_color(if selected { c.text_primary } else { c.text_muted })
        .when(tone != Tone::Neutral, |d| d.child(widgets::dot(tone.color(c), 6.)))
        .child(if n > 99 { "99+".to_string() } else { n.to_string() })
}

/// Плашка уведомления/подтверждения: обычная поверхность и цветная полоса слева.
fn banner(c: &ThemeColors, color: Rgba) -> gpui::Div {
    div()
        .relative()
        .overflow_hidden()
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap_3()
        .pl_5()
        .pr_2()
        .py_2()
        .min_h(px(48.))
        .rounded(px(widgets::RADIUS_CARD))
        .bg(c.bg_surface)
        .border_1()
        .border_color(c.border_subtle)
        .shadow_xs()
        .child(div().absolute().left_0().top_0().bottom_0().w(px(4.)).bg(color))
}

pub fn screen_icon(screen: Screen) -> Icon {
    match screen {
        Screen::Overview => Icon::Home,
        Screen::Protection => Icon::Shield,
        Screen::Events => Icon::Bell,
        Screen::Processes => Icon::Activity,
        Screen::Network => Icon::Globe,
        Screen::Scanner => Icon::Scan,
        Screen::Autorun => Icon::Autorun,
        Screen::Quarantine => Icon::Archive,
        Screen::ScanHistory => Icon::List,
        Screen::Feeds => Icon::Database,
        Screen::Health => Icon::HeartPulse,
        Screen::Settings => Icon::Settings,
    }
}

fn screen_subtitle(screen: Screen) -> &'static str {
    match screen {
        Screen::Overview => t("Состояние защиты, мониторинг и базы угроз", "Protection status, monitoring and threat databases"),
        Screen::Protection => t("Проверки, защита на лету и базы угроз", "Scans, real-time protection and threat databases"),
        Screen::Events => t("Что обнаружила защита и что с этим можно сделать", "What protection found and what you can do about it"),
        Screen::Processes => t("Запущенные программы и оценка их риска", "Running programs and their risk scores"),
        Screen::Network => t("Сетевые соединения, блокировки и правила фаервола", "Network connections, blocks and firewall rules"),
        Screen::Scanner => t("Проверка файлов и папок по требованию", "On-demand scanning of files and folders"),
        Screen::Autorun => t("Что запускается вместе с Windows и что изменилось", "What starts with Windows and what changed"),
        Screen::Quarantine => t("Изолированные файлы: зашифрованы и не могут запуститься", "Isolated files: encrypted and unable to run"),
        Screen::ScanHistory => t("Итоги последних завершённых проверок", "Results of recent finished scans"),
        Screen::Feeds => t("Откуда берутся базы угроз, свои источники и загрузка из файла", "Where threat databases come from, custom sources and loading from a file"),
        Screen::Health => t("Батарея, диски и драйверы", "Battery, disks and drivers"),
        Screen::Settings => t("Внешний вид, уведомления, источники угроз и VirusTotal", "Appearance, notifications, threat sources and VirusTotal"),
    }
}

impl Render for MainView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let cx: &Context<Self> = cx;
        let c = widgets::colors(cx);
        let state = self.state.clone();
        let state = state.read(cx);
        let screen = state.screen;

        // Адаптивная вёрстка: в узком окне меню сворачивается само, страницы
        // с карточками в широком не растягиваются во всю ширину.
        let vw = f32::from(window.viewport_size().width);
        self.viewport_h = f32::from(window.viewport_size().height);
        self.narrow = vw < NARROW_BELOW;
        if !self.narrow {
            self.narrow_menu = false;
        }
        let sidebar_w = if self.sidebar_collapsed(state) { SIDEBAR_COLLAPSED } else { SIDEBAR_EXPANDED };
        let max_w = screen_max_width(screen);
        self.content_w = (vw - sidebar_w - PAGE_PAD_X * 2.).min(max_w.unwrap_or(f32::INFINITY)).max(0.);

        let body: AnyElement = if state.connection == Connection::Offline && screen != Screen::Settings {
            offline_screen(&c)
        } else {
            match screen {
                Screen::Overview => overview::render(self, &c, state, cx),
                Screen::Protection => protection::render(self, &c, state, cx),
                Screen::Events => events::render(self, &c, state, cx),
                Screen::Processes => processes::render(self, &c, state, cx),
                Screen::Network => network::render(self, &c, state, cx),
                Screen::Autorun => autorun::render(self, &c, state, cx),
                Screen::Settings => settings::render(self, &c, state, cx),
                Screen::Scanner => scanner::render(self, &c, state, cx),
                Screen::Quarantine => quarantine::render(self, &c, state, cx),
                Screen::ScanHistory => protection::render_history(self, &c, state, cx),
                Screen::Feeds => feeds::render(self, &c, state, cx),
                Screen::Health => health::render(self, &c, state, cx),
            }
        };

        // Страницы из карточек прокручиваются целиком, с ползунком; таблицы
        // (процессы, сеть, события, автозагрузка) прокручивают свои списки сами.
        let body = match self.page_scroll.get(&screen) {
            // Офлайн показывается заглушка, кроме «Настроек».
            Some(scroll) if screen_max_width(screen).is_some() && (state.connection != Connection::Offline || screen == Screen::Settings) => {
                widgets::scroll_page(&c, SharedString::from(format!("page-{screen:?}")), body, scroll).into_any_element()
            }
            _ => body,
        };

        let sidebar = self.sidebar(&c, state, cx);
        let notice = self.notice_bar(&c, state, cx);
        let confirm = self.confirm_bar(&c, cx);
        let modal = self.clear_modal(&c, cx);

        div()
            .track_focus(&self.focus)
            .relative()
            .flex()
            .size_full()
            .font_family(UI_FONT)
            .bg(c.bg_base)
            .text_color(c.text_primary)
            .child(sidebar)
            .child(
                div().flex().flex_1().min_w_0().h_full().px(px(PAGE_PAD_X)).child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .when_some(max_w, |d, w| d.max_w(px(w)))
                    .h_full()
                    .pt_6()
                    .pb_5()
                    .gap_4()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(page_title(&c, screen, cx))
                            .child(div().text_sm().text_color(c.text_muted).child(screen_subtitle(screen))),
                    )
                    .children(confirm)
                    .children(notice)
                    .child(div().flex().flex_col().flex_1().min_h_0().child(body)),
                ),
            )
            .children(modal)
    }
}

/// Заголовок страницы; у подстраницы — «Раздел › Страница», раздел кликабелен.
fn page_title(c: &ThemeColors, screen: Screen, cx: &Context<MainView>) -> impl IntoElement {
    let title = |text: &'static str| div().text_size(px(26.)).font_weight(gpui::FontWeight::SEMIBOLD).child(text);
    let Some(parent) = screen.parent() else {
        return title(screen.title()).into_any_element();
    };
    let hover = c.text_primary;
    div()
        .flex()
        .items_center()
        .gap_3()
        .child(
            div()
                .id("breadcrumb-parent")
                .text_size(px(26.))
                .text_color(c.text_muted)
                .cursor_pointer()
                .hover(move |s| s.text_color(hover))
                .child(parent.title())
                .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.navigate(parent, cx)))),
        )
        .child(icon(Icon::ChevronRight, 20., c.text_muted))
        .child(title(screen.title()))
        .into_any_element()
}

fn offline_screen(c: &ThemeColors) -> AnyElement {
    widgets::card(c)
        .child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(widgets::icon_tile(c, Icon::ShieldOff, Tone::Danger, 40.))
                .child(widgets::heading(c, t("Служба Heimdall недоступна", "The Heimdall service is unavailable"))),
        )
        .child(widgets::muted(
            c,
            t("Интерфейс не нашёл службу heimdalld. Проверьте, что она установлена и запущена \
             (services.msc → Heimdall). Подключение повторяется автоматически каждые несколько секунд.", "The interface could not find the heimdalld service. Check that it is installed and running (services.msc → Heimdall). The connection is retried automatically every few seconds."),
        ))
        .into_any_element()
}

/// Иконка программы для бокового меню (та же, что у окна и в трее).
fn app_logo() -> std::sync::Arc<gpui::Image> {
    static LOGO: std::sync::OnceLock<std::sync::Arc<gpui::Image>> = std::sync::OnceLock::new();
    LOGO.get_or_init(|| {
        std::sync::Arc::new(gpui::Image::from_bytes(
            gpui::ImageFormat::Png,
            include_bytes!("../../../../assets/icon/heimdall-64.png").to_vec(),
        ))
    })
    .clone()
}
