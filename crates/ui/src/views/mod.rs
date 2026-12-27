//! Главное окно: сайдбар, шапка и экраны.
//!
//! Данные живут в [`AppState`]; здесь — только состояние интерфейса
//! (фильтры, поля ввода, подтверждения), которое не жалко потерять при закрытии окна.

mod autorun;
mod events;
mod feeds;
mod health;
mod inspector;
pub(crate) mod network;
mod overview;
mod processes;
mod protection;
mod quarantine;
mod question;
mod scan_menu;
mod scanner;
mod settings;

use gpui::{
    div, prelude::*, px, AnyElement, Context, Entity, FocusHandle, SharedString, Subscription, Transformation, Window,
};
use heimdall_core::theme::Appearance;
use std::time::Instant;

use crate::app::{AppState, Connection, Screen};
use crate::glass::{self, Backdrop, Look, Pane, Spring, Tuning};
use crate::icons::{icon, Icon};
use crate::theme::{Rgba, ThemeColors};
use crate::widgets::{self, Colors, TextField, Tone};

use heimdall_core::i18n::t;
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
    FirewallOff { profile: crate::firewall::Profile },
    /// Удалить разрешения программ, которых больше нет.
    FirewallRemoveMissing { programs: usize },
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
    /// Видеокарта умеет рисовать стекло. Проверяется в каждом кадре: она может отказаться
    /// и позже, например если не хватило памяти.
    pub glass_available: bool,
    backdrop: Backdrop,
    pub confirm: Option<Confirm>,
    sheet: question::Sheet,
    menu: Menu,
    pub scan_menu: scan_menu::ScanMenu,
    pub clear_dialog: Option<ClearDialog>,
    pub process_filter: Entity<TextField>,
    pub process_view: processes::View,
    pub network_tab: network::Tab,
    /// Под списком брандмауэра показаны и программы без доступа.
    pub firewall_closed_shown: bool,
    pub connections_scroll: widgets::ListScroll,
    pub process_scroll: widgets::ListScroll,
    /// Высота парящей панели над списком процессов в последнем кадре.
    pub process_bar_h: std::rc::Rc<std::cell::Cell<f32>>,
    pub block_input: Entity<TextField>,
    pub scan_path: Entity<TextField>,
    pub scanner: scanner::ScannerUi,
    pub settings: settings::SettingsFields,
    pub events: events::EventsUi,
    pub autorun: autorun::AutorunUi,
    pub feeds: feeds::FeedsUi,
    /// Прокрутка страниц из карточек — своя у каждого экрана, с ползунком.
    pub page_scroll: std::collections::HashMap<Screen, widgets::DivScroll>,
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

/// Движение бокового меню.
#[derive(Default)]
struct Menu {
    nav: glass::Nav,
    /// 1 — развёрнуто, 0 — свёрнуто до значков.
    open: Spring,
    /// Поворот шестерёнки: 1 — открыты «Настройки».
    gear: Spring,
    last: Option<Instant>,
}

impl Menu {
    /// Шаг движения. Вызывается в каждом кадре до вёрстки.
    fn step(&mut self, collapsed: bool, settings: bool, window: &Window) {
        let now = Instant::now();
        let dt = self.last.map_or(0.0, |t| (now - t).as_secs_f32().min(1.0 / 24.0));
        self.last = Some(now);
        let opening = self.open.step(f32::from(!collapsed), Tuning::new(0.40, 0.88), dt);
        let turning = self.gear.step(f32::from(settings), Tuning::new(0.75, 0.72), dt);
        if opening || turning {
            window.request_animation_frame();
        }
    }

    fn width(&self, glass: bool) -> f32 {
        let (from, to) = (sidebar_width(true, glass), sidebar_width(false, glass));
        from + (to - from) * self.open.value
    }

    /// Видимость надписи: `row` — номер строки. Надписи появляются сверху вниз одна за другой.
    fn label(&self, row: usize) -> f32 {
        let from = 0.30 + 0.05 * row.min(8) as f32;
        ((self.open.value - from) / 0.30).clamp(0., 1.)
    }
}

impl MainView {
    pub fn new(state: Entity<AppState>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let process_filter = cx.new(|cx| TextField::new(cx, ("Имя, PID, издатель, путь", "Name, PID, publisher, path"), false).with_icon(Icon::Search));
        let block_input = cx.new(|cx| TextField::new(cx, ("IP или подсеть, напр. 203.0.113.7 или 198.51.100.0/24", "IP or subnet, e.g. 203.0.113.7 or 198.51.100.0/24"), false));
        let scan_path = cx.new(|cx| TextField::new(cx, (r"Путь к файлу или папке, напр. C:\Users\Имя\Downloads", r"Path to a file or folder, e.g. C:\Users\Name\Downloads"), false));
        let settings = settings::SettingsFields::new(&state, cx);

        let subs = vec![
            cx.observe(&state, |this, state, cx| {
                this.settings.sync(&state, cx);
                this.sync_theme(cx);
                cx.notify();
            }),
            cx.observe(&process_filter, |this: &mut Self, _, cx| {
                this.rewind_processes();
                cx.notify();
            }),
            cx.subscribe(&scan_path, |this: &mut Self, _, e: &widgets::TextFieldEvent, cx| {
                if matches!(e, widgets::TextFieldEvent::Submit) {
                    scanner::scan_typed(this, cx);
                }
            }),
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
            glass_available: glass::available(window),
            backdrop: Backdrop::default(),
            confirm: None,
            sheet: question::Sheet::default(),
            menu: Menu::default(),
            scan_menu: scan_menu::ScanMenu::default(),
            clear_dialog: None,
            process_filter,
            process_view: processes::View::default(),
            network_tab: network::Tab::Connections,
            firewall_closed_shown: false,
            connections_scroll: Default::default(),
            process_scroll: Default::default(),
            process_bar_h: std::rc::Rc::new(std::cell::Cell::new(94.)),
            block_input,
            scan_path,
            scanner: scanner::ScannerUi::default(),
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
        let state = self.state.read(cx);
        let (theme, mode) = (state.theme(self.appearance), state.ui_config.glass);
        let colors = glass::apply(&theme, mode, self.glass_available, cx);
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
        let menu = &self.menu;
        // Надпись выезжает из-за значка.
        let slide = |d: gpui::Div, seen: f32| d.relative().left(px(-10. * (1. - seen))).opacity(seen);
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
        let nav_item = |(row, screen): (usize, Screen)| {
                // Подстраницы («Сканер», «Карантин») подсвечивают свой раздел.
                let selected = state.screen == screen || state.screen.parent() == Some(screen);
                let (counter, tone) = match screen {
                    Screen::Events => (unread, Tone::Danger),
                    Screen::Autorun => (baseline, Tone::Warn),
                    Screen::Protection => (quarantined, Tone::Neutral),
                    _ => (0, Tone::Neutral),
                };
                let fg = if selected || c.glass { c.text_primary } else { c.text_muted };
                let glyph_color = if selected && c.glass { c.accent } else { fg };
                let text_hover = c.text_primary;
                let mut glyph_icon = icon(screen_icon(screen), 18., glyph_color);
                let grown = if selected && c.glass { 1. + 0.12 * menu.nav.lift() } else { 1. };
                if screen == Screen::Settings {
                    // У шестерёнки восемь зубцов: после четверти оборота она выглядит так же.
                    let turn = Transformation::rotate(gpui::percentage((menu.gear.value * 0.25).rem_euclid(1.))).with_scaling(gpui::size(grown, grown));
                    glyph_icon = glyph_icon.with_transformation(turn);
                } else if grown != 1. {
                    glyph_icon = glyph_icon.with_transformation(Transformation::scale(gpui::size(grown, grown)));
                }
                let dot = (1. - menu.open.value / 0.5).clamp(0., 1.);
                let glyph = div()
                    .relative()
                    .flex_shrink_0()
                    .child(glyph_icon)
                    // Свёрнутое меню: счётчик — точкой на углу иконки.
                    .when(dot > 0. && counter > 0 && tone != Tone::Neutral, |d| {
                        d.child(
                            div()
                                .absolute()
                                .top(px(-3.))
                                .right(px(-4.))
                                .size(px(9.))
                                .opacity(dot)
                                .rounded_full()
                                .bg(tone.color(c))
                                .border_2()
                                .border_color(if c.glass { c.bg_surface } else if selected { c.bg_active() } else { c.bg_base }),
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
                    .rounded(px(if c.glass { 20. } else { widgets::RADIUS_CONTROL }))
                    .text_sm()
                    .whitespace_nowrap()
                    .cursor_pointer()
                    .text_color(fg)
                    .when(c.glass, |d| d.child(menu.nav.spot(row)))
                    .when(selected && c.glass, |d| d.font_weight(gpui::FontWeight::SEMIBOLD))
                    .when(selected && !c.glass, |d| {
                        d.bg(c.bg_active()).font_weight(gpui::FontWeight::SEMIBOLD).child(
                            div().absolute().left(px(0.)).top(px(11.)).w(px(3.)).h(px(18.)).rounded_full().bg(c.accent),
                        )
                    })
                    .when(!selected && !c.glass, |d| d.hover(move |s| s.bg(hover).text_color(text_hover)))
                    .child(glyph)
                    .when(menu.label(row) > 0., |d| {
                        let label = div()
                            .flex()
                            .items_center()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .child(div().flex_1().child(screen.title()))
                            .when(counter > 0, |d| d.child(counter_pill(c, counter, tone, selected)));
                        d.child(slide(label, menu.label(row)))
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
        let screens: Vec<Screen> = Screen::ALL.into_iter().filter(|s| *s != Screen::Settings && s.parent().is_none()).collect();
        let last = screens.len();
        let chosen = screens.iter().position(|s| state.screen == *s || state.screen.parent() == Some(*s)).unwrap_or(last);
        let width = menu.width(c.glass);
        let panel = div().id("sidebar").flex().flex_col().flex_shrink_0();
        // Стеклянное меню парит над фоном, обычное — полоса во всю высоту окна.
        let panel = if c.glass {
            panel.relative()
                .my(px(MENU_GAP))
                .ml(px(MENU_GAP))
                .w(px(width - MENU_GAP))
                .child(glass::pane(Pane::Card))
                .child(menu.nav.below(chosen))
        } else {
            panel.w(px(width)).h_full().overflow_hidden().bg(c.bg_base).border_r_1().border_color(c.border_subtle)
        };
        panel.px_3()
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
                    .when(menu.label(0) > 0., |d| {
                        let name = div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .child(gpui::img(app_logo()).size(px(22.)).flex_shrink_0())
                            .child(div().text_base().font_weight(gpui::FontWeight::BOLD).text_color(c.text_primary).child("Heimdall"));
                        d.child(slide(name, menu.label(0)))
                    }),
            )
            .children(screens.into_iter().enumerate().map(&nav_item))
            // «Настройки» — внизу меню, как в «Безопасности Windows».
            .child(div().flex_1())
            .child(nav_item((last, Screen::Settings)))
            .when(c.glass, |d| d.child(menu.nav.above()))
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
            .p_6();
        let card = if c.glass {
            card.relative().child(glass::pane(Pane::Dialog))
        } else {
            card.rounded(px(widgets::RADIUS_CARD + 2.)).bg(c.bg_surface).border_1().border_color(c.border_subtle).shadow_lg()
        };
        let card = card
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
                .bg(gpui::black().opacity(if c.glass { glass::DIM } else { 0.55 }))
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
                        .rounded(px(if c.glass { 14. } else { widgets::RADIUS_CONTROL }))
                        .cursor_pointer()
                        .hover(move |s| s.bg(hover))
                        .child(icon(Icon::X, 16., c.text_muted))
                        .on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.dismiss_notice(cx)))),
                )
                .into_any_element(),
        )
    }
}

const SIDEBAR_EXPANDED: f32 = 236.;
/// Отступ стеклянного меню от краёв окна.
const MENU_GAP: f32 = 12.;
/// Отступ страницы слева и справа (`px_8`).
const PAGE_PAD_X: f32 = 32.;
/// Окно уже этого — меню сворачивается само.
const NARROW_BELOW: f32 = 1100.;
/// Область страницы уже этого — подробности открываются вместо списка.
const STACK_BELOW: f32 = 760.;
pub const MIN_WINDOW_W: f32 = 720.;
pub const MIN_WINDOW_H: f32 = 520.;

/// Таблицы прокручивают свои списки сами, страницы из карточек прокручиваются целиком.
fn is_table(screen: Screen) -> bool {
    matches!(screen, Screen::Processes | Screen::Network | Screen::Events | Screen::Autorun)
}

/// Во сколько колонок разложить карточки с настройками и сведениями: растянутую на всё
/// окно строку, где подпись слева, а значение справа, читать тяжело.
fn card_columns(width: f32) -> usize {
    match width {
        w if w >= 2100. => 3,
        w if w >= 1200. => 2,
        _ => 1,
    }
}

/// Карточки колонками: сверху вниз, колонки одной ширины, высота у каждой своя.
fn in_columns(columns: impl IntoIterator<Item = Vec<AnyElement>>) -> gpui::Div {
    div()
        .flex()
        .items_start()
        .gap_4()
        .children(columns.into_iter().map(|cards| div().flex().flex_col().flex_1().min_w_0().gap_4().children(cards)))
}
/// Ширина свёрнутого меню: отступы 12 + кнопка 40 + 12.
const SIDEBAR_COLLAPSED: f32 = 65.;

fn sidebar_width(collapsed: bool, glass: bool) -> f32 {
    if collapsed { SIDEBAR_COLLAPSED + if glass { MENU_GAP - 1. } else { 0. } } else { SIDEBAR_EXPANDED }
}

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
            .rounded(px(if c.glass { 10. } else { widgets::RADIUS_CONTROL }))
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
    let d = widgets::surface(div().flex_shrink_0().flex().items_center().gap_3().pl_5().pr_2().py_2().min_h(px(48.)), c, Pane::Sheet);
    if c.glass {
        // На стекле смысл несёт значок: полоса вылезала бы за скругление.
        return d.pr_3();
    }
    d.relative().overflow_hidden().child(div().absolute().left_0().top_0().bottom_0().w(px(4.)).bg(color))
}

pub fn screen_icon(screen: Screen) -> Icon {
    match screen {
        Screen::Overview => Icon::Home,
        Screen::Protection => Icon::Shield,
        Screen::Events => Icon::Bell,
        Screen::Processes => Icon::Activity,
        Screen::Network => Icon::Globe,
        Screen::Firewall(p) => network::profile_icon(p),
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
        Screen::Firewall(p) => network::profile_about(p),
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
        let glass_available = glass::available(window);
        if self.glass_available != glass_available {
            self.glass_available = glass_available;
            self.sync_theme(cx);
        }
        let c = widgets::colors(cx);
        self.sheet.step(self.confirm.as_ref(), window);
        // Открытый вопрос забирает клавиатуру: Esc закрывает его, а набор не уходит в поля под ним.
        if (self.confirm.is_some() || self.clear_dialog.is_some() || self.scan_menu.is_open()) && !self.focus.is_focused(window) {
            window.focus(&self.focus, cx);
        }
        let backdrop = if c.glass {
            let scheme = cx.global::<Look>().scheme;
            Some(self.backdrop.paint(&scheme, window, cx))
        } else {
            self.backdrop.clear(window, cx);
            None
        };
        // Адаптивная вёрстка: в узком окне меню сворачивается само, в широком
        // карточки раскладываются в несколько колонок.
        let vw = f32::from(window.viewport_size().width);
        self.viewport_h = f32::from(window.viewport_size().height);
        self.narrow = vw < NARROW_BELOW;
        if !self.narrow {
            self.narrow_menu = false;
        }
        let cx: &Context<Self> = cx;
        let state = self.state.clone();
        let state = state.read(cx);
        let screen = state.screen;
        let wall = widgets::wall_colors(cx);

        self.menu.step(self.sidebar_collapsed(state), screen == Screen::Settings, window);
        self.scan_menu.step(screen == Screen::Protection && state.connection != Connection::Offline && !state.scan_running(), window);
        let sidebar_w = self.menu.width(c.glass);
        self.content_w = (vw - sidebar_w - PAGE_PAD_X * 2.).max(0.);

        let body: AnyElement = if state.connection == Connection::Offline && screen != Screen::Settings {
            offline_screen(&c)
        } else {
            match screen {
                Screen::Overview => overview::render(self, &c, state, cx),
                Screen::Protection => protection::render(self, &c, state, cx),
                Screen::Events => events::render(self, &c, state, cx),
                Screen::Processes => processes::render(self, &c, state, cx),
                Screen::Network => network::render(self, &c, state, cx),
                Screen::Firewall(p) => network::render_profile(self, &c, state, p, cx),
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
            Some(scroll) if !is_table(screen) && (state.connection != Connection::Offline || screen == Screen::Settings) => {
                widgets::scroll_page(&c, SharedString::from(format!("page-{screen:?}")), body, scroll).into_any_element()
            }
            _ => body,
        };

        let sidebar = self.sidebar(&c, state, cx);
        let notice = self.notice_bar(&c, state, cx);
        let scan_menu = self.scan_menu_layer(&c, window, cx);
        let question = self.question(&c, state, cx);
        let modal = self.clear_modal(&c, cx);

        div()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|this, e: &gpui::KeyDownEvent, _, cx| {
                if e.keystroke.key == "escape" && (this.confirm.take().is_some() | this.clear_dialog.take().is_some() | this.scan_menu.close()) {
                    cx.notify();
                }
            }))
            // Бросить файл можно в любое место окна, не целясь в рамку.
            .when(screen == Screen::Scanner && state.connection != Connection::Offline && self.confirm.is_none(), |d| {
                d.on_drop(cx.listener(|this, paths: &gpui::ExternalPaths, _, cx| scanner::dropped(this, paths, cx)))
            })
            .relative()
            .flex()
            .size_full()
            .font_family(UI_FONT)
            .when(!c.glass, |d| d.bg(c.bg_base))
            .text_color(c.text_primary)
            .children(backdrop)
            .child(sidebar)
            .child(
                div().flex().flex_1().min_w_0().h_full().px(px(PAGE_PAD_X)).child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .pt_6()
                        .pb(px(widgets::PAGE_PAD_BOTTOM))
                        .gap_4()
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.))
                                .text_color(wall.text_primary)
                                .child(page_title(&wall, screen, cx))
                                .child(div().text_sm().text_color(wall.text_muted).child(screen_subtitle(screen))),
                        )
                        .children(notice)
                        .child(div().flex().flex_col().flex_1().min_h_0().child(body)),
                ),
            )
            .children(scan_menu)
            .children(question)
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
