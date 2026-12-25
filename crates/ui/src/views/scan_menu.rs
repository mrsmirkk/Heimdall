//! «Параметры проверки»: меню, которое вырастает из кнопки рядом с быстрой проверкой.
//! Закрывается выбором, щелчком мимо, клавишей Esc и при изменении размера окна.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Instant;

use gpui::{AnyElement, Bounds, Context, Pixels, Size, Window, canvas, div, prelude::*, px};
use heimdall_core::i18n::t;
use heimdall_core::scan::ScanTarget;

use super::MainView;
use crate::app::Screen;
use crate::glass::{self, Pane, Spring, Tuning};
use crate::icons::{Icon, icon};
use crate::theme::ThemeColors;
use crate::widgets::{self, Tone};

const WIDTH: f32 = 318.;
const ROW: f32 = 54.;
const PAD: f32 = 8.;
/// Черта вместе с отступами.
const RULE: f32 = 13.;
/// Ближе к краю окна меню не подходит.
const EDGE: f32 = 12.;

/// Движение меню: 0 — кнопка, 1 — раскрыто.
#[derive(Default)]
pub struct ScanMenu {
    open: bool,
    w: Spring,
    h: Spring,
    last: Option<Instant>,
    /// Место кнопки в последнем кадре.
    button: Rc<Cell<Bounds<Pixels>>>,
    viewport: Size<Pixels>,
}

impl ScanMenu {
    /// Меню или его остаток на экране, кнопку рисует оно само.
    fn shown(&self) -> bool {
        self.open || self.h.value > 0.004
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    /// Середина кнопки — для обхода снимков.
    #[cfg(feature = "shots")]
    pub fn button_at(&self) -> gpui::Point<Pixels> {
        self.button.get().center()
    }

    pub fn close(&mut self) -> bool {
        std::mem::take(&mut self.open)
    }

    /// Шаг движения. Вызывается в каждом кадре до вёрстки; `allowed` — кнопка есть на экране.
    pub fn step(&mut self, allowed: bool, window: &Window) {
        if !allowed {
            (self.open, self.w, self.h) = (false, Spring::new(0.), Spring::new(0.));
        }
        if self.open && self.viewport != window.viewport_size() {
            self.open = false;
        }
        let now = Instant::now();
        let dt = self.last.map_or(0., |t| (now - t).as_secs_f32().min(1. / 24.));
        self.last = Some(now);
        let goal = f32::from(self.open);
        // Сначала вширь, затем вниз: капля стекла вытягивается, а не просто увеличивается.
        let (w, h) = if self.open { (Tuning::new(0.30, 0.82), Tuning::new(0.42, 0.78)) } else { (Tuning::new(0.30, 1.), Tuning::new(0.24, 1.)) };
        if self.w.step(goal, w, dt) | self.h.step(goal, h, dt) {
            window.request_animation_frame();
        }
    }
}

/// Пункты меню. После черты — переход на страницу проверки.
#[derive(Clone, Copy)]
enum Item {
    Full,
    Folder,
    File,
    More,
}

impl Item {
    const ALL: [Item; 4] = [Item::Full, Item::Folder, Item::File, Item::More];

    fn text(self) -> (&'static str, Icon, &'static str, &'static str) {
        match self {
            Item::Full => ("scan-menu-full", Icon::HardDrive, t("Полная проверка", "Full scan"), t("Все файлы на всех дисках", "Every file on all drives")),
            Item::Folder => ("scan-menu-folder", Icon::Folder, t("Проверить папку…", "Scan a folder…"), t("Вместе с вложенными папками", "Including subfolders")),
            Item::File => ("scan-menu-file", Icon::File, t("Проверить файл…", "Scan a file…"), t("С отчётом каждого модуля", "With a report from every module")),
            Item::More => ("scan-menu-more", Icon::Scan, t("Страница проверки", "Scan page"), t("Проверка по пути, модули, отчёты", "Scan by path, modules, reports")),
        }
    }
}

impl MainView {
    /// Кнопка в ряду с быстрой проверкой. Пока меню на экране, на её месте пусто: кнопка
    /// превратилась в меню.
    pub fn scan_menu_button(&self, c: &ThemeColors, cx: &Context<Self>) -> AnyElement {
        let menu = &self.scan_menu;
        if menu.shown() {
            let at = menu.button.get();
            return div().flex_shrink_0().w(at.size.width).h(at.size.height).child(spot(&menu.button)).into_any_element();
        }
        widgets::wall_button(c, "prot-options", Icon::Scan, label(), Tone::Neutral)
            .relative()
            .child(icon(Icon::ChevronDown, 13., c.text_muted))
            .child(spot(&menu.button))
            .on_click(cx.listener(|this, _, window, cx| {
                (this.scan_menu.open, this.scan_menu.viewport) = (true, window.viewport_size());
                cx.notify();
            }))
            .into_any_element()
    }

    /// Само меню — поверх страницы.
    pub fn scan_menu_layer(&self, c: &ThemeColors, window: &Window, cx: &Context<Self>) -> Option<AnyElement> {
        let menu = &self.scan_menu;
        if !menu.shown() {
            return None;
        }
        let at = menu.button.get();
        let (bx, by, bw, bh): (f32, f32, f32, f32) = (at.origin.x.into(), at.origin.y.into(), at.size.width.into(), at.size.height.into());
        let full_h = PAD * 2. + ROW * Item::ALL.len() as f32 + RULE;
        let room = window.viewport_size();
        // Раскрывается из кнопки вниз, а если внизу тесно — сдвигается, но остаётся в окне.
        let x1 = bx.min(f32::from(room.width) - WIDTH - EDGE).max(EDGE);
        let y1 = by.min(f32::from(room.height) - full_h - EDGE).max(EDGE);
        let (tw, th) = (menu.w.value, menu.h.value);
        let mix = |a: f32, b: f32, t: f32| a + (b - a) * t;
        let (x, y) = (mix(bx, x1, tw), mix(by, y1, th));
        let (w, h) = (mix(bw, WIDTH, tw).max(1.), mix(bh, full_h, th).max(1.));

        let rows = div()
            .absolute()
            .top_0()
            .left_0()
            .w(px(WIDTH))
            .p(px(PAD))
            .flex()
            .flex_col()
            .opacity(((th - 0.35) / 0.45).clamp(0., 1.))
            .children(Item::ALL.into_iter().flat_map(|item| {
                let rule = matches!(item, Item::More).then(|| div().py(px((RULE - 1.) / 2.)).px(px(12.)).child(widgets::divider(c)).into_any_element());
                rule.into_iter().chain([row(c, item, menu.open, cx)])
            }));
        let last = Item::ALL.len() - 1;
        let places = (0..=last).map(|i| (PAD + ROW * i as f32 + if i == last { RULE } else { 0. }, ROW)).collect();
        let drop = (c.glass && th > 0.5).then(|| div().absolute().top_0().left_0().w(px(WIDTH)).h(px(full_h)).child(glass::row_drop(places, PAD, menu.open)));
        // Надпись кнопки тает там же, где была.
        let ghost = div()
            .absolute()
            .top_0()
            .left_0()
            .w(px(bw))
            .h(px(bh))
            .flex()
            .items_center()
            .justify_center()
            .gap(px(7.))
            .text_sm()
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .whitespace_nowrap()
            .text_color(c.text_primary)
            .opacity((1. - th * 4.).clamp(0., 1.))
            .child(icon(Icon::Scan, 16., c.text_primary))
            .child(label())
            .child(icon(Icon::ChevronDown, 13., c.text_muted));

        let panel = div().id("scan-menu").absolute().left(px(x)).top(px(y)).w(px(w)).h(px(h)).when(menu.open, |d| d.occlude().on_click(|_, _, cx| cx.stop_propagation()));
        let panel = if c.glass {
            panel.child(glass::pane(Pane::Menu(th)))
        } else {
            panel.rounded(px(widgets::RADIUS_CARD)).bg(c.bg_surface).border_1().border_color(c.border_subtle).shadow_lg()
        };
        Some(
            div()
                .id("scan-menu-outside")
                .absolute()
                .inset_0()
                .when(menu.open, |d| {
                    d.occlude().on_click(cx.listener(|this, _, _, cx| {
                        this.scan_menu.close();
                        cx.notify();
                    }))
                })
                .child(panel.child(div().absolute().inset_0().overflow_hidden().child(ghost).children(drop).child(rows)))
                .into_any_element(),
        )
    }

    fn scan_menu_pick(&mut self, item: Item, cx: &mut Context<Self>) {
        // Пока меню закрывается, второй щелчок ничего не делает.
        if !self.scan_menu.close() {
            return;
        }
        self.state.update(cx, |s, cx| match item {
            Item::Full => {
                if !s.scan_running() {
                    s.start_scan(ScanTarget::Full, cx);
                }
                s.navigate(Screen::Scanner, cx);
            }
            Item::Folder => s.pick_and_scan(true, cx),
            Item::File => s.pick_and_scan(false, cx),
            Item::More => s.navigate(Screen::Scanner, cx),
        });
        cx.notify();
    }
}

fn label() -> &'static str {
    t("Параметры проверки", "Scan options")
}

/// Запоминает место кнопки.
fn spot(button: &Rc<Cell<Bounds<Pixels>>>) -> impl IntoElement + use<> {
    let button = button.clone();
    canvas(move |bounds, _, _| button.set(bounds), |_, (), _, _| ()).absolute().top_0().left_0().size_full()
}

fn row(c: &ThemeColors, item: Item, active: bool, cx: &Context<MainView>) -> AnyElement {
    let (id, ic, title, hint) = item.text();
    let (hover, press) = (c.text_primary.with_alpha(0.10), c.text_primary.with_alpha(0.16));
    div()
        .id(id)
        .flex()
        .flex_shrink_0()
        .items_center()
        .gap(px(12.))
        .h(px(ROW))
        .px(px(12.))
        // Скругление ряда повторяет угол меню.
        .rounded(px(if c.glass { glass::MENU_RADIUS - PAD } else { widgets::RADIUS_CONTROL }))
        .when(active, |d| {
            d.cursor_pointer()
                // На стекле строку отмечает капля.
                .when(!c.glass, |d| d.hover(move |s| s.bg(hover)).active(move |s| s.bg(press)))
                .on_click(cx.listener(move |this, _, _, cx| this.scan_menu_pick(item, cx)))
        })
        .child(icon(ic, 20., c.accent))
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .child(div().truncate().text_sm().font_weight(gpui::FontWeight::MEDIUM).text_color(c.text_primary).child(title))
                .child(div().truncate().text_xs().text_color(c.text_muted).child(hint)),
        )
        .when(matches!(item, Item::More), |d| d.child(icon(Icon::ChevronRight, 14., c.text_muted)))
        .into_any_element()
}
