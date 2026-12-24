//! Проба: те же экраны, что в `demos/glass`, но на GPUI с DirectX 11. Данные выдуманы, со
//! службой программа не связана, файлы не читает и ничего на компьютере не меняет.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod controls;
mod data;
mod glass;
mod icons;
mod input;
mod motion;
mod overlays;
mod pages;
mod pen;
mod scroll;
#[cfg(feature = "shots")]
mod shots;
mod theme;
mod wallpaper;

use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui::{
    App, AppContext as _, Bounds, Context, Entity, FontWeight, IntoElement, Render, RenderImage, TextRenderingMode, TitlebarOptions, Window, WindowBounds, WindowOptions,
    canvas, div, prelude::*, px, size,
};

use crate::controls::{Act, Touch, control};
use crate::glass::{Corner, Material};
use crate::icons::Icon;
use crate::motion::{POINTS, Spring, Tuning};
use crate::pen::{Color, FONT, Look, Pen, Rect, panel};

const HOME: usize = 0;
const EVENTS: usize = 2;
/// Плотность, размытие, преломление, цветная кромка.
const GLASS: [f32; 4] = [0.30, 10.0, 34.0, 0.02];

/// Тема с узором, размер и готовая картинка фона.
type Wall = ((*const theme::Scheme, usize), (u32, u32), Arc<RenderImage>);

pub struct Demo {
    page: usize,
    // Состояние «защиты».
    realtime: bool,
    scan: Option<f32>,
    found: bool,
    asked: bool,
    quarantine: usize,
    events: Vec<data::Event>,
    processes: Vec<data::Process>,
    cpu: Vec<f32>,
    ticks: usize,
    // Таблица процессов.
    search: Entity<input::Search>,
    filter: usize,
    chosen: Option<u32>,
    details: bool,
    // Вид.
    theme: usize,
    /// Второй тёмный вариант темы, если он есть.
    other_dark: bool,
    appearance: usize,
    pattern: usize,
    solid: bool,
    glass: [f32; 4],
    wall: Option<Wall>,
    /// Нужный размер фона и когда он изменился.
    wall_size: ((u32, u32), f64),
    logo: Arc<RenderImage>,
    // Движение и время.
    scrolls: [scroll::Scroll; 4],
    menu: overlays::Menu,
    sheet: overlays::Sheet,
    alert: Spring,
    toasts: Vec<overlays::Toast>,
    now: f64,
    dt: f32,
    clock: Instant,
    /// Снимки идут не в реальном времени: каждый кадр — ровно 1/60 секунды.
    fixed: bool,
}

fn picture(width: u32, height: u32, mut rgba: Vec<u8>) -> Arc<RenderImage> {
    for p in rgba.as_chunks_mut::<4>().0 {
        p.swap(0, 2);
    }
    let pixels = image::RgbaImage::from_raw(width, height, rgba).expect("размер картинки");
    Arc::new(RenderImage::new(smallvec::smallvec![image::Frame::new(pixels)]))
}

fn logo() -> Arc<RenderImage> {
    let pixels = image::load_from_memory(include_bytes!("../../../assets/icon/heimdall-256.png")).expect("значок").into_rgba8();
    // На экране значок в 34 точки: сразу уменьшаем, иначе у краёв лесенка.
    let pixels = image::imageops::resize(&pixels, 68, 68, image::imageops::FilterType::Lanczos3);
    picture(pixels.width(), pixels.height(), pixels.into_raw())
}

fn load(i: usize) -> f32 {
    let x = i as f32;
    (24.0 + 13.0 * (x * 0.21).sin() + 9.0 * (x * 0.57 + 1.0).sin() + 6.0 * (x * 1.9).sin()).clamp(3.0, 96.0)
}

/// Надпись. Высота строки — как у первой демки.
pub fn words(text: impl Into<gpui::SharedString>, size: f32, weight: FontWeight, color: Color) -> gpui::Div {
    div().text_size(px(size)).line_height(px((size * 1.28).round())).font_weight(weight).text_color(gpui::Hsla::from(color)).child(text.into())
}

/// Неподвижный рисунок на всё место родителя.
pub fn draw(paint: impl FnOnce(&mut Pen, Rect) + 'static) -> gpui::Canvas<()> {
    canvas(
        |_, _, _| (),
        move |bounds, (), window, cx| {
            let look = *cx.global::<Look>();
            paint(&mut Pen { window, cx, look }, bounds.into());
        },
    )
    .absolute()
    .top_0()
    .left_0()
    .size_full()
}

/// Как `cx.listener`, но результат не держит `cx`: его можно вернуть из замыкания.
pub fn on<E, F>(cx: &Context<Demo>, act: F) -> impl Fn(&E, &mut Window, &mut App) + 'static + use<E, F>
where
    E: 'static,
    F: Fn(&mut Demo, &E, &mut Window, &mut Context<Demo>) + 'static,
{
    let demo = cx.weak_entity();
    move |event, window, cx| _ = demo.update(cx, |demo, cx| act(demo, event, window, cx))
}

pub fn place<E: Styled>(e: E, r: Rect) -> E {
    e.absolute().left(px(r.x)).top(px(r.y)).w(px(r.w)).h(px(r.h))
}

impl Demo {
    fn new(fixed: bool, cx: &mut Context<Self>) -> Self {
        let search = cx.new(input::Search::new);
        cx.observe(&search, |this, _, cx| {
            this.scrolls[1].target = 0.0;
            cx.notify();
        })
        .detach();
        if !fixed {
            // График на главной обновляется раз в секунду; на других страницах окно не трогаем.
            cx.spawn(async move |this, cx| {
                loop {
                    cx.background_executor().timer(Duration::from_secs(1)).await;
                    if this.update(cx, |this, cx| this.tick(cx)).is_err() {
                        break;
                    }
                }
            })
            .detach();
        }
        Self {
            page: HOME,
            realtime: true,
            scan: None,
            found: false,
            asked: false,
            quarantine: 2,
            events: data::events(),
            processes: data::processes(),
            cpu: (0..60).map(load).collect(),
            ticks: 60,
            search,
            filter: 0,
            chosen: None,
            details: false,
            theme: 0,
            other_dark: false,
            appearance: 0,
            pattern: 0,
            solid: false,
            glass: GLASS,
            wall: None,
            wall_size: ((0, 0), 0.0),
            logo: logo(),
            scrolls: Default::default(),
            menu: Default::default(),
            sheet: Default::default(),
            alert: Spring::new(0.0),
            toasts: Vec::new(),
            now: 0.0,
            dt: 0.0,
            clock: Instant::now(),
            fixed,
        }
    }

    fn tick(&mut self, cx: &mut Context<Self>) {
        self.cpu.remove(0);
        self.cpu.push(load(self.ticks));
        self.ticks += 1;
        if self.page == HOME {
            cx.notify();
        }
    }

    /// Перерисовать окно через `seconds`: до этого в нём ничего не меняется.
    fn wake(&self, seconds: f32, cx: &mut Context<Self>) {
        if !self.fixed {
            cx.spawn(async move |this, cx| {
                cx.background_executor().timer(Duration::from_secs_f32(seconds)).await;
                _ = this.update(cx, |_, cx| cx.notify());
            })
            .detach();
        }
    }

    fn look(&self) -> Look {
        let scheme = theme::scheme(self.theme, self.appearance == 0, self.other_dark);
        let below = if self.page == 1 { scheme.sheet.over(scheme.wall_mid) } else { scheme.wall_mid };
        Look { scheme, below, glass: self.glass, solid: self.solid, dt: self.dt }
    }

    fn waiting(&self) -> usize {
        self.events.iter().filter(|e| e.decide).count()
    }

    fn start_scan(&mut self) {
        self.scan = Some(0.0);
    }

    /// Время кадра и имитация проверки: шесть секунд, в конце находка.
    fn advance(&mut self, window: &Window, cx: &mut Context<Self>) {
        let passed = if self.fixed { 1.0 / 60.0 } else { self.clock.elapsed().as_secs_f64() };
        self.clock = Instant::now();
        self.now += passed;
        self.dt = passed.min(1.0 / 24.0) as f32;
        if let Some(p) = &mut self.scan {
            *p += self.dt / 6.0;
            window.request_animation_frame();
            if *p >= 1.0 {
                self.scan = None;
                if self.asked {
                    self.toast("Угроз не найдено", cx);
                } else {
                    (self.found, self.asked) = (true, true);
                }
            }
        }
    }

    /// Фон ровно под размер окна, точка в точку. Пока окно тянут за край, показываем прежнюю
    /// картинку растянутой, новую рисуем, когда размер устоялся.
    fn wallpaper(&mut self, cx: &mut Context<Self>, window: &mut Window) -> impl IntoElement + use<> {
        const SETTLE: f64 = 0.15;
        let (scheme, scale, screen) = (self.look().scheme, window.scale_factor(), window.viewport_size());
        let (w, h) = (f32::from(screen.width) * scale, f32::from(screen.height) * scale);
        let tall = (h * 1.12).max(w * 1.08 / wallpaper::ASPECT).ceil().max(64.0);
        let size = ((tall * wallpaper::ASPECT).ceil() as u32, tall as u32);
        let kind = (std::ptr::from_ref(scheme), self.pattern);
        if self.wall_size.0 != size {
            self.wall_size = (size, self.now);
            self.wake(SETTLE as f32 + 0.02, cx);
        }
        let settled = self.now - self.wall_size.1 >= SETTLE;
        if self.wall.as_ref().is_none_or(|(have, at, _)| *have != kind || (*at != size && settled)) {
            let new = picture(size.0, size.1, wallpaper::folds(size, scheme.dark, scheme.wall, kind.1 == 1));
            if let Some((.., old)) = self.wall.replace((kind, size, new)) {
                cx.drop_image(old, Some(window));
            }
        }
        let image = self.wall.as_ref().map(|(.., i)| i.clone()).expect("фон готов");
        draw(move |pen, r| {
            let (iw, ih) = (size.0 as f32, size.1 as f32);
            let at = Rect::new(-((iw - w) * 0.6).round() / scale, -((ih - h) * 0.6).round() / scale, iw / scale, ih / scale);
            _ = pen.window.paint_image(r.into(), at.into(), Default::default(), image, 0, false);
        })
    }

    fn sidebar(&mut self, height: f32, look: Look, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        #[derive(Default)]
        struct Nav {
            at: Spring,
            hover: [Spring; 4],
            on: [Spring; 4],
        }
        const ITEMS: [(Icon, &str); 4] = [(Icon::Home, "Главная"), (Icon::Grid, "Процессы"), (Icon::Bell, "События"), (Icon::Palette, "Вид стекла")];
        let (page, logo) = (self.page, self.logo.clone());
        let row = |t: &Touch, r: Rect| ((t.at.1 - r.y) / 40.0).floor().clamp(0.0, 3.0) as usize;
        let choose = cx.listener(|this, page: &usize, _, cx| {
            this.page = *page;
            cx.notify();
        });
        let nav = control(
            "nav",
            window,
            cx,
            move |act, t, r, _: &mut Nav, window, cx| {
                if act == Act::Down {
                    choose(&row(t, r), window, cx);
                }
            },
            move |pen, r, t, nav: &mut Nav| {
                let dt = look.dt;
                let mut moving = nav.at.step_within(page as f32 * 40.0, Tuning::new(0.34, 0.78), dt, POINTS);
                let stretch = (nav.at.velocity.abs() / 40.0 * 0.9).min(9.0);
                pen.capsule(Rect::new(r.x + stretch * 0.2, r.y + nav.at.value - stretch * 0.35, r.w - stretch * 0.4, 38.0 + stretch * 0.7), look.strong_fill());
                for (i, (icon, name)) in ITEMS.into_iter().enumerate() {
                    let line = Rect::new(r.x, r.y + i as f32 * 40.0, r.w, 38.0);
                    moving |= nav.hover[i].step(f32::from(t.hovered && line.contains(t.at) && i != page), Tuning::SNAP, dt);
                    moving |= nav.on[i].step(f32::from(i == page), Tuning::SNAP, dt);
                    pen.capsule(line, look.fill().fade(nav.hover[i].value * 0.7));
                    let y = line.center().1;
                    pen.icon((r.x + 22.0, y), 18.0, icon, look.text().lerp(look.scheme.active, nav.on[i].value));
                    pen.text((r.x + 42.0, y), 0.0, name, 14.0, if i == page { FontWeight::SEMIBOLD } else { FontWeight::MEDIUM }, look.text());
                }
                if moving {
                    pen.again();
                }
            },
        );
        place(div(), Rect::new(14.0, 14.0, 212.0, height - 28.0))
            .occlude()
            .child(panel(Corner::Radius(26.0), Material::thick))
            .child(draw(move |pen, r| {
                let mark = Rect::centered((r.x + 38.0, r.y + 40.0), 34.0, 34.0).into();
                _ = pen.window.paint_image(mark, mark, Default::default(), logo, 0, false);
                pen.text((r.x + 64.0, r.y + 40.0), 0.0, "Heimdall", 17.0, FontWeight::SEMIBOLD, look.text());
            }))
            .child(place(nav, Rect::new(14.0, 74.0, 184.0, 158.0)))
            .child(
                div()
                    .absolute()
                    .left(px(20.0))
                    .bottom(px(9.0))
                    .w(px(176.0))
                    .child(words("Демо. Все данные выдуманы, компьютер не проверяется.", 12.0, FontWeight::NORMAL, look.secondary())),
            )
    }
}

impl Render for Demo {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.advance(window, cx);
        let look = self.look();
        cx.set_global(look);
        let screen = window.viewport_size();
        let (w, h) = (f32::from(screen.width), f32::from(screen.height));
        let area = Rect::new(240.0, 0.0, w - 240.0, h);
        let root = div().relative().size_full().overflow_hidden().font_family(FONT).child(self.wallpaper(cx, window));
        let page = match self.page {
            1 => self.process_page(area, look, window, cx).into_any_element(),
            page => {
                let width = (area.w - 56.0).min(940.0);
                let content = match page {
                    HOME => self.home(width, look, window, cx),
                    EVENTS => self.event_page(look, window, cx),
                    _ => self.look_page(width, look, window, cx),
                };
                let column = div().w(px(width)).mx_auto().py(px(26.0)).flex().flex_col().child(content).into_any_element();
                self.scroll_area(page, area, [6.0, 6.0, 3.0], column, look, window, cx).into_any_element()
            }
        };
        root.child(page)
            .child(self.sidebar(h, look, window, cx))
            .children(self.menu_popup(w, h, look, window, cx))
            .children(self.process_sheet(w, h, look, window, cx))
            .children(self.found_alert(w, h, look, window, cx))
            .children(self.toast_stack(w, look, window, cx))
    }
}

fn open(width: f32, height: f32, show: bool, cx: &mut App) -> gpui::Task<gpui::Result<gpui::WindowHandle<Demo>>> {
    cx.set_text_rendering_mode(TextRenderingMode::Grayscale);
    let bounds = Bounds::centered(None, size(px(width), px(height)), cx);
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        window_min_size: Some(size(px(920.0), px(560.0))),
        titlebar: Some(TitlebarOptions { title: Some("Heimdall — демо стекла на GPUI".into()), ..Default::default() }),
        show,
        focus: show,
        ..Default::default()
    };
    cx.open_window(options, move |_, cx| cx.new(|cx| Demo::new(!show, cx)))
}

fn main() {
    #[cfg(feature = "shots")]
    if let Some(dir) = std::env::args().skip_while(|a| a != "--shots").nth(1) {
        return shots::take(dir.into());
    }
    gpui_platform::application().run(|cx: &mut App| open(1120.0, 760.0, true, cx).detach_and_log_err(cx));
}
