//! `--shots <папка>`: снимки экранов из скрытого окна — сравнить вид с первой демкой и
//! проверить нажатия.

use std::path::PathBuf;
use std::time::Duration;

use gpui::{App, AsyncApp, Modifiers, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PlatformInput, WindowHandle, point, px, size};

use crate::Demo;

struct Tour<'a> {
    window: WindowHandle<Demo>,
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

    fn click(&mut self, x: f32, y: f32) {
        let (position, button, modifiers) = (point(px(x), px(y)), MouseButton::Left, Modifiers::default());
        self.frame(Some(PlatformInput::MouseMove(MouseMoveEvent { position, pressed_button: None, modifiers })));
        self.frame(Some(PlatformInput::MouseDown(MouseDownEvent { button, position, modifiers, click_count: 1, first_mouse: false })));
        self.frame(Some(PlatformInput::MouseUp(MouseUpEvent { button, position, modifiers, click_count: 1 })));
        // Увести указатель туда, где ничего нет.
        self.frame(Some(PlatformInput::MouseMove(MouseMoveEvent { position: point(px(233.0), px(4.0)), pressed_button: None, modifiers })));
    }

    /// Нажать, провести по прямой за 20 кадров и держать. Отпускает `drop_at`.
    fn drag(&mut self, from: (f32, f32), to: (f32, f32)) {
        let modifiers = Modifiers::default();
        let at = |t: f32| point(px(from.0 + (to.0 - from.0) * t), px(from.1 + (to.1 - from.1) * t));
        self.frame(Some(PlatformInput::MouseMove(MouseMoveEvent { position: at(0.0), pressed_button: None, modifiers })));
        self.frame(Some(PlatformInput::MouseDown(MouseDownEvent { button: MouseButton::Left, position: at(0.0), modifiers, click_count: 1, first_mouse: false })));
        for i in 1..=20 {
            self.frame(Some(PlatformInput::MouseMove(MouseMoveEvent { position: at(i as f32 / 20.0), pressed_button: Some(MouseButton::Left), modifiers })));
        }
    }

    fn drop_at(&mut self, x: f32, y: f32) {
        self.frame(Some(PlatformInput::MouseUp(MouseUpEvent { button: MouseButton::Left, position: point(px(x), px(y)), modifiers: Modifiers::default(), click_count: 1 })));
    }

    fn wait(&mut self, seconds: f32) {
        for _ in 0..(seconds * 60.0) as u32 {
            self.frame(None);
        }
    }

    fn demo<R>(&mut self, f: impl FnOnce(&mut Demo) -> R) -> R {
        self.window.update(self.cx, |demo, _, _| f(demo)).expect("окно открыто")
    }

    /// Все темы на двух листах и измерение: насколько на самом деле читается текст на стекле.
    fn themes(&mut self) {
        let variants: Vec<_> = (0..crate::theme::COUNT).flat_map(|i| [(i, true, false), (i, true, true), (i, false, false)]).filter(|(i, _, other)| !other || crate::theme::other_dark(*i).is_some()).collect();
        let mut sheets = [Vec::new(), Vec::new()];
        for (i, dark, other) in variants {
            self.demo(|d| (d.theme, d.appearance, d.other_dark) = (i, usize::from(!dark), other));
            self.wait(0.5);
            let image = self.window.update(self.cx, |_, window, _| window.render_to_image()).expect("окно открыто").expect("снимок");
            // Пустая середина боковой панели: здесь видно только стекло над складками.
            let s = crate::theme::scheme(i, dark, other);
            let glass = |x, y| {
                let p = image.get_pixel(x, y).0.map(|c| f32::from(c) / 255.0);
                crate::pen::Color { r: p[0], g: p[1], b: p[2], a: 1.0 }
            };
            let points: Vec<_> = (260..680).step_by(4).flat_map(|y| (30..212).step_by(4).map(move |x| (x, y))).collect();
            let least = |front: crate::pen::Color| points.iter().map(|&(x, y)| front.over(glass(x, y)).contrast(glass(x, y))).fold(f32::MAX, f32::min);
            println!("{:12} {:7} текст {:5.1}  подписи {:4.1}", crate::theme::name(i), if other { "другая" } else if dark { "тёмная" } else { "светлая" }, least(s.text), least(s.secondary));
            assert!(i == 0 || least(s.secondary) >= 4.5, "подписи на стекле не читаются");
            sheets[usize::from(!dark)].push(image::imageops::resize(&image, 560, 380, image::imageops::FilterType::Triangle));
        }
        for (sheet, name) in sheets.iter().zip(["themes-dark", "themes-light"]) {
            for (part, few) in sheet.chunks(8).enumerate() {
                let mut all = image::RgbaImage::new(1130, 390 * few.len().div_ceil(2) as u32);
                for (n, one) in few.iter().enumerate() {
                    image::imageops::replace(&mut all, one, (n % 2 * 570) as i64, (n / 2 * 390) as i64);
                }
                all.save(self.dir.join(format!("{name}-{part}.png"))).expect("запись снимка");
            }
        }
    }

    fn shot(&mut self, name: &str) {
        let image = self.window.update(self.cx, |_, window, _| window.render_to_image()).expect("окно открыто").expect("снимок");
        image.save(self.dir.join(format!("{name}.png"))).expect("запись снимка");
    }
}

pub fn take(dir: PathBuf) {
    std::fs::create_dir_all(&dir).expect("папка снимков");
    gpui_platform::application().run(move |cx: &mut App| {
        let (first, second, small) = (crate::open(1120.0, 760.0, false, cx), crate::open(1120.0, 760.0, false, cx), crate::open(920.0, 560.0, false, cx));
        cx.spawn(async move |cx| {
            let (first, second, small) = (first.await.expect("окно"), second.await.expect("окно"), small.await.expect("окно"));
            // Скрытое окно создаётся крошечным: размер надо задать и дождаться.
            for (window, w, h) in [(first, 1120.0, 760.0), (second, 1120.0, 760.0), (small, 920.0, 560.0)] {
                window.update(cx, |_, window, _| window.resize(size(px(w), px(h)))).expect("окно открыто");
            }
            cx.background_executor().timer(Duration::from_millis(300)).await;
            let mut t = Tour { window: first, cx, dir };
            let scale = t.window.update(t.cx, |_, w, _| w.scale_factor()).expect("окно открыто");
            println!("масштаб {scale}");
            t.wait(1.5);
            t.shot("1-home");
            // Линза запускает проверку, в конце — окно с находкой.
            t.click(960.0, 165.0);
            t.wait(2.5);
            assert!(t.demo(|d| d.scan.is_some()), "проверка не началась");
            t.shot("2-scan");
            t.wait(4.6);
            assert!(t.demo(|d| d.found), "нет окна с находкой");
            t.shot("3-found");
            t.click(492.0, 432.0);
            assert!(!t.demo(|d| d.found), "кнопка «Оставить»");
            t.wait(1.0);
            for (page, name) in [(1, "4-processes"), (2, "5-events"), (3, "6-look")] {
                t.click(110.0, 104.0 + 40.0 * page as f32);
                t.wait(1.0);
                assert_eq!(t.demo(|d| d.page), page, "меню слева");
                t.shot(name);
            }
            t.demo(|d| (d.appearance, d.pattern) = (1, 1));
            t.wait(1.0);
            t.shot("7-look-light");
            t.demo(|d| d.page = 0);
            t.wait(1.0);
            t.shot("8-home-light");
            t.demo(|d| d.page = 1);
            t.wait(0.5);
            t.click(500.0, 300.0);
            t.wait(1.2);
            assert!(t.demo(|d| d.details), "нет карточки процесса");
            t.shot("9-process");
            // Карточку можно стянуть вниз, список — прокрутить, процесс — найти.
            t.drag((560.0, 548.0), (560.0, 660.0));
            t.drop_at(560.0, 660.0);
            t.wait(1.0);
            assert!(!t.demo(|d| d.details), "карточка не закрылась");
            let wheel = gpui::ScrollEvent { position: point(px(600.0), px(400.0)), delta: gpui::ScrollDelta::Lines(point(0.0, -9.0)), ..Default::default() };
            t.frame(Some(PlatformInput::Scroll(wheel)));
            t.wait(0.2);
            t.shot("14-scrolled");
            t.wait(1.0);
            assert_eq!(t.demo(|d| d.scrolls[1].offset.value), 168.0, "прокрутка колесом");
            t.click(400.0, 44.0);
            for key in ["c", "r", "y"] {
                let key = gpui::Keystroke::parse(key).expect("клавиша");
                let handle: gpui::AnyWindowHandle = t.window.into();
                handle.update(t.cx, |_, window, cx| _ = window.dispatch_keystroke(key, cx)).expect("окно открыто");
                t.frame(None);
            }
            t.wait(0.5);
            let typed = t.window.update(t.cx, |d, _, cx| d.search.read(cx).text.clone()).expect("окно открыто");
            assert_eq!(typed, "cry", "поиск");
            t.shot("15-search");

            // Решения по событиям, выключатель защиты, меню проверок, выбор оформления.
            t.window = second;
            t.wait(0.2);
            t.click(110.0, 184.0);
            t.wait(1.0);
            t.click(1010.0, 116.0);
            t.wait(1.0);
            assert_eq!(t.demo(|d| (d.waiting(), d.quarantine)), (1, 3), "кнопка «В карантин»");
            t.shot("11-decided");
            t.click(110.0, 104.0);
            t.wait(1.0);
            t.click(624.0, 364.0);
            t.wait(1.0);
            assert!(!t.demo(|d| d.realtime), "выключатель защиты");
            t.shot("12-off");
            t.demo(|d| d.realtime = true);
            t.wait(1.0);
            t.click(550.0, 191.0);
            t.wait(1.0);
            t.shot("13-menu");
            t.click(560.0, 233.0);
            t.wait(0.5);
            assert!(t.demo(|d| d.scan.is_some()), "строка меню");
            t.click(110.0, 224.0);
            t.wait(1.0);
            t.click(1010.0, 107.0);
            t.wait(1.0);
            assert_eq!(t.demo(|d| d.appearance), 1, "выбор оформления");
            t.demo(|d| (d.appearance, d.pattern) = (0, 1));
            t.wait(0.5);
            t.drag((906.0, 663.0), (1000.0, 663.0));
            t.shot("16-lens");
            t.drop_at(1000.0, 663.0);
            assert!(t.demo(|d| d.glass[1]) > 20.0, "ползунок размытия");
            t.drag((1014.0, 157.0), (930.0, 157.0));
            t.shot("17-segment");
            t.drop_at(880.0, 157.0);
            t.wait(0.5);
            assert_eq!(t.demo(|d| d.pattern), 0, "выбор фона перетаскиванием");
            t.click(520.0, 335.0);
            assert_eq!(t.demo(|d| d.theme), 1, "плитка темы");
            t.click(680.0, 335.0);
            t.wait(0.5);
            assert_eq!(t.demo(|d| d.theme), 2, "плитка темы");
            t.shot("18-rose-pine");
            t.click(1044.0, 585.0);
            t.wait(0.5);
            assert!(t.demo(|d| d.other_dark), "вариант Moon");
            t.shot("19-moon");

            t.window = small;
            t.wait(1.0);
            t.shot("10-small");
            println!("все нажатия сработали");
            t.window = first;
            for (theme, light, name) in [(6, 0, "gruvbox"), (3, 1, "latte"), (10, 0, "solarized")] {
                t.demo(|d| (d.theme, d.appearance, d.pattern, d.page, d.chosen, d.details) = (theme, light, 0, 1, Some(1868), true));
                t.wait(1.2);
                t.shot(&format!("20-{name}-process"));
                t.demo(|d| (d.details, d.page) = (false, 2));
                t.wait(1.0);
                t.shot(&format!("21-{name}-events"));
            }
            t.demo(|d| (d.page, d.theme, d.appearance) = (0, 10, 0));
            t.wait(0.5);
            t.shot("22-solarized-home");
            // Развёрнутое окно: фон должен быть нарисован точка в точку.
            t.window.update(t.cx, |_, window, _| window.resize(size(px(1920.0), px(1040.0)))).expect("окно открыто");
            t.cx.background_executor().timer(Duration::from_millis(300)).await;
            t.demo(|d| d.theme = 3);
            t.wait(1.0);
            t.shot("23-large");
            t.window.update(t.cx, |_, window, _| window.resize(size(px(1120.0), px(760.0)))).expect("окно открыто");
            t.cx.background_executor().timer(Duration::from_millis(300)).await;
            // Настоящий цвет большой кнопки против акцента темы.
            t.demo(|d| d.page = 0);
            let mut worst = 0.0_f32;
            for (theme, light) in (1..crate::theme::COUNT).flat_map(|i| [(i, 0), (i, 1)]) {
                t.demo(|d| (d.theme, d.appearance) = (theme, light));
                t.wait(0.3);
                let image = t.window.update(t.cx, |_, window, _| window.render_to_image()).expect("окно открыто").expect("снимок");
                let p = image.get_pixel(281, 191).0;
                let s = crate::theme::scheme(theme, light == 0, false);
                let seen = crate::pen::Color { r: f32::from(p[0]) / 255.0, g: f32::from(p[1]) / 255.0, b: f32::from(p[2]) / 255.0, a: 1.0 };
                worst = worst.max((seen.r - s.accent.r).abs().max((seen.g - s.accent.g).abs()).max((seen.b - s.accent.b).abs()));
                let have = s.on(s.accent).contrast(seen);
                if have < 3.0 {
                    println!("{} {light}: надпись на кнопке {have:.2}", crate::theme::name(theme));
                }
            }
            println!("цвет кнопки отличается от акцента не больше чем на {:.0} из 255", worst * 255.0);
            t.window = second;
            t.demo(|d| (d.page, d.pattern, d.glass, d.scan, d.found, d.toasts) = (0, 0, crate::GLASS, None, false, Vec::new()));
            t.themes();
            t.cx.update(|cx| cx.quit());
        })
        .detach();
    });
}
