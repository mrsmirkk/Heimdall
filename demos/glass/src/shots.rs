//! `--shots <папка>`: снимки экранов без окна — проверить вид и нажатия.

use std::path::Path;

use rust_glass::headless::Headless;
use rust_glass::input::Event;
use rust_glass::prelude::*;

use crate::Demo;

struct Tour<'a> {
    host: Headless,
    app: Demo,
    size: (u32, u32),
    dir: &'a Path,
}

impl Tour<'_> {
    fn click(&mut self, x: f32, y: f32) {
        for event in [Event::PointerMoved(vec2(x, y)), Event::PointerDown, Event::PointerUp] {
            self.host.step(&mut self.app, 1.0 / 60.0, &[event]);
        }
        self.host.step(&mut self.app, 1.0 / 60.0, &[Event::PointerLeft]);
    }

    fn wait(&mut self, seconds: f64) {
        for _ in 0..(seconds * 60.0) as u32 {
            self.host.step(&mut self.app, 1.0 / 60.0, &[]);
        }
    }

    fn shot(&mut self, name: &str) -> Result<(), String> {
        let file = std::fs::File::create(self.dir.join(format!("{name}.png"))).map_err(|e| e.to_string())?;
        let mut png = png::Encoder::new(std::io::BufWriter::new(file), self.size.0, self.size.1);
        png.set_color(png::ColorType::Rgba);
        png.write_header().and_then(|mut w| w.write_image_data(&self.host.pixels())).map_err(|e| e.to_string())
    }
}

fn start(dir: &Path, w: u32, h: u32) -> Result<Tour<'_>, String> {
    let mut host = Headless::new(w, h, 1.0)?;
    let mut app = Demo::new();
    app.setup(&mut host.ctx);
    let mut tour = Tour { host, app, size: (w, h), dir };
    tour.wait(1.5);
    Ok(tour)
}

pub fn take(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut t = start(dir, 1120, 760)?;
    t.shot("1-home")?;
    // Линза запускает проверку, в конце — окно с находкой.
    t.click(960.0, 165.0);
    t.wait(2.5);
    assert!(t.app.scan.is_some(), "проверка не началась");
    t.shot("2-scan")?;
    t.wait(4.5);
    assert!(t.app.found, "нет окна с находкой");
    t.shot("3-found")?;
    t.app.found = false;
    t.wait(1.0);
    for (page, name) in [(1, "4-processes"), (2, "5-events"), (3, "6-look")] {
        // Строки списка слева: первая на высоте 104, шаг 40.
        t.click(110.0, 104.0 + 40.0 * page as f32);
        t.wait(1.0);
        assert_eq!(t.app.page, page, "меню слева");
        t.shot(name)?;
    }
    t.app.appearance = 1;
    t.app.pattern = 1;
    t.wait(1.0);
    t.shot("7-look-light")?;
    t.app.page = 0;
    t.wait(1.0);
    t.shot("8-home-light")?;
    t.app.page = 1;
    t.wait(0.5);
    t.click(500.0, 300.0);
    t.wait(1.2);
    assert!(t.app.details, "нет карточки процесса");
    t.shot("9-process")?;
    // Решения по событиям: «В карантин» у обоих, потом «Вернуть все события» возвращает их.
    let mut t = start(dir, 1120, 760)?;
    t.click(110.0, 184.0);
    t.wait(1.0);
    t.click(1010.0, 116.0);
    t.wait(1.0);
    assert_eq!((t.app.waiting(), t.app.quarantine), (1, 3), "кнопка «В карантин»");
    t.shot("11-decided")?;
    // Выключатель защиты на главной и меню проверок.
    t.click(110.0, 104.0);
    t.wait(1.0);
    t.click(624.0, 364.0);
    t.wait(1.0);
    assert!(!t.app.realtime, "выключатель защиты");
    t.shot("12-off")?;
    t.app.realtime = true;
    t.wait(1.0);
    t.click(550.0, 191.0);
    t.wait(1.0);
    t.shot("13-menu")?;
    // Выбор оформления нажатием.
    t.click(1090.0, 720.0);
    t.wait(0.5);
    t.click(110.0, 224.0);
    t.wait(1.0);
    t.click(1010.0, 107.0);
    t.wait(1.0);
    assert_eq!(t.app.appearance, 1, "выбор оформления");
    let mut t = start(dir, 920, 560)?;
    t.shot("10-small")
}
