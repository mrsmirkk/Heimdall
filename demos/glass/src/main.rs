//! Проба: каким был бы Heimdall со стеклянным интерфейсом. Отдельная программа с выдуманными
//! данными — со службой не связана, файлы не читает и ничего на компьютере не меняет.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod data;
mod shots;
mod wallpaper;

use std::time::Duration;

use rust_glass::prelude::*;

/// Единственный цвет интерфейса. Красный — только для угроз и выключенной защиты.
const ACCENT: Color = Color::BLUE;
const ALARM: Color = Color::hex(0xFF453A);
const HOME: usize = 0;
const EVENTS: usize = 2;

struct Demo {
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
    tick: f64,
    // Таблица процессов.
    query: String,
    filter: usize,
    chosen: Option<u32>,
    details: bool,
    // Вид.
    appearance: usize,
    pattern: usize,
    solid: bool,
    glass: [f32; 4],
    walls: [ImageId; 4],
    logo: ImageId,
}

/// Плотность, размытие, преломление, цветная кромка.
const GLASS: [f32; 4] = [0.30, 10.0, 34.0, 0.02];

fn logo() -> (u32, u32, Vec<u8>) {
    let file = std::io::Cursor::new(include_bytes!("../../../assets/icon/heimdall-256.png"));
    let mut reader = png::Decoder::new(file).read_info().expect("значок");
    let mut pixels = vec![0; reader.output_buffer_size().expect("значок")];
    let info = reader.next_frame(&mut pixels).expect("значок");
    (info.width, info.height, pixels)
}

impl Demo {
    fn new() -> Self {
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
            tick: 0.0,
            query: String::new(),
            filter: 0,
            chosen: None,
            details: false,
            appearance: 0,
            pattern: 0,
            solid: false,
            glass: GLASS,
            walls: [ImageId(0); 4],
            logo: ImageId(0),
        }
    }

    fn theme(&self, ctx: &mut Context) {
        let [tint, blur, bend, rainbow] = self.glass;
        let t = &mut ctx.theme;
        t.dark = self.appearance == 0;
        t.accent = ACCENT;
        t.glass_tint = tint;
        t.reduce_transparency = self.solid;
        t.thick = Material { blur, refraction: bend, dispersion: rainbow, ..Material::THICK };
        t.regular = Material { refraction: bend * 0.5, dispersion: rainbow, ..Material::REGULAR };
    }

    /// Имитация проверки: шесть секунд, в конце находка.
    fn advance(&mut self, ctx: &mut Context) {
        if let Some(p) = &mut self.scan {
            *p += ctx.dt / 6.0;
            ctx.request_repaint();
            if *p >= 1.0 {
                self.scan = None;
                if self.asked {
                    ctx.toast(Some(Icon::Check), "Угроз не найдено");
                } else {
                    (self.found, self.asked) = (true, true);
                }
            }
        }
        if ctx.time - self.tick >= 1.0 {
            self.tick = ctx.time;
            self.cpu.remove(0);
            self.cpu.push(load(60 + ctx.time as usize));
        }
        if self.page == HOME {
            ctx.request_repaint_after(Duration::from_millis(1000));
        }
    }

    fn waiting(&self) -> usize {
        self.events.iter().filter(|e| e.decide).count()
    }

    fn sidebar(&mut self, ctx: &mut Context, area: Rect) {
        let logo = self.logo;
        Panel::new("side", area).corner(26.0).padding(14.0).show(ctx, |ui| {
            let head = ui.allocate(vec2(ui.available_width(), 52.0));
            let name = ui.layout_text("Heimdall", &TextStyle::new(17.0).weight(Weight::Semibold));
            let color = ui.surface.text_color();
            let mut p = ui.painter();
            p.image(Rect::from_center_size(vec2(head.min.x + 24.0, head.center().y), Vec2::splat(34.0)), 0.0, logo, rect(0.0, 0.0, 1.0, 1.0), Color::WHITE);
            p.text(vec2(head.min.x + 50.0, head.center().y - name.size.y * 0.5), &name, color);
            ui.space(6.0);
            nav_list(ui, &mut self.page, &[(Icon::Home, "Главная"), (Icon::Grid, "Процессы"), (Icon::Bell, "События"), (Icon::Palette, "Вид стекла")]);
            let foot = Rect { min: vec2(area.min.x + 20.0, area.max.y - 54.0), max: area.max - vec2(16.0, 14.0) };
            ui.in_rect("foot", foot, |ui| {
                let (style, color) = (TextStyle::new(12.0).wrap(ui.available_width()), ui.surface.secondary_color());
                ui.styled_text("Демо. Все данные выдуманы, компьютер не проверяется.", style, color);
            });
        });
    }

    fn home(&mut self, ui: &mut Ui) {
        let width = ui.available_width();
        let orb = (width * 0.30).clamp(170.0, 230.0);
        let hero = ui.allocate(vec2(width, orb + 56.0));
        let text = Rect { min: hero.min, max: vec2(hero.max.x - orb - 40.0, hero.max.y) };
        let (title, line) = match (self.realtime, self.waiting()) {
            (false, _) => ("Защита выключена", "Новые файлы и программы не проверяются.".to_owned()),
            (true, 0) => ("Компьютер под защитой", "Угроз нет, решать ничего не нужно.".to_owned()),
            (true, n) => ("Нужно ваше решение", if n == 1 { "Одно событие ждёт ответа.".to_owned() } else { format!("Событий ждут ответа: {n}.") }),
        };
        ui.in_rect("hero", text, |ui| {
            ui.space(orb * 0.20);
            let (style, color) = (TextStyle::new(34.0).weight(Weight::Semibold).wrap(ui.available_width()), ui.surface.text_color());
            ui.styled_text(title, style, color);
            let color = ui.surface.text_color().alpha(0.78);
            ui.styled_text(&line, TextStyle::new(15.0).wrap(ui.available_width()), color);
            ui.space(12.0);
            ui.horizontal(|ui| {
                if !self.realtime {
                    if ui.add(Button::new("Включить защиту").prominent().large()).clicked() {
                        self.realtime = true;
                    }
                } else if self.waiting() > 0 && ui.add(Button::new("Открыть события").prominent().large()).clicked() {
                    self.page = EVENTS;
                    ui.ctx.request_relayout();
                }
                self.scan_menu(ui);
            });
        });
        self.orb(ui, Rect::from_center_size(vec2(hero.max.x - orb * 0.5 - 14.0, hero.center().y), Vec2::splat(orb)));

        ui.space(6.0);
        let columns = if width > 660.0 { 2 } else { 1 };
        ui.grid(columns, 16.0, |ui, column| {
            if columns == 1 || column == 0 {
                self.guards(ui);
            }
            if columns == 1 || column == 1 {
                self.stores(ui);
            }
        });
        ui.space(16.0);
        self.monitor(ui);
    }

    fn scan_menu(&mut self, ui: &mut Ui) {
        let mut close = false;
        let menu = MenuButton::new("Другие проверки").icon(Icon::Search).chevron().menu_width(230.0).show(ui, |ui| {
            for (icon, name) in [(Icon::Flash, "Быстрая проверка"), (Icon::Layers, "Полная проверка"), (Icon::Folder, "Выбрать папку…")] {
                if ui.add(MenuItem::new(name).icon(icon)).clicked() {
                    self.scan = Some(0.0);
                    close = true;
                }
            }
        });
        if close {
            ui.ctx.set_popup(menu.id, false);
        }
    }

    /// Линза над мостом: показывает состояние и запускает проверку.
    fn orb(&mut self, ui: &mut Ui, r: Rect) {
        let id = ui.make_id("orb");
        let hit = ui.interact(id, r, Sense::Click);
        ui.ctx.focusable(id);
        if hit.clicked() {
            self.scan = if self.scan.is_some() { None } else { Some(0.0) };
        }
        let press = ui.ctx.animate_bool(id.with("press"), hit.held, Tuning::PRESS);
        let running = ui.ctx.animate_bool(id.with("run"), self.scan.is_some(), Tuning::SMOOTH);
        let r = r.scale_from_center(1.0 - 0.04 * press, 1.0 - 0.04 * press);
        let [_, _, bend, rainbow] = self.glass;
        let material = Material { refraction: bend * 1.7, depth: r.width() * 0.24, dispersion: rainbow * 1.6, blur: 1.2, magnify: 1.12, ..Material::CLEAR };
        let mut glass = Glass::new(r, Corner::Capsule, material);
        if let (Some(at), true) = (hit.pointer, hit.hovered) {
            glass = glass.glow(at, 0.35 + 0.65 * press);
        }
        let surface = ui.ctx.prepare_glass(id.with("glass"), &mut glass, true).surface();
        ui.painter().glass(&glass);

        let (big, small) = match self.scan {
            Some(p) => (format!("{:.0}%", p * 100.0), "Нажмите, чтобы остановить"),
            None => ("Проверить".to_owned(), "Быстрая проверка"),
        };
        let size = r.width() * if self.scan.is_some() { 0.17 } else { 0.105 };
        let big = ui.layout_text(&big, &TextStyle::new(size).weight(Weight::Semibold));
        let small = ui.layout_text(small, &TextStyle::new(11.5).align(TextAlign::Center).wrap(r.width() * 0.6));
        let ring = r.width() * 0.5 - 15.0;
        let (ink, scan) = (surface.text_color(), self.scan.unwrap_or(1.0));
        let track = surface.strong_fill_color();
        let mut p = ui.painter();
        p.arc(r.center(), ring, 4.0, 0.0, std::f32::consts::TAU, track.fade(running), track.fade(running));
        let from = -std::f32::consts::FRAC_PI_2;
        let color = if self.realtime { ink.alpha(0.55) } else { ALARM }.lerp(ACCENT, running);
        p.arc(r.center(), ring, 4.0, from, std::f32::consts::TAU * scan.clamp(0.004, 1.0), color, color);
        let line = |y: f32| Rect::from_center_size(r.center() + vec2(0.0, y), vec2(r.width(), 30.0));
        p.text_centered(line(-0.045 * r.width()), &big, ink, 1.0);
        p.text_centered(line(0.12 * r.width()), &small, ink.alpha(0.8), 1.0);
        ui.focus_ring(id, r, Corner::Capsule);
    }

    fn guards(&mut self, ui: &mut Ui) {
        let material = ui.ctx.theme.thick;
        ui.glass_panel(material, |ui| {
            ui.spacing = 4.0;
            let right = line(ui, Some(Icon::Eye), "Защита на лету", "", 60.0);
            ui.row_in_rect("realtime", right, |ui| _ = ui.add(Toggle::new(&mut self.realtime).tint(ACCENT)));
            line(ui, Some(Icon::Flash), "Автозагрузка", "Без изменений", 0.0);
            line(ui, Some(Icon::Wifi), "Брандмауэр Windows", "Включён", 0.0);
        });
    }

    fn stores(&mut self, ui: &mut Ui) {
        let material = ui.ctx.theme.thick;
        let quarantine = if self.quarantine == 0 { "Пусто".to_owned() } else { format!("Файлов: {}", self.quarantine) };
        ui.glass_panel(material, |ui| {
            ui.spacing = 4.0;
            line(ui, Some(Icon::Download), "Базы угроз", "9068 правил", 0.0);
            line(ui, Some(Icon::Trash), "Карантин", &quarantine, 0.0);
            line(ui, Some(Icon::Calendar), "Последняя проверка", "Сегодня, 23:24", 0.0);
        });
    }

    fn monitor(&mut self, ui: &mut Ui) {
        let material = ui.ctx.theme.thick;
        ui.glass_panel(material, |ui| {
            ui.horizontal(|ui| {
                ui.strong("Загрузка процессора");
                ui.secondary(&format!("{:.0}% сейчас", self.cpu.last().copied().unwrap_or_default()));
            });
            let r = ui.allocate(vec2(ui.available_width(), 96.0));
            let grid = ui.surface.separator_color();
            let mut p = ui.painter();
            for i in 0..=2 {
                let y = r.min.y + r.height() * i as f32 / 2.0;
                p.line(vec2(r.min.x, y), vec2(r.max.x, y), 1.0, grid);
            }
            let at = |i: usize| vec2(r.min.x + r.width() * i as f32 / 59.0, r.max.y - r.height() * self.cpu[i] / 100.0);
            for i in 1..self.cpu.len() {
                p.line(at(i - 1), at(i), 2.0, ACCENT);
            }
        });
    }

    fn process_page(&mut self, ctx: &mut Context, area: Rect) {
        const ROW: f32 = 44.0;
        let query = self.query.to_lowercase();
        let rows: Vec<usize> = (0..self.processes.len())
            .filter(|&i| {
                let p = &self.processes[i];
                (query.is_empty() || p.name.contains(&query)) && (self.filter == 0 || (self.filter == 1 && p.publisher == "Нет подписи") || (self.filter == 2 && p.risk >= 50))
            })
            .collect();
        region(ctx, "processes", area, |ui| {
            // Плотная подложка: длинный список на прозрачном фоне тяжело читать.
            let dark = ui.ctx.theme.dark;
            let sheet = Rect { min: area.min - vec2(0.0, 40.0), max: vec2(area.max.x - 16.0, area.max.y + 40.0) };
            ui.painter().fill(sheet, 0.0, if dark { Color::hex(0x161719).alpha(0.90) } else { Color::white(0.88) });
            ScrollArea::new().id("rows").insets(96.0, 24.0).bar_inset(20.0).show_rows(ui, ROW, rows.len(), |ui, range| {
                ui.spacing = 0.0;
                for n in range {
                    let process = &self.processes[rows[n]];
                    let hit = ui.allocate_response(vec2(ui.available_width() - 16.0, ROW), Sense::Click);
                    if hit.clicked() {
                        (self.chosen, self.details) = (Some(process.pid), true);
                    }
                    let hover = ui.ctx.animate_bool(hit.id, hit.hovered, Tuning::SNAP);
                    let regular = TextStyle::new(14.0);
                    let cells = [
                        (0.04, ui.layout_text(process.name, &regular.weight(Weight::Medium))),
                        (0.34, ui.layout_text(process.publisher, &regular)),
                        (0.66, ui.layout_text(&format!("{:.1}%", process.cpu), &regular)),
                        (0.77, ui.layout_text(&format!("{} МБ", process.memory), &regular)),
                    ];
                    let risk = ui.layout_text(&process.risk.to_string(), &TextStyle::new(13.0).weight(Weight::Semibold));
                    let (ink, soft, fill, line) = (ui.surface.text_color(), ui.surface.secondary_color(), ui.surface.fill_color(), ui.surface.separator_color());
                    let r = hit.rect;
                    let mut p = ui.painter();
                    p.fill(r.shrink2(vec2(12.0, 2.0)), 12.0, fill.fade(hover));
                    for (i, (x, text)) in cells.iter().enumerate() {
                        p.text(vec2(r.min.x + r.width() * x, r.center().y - text.size.y * 0.5), text, if i == 0 { ink } else { soft });
                    }
                    let badge = Rect::from_center_size(vec2(r.min.x + r.width() * 0.93, r.center().y), vec2(40.0, 24.0));
                    if process.risk >= 50 {
                        p.fill(badge, Corner::Capsule, ALARM.alpha(0.18));
                    }
                    p.text_centered(badge, &risk, if process.risk >= 50 { ALARM } else { soft }, 1.0);
                    p.line(vec2(r.min.x + 24.0, r.max.y), vec2(r.max.x - 24.0, r.max.y), 1.0, line.fade(1.0 - hover));
                }
            });
        });
        let bar = rect(area.min.x + 16.0, area.min.y + 14.0, area.width() - 48.0, 60.0);
        Panel::new("bar", bar).corner(Corner::Capsule).padding(12.0).show(ctx, |ui| {
            let half = (ui.available_width() - 14.0) * 0.5;
            let (l, r) = (ui.max_rect, ui.max_rect);
            ui.in_rect("search", Rect { min: l.min, max: vec2(l.min.x + half, l.max.y) }, |ui| _ = ui.search_field(&mut self.query, "Найти процесс"));
            ui.in_rect("filter", Rect { min: vec2(r.max.x - half, r.min.y), max: r.max }, |ui| _ = ui.add(Segmented::new(&mut self.filter, &["Все", "Без подписи", "Опасные"]).width(half)));
        });
    }

    fn process_sheet(&mut self, ctx: &mut Context) {
        let Some(process) = self.processes.iter().find(|p| Some(p.pid) == self.chosen) else { return };
        let (name, text, risk) = (process.name, format!("{} · PID {} · {} МБ памяти", process.publisher, process.pid, process.memory), process.risk);
        let mut said = None;
        sheet(ctx, Id::new("process"), &mut self.details, 500.0, 212.0, |ui| {
            ui.horizontal(|ui| {
                ui.add(Gauge::new(risk as f32 / 100.0, &risk.to_string()).size(84.0).thickness(6.0).tint(if risk >= 50 { ALARM } else { Color::gray(0.55) }));
                ui.space(8.0);
                ui.vertical(330.0, |ui| {
                    ui.heading(name);
                    ui.secondary(&text);
                    ui.label(if risk >= 50 { "Высокий риск: нет подписи, сжатые секции." } else { "Ничего подозрительного." });
                });
            });
            ui.space(14.0);
            ui.horizontal(|ui| {
                if ui.add(Button::new("Завершить").icon(Icon::Close).tinted(ALARM)).clicked() {
                    said = Some("Процесс завершён (понарошку)");
                }
                if ui.add(Button::new("Отключить от сети").icon(Icon::Wifi)).clicked() {
                    said = Some("Сеть для программы закрыта (понарошку)");
                }
            });
        });
        if let Some(text) = said {
            self.details = false;
            ctx.toast(Some(Icon::Check), text);
        }
    }

    fn event_page(&mut self, ui: &mut Ui) {
        ui.heading("События");
        ui.space(4.0);
        let material = ui.ctx.theme.thick;
        let mut done = None;
        for (i, event) in self.events.iter().enumerate() {
            ui.glass_panel(material, |ui| {
                ui.horizontal(|ui| {
                    let r = ui.allocate(vec2(30.0, 38.0));
                    let color = if event.alarm { ALARM } else { ui.surface.secondary_color() };
                    ui.painter().icon(r.center(), 21.0, event.icon, color);
                    let room = ui.available_width() - if event.decide { 254.0 } else { 10.0 };
                    ui.vertical(room, |ui| {
                        ui.spacing = 3.0;
                        ui.strong(event.title);
                        ui.secondary(&format!("{} · {}", event.detail, event.when));
                    });
                    if event.decide {
                        if ui.add(Button::new("Разрешить").width(112.0)).clicked() {
                            done = Some((i, false));
                        }
                        if ui.add(Button::new("В карантин").kind(if event.alarm { ButtonKind::Prominent } else { ButtonKind::Glass }).width(112.0)).clicked() {
                            done = Some((i, true));
                        }
                    }
                });
            });
        }
        if let Some((i, isolate)) = done {
            self.events.remove(i);
            self.quarantine += usize::from(isolate);
            ui.ctx.toast(Some(Icon::Check), if isolate { "Файл в карантине (понарошку)" } else { "Файл разрешён (понарошку)" });
        }
        ui.space(6.0);
        if ui.add(Button::new("Вернуть все события").icon(Icon::Backward)).clicked() {
            self.events = data::events();
        }
    }

    fn look_page(&mut self, ui: &mut Ui) {
        ui.heading("Вид стекла");
        ui.space(4.0);
        let material = ui.ctx.theme.thick;
        ui.glass_panel(material, |ui| {
            choice(ui, "Оформление", &mut self.appearance, &["Тёмное", "Светлое"]);
            choice(ui, "Фон", &mut self.pattern, &["Складки", "Линии"]);
            let right = line(ui, None, "Плотное стекло, почти без прозрачности", "", 60.0);
            ui.row_in_rect("solid", right, |ui| _ = ui.add(Toggle::new(&mut self.solid).tint(ACCENT)));
        });
        ui.glass_panel(material, |ui| {
            for (value, (title, range)) in self.glass.iter_mut().zip([("Плотность", 0.0..=1.0), ("Размытие", 0.0..=30.0), ("Преломление", 0.0..=70.0), ("Цветная кромка", 0.0..=0.6)]) {
                let right = line(ui, None, title, "", 260.0);
                ui.row_in_rect(title, right, |ui| _ = ui.add(Slider::new(value, range).width(260.0)));
            }
            ui.space(4.0);
            if ui.button("Вернуть как было").clicked() {
                self.glass = GLASS;
            }
        });
    }
}

/// Строка карточки: значок, название и значение справа. Возвращает место справа шириной `room`
/// для переключателя или ползунка.
fn line(ui: &mut Ui, icon: Option<Icon>, title: &str, value: &str, room: f32) -> Rect {
    let r = ui.allocate(vec2(ui.available_width(), 40.0));
    let style = TextStyle::new(14.0);
    let (title, value) = (ui.layout_text(title, &style), ui.layout_text(value, &style));
    let (ink, soft) = (ui.surface.text_color(), ui.surface.secondary_color());
    let y = r.center().y;
    let mut p = ui.painter();
    if let Some(icon) = icon {
        p.icon(vec2(r.min.x + 10.0, y), 19.0, icon, soft);
    }
    p.text(vec2(r.min.x + if icon.is_some() { 34.0 } else { 0.0 }, y - title.size.y * 0.5), &title, ink);
    p.text(vec2(r.max.x - value.size.x, y - value.size.y * 0.5), &value, soft);
    Rect { min: vec2(r.max.x - room, y - 14.0), max: vec2(r.max.x, y + 14.0) }
}

fn choice(ui: &mut Ui, title: &str, value: &mut usize, labels: &[&str]) {
    let right = line(ui, None, title, "", 240.0);
    ui.in_rect(title, right.expand2(vec2(0.0, 3.0)), |ui| _ = ui.add(Segmented::new(value, labels).width(240.0)));
}

fn load(i: usize) -> f32 {
    let x = i as f32;
    (24.0 + 13.0 * (x * 0.21).sin() + 9.0 * (x * 0.57 + 1.0).sin() + 6.0 * (x * 1.9).sin()).clamp(3.0, 96.0)
}

impl App for Demo {
    fn setup(&mut self, ctx: &mut Context) {
        let (w, h) = wallpaper::SIZE;
        self.walls = [(true, false), (true, true), (false, false), (false, true)].map(|(dark, strings)| ctx.add_image(w, h, wallpaper::folds(dark, strings)));
        let (w, h, pixels) = logo();
        self.logo = ctx.add_image(w, h, pixels);
        self.theme(ctx);
    }

    fn update(&mut self, ctx: &mut Context, _: &FrameInfo) {
        self.advance(ctx);
        self.theme(ctx);
        let screen = ctx.screen;
        // Фон закрывает окно целиком и не растягивается.
        let cover = screen.expand(64.0);
        let (want, have) = (cover.width() / cover.height(), 1.6);
        let (u, v) = if want > have { (1.0, have / want) } else { (want / have, 1.0) };
        let wall = self.walls[self.appearance * 2 + self.pattern];
        ctx.background().image(cover, 0.0, wall, rect((1.0 - u) * 0.7, 1.0 - v, u, v), Color::WHITE);

        let side = rect(14.0, 14.0, 212.0, screen.height() - 28.0);
        self.sidebar(ctx, side);
        let area = Rect { min: vec2(side.max.x + 14.0, 0.0), max: screen.max };
        if self.page == 1 {
            self.process_page(ctx, area);
        } else {
            let id = ["home", "", "events", "look"][self.page];
            region(ctx, id, area, |ui| {
                ScrollArea::new().id(id).insets(26.0, 26.0).content_width((area.width() - 56.0).min(940.0)).show(ui, |ui| match self.page {
                    HOME => self.home(ui),
                    EVENTS => self.event_page(ui),
                    _ => self.look_page(ui),
                });
            });
        }
        self.process_sheet(ctx);
        let picked = alert(ctx, Id::new("found"), &mut self.found, "Найдена угроза", "installer_crack.exe: троян, совпали хеш и два правила. Файл лежит в «Загрузках».", &["Оставить", "В карантин"]);
        if picked == Some(1) {
            self.quarantine += 1;
            ctx.toast(Some(Icon::Check), "Файл в карантине (понарошку)");
        }
    }
}

fn main() -> Result<(), String> {
    if let Some(dir) = std::env::args().skip_while(|a| a != "--shots").nth(1) {
        return shots::take(dir.as_ref());
    }
    let (width, height, rgba) = logo();
    let options = Options {
        title: "Heimdall — демо стекла".into(),
        size: (1120.0, 760.0),
        min_size: (920.0, 560.0),
        icon: Some(rust_glass::WindowIcon { width, height, rgba }),
        ..Default::default()
    };
    run(options, Demo::new())
}
