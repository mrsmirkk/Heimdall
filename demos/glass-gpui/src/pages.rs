//! Четыре страницы демки.

use gpui::{AnyElement, Context, Div, FontWeight, IntoElement, Window, div, prelude::*, px};

use crate::controls::{Act, Button, Touch, control, segmented, slider, toggle};
use crate::glass::{Corner, Glass, Material};
use crate::icons::Icon;
use crate::motion::{Spring, Tuning};
use crate::pen::{Look, Rect, panel};
use crate::{Demo, EVENTS, GLASS, data, draw, on, place, theme, words};

const NORMAL: FontWeight = FontWeight::NORMAL;
const SEMIBOLD: FontWeight = FontWeight::SEMIBOLD;

/// Стеклянная карточка.
fn card(gap: f32) -> Div {
    div().relative().w_full().px(px(18.0)).py(px(16.0)).flex().flex_col().gap(px(gap)).child(panel(Corner::Radius(24.0), Material::thick))
}

/// Строка карточки: значок, название, значение справа. Туда же кладётся переключатель или ползунок.
fn line(icon: Option<Icon>, title: &'static str, value: impl Into<gpui::SharedString>) -> Div {
    let value = value.into();
    div().relative().w_full().h(px(40.0)).flex().items_center().justify_end().child(draw(move |pen, r| {
        let (y, look) = (r.center().1, pen.look);
        if let Some(icon) = icon {
            pen.icon((r.x + 10.0, y), 19.0, icon, look.secondary());
        }
        pen.text((r.x + if icon.is_some() { 34.0 } else { 0.0 }, y), 0.0, title, 14.0, NORMAL, look.text());
        pen.text((r.right(), y), 1.0, value, 14.0, NORMAL, look.secondary());
    }))
}

impl Demo {
    pub fn home(&mut self, width: f32, look: Look, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let orb = (width * 0.30).clamp(170.0, 230.0);
        let (title, about) = match (self.realtime, self.waiting()) {
            (false, _) => ("Защита выключена", "Новые файлы и программы не проверяются.".to_owned()),
            (true, 0) => ("Компьютер под защитой", "Угроз нет, решать ничего не нужно.".to_owned()),
            (true, 1) => ("Нужно ваше решение", "Одно событие ждёт ответа.".to_owned()),
            (true, n) => ("Нужно ваше решение", format!("Событий ждут ответа: {n}.")),
        };
        let mut buttons = div().flex().items_center().gap(px(10.0)).h(px(49.0)).mt(px(22.0));
        if !self.realtime {
            let click = cx.listener(|this, _: &Rect, _, cx| {
                this.realtime = true;
                cx.notify();
            });
            buttons = buttons.child(Button::new("Включить защиту").tint(look.accent()).large().show("enable", window, cx, move |r, w, cx| click(&r, w, cx)));
        } else if self.waiting() > 0 {
            let click = cx.listener(|this, _: &Rect, _, cx| {
                this.page = EVENTS;
                cx.notify();
            });
            buttons = buttons.child(Button::new("Открыть события").tint(look.accent()).large().show("events", window, cx, move |r, w, cx| click(&r, w, cx)));
        }
        let open = cx.listener(|this, r: &Rect, _, cx| {
            this.menu.anchor.set(*r);
            this.menu.show();
            cx.notify();
        });
        let anchor = self.menu.anchor.clone();
        let menu = Button::new("Другие проверки").icon(Icon::Search).menu(self.menu.button_fade()).show("checks", window, cx, move |r, w, cx| open(&r, w, cx));
        let menu = div().relative().child(menu).child(draw(move |_, r| anchor.set(r)));

        let hero = div()
            .relative()
            .h(px(orb + 56.0))
            .child(
                div()
                    .w(px(width - orb - 40.0))
                    .pt(px(orb * 0.20))
                    .flex()
                    .flex_col()
                    .child(words(title, 34.0, SEMIBOLD, look.scheme.title))
                    .child(words(about, 15.0, NORMAL, look.scheme.about).mt(px(10.0)))
                    .child(buttons.child(menu)),
            )
            .child(place(self.orb(look, window, cx), Rect::new(width - orb - 14.0, 28.0, orb, orb)));

        let flip = cx.listener(|this, on: &bool, _, cx| {
            this.realtime = *on;
            cx.notify();
        });
        let guards = card(4.0)
            .child(line(Some(Icon::Eye), "Защита на лету", "").child(toggle("realtime", self.realtime, look.accent(), window, cx, flip)))
            .child(line(Some(Icon::Flash), "Автозагрузка", "Без изменений"))
            .child(line(Some(Icon::Wifi), "Брандмауэр Windows", "Включён"));
        let quarantine = if self.quarantine == 0 { "Пусто".to_owned() } else { format!("Файлов: {}", self.quarantine) };
        let stores = card(4.0)
            .child(line(Some(Icon::Download), "Базы угроз", "9068 правил"))
            .child(line(Some(Icon::Trash), "Карантин", quarantine))
            .child(line(Some(Icon::Calendar), "Последняя проверка", "Сегодня, 23:24"));
        let cards = if width > 660.0 {
            div().flex().gap(px(16.0)).child(div().flex_1().child(guards)).child(div().flex_1().child(stores))
        } else {
            div().flex().flex_col().gap(px(10.0)).child(guards).child(stores)
        };

        let cpu = self.cpu.clone();
        let now = format!("{:.0}% сейчас", cpu.last().copied().unwrap_or_default());
        let monitor = card(10.0)
            .child(div().flex().gap(px(10.0)).child(words("Загрузка процессора", 14.0, SEMIBOLD, look.text())).child(words(now, 14.0, NORMAL, look.secondary())))
            .child(div().relative().w_full().h(px(96.0)).child(draw(move |pen, r| {
                for i in 0..=2 {
                    pen.fill(Rect::new(r.x, r.y + r.h * i as f32 / 2.0 - 0.5, r.w, 1.0), 0.0, look.separator());
                }
                let points: Vec<_> = cpu.iter().enumerate().map(|(i, v)| (r.x + r.w * i as f32 / 59.0, r.bottom() - r.h * v / 100.0)).collect();
                pen.line(&points, 2.0, look.accent());
            })));
        div().flex().flex_col().child(hero).child(cards.mt(px(16.0))).child(monitor.mt(px(26.0))).into_any_element()
    }

    /// Линза над фоном: показывает состояние и запускает проверку.
    fn orb(&mut self, look: Look, window: &mut Window, cx: &mut Context<Self>) -> gpui::Canvas<gpui::Hitbox> {
        #[derive(Default)]
        struct Orb {
            press: Spring,
            run: Spring,
        }
        let click = cx.listener(|this, _: &(), _, cx| {
            this.scan = if this.scan.is_some() { None } else { Some(0.0) };
            cx.notify();
        });
        let (scan, realtime) = (self.scan, self.realtime);
        control(
            "orb",
            window,
            cx,
            move |act, t, r, _: &mut Orb, window, cx| {
                if act == Act::Up && r.contains(t.at) {
                    click(&(), window, cx);
                }
            },
            move |pen, r, t, orb| {
                if orb.press.step(f32::from(t.held), Tuning::PRESS, look.dt) | orb.run.step(f32::from(scan.is_some()), Tuning::SMOOTH, look.dt) {
                    pen.again();
                }
                let (press, run) = (orb.press.value, orb.run.value);
                let r = Rect::centered(r.center(), r.w * (1.0 - 0.04 * press), r.h * (1.0 - 0.04 * press));
                let [_, _, bend, rainbow] = look.glass;
                let material = Material { refraction: bend * 1.7, depth: r.w * 0.24, dispersion: rainbow * 1.6, blur: 1.2, magnify: 1.12, ..Material::CLEAR };
                let mut glass = Glass::new(r, Corner::Capsule, material);
                if t.hovered {
                    glass.glow = Some((t.at, 0.35 + 0.65 * press));
                }
                pen.glass(&glass);

                let (c, ring) = (r.center(), r.w * 0.5 - 15.0);
                pen.arc(c, ring, 4.0, 0.0, std::f32::consts::TAU, look.strong_fill().fade(run));
                let color = if realtime { look.scheme.title.alpha(0.55) } else { look.scheme.on_wall(look.alarm()) }.lerp(look.scheme.on_wall(look.accent()), run);
                pen.arc(c, ring, 4.0, -std::f32::consts::FRAC_PI_2, std::f32::consts::TAU * scan.unwrap_or(1.0).clamp(0.004, 1.0), color);
                let (big, size, small): (_, _, &[&str]) = match scan {
                    Some(p) => (format!("{:.0}%", p * 100.0), 0.17, &["Нажмите, чтобы", "остановить"]),
                    None => ("Проверить".to_owned(), 0.105, &["Быстрая проверка"]),
                };
                pen.text((c.0, c.1 - 0.045 * r.w), 0.5, big, r.w * size, SEMIBOLD, look.scheme.title);
                for (i, line) in small.iter().enumerate() {
                    let y = c.1 + 0.12 * r.w + (i as f32 - (small.len() - 1) as f32 * 0.5) * 15.0;
                    pen.text((c.0, y), 0.5, *line, 11.5, NORMAL, look.scheme.about);
                }
            },
        )
    }

    pub fn process_page(&mut self, area: Rect, look: Look, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        const ROW: f32 = 44.0;
        let query = self.search.read(cx).text.to_lowercase();
        let rows: Vec<usize> = (0..self.processes.len())
            .filter(|&i| {
                let p = &self.processes[i];
                (query.is_empty() || p.name.contains(&query)) && (self.filter == 0 || (self.filter == 1 && p.publisher == "Нет подписи") || (self.filter == 2 && p.risk >= 50))
            })
            .collect();
        self.scrolls[1].content.set(96.0 + rows.len() as f32 * ROW + 24.0);
        let shown = self.scrolls[1].step(area.h, look, window);
        // Только строки, попавшие в окно.
        let first = ((shown - 96.0) / ROW).floor().max(0.0) as usize;
        let last = (((shown + area.h - 96.0) / ROW).ceil().max(0.0) as usize).min(rows.len());
        let visible: Vec<_> = (first..last).map(|n| self.process_row(rows[n], Rect::new(0.0, 96.0 + n as f32 * ROW - shown, area.w - 16.0, ROW), look, window, cx)).collect();
        let pick = cx.listener(|this, i: &usize, _, cx| {
            this.filter = *i;
            this.scrolls[1].target = 0.0;
            cx.notify();
        });
        let inner = area.w - 48.0 - 24.0;
        let half = (inner - 14.0) * 0.5;
        let filter = segmented("filter", half, self.filter, &["Все", "Без подписи", "Опасные"], window, cx, pick);
        // Плотная подложка: длинный список на прозрачном фоне тяжело читать.
        let sheet = look.scheme.sheet;
        place(div(), area)
            .id("processes")
            .overflow_hidden()
            .on_scroll(self.on_wheel(1, cx))
            .child(draw(move |pen, r| pen.fill(Rect { w: r.w - 16.0, ..r }, 0.0, sheet)))
            .children(visible)
            .children(self.scroll_bar(1, area, [96.0, 24.0, 20.0], look, window, cx))
            .child(
                place(div(), Rect::new(16.0, 14.0, area.w - 48.0, 60.0))
                    .block_mouse_except_scroll()
                    .child(panel(Corner::Capsule, Material::over_page))
                    .child(place(div(), Rect::new(12.0, 12.0, half, 36.0)).child(self.search.clone()))
                    .child(div().absolute().left(px(12.0 + half + 14.0)).top(px(12.0)).child(filter)),
            )
    }

    fn process_row(&self, i: usize, at: Rect, look: Look, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let p = &self.processes[i];
        let (name, publisher, pid, risk) = (p.name, p.publisher, p.pid, p.risk);
        let (cpu, memory) = (format!("{:.1}%", p.cpu), format!("{} МБ", p.memory));
        let open = cx.listener(move |this, _: &(), _, cx| {
            (this.chosen, this.details) = (Some(pid), true);
            cx.notify();
        });
        let row = control(
            ("process", i),
            window,
            cx,
            move |act, t: &Touch, r, _: &mut Spring, window, cx| {
                if act == Act::Up && r.contains(t.at) {
                    open(&(), window, cx);
                }
            },
            move |pen, r, t, hover| {
                if hover.step(f32::from(t.hovered), Tuning::SNAP, look.dt) {
                    pen.again();
                }
                let (y, hover, soft) = (r.center().1, hover.value, look.secondary());
                pen.fill(Rect::new(r.x + 12.0, r.y + 2.0, r.w - 24.0, r.h - 4.0), 12.0, look.fill().fade(hover));
                pen.text((r.x + r.w * 0.04, y), 0.0, name, 14.0, FontWeight::MEDIUM, look.text());
                pen.text((r.x + r.w * 0.34, y), 0.0, publisher, 14.0, NORMAL, soft);
                pen.text((r.x + r.w * 0.66, y), 0.0, cpu, 14.0, NORMAL, soft);
                pen.text((r.x + r.w * 0.77, y), 0.0, memory, 14.0, NORMAL, soft);
                let badge = Rect::centered((r.x + r.w * 0.93, y), 40.0, 24.0);
                if risk >= 50 {
                    pen.capsule(badge, look.alarm().alpha(0.18));
                }
                pen.text(badge.center(), 0.5, risk.to_string(), 13.0, SEMIBOLD, if risk >= 50 { look.scheme.alarm_text } else { soft });
                pen.fill(Rect::new(r.x + 24.0, r.bottom() - 0.5, r.w - 48.0, 1.0), 0.0, look.separator().fade(1.0 - hover));
            },
        );
        place(row, at)
    }

    pub fn event_page(&mut self, look: Look, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let mut page = div().flex().flex_col().gap(px(10.0)).child(words("События", 24.0, FontWeight::BOLD, look.scheme.title).mb(px(4.0)));
        for event in self.events.clone() {
            let decide = |isolate: bool, cx: &mut Context<Self>| {
                let title = event.title;
                on(cx, move |this, _: &Rect, _, cx| {
                    this.events.retain(|e| e.title != title);
                    this.quarantine += usize::from(isolate);
                    this.toast(if isolate { "Файл в карантине (понарошку)" } else { "Файл разрешён (понарошку)" }, cx);
                })
            };
            let color = if event.alarm { look.alarm() } else { look.secondary() };
            let icon = event.icon;
            let mut row = div()
                .flex()
                .items_center()
                .gap(px(10.0))
                .child(div().relative().w(px(30.0)).h(px(38.0)).flex_shrink_0().child(draw(move |pen, r| pen.icon(r.center(), 21.0, icon, color))))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w_0()
                        .gap(px(3.0))
                        .child(words(event.title, 14.0, SEMIBOLD, look.text()))
                        .child(words(format!("{} · {}", event.detail, event.when), 14.0, NORMAL, look.secondary())),
                );
            if event.decide {
                let (allow, isolate) = (decide(false, cx), decide(true, cx));
                let mut quarantine = Button::new("В карантин").width(112.0).on_glass();
                if event.alarm {
                    quarantine = quarantine.tint(look.accent());
                }
                row = row
                    .child(div().w(px(10.0)).flex_shrink_0())
                    .child(Button::new("Разрешить").width(112.0).on_glass().show((gpui::ElementId::from("allow"), event.title), window, cx, move |r, w, cx| allow(&r, w, cx)))
                    .child(quarantine.show((gpui::ElementId::from("isolate"), event.title), window, cx, move |r, w, cx| isolate(&r, w, cx)));
            }
            page = page.child(card(10.0).child(row));
        }
        let back = cx.listener(|this, _: &Rect, _, cx| {
            this.events = data::events();
            cx.notify();
        });
        let back = Button::new("Вернуть все события").icon(Icon::Backward).show("back", window, cx, move |r, w, cx| back(&r, w, cx));
        page.child(div().flex().pt(px(6.0)).child(back)).into_any_element()
    }

    pub fn look_page(&mut self, width: f32, look: Look, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let appearance = cx.listener(|this, i: &usize, _, cx| {
            this.appearance = *i;
            cx.notify();
        });
        let pattern = cx.listener(|this, i: &usize, _, cx| {
            this.pattern = *i;
            cx.notify();
        });
        let solid = cx.listener(|this, on: &bool, _, cx| {
            this.solid = *on;
            cx.notify();
        });
        let choices = card(10.0)
            .child(line(None, "Оформление", "").child(segmented("appearance", 240.0, self.appearance, &["Тёмное", "Светлое"], window, cx, appearance)))
            .child(line(None, "Фон", "").child(segmented("pattern", 240.0, self.pattern, &["Складки", "Линии"], window, cx, pattern)))
            .child(line(None, "Плотное стекло, почти без прозрачности", "").child(toggle("solid", self.solid, look.accent(), window, cx, solid)));
        let mut sliders = card(10.0);
        for (i, (title, max)) in [("Плотность", 1.0), ("Размытие", 30.0), ("Преломление", 70.0), ("Цветная кромка", 0.6)].into_iter().enumerate() {
            let change = cx.listener(move |this, v: &f32, _, cx| {
                this.glass[i] = *v;
                cx.notify();
            });
            sliders = sliders.child(line(None, title, "").child(slider(("glass", i), 260.0, self.glass[i], max, look.accent(), window, cx, change)));
        }
        let reset = cx.listener(|this, _: &Rect, _, cx| {
            this.glass = GLASS;
            cx.notify();
        });
        let reset = Button::new("Вернуть как было").on_glass().show("reset", window, cx, move |r, w, cx| reset(&r, w, cx));
        div()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(words("Вид стекла", 24.0, FontWeight::BOLD, look.scheme.title).mb(px(4.0)))
            .child(choices)
            .child(self.theme_card(width - 36.0, look, window, cx))
            .child(sliders.child(div().flex().pt(px(4.0)).child(reset)))
            .into_any_element()
    }

    /// Выбор цветовой схемы: слева на плитке тёмный вариант, справа светлый.
    fn theme_card(&mut self, width: f32, look: Look, window: &mut Window, cx: &mut Context<Self>) -> Div {
        const GAP: f32 = 10.0;
        let columns = ((width + GAP) / 150.0).floor().max(1.0);
        let size = (((width - GAP * (columns - 1.0)) / columns).floor(), 78.0);
        let mut tiles = div().relative().flex().flex_wrap().gap(px(GAP));
        for i in 0..theme::COUNT {
            let choose = cx.listener(move |this, _: &(), _, cx| {
                this.theme = i;
                cx.notify();
            });
            let (chosen, other) = (self.theme == i, self.other_dark);
            let tile = control(
                ("theme", i),
                window,
                cx,
                move |act, t: &Touch, r, _: &mut Spring, window, cx| {
                    if act == Act::Up && r.contains(t.at) {
                        choose(&(), window, cx);
                    }
                },
                move |pen, r, t, hover| {
                    if hover.step(f32::from(t.hovered), Tuning::SNAP, look.dt) {
                        pen.again();
                    }
                    pen.fill(r, 14.0, look.fill());
                    pen.fill(r, 14.0, look.fill().fade(hover.value * 0.7));
                    let half = (r.w - 8.0) * 0.5;
                    for (right, dark) in [(false, true), (true, false)] {
                        let [base, card, accent, status @ ..] = theme::swatch(i, dark, other);
                        let h = Rect::new(r.x + 4.0 + if right { half } else { 0.0 }, r.y + 4.0, half, 42.0);
                        pen.half(h, 10.0, right, base);
                        pen.fill(Rect::new(h.x + 8.0, h.y + 8.0, h.w - 16.0, 10.0), 4.0, card);
                        pen.capsule(Rect::new(h.x + 8.0, h.y + 26.0, 18.0, 8.0), accent);
                        for (n, color) in status.into_iter().enumerate() {
                            pen.capsule(Rect::new(h.x + 30.0 + n as f32 * 11.0, h.y + 26.0, 8.0, 8.0), color);
                        }
                    }
                    let weight = if chosen { SEMIBOLD } else { FontWeight::MEDIUM };
                    pen.text((r.center().0, r.y + 61.0), 0.5, theme::name(i), 13.0, weight, look.text());
                    if chosen {
                        pen.frame(r, 14.0, 2.0, look.accent());
                    }
                },
            );
            tiles = tiles.child(tile.w(px(size.0)).h(px(size.1)).flex_shrink_0());
        }
        let other = theme::other_dark(self.theme).filter(|_| look.scheme.dark).map(|name| {
            let flip = cx.listener(|this, on: &bool, _, cx| {
                this.other_dark = *on;
                cx.notify();
            });
            let title = if name.ends_with("Moon") { "Тёмный вариант Moon" } else { "Тёмный вариант Storm" };
            line(None, title, "").child(toggle("other", self.other_dark, look.accent(), window, cx, flip))
        });
        card(10.0).child(words("Цветовая схема", 14.0, SEMIBOLD, look.text())).child(tiles).children(other)
    }
}
