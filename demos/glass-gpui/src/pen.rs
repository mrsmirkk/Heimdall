//! Рисование: цвета, прямоугольники в точках и кисть поверх окна GPUI.

use gpui::{
    App, Bounds, Font, FontWeight, Global, Hsla, PathBuilder, Pixels, ShapedLine, SharedString, TextAlign, TextRun, TransformationMatrix, Window,
    fill, font, point, px, quad, size,
};

use crate::glass::{Corner, Glass};
use crate::icons::Icon;
use crate::theme::Scheme;

/// Шрифт обеих демок. Если его нет, GPUI возьмёт запасной.
pub const FONT: &str = "Inter";

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Color {
    pub r: f32,
    pub g: f32,
    pub b: f32,
    pub a: f32,
}

impl Color {
    pub const WHITE: Self = Self::gray(1.0);

    pub const fn hex(rgb: u32) -> Self {
        let [_, r, g, b] = rgb.to_be_bytes();
        Self { r: r as f32 / 255.0, g: g as f32 / 255.0, b: b as f32 / 255.0, a: 1.0 }
    }
    pub const fn gray(v: f32) -> Self {
        Self { r: v, g: v, b: v, a: 1.0 }
    }
    pub const fn white(a: f32) -> Self {
        Self { a, ..Self::gray(1.0) }
    }
    pub const fn black(a: f32) -> Self {
        Self { a, ..Self::gray(0.0) }
    }
    pub fn alpha(self, a: f32) -> Self {
        Self { a, ..self }
    }
    pub fn fade(self, k: f32) -> Self {
        Self { a: (self.a * k).clamp(0.0, 1.0), ..self }
    }
    pub fn lerp(self, o: Self, t: f32) -> Self {
        let l = |a: f32, b: f32| a + (b - a) * t;
        Self { r: l(self.r, o.r), g: l(self.g, o.g), b: l(self.b, o.b), a: l(self.a, o.a) }
    }
}

impl From<Color> for Hsla {
    fn from(c: Color) -> Self {
        gpui::Rgba { r: c.r, g: c.g, b: c.b, a: c.a }.into()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl Rect {
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }
    pub fn centered((x, y): (f32, f32), w: f32, h: f32) -> Self {
        Self::new(x - w * 0.5, y - h * 0.5, w, h)
    }
    pub fn center(&self) -> (f32, f32) {
        (self.x + self.w * 0.5, self.y + self.h * 0.5)
    }
    pub fn right(&self) -> f32 {
        self.x + self.w
    }
    pub fn bottom(&self) -> f32 {
        self.y + self.h
    }
    pub fn expand(&self, by: f32) -> Self {
        Self::new(self.x - by, self.y - by, self.w + by * 2.0, self.h + by * 2.0)
    }
    pub fn contains(&self, (x, y): (f32, f32)) -> bool {
        x >= self.x && x < self.right() && y >= self.y && y < self.bottom()
    }
}

impl From<Bounds<Pixels>> for Rect {
    fn from(b: Bounds<Pixels>) -> Self {
        Self::new(b.origin.x.into(), b.origin.y.into(), b.size.width.into(), b.size.height.into())
    }
}

impl From<Rect> for Bounds<Pixels> {
    fn from(r: Rect) -> Self {
        Bounds::new(point(px(r.x), px(r.y)), size(px(r.w.max(0.0)), px(r.h.max(0.0))))
    }
}

/// Оформление и время кадра, общие для всего окна.
#[derive(Clone, Copy)]
pub struct Look {
    pub scheme: &'static Scheme,
    /// Средний цвет под окнами и уведомлениями: на странице процессов там подложка списка.
    pub below: Color,
    /// Плотность, размытие, преломление, цветная кромка.
    pub glass: [f32; 4],
    pub solid: bool,
    /// Секунд с прошлого кадра.
    pub dt: f32,
}

impl Global for Look {}

impl Look {
    pub fn text(&self) -> Color {
        self.scheme.text
    }
    pub fn secondary(&self) -> Color {
        self.scheme.secondary
    }
    pub fn tertiary(&self) -> Color {
        self.scheme.tertiary
    }
    pub fn fill(&self) -> Color {
        self.scheme.fill
    }
    pub fn strong_fill(&self) -> Color {
        self.scheme.strong_fill
    }
    pub fn separator(&self) -> Color {
        self.scheme.separator
    }
    pub fn accent(&self) -> Color {
        self.scheme.accent
    }
    /// Только для угроз и выключенной защиты.
    pub fn alarm(&self) -> Color {
        self.scheme.alarm
    }
    pub fn thumb(&self) -> Color {
        Color::gray(if self.scheme.dark { 0.96 } else { 1.0 })
    }
}

pub fn shape(window: &Window, text: impl Into<SharedString>, size: f32, weight: FontWeight, color: Color) -> ShapedLine {
    let text = text.into();
    let run = TextRun { len: text.len(), font: Font { weight, ..font(FONT) }, color: color.into(), background_color: None, underline: None, strikethrough: None };
    window.text_system().shape_line(text, px(size), &[run], None)
}

pub struct Pen<'a> {
    pub window: &'a mut Window,
    pub cx: &'a mut App,
    pub look: Look,
}

impl Pen<'_> {
    pub fn fill(&mut self, r: Rect, radius: f32, color: Color) {
        if color.a > 0.0 {
            self.window.paint_quad(fill(r, Hsla::from(color)).corner_radii(px(radius.min(r.w * 0.5).min(r.h * 0.5).max(0.0))));
        }
    }

    /// Половина прямоугольника со скруглением только снаружи: левая или правая.
    pub fn half(&mut self, r: Rect, radius: f32, right: bool, color: Color) {
        let (l, r2) = if right { (0.0, radius) } else { (radius, 0.0) };
        let corners = gpui::Corners { top_left: px(l), bottom_left: px(l), top_right: px(r2), bottom_right: px(r2) };
        self.window.paint_quad(fill(r, Hsla::from(color)).corner_radii(corners));
    }

    pub fn frame(&mut self, r: Rect, radius: f32, width: f32, color: Color) {
        self.window.paint_quad(quad(r.into(), px(radius), gpui::transparent_black(), px(width), Hsla::from(color), gpui::BorderStyle::Solid));
    }

    pub fn capsule(&mut self, r: Rect, color: Color) {
        self.fill(r, r.h * 0.5, color);
    }

    pub fn glass(&mut self, glass: &Glass) {
        glass.paint(&self.look, self.window);
    }

    /// Текст, середина строки которого на высоте `y`; `at` — доля ширины слева от `x`.
    pub fn text(&mut self, (x, y): (f32, f32), at: f32, text: impl Into<SharedString>, size: f32, weight: FontWeight, color: Color) -> f32 {
        let line = shape(self.window, text, size, weight, color);
        let width = f32::from(line.width());
        let height = size * 1.3;
        _ = line.paint(point(px(x - width * at), px(y - height * 0.5)), px(height), TextAlign::Left, None, self.window, self.cx);
        width
    }

    pub fn icon(&mut self, at: (f32, f32), size: f32, icon: Icon, color: Color) {
        // Размер шагами в полточки, чтобы движение не заводило сотни копий значка.
        let size = (size * 2.0).round() * 0.5;
        let bounds = Rect::centered(at, size, size).into();
        _ = self.window.paint_svg(bounds, icon.name().into(), Some(icon.svg().as_bytes()), TransformationMatrix::unit(), color.into(), self.cx);
    }

    /// Дуга толщиной `width` внутрь от радиуса; углы — в радианах от правого края по часовой стрелке.
    pub fn arc(&mut self, center: (f32, f32), radius: f32, width: f32, from: f32, sweep: f32, color: Color) {
        let r = radius - width * 0.5;
        if sweep >= std::f32::consts::TAU - 0.03 {
            let bounds = Rect::centered(center, radius * 2.0, radius * 2.0);
            self.window.paint_quad(quad(bounds.into(), px(radius), gpui::transparent_black(), px(width), Hsla::from(color), gpui::BorderStyle::Solid));
            return;
        }
        let at = |a: f32| point(px(center.0 + r * a.cos()), px(center.1 + r * a.sin()));
        let mut path = PathBuilder::stroke(px(width));
        path.move_to(at(from));
        path.arc_to(point(px(r), px(r)), px(0.0), sweep > std::f32::consts::PI, true, at(from + sweep));
        if let Ok(path) = path.build() {
            self.window.paint_path(path, Hsla::from(color));
        }
        for a in [from, from + sweep] {
            let p = at(a);
            self.fill(Rect::centered((p.x.into(), p.y.into()), width, width), width, color);
        }
    }

    pub fn line(&mut self, points: &[(f32, f32)], width: f32, color: Color) {
        let mut path = PathBuilder::stroke(px(width));
        for (i, &(x, y)) in points.iter().enumerate() {
            let p = point(px(x), px(y));
            if i == 0 { path.move_to(p) } else { path.line_to(p) }
        }
        if let Ok(path) = path.build() {
            self.window.paint_path(path, Hsla::from(color));
        }
    }

    /// Ещё кадр: что-то движется.
    pub fn again(&self) {
        self.window.request_animation_frame();
    }
}

/// Обычный прямоугольник стекла без реакции на мышь.
pub fn panel(corner: Corner, material: impl Fn(&Look) -> crate::glass::Material + 'static) -> impl gpui::IntoElement {
    use gpui::Styled as _;
    gpui::canvas(
        |_, _, _| (),
        move |bounds, (), window, cx| {
            let look = *cx.global::<Look>();
            Glass::new(bounds.into(), corner, material(&look)).paint(&look, window);
        },
    )
    .absolute()
    .top_0()
    .left_0()
    .size_full()
}
