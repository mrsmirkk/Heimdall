//! Вид «жидкого стекла»: фон со складками в цветах темы и прозрачные панели над ним.
//!
//! Стекло рисует сама видеокарта: в копию GPUI (`vendor/`) добавлена `Window::paint_glass`.
//! Если видеокарта не справилась, если рисует процессор или стекло выключено в настройках,
//! окно остаётся с обычными непрозрачными панелями: [`available`] и `ThemeColors::glass`
//! решают это в одном месте, экраны о разнице не знают.
//!
//! Формулы материала, пружины и форма углов — из rust-glass 0.4.0 (c) 2026 Mohammad Amara,
//! лицензия MIT (`vendor/LICENSE-rust-glass-MIT`).

mod color;
mod elements;
mod material;
mod motion;
mod nav;
mod scheme;
mod wallpaper;

use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui::{App, Context, Global, IntoElement, RenderImage, Styled as _, TextRenderingMode, Window, canvas};
use heimdall_core::config::GlassMode;

pub use color::Color;
pub use elements::{MENU_RADIUS, Pane, knob, mark, pane, pill, push_button, ring, round_lens, row_drop};
pub use material::DIM;
pub use motion::{Spring, Tuning, rubber_band};
pub use nav::Nav;
pub use scheme::{Scheme, scheme, swatch};

use crate::theme::{Theme, ThemeColors};
use material::Rect;

/// Скругление карточек, меню и окон.
pub const RADIUS: f32 = 20.0;

/// Оформление стекла, общее для всего окна.
#[derive(Clone, Copy, PartialEq)]
pub struct Look {
    pub scheme: Scheme,
    /// Плотное стекло: фон сквозь него едва виден.
    pub dense: bool,
}

impl Global for Look {}

/// Может ли это окно показать стекло. Процессор вместо видеокарты (виртуальная машина,
/// удалённый стол, нет драйвера) нарисовал бы его слишком медленно.
pub fn available(window: &Window) -> bool {
    gpui::glass_ready() && !window.gpu_specs().is_some_and(|gpu| gpu.is_software_emulated)
}

/// Цвета интерфейса для темы: на стекле или, если оно выключено или недоступно, на ровных
/// панелях.
pub fn apply(theme: &Theme, mode: GlassMode, available: bool, cx: &mut App) -> ThemeColors {
    if mode == GlassMode::Off || !available {
        cx.set_text_rendering_mode(TextRenderingMode::PlatformDefault);
        return theme.colors.for_ui();
    }
    let look = Look { scheme: scheme(theme), dense: mode == GlassMode::Dense };
    if cx.try_global::<Look>() != Some(&look) {
        // Цветная кромка букв (ClearType) рассчитана на ровный фон, над складками она рябит.
        cx.set_text_rendering_mode(TextRenderingMode::Grayscale);
        cx.set_global(look);
        cx.refresh_windows();
    }
    look.scheme.on_card
}

/// Тень и свет складок, размер в точках экрана и готовая картинка фона.
type Wall = ((Color, Color), (u32, u32), Arc<RenderImage>);

/// Фон ровно под размер окна, точка в точку. Пока окно тянут за край, показывается прежняя
/// картинка растянутой, новая рисуется, когда размер устоялся.
#[derive(Default)]
pub struct Backdrop {
    ready: Option<Wall>,
    wanted: Option<((u32, u32), Instant)>,
}

/// Сколько размер окна должен не меняться.
const SETTLE: Duration = Duration::from_millis(150);

fn picture((width, height): (u32, u32), mut rgba: Vec<u8>) -> Arc<RenderImage> {
    // GPUI ждёт порядок «синий, зелёный, красный».
    for p in rgba.as_chunks_mut::<4>().0 {
        p.swap(0, 2);
    }
    let pixels = image::RgbaImage::from_raw(width, height, rgba).expect("размер картинки посчитан из тех же чисел");
    Arc::new(RenderImage::new(smallvec::smallvec![image::Frame::new(pixels)]))
}

impl Backdrop {
    /// Освобождает картинку: стекло выключили.
    pub fn clear<V: 'static>(&mut self, window: &mut Window, cx: &mut Context<V>) {
        if let Some((.., old)) = self.ready.take() {
            cx.drop_image(old, Some(window));
        }
    }

    pub fn paint<V: 'static>(&mut self, scheme: &Scheme, window: &mut Window, cx: &mut Context<V>) -> impl IntoElement + use<V> {
        let (scale, screen) = (window.scale_factor(), window.viewport_size());
        let (w, h) = (f32::from(screen.width) * scale, f32::from(screen.height) * scale);
        let tall = (h * 1.12).max(w * 1.08 / wallpaper::ASPECT).ceil().max(64.0);
        let size = ((tall * wallpaper::ASPECT).ceil() as u32, tall as u32);
        if self.wanted.is_none_or(|(s, _)| s != size) {
            self.wanted = Some((size, Instant::now()));
            if self.ready.is_some() {
                cx.spawn(async move |this, cx| {
                    cx.background_executor().timer(SETTLE + Duration::from_millis(20)).await;
                    _ = this.update(cx, |_, cx| cx.notify());
                })
                .detach();
            }
        }
        let settled = self.wanted.is_some_and(|(_, since)| since.elapsed() >= SETTLE);
        if self.ready.as_ref().is_none_or(|(wall, at, _)| *wall != scheme.wall || (*at != size && settled)) {
            let new = picture(size, wallpaper::folds(size, scheme.dark, scheme.wall));
            if let Some((.., old)) = self.ready.replace((scheme.wall, size, new)) {
                cx.drop_image(old, Some(window));
            }
        }
        let image = self.ready.as_ref().map(|(.., i)| i.clone()).expect("картинка только что готова");
        canvas(
            |_, _, _| (),
            move |bounds, (), window, _| {
                let (iw, ih) = (size.0 as f32, size.1 as f32);
                let at = Rect::new(-((iw - w) * 0.6).round() / scale, -((ih - h) * 0.6).round() / scale, iw / scale, ih / scale);
                _ = window.paint_image(bounds, at.into(), Default::default(), image, 0, false);
            },
        )
        .absolute()
        .top_0()
        .left_0()
        .size_full()
    }
}
