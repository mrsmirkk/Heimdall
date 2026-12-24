//! Фон: мягкие складки в цветах темы. Спокойные, но с переходами света, — иначе стеклу
//! нечего преломлять.

use std::sync::OnceLock;

use crate::pen::Color;

/// Отношение сторон картинки.
pub const ASPECT: f32 = 1.6;

fn smooth(a: f32, b: f32, x: f32) -> f32 {
    let t = ((x - a) / (b - a)).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

/// Псевдослучайное число 0..1 для точки: убирает полосы на плавных переходах.
fn noise(x: u32, y: u32) -> f32 {
    let mut n = x.wrapping_mul(374_761_393).wrapping_add(y.wrapping_mul(668_265_263));
    n = (n ^ (n >> 13)).wrapping_mul(1_274_126_177);
    ((n ^ (n >> 16)) & 0xFFFF) as f32 / 65535.0
}

/// Верхний край складки `k` на расстоянии `u` от левого края.
fn edge(k: f32, u: f32) -> f32 {
    0.20 + k * 0.17 + 0.15 * (u * 1.9 + k * 0.55 + 0.4).sin() + 0.05 * (u * 4.1 - k * 0.9).sin() - 0.10 * u
}

/// Освещённость точки, около 0..1: складки лежат одна на другой, у каждой светлый край и тень под ним.
fn light(u: f32, v: f32, soft: f32, lines: bool) -> f32 {
    let mut light = 0.42 - 0.22 * v;
    for k in 0..5 {
        let k = k as f32;
        let below = v - edge(k, u);
        let sheen = 0.55 + 0.45 * (u * 2.3 + k * 1.7).sin();
        let body = 0.30 - 0.035 * k + (0.16 + 0.40 * sheen) * (-below.max(0.0) * 7.5).exp();
        let shade = 1.0 - 0.38 * (below.min(0.0) * 15.0).exp();
        light = if below < 0.0 { light * shade } else { light + (body - light) * smooth(0.0, soft, below) };
    }
    if lines {
        let along = ((v - edge(1.5, u)) * 46.0).fract().mul_add(2.0, -1.0).abs();
        light += 0.16 * smooth(0.86, 0.98, along);
    }
    light
}

/// Место освещённости между цветами тени и света.
fn share(dark: bool, light: f32) -> f32 {
    if dark { light.clamp(0.0, 1.0) } else { smooth(-0.25, 0.85, light) }
}

/// Самая тёмная доля, средняя и самая светлая: по ним подбираются цвета текста.
pub fn spread(dark: bool) -> &'static (f32, f32, f32) {
    static BOTH: [OnceLock<(f32, f32, f32)>; 2] = [OnceLock::new(), OnceLock::new()];
    BOTH[usize::from(dark)].get_or_init(|| measure(dark))
}

fn measure(dark: bool) -> (f32, f32, f32) {
    let points = (0..100).flat_map(|y| (0..160).map(move |x| share(dark, light(x as f32 / 100.0, y as f32 / 100.0, 0.004, false))));
    let (lo, sum, hi) = points.fold((1.0_f32, 0.0, 0.0_f32), |(lo, sum, hi), t| (lo.min(t), sum + t, hi.max(t)));
    (lo, sum / 16000.0, hi)
}

/// Складки от цвета тени к цвету света. `lines` добавляет тонкие линии вдоль них: на них
/// искажение стекла видно лучше всего.
pub fn folds((w, h): (u32, u32), dark: bool, (low, high): (Color, Color), lines: bool) -> Vec<u8> {
    // Край складки — две точки экрана при любом размере.
    let soft = 2.0 / h as f32;
    let mut out = vec![255; (w * h * 4) as usize];
    let rows = h.div_ceil(std::thread::available_parallelism().map_or(4, |n| n.get() as u32));
    std::thread::scope(|scope| {
        for (part, bytes) in out.chunks_mut((rows * w * 4) as usize).enumerate() {
            scope.spawn(move || {
                for (i, pixel) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                    let (x, y) = (i as u32 % w, part as u32 * rows + i as u32 / w);
                    let light = light(x as f32 / h as f32, y as f32 / h as f32, soft, lines) + (noise(x, y) - 0.5) / 70.0;
                    let c = low.lerp(high, share(dark, light));
                    for (to, from) in pixel.iter_mut().zip([c.r, c.g, c.b]) {
                        *to = (from.clamp(0.0, 1.0) * 255.0) as u8;
                    }
                }
            });
        }
    });
    out
}
