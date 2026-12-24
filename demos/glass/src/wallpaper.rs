//! Фон: мягкие графитовые складки. Почти без цвета, но с переходами света, — иначе стеклу
//! нечего преломлять.

pub const SIZE: (u32, u32) = (1600, 1000);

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

/// `lines` добавляет тонкие линии вдоль складок: на них искажение стекла видно лучше всего.
pub fn folds(dark: bool, lines: bool) -> Vec<u8> {
    let (w, h) = SIZE;
    let mut out = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            let (u, v) = (x as f32 / h as f32, y as f32 / h as f32);
            // Освещённость 0..1: складки лежат одна на другой, у каждой светлый край и тень под ним.
            let mut light = 0.42 - 0.22 * v;
            for k in 0..5 {
                let k = k as f32;
                let below = v - edge(k, u);
                let sheen = 0.55 + 0.45 * (u * 2.3 + k * 1.7).sin();
                let body = 0.30 - 0.035 * k + (0.16 + 0.40 * sheen) * (-below.max(0.0) * 7.5).exp();
                let shade = 1.0 - 0.38 * (below.min(0.0) * 15.0).exp();
                light = if below < 0.0 { light * shade } else { light + (body - light) * smooth(0.0, 0.004, below) };
            }
            if lines {
                let along = ((v - edge(1.5, u)) * 46.0).fract().mul_add(2.0, -1.0).abs();
                light += 0.16 * smooth(0.86, 0.98, along);
            }
            light += (noise(x, y) - 0.5) / 70.0;
            // Чуть холодный серый, как у анодированного металла.
            let (low, high) = if dark { ([0.045, 0.048, 0.056], [0.44, 0.46, 0.50]) } else { ([0.70, 0.72, 0.75], [0.985, 0.988, 0.995]) };
            let t = if dark { light.clamp(0.0, 1.0) } else { smooth(-0.25, 0.85, light) };
            out.extend((0..3).map(|i| ((low[i] + (high[i] - low[i]) * t).clamp(0.0, 1.0) * 255.0) as u8));
            out.push(255);
        }
    }
    out
}
