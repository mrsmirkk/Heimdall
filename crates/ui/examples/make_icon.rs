//! Собирает `assets/icon/heimdall.ico`, `heimdall-256.png` и `heimdall-64.png` из SVG-исходников.
//!
//! `cargo run -p heimdall-ui --example make_icon`
//!
//! Кадры 16–24 px рисуются из `heimdall-small.svg` (толще руна, без её тени),
//! остальные — из `heimdall.svg`. Кадры хранятся в .ico как PNG (Windows Vista+).

use std::path::{Path, PathBuf};

use resvg::{tiny_skia, usvg};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const SMALL: [u32; 3] = [16, 20, 24];
const LARGE: [u32; 6] = [32, 40, 48, 64, 128, 256];

fn render(svg: &Path, size: u32) -> Result<Vec<u8>> {
    let text = std::fs::read_to_string(svg)?;
    let tree = usvg::Tree::from_str(&text, &usvg::Options::default())?;
    let mut pixmap = tiny_skia::Pixmap::new(size, size).ok_or(format!("размер {size}"))?;
    let scale = size as f32 / tree.size().width();
    resvg::render(&tree, tiny_skia::Transform::from_scale(scale, scale), &mut pixmap.as_mut());
    Ok(pixmap.encode_png()?)
}

/// ICO из PNG-кадров: ICONDIR, затем ICONDIRENTRY на кадр, затем данные.
fn ico(frames: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0, 0, 1, 0]);
    out.extend_from_slice(&(frames.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * frames.len() as u32;
    for (size, png) in frames {
        let dim = if *size >= 256 { 0 } else { *size as u8 };
        out.extend_from_slice(&[dim, dim, 0, 0]);
        out.extend_from_slice(&1u16.to_le_bytes()); // planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bpp
        out.extend_from_slice(&(png.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += png.len() as u32;
    }
    for (_, png) in frames {
        out.extend_from_slice(png);
    }
    out
}

fn main() -> Result<()> {
    let dir: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/icon");
    let mut frames = Vec::new();
    for size in SMALL {
        frames.push((size, render(&dir.join("heimdall-small.svg"), size)?));
    }
    for size in LARGE {
        frames.push((size, render(&dir.join("heimdall.svg"), size)?));
    }
    std::fs::write(dir.join("heimdall.ico"), ico(&frames))?;
    std::fs::write(dir.join("heimdall-256.png"), &frames.last().expect("кадры").1)?;
    // Логотип в боковом меню интерфейса.
    std::fs::write(dir.join("heimdall-64.png"), &frames.iter().find(|(s, _)| *s == 64).expect("кадр 64").1)?;
    println!("{} кадров → {}", frames.len(), dir.join("heimdall.ico").display());
    Ok(())
}
