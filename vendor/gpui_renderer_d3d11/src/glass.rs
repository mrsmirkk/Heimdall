//! Стекло: захват уже нарисованной части окна, её размытие и сами элементы (HEIMDALL).

use std::slice;

use anyhow::{Context, Result};
use gpui::{GlassParams, PaintSurface};
use windows::Win32::Graphics::{
    Direct3D::{D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST, D3D11_SRV_DIMENSION_TEXTURE2D},
    Direct3D11::*,
    Dxgi::Common::{DXGI_FORMAT, DXGI_FORMAT_R10G10B10A2_UNORM, DXGI_SAMPLE_DESC},
};

use crate::directx_renderer::{
    RENDER_TARGET_FORMAT, create_fragment_shader, create_vertex_shader,
    shader_resources::{ShaderModule, ShaderStage, shader_bytes},
};

/// Уровней размытия: каждый вдвое меньше предыдущего.
const LEVELS: u32 = 5;
/// Размер захвата кратен этому числу, чтобы все уровни делились нацело.
const ALIGN: u32 = 1 << LEVELS;
/// Насколько дальше своих границ стекло может заглянуть, в пикселях.
const REACH: f32 = 96.0;

/// Элемент стекла в том виде, в каком его читает шейдер.
#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct GlassInstance {
    bounds: [f32; 4],
    clip: [f32; 4],
    params: GlassParams,
}

impl GlassInstance {
    pub(crate) fn new(surface: &PaintSurface) -> Self {
        let edges = |b: &gpui::Bounds<gpui::ScaledPixels>| {
            [b.left().0, b.top().0, b.right().0, b.bottom().0]
        };
        Self {
            bounds: edges(&surface.bounds),
            clip: edges(&surface.content_mask.bounds),
            params: surface.glass,
        }
    }
}

/// Прямоугольник в пикселях: левый верхний угол и правый нижний.
type Area = [u32; 4];

/// Снимок окна под стеклом и его размытые уменьшенные копии.
pub(crate) struct Backdrop {
    size: (u32, u32),
    scene: ID3D11Texture2D,
    scene_view: Option<ID3D11ShaderResourceView>,
    blurred_view: Option<ID3D11ShaderResourceView>,
    levels: Vec<(
        Option<ID3D11RenderTargetView>,
        Option<ID3D11ShaderResourceView>,
    )>,
}

fn texture(
    device: &ID3D11Device,
    (width, height): (u32, u32),
    levels: u32,
    format: DXGI_FORMAT,
    bind: u32,
) -> Result<ID3D11Texture2D> {
    let desc = D3D11_TEXTURE2D_DESC {
        Width: width,
        Height: height,
        MipLevels: levels,
        ArraySize: 1,
        Format: format,
        SampleDesc: DXGI_SAMPLE_DESC {
            Count: 1,
            Quality: 0,
        },
        Usage: D3D11_USAGE_DEFAULT,
        BindFlags: bind,
        CPUAccessFlags: 0,
        MiscFlags: 0,
    };
    let mut out = None;
    unsafe { device.CreateTexture2D(&desc, None, Some(&mut out))? };
    out.context("creating a glass texture")
}

impl Backdrop {
    fn padded(width: u32, height: u32) -> (u32, u32) {
        (width.next_multiple_of(ALIGN), height.next_multiple_of(ALIGN))
    }

    pub(crate) fn fits(&self, width: u32, height: u32) -> bool {
        self.size == Self::padded(width, height)
    }

    pub(crate) fn new(device: &ID3D11Device, width: u32, height: u32) -> Result<Self> {
        let size = Self::padded(width, height);
        let read = D3D11_BIND_SHADER_RESOURCE.0 as u32;
        let scene = texture(device, size, 1, RENDER_TARGET_FORMAT, read)?;
        let mut scene_view = None;
        unsafe { device.CreateShaderResourceView(&scene, None, Some(&mut scene_view))? };

        let blurred = texture(
            device,
            (size.0 / 2, size.1 / 2),
            LEVELS,
            DXGI_FORMAT_R10G10B10A2_UNORM,
            read | D3D11_BIND_RENDER_TARGET.0 as u32,
        )?;
        let mut blurred_view = None;
        unsafe { device.CreateShaderResourceView(&blurred, None, Some(&mut blurred_view))? };
        let mut levels = Vec::new();
        for level in 0..LEVELS {
            let mut target = None;
            let desc = D3D11_RENDER_TARGET_VIEW_DESC {
                Format: DXGI_FORMAT_R10G10B10A2_UNORM,
                ViewDimension: D3D11_RTV_DIMENSION_TEXTURE2D,
                Anonymous: D3D11_RENDER_TARGET_VIEW_DESC_0 {
                    Texture2D: D3D11_TEX2D_RTV { MipSlice: level },
                },
            };
            unsafe { device.CreateRenderTargetView(&blurred, Some(&desc), Some(&mut target))? };
            let mut view = None;
            let desc = D3D11_SHADER_RESOURCE_VIEW_DESC {
                Format: DXGI_FORMAT_R10G10B10A2_UNORM,
                ViewDimension: D3D11_SRV_DIMENSION_TEXTURE2D,
                Anonymous: D3D11_SHADER_RESOURCE_VIEW_DESC_0 {
                    Texture2D: D3D11_TEX2D_SRV {
                        MostDetailedMip: level,
                        MipLevels: 1,
                    },
                },
            };
            unsafe { device.CreateShaderResourceView(&blurred, Some(&desc), Some(&mut view))? };
            levels.push((target, view));
        }
        Ok(Self {
            size,
            scene,
            scene_view,
            blurred_view,
            levels,
        })
    }

    /// Что читает шейдер стекла: снимок и размытые уровни.
    pub(crate) fn views(
        &self,
    ) -> (
        &Option<ID3D11ShaderResourceView>,
        &Option<ID3D11ShaderResourceView>,
    ) {
        (&self.scene_view, &self.blurred_view)
    }
}

pub(crate) struct Blur {
    vertex: ID3D11VertexShader,
    fragment: ID3D11PixelShader,
}

impl Blur {
    pub(crate) fn new(device: &ID3D11Device) -> Result<Self> {
        Ok(Self {
            vertex: create_vertex_shader(
                device,
                shader_bytes(ShaderModule::GlassBlur, ShaderStage::Vertex)?,
            )?,
            fragment: create_fragment_shader(
                device,
                shader_bytes(ShaderModule::GlassBlur, ShaderStage::Fragment)?,
            )?,
        })
    }

    /// Снимает с окна всё, что видно сквозь `surfaces`, и размывает. Цель рисования после этого
    /// надо вернуть на место.
    pub(crate) fn capture(
        &self,
        context: &ID3D11DeviceContext,
        sampler: &Option<ID3D11SamplerState>,
        target: &ID3D11Texture2D,
        window: (u32, u32),
        backdrop: &Backdrop,
        surfaces: &[PaintSurface],
    ) {
        for area in areas(surfaces, window) {
            let source = D3D11_BOX {
                left: area[0],
                top: area[1],
                front: 0,
                right: area[2].min(window.0),
                bottom: area[3].min(window.1),
                back: 1,
            };
            unsafe {
                context.CopySubresourceRegion(
                    &backdrop.scene,
                    0,
                    area[0],
                    area[1],
                    0,
                    target,
                    0,
                    Some(&source),
                );
                context.IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
                context.VSSetShader(&self.vertex, None);
                context.PSSetShader(&self.fragment, None);
                context.PSSetSamplers(0, Some(slice::from_ref(sampler)));
                context.OMSetBlendState(None, None, 0xFFFFFFFF);
            }
            let mut from = &backdrop.scene_view;
            for (level, (to, view)) in backdrop.levels.iter().enumerate() {
                let scale = 2u32 << level;
                let viewport = D3D11_VIEWPORT {
                    TopLeftX: (area[0] / scale) as f32,
                    TopLeftY: (area[1] / scale) as f32,
                    Width: ((area[2] - area[0]) / scale) as f32,
                    Height: ((area[3] - area[1]) / scale) as f32,
                    MinDepth: 0.0,
                    MaxDepth: 1.0,
                };
                unsafe {
                    context.PSSetShaderResources(0, Some(&[None]));
                    context.OMSetRenderTargets(Some(slice::from_ref(to)), None);
                    context.PSSetShaderResources(0, Some(slice::from_ref(from)));
                    context.RSSetViewports(Some(slice::from_ref(&viewport)));
                    context.Draw(3, 0);
                }
                from = view;
            }
            unsafe { context.PSSetShaderResources(0, Some(&[None])) };
        }
    }
}

/// Части окна, нужные элементам. Пересекающиеся объединяются, чтобы не размывать дважды.
fn areas(surfaces: &[PaintSurface], window: (u32, u32)) -> Vec<Area> {
    let (width, height) = Backdrop::padded(window.0, window.1);
    let mut out: Vec<Area> = Vec::new();
    for surface in surfaces {
        let g = &surface.glass;
        let clip = &surface.content_mask.bounds;
        let reach = REACH + g.blur;
        let low = |center: f32, half: f32, clip: f32| {
            ((center - half).max(clip) - reach).max(0.0) as u32 / ALIGN * ALIGN
        };
        let high = |center: f32, half: f32, clip: f32, limit: u32| {
            (((center + half).min(clip) + reach).max(0.0) as u32 + 1)
                .next_multiple_of(ALIGN)
                .min(limit)
        };
        let mut area = [
            low(g.center[0], g.half_size[0], clip.left().0),
            low(g.center[1], g.half_size[1], clip.top().0),
            high(g.center[0], g.half_size[0], clip.right().0, width),
            high(g.center[1], g.half_size[1], clip.bottom().0, height),
        ];
        if area[0] >= area[2] || area[1] >= area[3] {
            continue;
        }
        while let Some(i) = out.iter().position(|o| {
            o[0] < area[2] && area[0] < o[2] && o[1] < area[3] && area[1] < o[3]
        }) {
            let o = out.swap_remove(i);
            area = [
                o[0].min(area[0]),
                o[1].min(area[1]),
                o[2].max(area[2]),
                o[3].max(area[3]),
            ];
        }
        out.push(area);
    }
    out
}
