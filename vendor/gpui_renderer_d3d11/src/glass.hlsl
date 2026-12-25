
/*
**              Glass (HEIMDALL)
**
** A port of the glass material of rust-glass 0.4.0, Copyright (c) 2026
** Mohammad Amara, used under the MIT license. One draw covers shadow, lens,
** face, edge and glow.
*/

struct Glass {
    // Left, top, right, bottom in pixels, shadow included.
    float4 bounds;
    float4 clip;

    float2 center;
    float2 half_size;
    float2 radius;
    float power;
    float ppp;
    float4 tint;

    float sideways;
    float corner_dispersion;
    float darkness;
    float tint_follow;

    float inner_amount;
    float inner_height;
    float outer_amount;
    float outer_height;

    float dispersion;
    float blur;
    float magnify;
    float opacity;

    float face_lo;
    float face_hi;
    float saturation;
    float light_bend;

    float rim;
    float rim_width;
    float dark_edge;
    float light_spill;

    float inner_glow;
    float inner_shadow;
    float brightness;
    float rim_base;

    float pinch;
    float pinch_width;
    float shadow;
    float shadow_radius;

    float shadow_y;
    float shadow_tint;
    float glow;
    float glow_radius;

    float2 glow_pos;
    float2 light;

    float3 face_shift;
    float clear_edge;
};

StructuredBuffer<Glass> glasses: register(t1);
// The scene so far is in t_sprite. This is the same picture blurred: level n
// is the scene at 1 / 2^(n + 1) of its size.
Texture2D<float4> t_blurred: register(t4);

struct GlassFragmentInput {
    float4 position: SV_Position;
    nointerpolation uint id: TEXCOORD0;
};

// The size of the captured scene, padded so that every level halves evenly.
float2 glass_texture_size() {
    return ceil(global_viewport_size / 32.0) * 32.0;
}

GlassFragmentInput glass_vertex(uint vertex_id: SV_VertexID, uint instance_id: SV_InstanceID) {
    uint id = batch_start_index + instance_id;
    Glass g = glasses[id];
    float2 lo = max(g.bounds.xy, g.clip.xy);
    float2 hi = max(min(g.bounds.zw, g.clip.zw), lo);
    float2 unit_vertex = float2(float(vertex_id & 1u), 0.5 * float(vertex_id & 2u));
    GlassFragmentInput output;
    output.position = to_device_position_impl(lerp(lo, hi, unit_vertex));
    output.id = id;
    return output;
}

// Signed distance and outward normal of a rounded rectangle with continuous
// curvature corners (a superellipse of exponent `n`).
float3 glass_squircle(float2 p, float2 half_size, float2 r_in, float n) {
    float2 r = max(min(r_in, half_size), float2(0.001, 0.001));
    float2 s = float2(p.x >= 0.0 ? 1.0 : -1.0, p.y >= 0.0 ? 1.0 : -1.0);
    float2 q = abs(p) - (half_size - r);
    if (q.x > 0.0 && q.y > 0.0) {
        float2 u = max(q / r, float2(1e-5, 1e-5));
        float l = pow(pow(u.x, n) + pow(u.y, n), 1.0 / n);
        float k = pow(max(l, 1e-5), 1.0 - n);
        float2 g = float2(pow(u.x, n - 1.0), pow(u.y, n - 1.0)) * k / r;
        float gl = max(length(g), 1e-5);
        return float3((l - 1.0) / gl, s * g / gl);
    }
    float2 e = q - r;
    if (e.x > e.y) {
        return float3(e.x, s.x, 0.0);
    }
    return float3(e.y, 0.0, s.y);
}

float glass_luma(float3 c) {
    return dot(c, float3(0.299, 0.587, 0.114));
}

float3 glass_vibrance(float3 c, float s) {
    return max(lerp(glass_luma(c).xxx, c, s), float3(0.0, 0.0, 0.0));
}

// Profile of a quarter circle bevel: 1 at the rim, falling steeply to 0 at the
// end of the curved part.
float glass_bevel(float t) {
    float u = 1.0 - saturate(t);
    return 1.0 - sqrt(max(1.0 - u * u, 0.0));
}

// Displacement along the outward normal at `depth` pixels below the outline.
float glass_lens(Glass g, float depth, float side, float w) {
    float wide = clamp(1.0 + 1.5 * w, 0.4, 3.0);
    float d = g.outer_amount * glass_bevel(depth / max(g.outer_height, 0.5))
        - g.inner_amount * lerp(1.0, side, g.sideways) * glass_bevel(depth / max(g.inner_height * wide, 0.5));
    if (g.pinch > 0.0) {
        float h = sin(M_PI_F * saturate(depth / max(g.pinch_width, 1.0)));
        d += g.pinch * (1.0 + 0.3 * w) * lerp(1.0, 1.0 - side, g.sideways) * h * h;
    }
    return d;
}

float glass_gauss(float x) {
    return exp(-x * x);
}

float3 glass_tap(float2 uv, float level) {
    if (level < 0.5) {
        return t_sprite.SampleLevel(s_sprite, uv, 0.0).rgb;
    }
    return t_blurred.SampleLevel(s_sprite, uv, level - 1.0).rgb;
}

float3 glass_bicubic(float2 uv, float level) {
    float2 dim = glass_texture_size() / exp2(level);
    float2 x = uv * dim - 0.5;
    float2 f = frac(x);
    float2 i = floor(x);
    float2 w0 = (1.0 - f) * (1.0 - f) * (1.0 - f) / 6.0;
    float2 w1 = (4.0 - 6.0 * f * f + 3.0 * f * f * f) / 6.0;
    float2 w3 = f * f * f / 6.0;
    float2 w2 = 1.0 - w0 - w1 - w3;
    float2 g0 = w0 + w1;
    float2 g1 = w2 + w3;
    float2 h0 = (i - 0.5 + w1 / g0) / dim;
    float2 h1 = (i + 1.5 + w3 / g1) / dim;
    float3 a = glass_tap(float2(h0.x, h0.y), level);
    float3 b = glass_tap(float2(h1.x, h0.y), level);
    float3 c = glass_tap(float2(h0.x, h1.y), level);
    float3 d = glass_tap(float2(h1.x, h1.y), level);
    return lerp(lerp(d, c, g0.x), lerp(b, a, g0.x), g0.y);
}

// The scene at pixel `p`, blurred with a radius of about `r` pixels.
float3 glass_backdrop(float2 p, float r) {
    float2 q = clamp(p, float2(0.5, 0.5), global_viewport_size - 0.5);
    float2 uv = q / glass_texture_size();
    if (r < 0.35) {
        return glass_tap(uv, 0.0);
    }
    float lod = clamp(log2(1.0 + r * 0.75), 0.0, 5.0);
    float l0 = floor(lod);
    float3 a = glass_bicubic(uv, l0);
    if (lod - l0 < 0.02) {
        return a;
    }
    float3 first = a;
    if (l0 < 0.5) {
        first = glass_tap(uv, 0.0);
    }
    return lerp(first, glass_bicubic(uv, min(l0 + 1.0, 5.0)), lod - l0);
}

// Cheaper version for very soft lookups: one level only.
float3 glass_backdrop_wide(float2 p, float r) {
    float2 q = clamp(p, float2(0.5, 0.5), global_viewport_size - 0.5);
    float lod = clamp(round(log2(1.0 + r * 0.75)), 0.0, 5.0);
    return glass_bicubic(q / glass_texture_size(), lod);
}

float4 glass_fragment(GlassFragmentInput input): SV_Target {
    Glass g = glasses[input.id];
    float2 p = input.position.xy;
    float3 field = glass_squircle(p - g.center, g.half_size, g.radius, g.power);
    float d = field.x;
    float2 n = field.yz / max(length(field.yz), 1e-4);
    float half_min = min(g.half_size.x, g.half_size.y);
    float coverage = smoothstep(0.72, -0.72, d);

    // Shadow, under the glass and tinted by the light that passed through it.
    float4 under = float4(0.0, 0.0, 0.0, 0.0);
    [branch] if (coverage < 1.0 && g.shadow > 0.001) {
        float ds = glass_squircle(p - float2(0.0, g.shadow_y) - g.center, g.half_size, g.radius, g.power).x;
        float soft = 1.0 / (1.0 + exp(ds / (g.shadow_radius * 0.38)));
        float contact = exp(-max(d, 0.0) / (1.2 * g.ppp)) * min(g.dark_edge, 0.3) * 0.30;
        float a = saturate(g.shadow * soft + contact * g.opacity);
        float3 rgb = float3(0.0, 0.0, 0.0);
        if (g.shadow_tint > 0.0 && a > 0.004) {
            // Light that crossed the body: from the middle, widely spread.
            float2 q = p - n * (max(d, 0.0) + half_min * 0.95);
            float spread_px = max(half_min * 1.6, 10.0 * g.ppp);
            float3 bg = glass_vibrance(glass_backdrop_wide(lerp(q, g.center, 0.55), spread_px), 2.4);
            rgb = min(bg * bg * 1.05, float3(1.0, 1.0, 1.0)) * g.shadow_tint;
        }
        under = float4(rgb * a, a);
    }

    float4 result = under;
    [branch] if (coverage > 0.0) {
        float depth = max(-d, 0.0);
        float op = g.opacity;

        // Virtual light in element space.
        float cb = cos(g.light_bend);
        float sb = sin(g.light_bend);
        float2 light = float2(g.light.x * cb - g.light.y * sb, g.light.x * sb + g.light.y * cb);
        float facing = dot(n, light);
        float near_side = max(facing, 0.0);
        float far_side = max(-facing, 0.0);

        // Lens. Dispersion flips on the far side, where light leaves the body.
        float even = lerp(1.0, -0.55, smoothstep(0.0, 0.5, far_side));
        float dispersion = g.dispersion * even * (1.0 - g.corner_dispersion);
        float corner = g.dispersion * 2.0 * n.x * n.y * g.corner_dispersion;
        float2 base = g.center + (p - g.center) / max(g.magnify, 0.05);
        float side = n.x * n.x * n.x * n.x;
        float shift = glass_lens(g, depth, side, 0.0);
        // How many backdrop pixels one screen pixel covers along the normal.
        float foot = abs(1.0 - glass_lens(g, depth + 0.5, side, 0.0) + glass_lens(g, max(depth - 0.5, 0.0), side, 0.0));
        // The rim of real glass stays clearer than its body.
        float blur = g.blur * lerp(0.45 * (1.0 - g.clear_edge), 1.0, smoothstep(0.0, max(g.inner_height, 1.0), depth));

        float3 c;
        float spread = abs(shift * dispersion) + abs(corner) * 4.0 * step(depth, max(g.pinch_width, g.inner_height));
        [branch] if (blur < 3.0 && (spread > 0.35 || foot > 1.3)) {
            float3 sum = float3(0.0, 0.0, 0.0);
            float3 wsum = float3(0.0, 0.0, 0.0);
            float rr = max(blur < 1.2 ? 0.0 : blur, min(foot * 0.09, 2.0));
            [loop] for (int i = 0; i < 8; i++) {
                float t = (float(i) + 0.5) / 8.0;
                // Wavelength and sub pixel depth run through different orders.
                float sub = (fmod(float(i) * 5.0 + 2.0, 8.0) + 0.5) / 8.0 - 0.5;
                float3 w = max(1.0 - abs(t.xxx - float3(0.0, 0.5, 1.0)) * 1.9, float3(0.0, 0.0, 0.0));
                float hue = 1.0 - 2.0 * t;
                float k = glass_lens(g, max(depth + sub, 0.0), side, corner * hue) * (1.0 + dispersion * hue) - sub;
                sum += glass_backdrop(base + n * k, rr) * w;
                wsum += w;
            }
            c = sum / wsum;
        } else {
            blur = max(blur, min((foot - 1.0) * 0.4, 6.0));
            if (spread > 0.35) {
                c.r = glass_backdrop(base + n * shift * (1.0 + dispersion), blur).r;
                c.g = glass_backdrop(base + n * shift, blur).g;
                c.b = glass_backdrop(base + n * shift * (1.0 - dispersion), blur).b;
            } else {
                c = glass_backdrop(base + n * shift, blur);
            }
        }

        // Light from the wider surroundings spills onto the edge.
        if (g.light_spill > 0.0) {
            float e = g.light_spill * (1.0 - 0.5 * g.darkness) * exp(-depth / max(g.inner_height * 0.8, 1.0));
            [branch] if (e > 0.008) {
                float2 q = p + n * (g.inner_height * 0.8 + 6.0 * g.ppp);
                c = lerp(c, glass_vibrance(glass_backdrop_wide(q, 14.0 * g.ppp), 1.5), e);
            }
        }

        // Face: vibrancy, range compression, tint.
        c = glass_vibrance(c, lerp(1.0, g.saturation, op));
        float lum = glass_luma(c);
        float lo = lerp(0.0, g.face_lo, op);
        float hi = lerp(1.0, g.face_hi, op);
        c = saturate(lo + c * (hi - lo) + g.face_shift * op);

        float ta = g.tint.a * op;
        if (ta > 0.0) {
            // Colored glass keeps its hue but follows the brightness behind it.
            float3 toned = g.tint.rgb * (0.86 + 0.26 * lum) + 0.05 * lum;
            c = lerp(c, lerp(g.tint.rgb, toned, g.tint_follow), ta);
        }

        // Directional light. The near side gets a soft shade, the far side the
        // light that was focused through the body.
        float body = max(min(half_min * 0.95, 34.0 * g.ppp), 1.0);
        float e = 1.0 - smoothstep(0.0, body, depth);
        c = c * (1.0 - g.inner_shadow * e * e * near_side * op);
        c = lerp(c, float3(1.0, 1.0, 1.0), g.inner_glow * e * e * far_side * op);

        // Dark line just inside the outline, then the specular rim on top.
        float sd = -d;
        float edge = glass_gauss(max(sd - 0.18 * g.ppp, 0.0) / max(0.40 * g.ppp, 0.7));
        [branch] if (edge > 0.01 && g.dark_edge > 0.0) {
            float2 q = lerp(p - n * half_min, g.center, 0.8);
            float3 body_c = glass_vibrance(glass_backdrop_wide(q, max(half_min * 0.85, 6.0 * g.ppp)), 10.0);
            float k = g.dark_edge * edge * op * (1.0 - 0.92 * smoothstep(0.1, 0.8, far_side));
            c = lerp(c, body_c * 0.5, k);
        }
        // The end of the glass: a soft band where the surface curves away.
        float band_w = max(min(g.inner_height * 0.55, half_min * 0.5), 2.0 * g.ppp);
        float band = 1.0 - smoothstep(0.0, band_w, depth);
        c = lerp(c, g.darkness.xxx, band * band * lerp(0.05, 0.0, g.darkness) * op);

        // The specular rim: a fine line that fades softly into the body.
        float rw = max(g.rim_width, 0.9);
        float rim_line = glass_gauss((sd - rw * 0.55) / (rw * 0.68));
        float soft = exp(-max(sd, 0.0) / (rw * 3.2));
        float profile = 0.55 * rim_line + 0.45 * soft * (1.0 - 0.5 * g.darkness);
        float halo = exp(-depth / max(2.0 * g.ppp, 0.8)) * min(g.inner_glow * 2.4, 0.6) * smoothstep(0.0, 0.5, far_side);
        float dir = (1.0 - 0.9 * g.dark_edge) * pow(near_side, 1.6) + pow(far_side, 1.2);
        float key = g.rim_base + (1.0 - g.rim_base) * min(dir, 1.0);
        float3 rim_rgb = lerp(float3(1.0, 1.0, 1.0), min(glass_vibrance(c, 1.4) * 1.5 + 0.15, float3(1.0, 1.0, 1.0)), 0.25);
        float rim_a = saturate(g.rim * (key * profile + dir * halo)) * op;
        c = lerp(c, rim_rgb, rim_a);

        c = lerp(c, float3(1.0, 1.0, 1.0), g.brightness * op);

        // Press light: spreads from the touch through the body and catches
        // the rim nearby.
        if (g.glow > 0.001) {
            float2 q = (p - g.glow_pos) / max(g.glow_radius, 1.0);
            float w = g.glow * exp(-dot(q, q) * 1.6);
            c = lerp(c, float3(1.0, 1.0, 1.0), saturate(w * lerp(0.42, 0.30, g.darkness) + w * profile * 0.6) * op);
        }

        // The window has 8 bits per channel: a little noise hides the steps
        // in the smooth inside.
        float noise = frac(52.9829189 * frac(dot(p, float2(0.06711056, 0.00583715)))) - 0.5;
        c += noise / 255.0;

        float a = coverage * smoothstep(0.0, 0.25, op);
        result = float4(saturate(c) * a, a) + under * (1.0 - a);
    }
    return result;
}

// One step of the blur: draws a level from the one above it (tent filter).

struct GlassBlurInput {
    float4 position: SV_Position;
};

GlassBlurInput glass_blur_vertex(uint vertex_id: SV_VertexID) {
    float2 c = float2(float((vertex_id << 1u) & 2u), float(vertex_id & 2u));
    GlassBlurInput output;
    output.position = float4(c * 2.0 - 1.0, 0.0, 1.0);
    return output;
}

float4 glass_blur_fragment(GlassBlurInput input): SV_Target {
    float2 dim;
    t_sprite.GetDimensions(dim.x, dim.y);
    float2 px = 1.0 / dim;
    // Outside the window the captured texture is empty: repeat the edge.
    float2 last = global_viewport_size / glass_texture_size() - 0.5 * px;
    float2 uv = input.position.xy * 2.0 * px;
    float4 c = t_sprite.SampleLevel(s_sprite, min(uv, last), 0.0) * 4.0;
    c += t_sprite.SampleLevel(s_sprite, min(uv + px * float2(-1.0, -1.0), last), 0.0);
    c += t_sprite.SampleLevel(s_sprite, min(uv + px * float2(1.0, -1.0), last), 0.0);
    c += t_sprite.SampleLevel(s_sprite, min(uv + px * float2(-1.0, 1.0), last), 0.0);
    c += t_sprite.SampleLevel(s_sprite, min(uv + px * float2(1.0, 1.0), last), 0.0);
    return c / 8.0;
}
