#version 450
#extension GL_GOOGLE_include_directive : require
// One circle of the touch controls over what is already in the target. Each step mixes the colour under it towards
// white or black, so the whole circle is an affine map of that colour: under * color.a + color.rgb, which the
// pipeline's blend applies (source ONE, destination SRC_ALPHA; the target's alpha is kept).
#include "overlay.glsl"
layout(location = 0) in vec2 up;
layout(location = 1) flat in int index;
layout(location = 0) out vec4 color;

// Glyph `g` at q (cells: x 0..5 left to right, y 0..7 top to bottom): 1 inside a lit cell.
float glyph(uint g, vec2 q) {
    if (g == 0u || g >= 25u || q.x < 0.0 || q.y < 0.0 || q.x >= 5.0 || q.y >= 7.0) return 0.0;
    uint f = g * 7u + uint(q.y);
    uint row = ov.font[f >> 2u][f & 3u];
    return float((row >> (4u - uint(q.x))) & 1u);
}

float label(uint g1, uint g2, vec2 q) {
    return max(glyph(g1, q), glyph(g2, q - vec2(12.0, 0.0)));  // v3.51: was 7.0 — offset efektif di HP cuma ~0,57x nominal, jadi 12.0 supaya ZL/ZR/L3/R3 benar-benar ada celah (spec §2.5)
}

// v3.51 (branchless): add/mul dihitung TANPA cabang if/else (mask step, satu
// assignment terminal) — matematis IDENTIK dengan Opsi B v3.50 (disc = add a,
// mul 1-a; glyph = putih; ring = add min(1,3a), mul 1-min(1,3a)), tapi tanpa
// phi node lintas cabang d < s.z yang dicurigai menghilangkan `add` disc/ring
// di driver Mali-G57 (disc hitam, ring absen — spec §1.4/§1.5). Cabang
// `if (g1 != 0u)` dipertahankan (uniform per shape, tidak membuat phi
// per-fragmen untuk add/mul). x0 dua-glyph 6.0 -> 8.5 (spec §2.5).
// Alpha 0 with a label: the label alone, fully opaque (the FPS counter).
void main() {
    vec4 s = ov.shape[index];
    float id = floor(s.w * 0.25);
    float a = s.w - id * 4.0;
    vec2 v = vec2((up.x - s.x) * p.off.w, up.y - s.y);
    float d = length(v);
    if (d >= s.z + 0.005) discard;
    // Tanpa cabang untuk add/mul: mask 0/1 ganti if/else (phi).
    float inside = 1.0 - step(s.z, d);                        // 1 di dalam disc
    float ringMask = (1.0 - step(s.z + 0.005, d)) * step(s.z, d); // 1 di ring
    uint g1 = uint(id) & 31u, g2 = uint(id) >> 5u;
    float t1 = 0.0, t2 = 0.0;
    if (g1 != 0u) {
        vec2 q = v / (s.z * 0.1) + vec2(g2 != 0u ? 8.5 : 2.5, 3.5);  // v3.51: was 6.0
        float k = a > 0.0 ? min(1.0, a * 3.5) : 1.0;
        t1 = 0.6 * k * label(g1, g2, q - vec2(0.35));
        t2 = k * label(g1, g2, q);
    }
    t1 *= inside; t2 *= inside;   // glyph hanya di dalam disc
    float discA = a * inside;
    float ringT = min(1.0, a * 3.0) * ringMask;
    float mul = (1.0 - discA) * (1.0 - t1) * (1.0 - t2) * (1.0 - ringT);
    float add = discA * (1.0 - t1) * (1.0 - t2) * (1.0 - ringT)
              + t2 * (1.0 - ringT) + ringT;
    color = vec4(vec3(add), mul);
}
