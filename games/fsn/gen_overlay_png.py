#!/usr/bin/env python3
"""v3.54 — Gamepad PNG generator (design C, approved by Teguh 2026-11-13).

Draws the 18 gamepad button PNGs from scratch with PIL (no Eden/Yuzu assets,
no AI images — code-drawn so circles are exactly round and letters are clean)
and emits the embedded-PNG header the native side decodes at startup.

Design C (matches ~/workspace/gamepad-design-options/design-c-merah-fate.png):
  - 256x256 RGBA per PNG, corners MUST stay transparent (alpha 0) — the v3.52
    square bug was paint outside the disc; PIL only paints inside the ellipse.
  - Disc: RGB (24, 24, 28), alpha 225. Ring: red (180, 0, 20, 255), 4px thick
    at the disc edge. Letters: white (255, 255, 255, 255), DejaVu Sans Bold,
    anti-aliased via 4x supersampling + LANCZOS downscale (NOT the old 5x7 bitmap glyphs).
  - Stick outer: same disc + red ring, no letter. Knob: full disc (58, 58, 64, 255), no ring.
  - ZL/ZR/L3/R3: TWO letters at normal full width (like the preview) — never squeezed
    to half width like the old v303 two-glyph textures.
  - v3.54: 10 FPS digit PNGs (0-9): white bold digit, centered, NO disc, NO ring,
    fully transparent background. Same 256x256 size so the same upload path
    (with the v3.54 row flip) serves them; this kills the white-corner bug
    behind the digits (v3.52/v3.53), because no texture is baked from code
    any more (v303_make_tex deleted).
  - v3.54 row-flip hash rule: rgba_fnv1a is the FNV-1a of the RGBA pixels
    AFTER a vertical flip — i.e. exactly the buffer the native side uploads
    to GL (bottom row first). The embedded PNG bytes stay verbatim = the PNG
    source files; only the hash input is flipped, never the file bytes.

Outputs:
  - android/res/drawable/btn_*.png   (28 files: 18 buttons + 10 digits; the editor
                                      loads the SAME button files via BitmapFactory)
  - runtime/src/overlay_png_data.h   (embedded PNG bytes + FNV-1a of the decoded RGBA
                                      AFTER the vertical flip (GL upload order), so the
                                      native side can prove loaded pixels == PNG pixels)

Deterministic: same input -> same bytes (PIL writes no timestamps). Run twice and
compare hashes to confirm. Called by android/build_fsn_apk.sh before the cmake build.
"""
import hashlib
import os
import sys

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DRAWABLE = os.path.join(ROOT, "android", "res", "drawable")
HEADER = os.path.join(ROOT, "runtime", "src", "overlay_png_data.h")
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"

SIZE = 256
SS = 4  # supersampling
DISC = (24, 24, 28, 225)
RING = (180, 0, 20, 255)
RING_W = 4  # px at 256 scale
KNOB = (58, 58, 64, 255)
WHITE = (255, 255, 255, 255)


def font(sz):
    return ImageFont.truetype(FONT, int(sz * SS))


def fnv1a(data: bytes) -> int:
    h = 2166136261
    for b in data:
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def draw_button(label=None, label_size=124, arrow=None):
    """One 256x256 button PNG: disc + red ring (+ white letter or white arrow)."""
    img = Image.new("RGBA", (SIZE * SS, SIZE * SS), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    r = 124 * SS
    cx = cy = 128 * SS
    d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=DISC)
    d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=RING, width=RING_W * SS)
    if label:
        d.text((cx, cy), label, font=font(label_size), fill=WHITE, anchor="mm")
    if arrow:
        s = 0.45 * 124 * SS
        if arrow == "up":
            pts = [(cx, cy - s), (cx - s, cy + s * 0.7), (cx + s, cy + s * 0.7)]
        elif arrow == "down":
            pts = [(cx, cy + s), (cx - s, cy - s * 0.7), (cx + s, cy - s * 0.7)]
        elif arrow == "left":
            pts = [(cx - s, cy), (cx + s * 0.7, cy - s), (cx + s * 0.7, cy + s)]
        else:
            pts = [(cx + s, cy), (cx - s * 0.7, cy - s), (cx - s * 0.7, cy + s)]
        d.polygon(pts, fill=WHITE)
    return img.resize((SIZE, SIZE), Image.LANCZOS)


def draw_plain(disc, ring=True):
    """Disc with no letter (stick outer) or a full disc (knob)."""
    img = Image.new("RGBA", (SIZE * SS, SIZE * SS), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    r = 124 * SS
    cx = cy = 128 * SS
    d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=disc)
    if ring:
        d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=RING, width=RING_W * SS)
    return img.resize((SIZE, SIZE), Image.LANCZOS)


def draw_digit(digit):
    """One 256x256 FPS digit PNG: white bold digit, centered, no disc, no ring,
    fully transparent background (the digit quad has no white corners any more)."""
    img = Image.new("RGBA", (SIZE * SS, SIZE * SS), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.text((128 * SS, 128 * SS), digit, font=font(200), fill=WHITE, anchor="mm")
    return img.resize((SIZE, SIZE), Image.LANCZOS)


# name -> (image, C identifier). Label sizes follow the preview proportions
# (single letter font ~= disc radius; double letters ~0.85x; +/- are small
# glyphs so they need a bigger font to look the same size as the letters).
SPECS = [
    ("btn_a", draw_button("A", 124)),
    ("btn_b", draw_button("B", 124)),
    ("btn_x", draw_button("X", 124)),
    ("btn_y", draw_button("Y", 124)),
    ("btn_l", draw_button("L", 124)),
    ("btn_r", draw_button("R", 124)),
    ("btn_zl", draw_button("ZL", 105)),
    ("btn_zr", draw_button("ZR", 105)),
    ("btn_l3", draw_button("L3", 103)),
    ("btn_r3", draw_button("R3", 103)),
    ("btn_plus", draw_button("+", 179)),
    ("btn_minus", draw_button("\u2212", 179)),
    ("btn_up", draw_button(arrow="up")),
    ("btn_down", draw_button(arrow="down")),
    ("btn_left", draw_button(arrow="left")),
    ("btn_right", draw_button(arrow="right")),
    ("btn_stick_outer", draw_plain(DISC, ring=True)),
    ("btn_stick_knob", draw_plain(KNOB, ring=False)),
] + [("btn_digit_%d" % d, draw_digit(str(d))) for d in range(10)]


def close(px, expected):
    # LANCZOS downscale can shift a channel by 1 LSB; allow +-1.
    return all(abs(a - b) <= 1 for a, b in zip(px, expected))


def white_bbox(img):
    """Bounding box of white letter/arrow pixels (ring is red, disc is dark,
    so white pixels are only the label). Used to prove ZL/ZR letters are
    full-width, not squeezed like the old v303 two-glyph textures."""
    px = img.load()
    xs, ys = [], []
    for y in range(SIZE):
        for x in range(SIZE):
            r, g, b, a = px[x, y]
            if a == 255 and r >= 240 and g >= 240 and b >= 240:
                xs.append(x)
                ys.append(y)
    if not xs:
        return None
    return min(xs), min(ys), max(xs), max(ys)


def main():
    os.makedirs(DRAWABLE, exist_ok=True)
    header_entries = []
    print("v3.54 overlay PNG generator (design C + FPS digits)")
    for name, img in SPECS:
        assert img.size == (SIZE, SIZE) and img.mode == "RGBA", name
        path = os.path.join(DRAWABLE, name + ".png")
        img.save(path, "PNG")
        # v3.54: the native side flips rows vertically after decode (GL wants
        # bottom row first), so expect= is the FNV of the FLIPPED buffer — the
        # bytes the GPU actually sees. The PNG file bytes are NOT flipped.
        raw = img.transpose(Image.FLIP_TOP_BOTTOM).tobytes()
        h = fnv1a(raw)
        with open(path, "rb") as f:
            png_bytes = f.read()
        # --- self-checks (fail loudly, never ship a bad asset) ---
        px = img.load()
        for (x, y) in [(0, 0), (0, 255), (255, 0), (255, 255)]:
            assert px[x, y][3] == 0, "%s corner (%d,%d) alpha=%d (must be 0)" % (name, x, y, px[x, y][3])
        bb = white_bbox(img)
        if name.startswith("btn_digit_"):
            # No disc, no ring: the background must be fully transparent, and
            # the glyph must be a single centered digit of sane size.
            assert px[128, 40][3] == 0, "%s (128,40) not transparent: %s" % (name, px[128, 40])
            assert bb is not None and 40 <= (bb[2] - bb[0]) <= 170 and 100 <= (bb[3] - bb[1]) <= 200, \
                "%s digit bbox %s (want a centered digit ~40-170px wide, 100-200px tall)" % (name, bb)
        else:
            # (128,40) is inside the disc but above the letter/arrow, so it must be disc/knob color.
            assert close(px[128, 40], DISC) or close(px[128, 40], KNOB), \
                "%s (128,40) not disc/knob: %s" % (name, px[128, 40])
            if name != "btn_stick_knob":
                # Ring pixel 1px below the disc top edge: LANCZOS ringing can overshoot by ~2 here.
                assert all(abs(a - b) <= 3 for a, b in zip(px[128, 5], RING)), \
                    "%s top ring not red: %s" % (name, px[128, 5])
            if name in ("btn_zl", "btn_zr", "btn_l3", "btn_r3"):
                assert bb is not None and (bb[2] - bb[0]) >= 110, \
                    "%s letter bbox width %s (two letters must be full-width, >=110px)" % (name, bb)
        print("  %-18s %6d bytes  rgba_fnv1a=0x%08x  letter_bbox=%s" %
              (name + ".png", len(png_bytes), h, bb))
        header_entries.append((name, png_bytes, h))

    # --- emit runtime/src/overlay_png_data.h (embedded PNG bytes) ---
    lines = []
    lines.append("// Generated by games/fsn/gen_overlay_png.py (design C, v3.54) — DO NOT EDIT BY HAND.")
    lines.append("// The 28 overlay PNGs (18 gamepad buttons + 10 FPS digits) as embedded bytes;")
    lines.append("// the native side decodes them at startup with the vendored minimal PNG decoder")
    lines.append("// (runtime/src/png_mini.cpp), flips the rows vertically (GL upload order,")
    lines.append("// bottom row first — v3.54 fix for the v3.53 upside-down buttons), then hashes.")
    lines.append("// rgba_fnv1a is the FNV-1a of the PIL-decoded RGBA AFTER that vertical flip;")
    lines.append("// the native upload logs the same hash over its flipped buffer, proving loaded == PNG.")
    lines.append("#pragma once")
    lines.append("#include <cstddef>")
    lines.append("#include <cstdint>")
    lines.append("")
    lines.append("struct OverlayPng {")
    lines.append("    const char* name;")
    lines.append("    const unsigned char* bytes;")
    lines.append("    std::size_t len;")
    lines.append("    uint32_t rgba_fnv1a;")
    lines.append("};")
    lines.append("")
    for name, png_bytes, h in header_entries:
        ident = "kPng" + "".join(p.title() for p in name.split("_"))
        lines.append("static const unsigned char %s[] = {" % ident)
        for i in range(0, len(png_bytes), 16):
            chunk = png_bytes[i:i + 16]
            lines.append("    " + ",".join("0x%02x" % b for b in chunk) + ",")
        lines.append("};")
        lines.append('static const OverlayPng kOverlayPng%s = {"%s", %s, sizeof(%s), 0x%08xu};' %
                     ("".join(p.title() for p in name.split("_")), name, ident, ident, h))
        lines.append("")
    with open(HEADER, "w") as f:
        f.write("\n".join(lines))
    print("wrote %s (%d bytes)" % (HEADER, os.path.getsize(HEADER)))
    print("OK: 28 PNGs + header")


if __name__ == "__main__":
    main()
