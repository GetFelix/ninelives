"""Build the Mission Control desktop app icon from the dark mark.

    python3 scripts/brand/app_icon.py          write the icon PNG(s)
    python3 scripts/brand/app_icon.py --check  exit 1 if any output differs

Outputs:
  tools/mission-control/package/icon-512.png   512x512 RGBA PNG for .deb & .dmg

The mark sits optically centred on an opaque NineLives Night squircle matching
macOS's 824/1024 icon geometry with a subtle elevation shadow and top rim
highlight, so the icon reads cleanly on both light and dark Docks and Linux
launchers instead of floating off-centre on a white fallback card.

Uses Python's standard library and scripts/brand/raster.py only, so the same
SVG produces byte-for-byte identical output anywhere.
"""
import argparse
import math
import pathlib
import struct
import sys
import zlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import raster  # noqa: E402
import splash  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCE = "docs/brand/mark-dark.svg"
ICON_512 = "tools/mission-control/package/icon-512.png"

# Apple macOS HIG squircle ratio: 824 / 1024 = 0.8046875.
TILE_RATIO = 824.0 / 1024.0
# Superellipse exponent (n = 5 closely matches Apple's continuous-corner squircle).
SQUIRCLE_N = 5.0
# Fraction of the squircle height occupied by the mark's solid bounding box.
MARK_FILL = 0.72

# Brand palette (docs/brand/README.md):
# Deep teal #0e2a3a, Night #0b1a24, Light teal #5fd3ef.
TOP_RGB = (0x12 / 255.0, 0x32 / 255.0, 0x45 / 255.0)
MID_RGB = (0x0B / 255.0, 0x1A / 255.0, 0x24 / 255.0)
BOT_RGB = (0x06 / 255.0, 0x10 / 255.0, 0x18 / 255.0)
GLOW_RGB = (0x17 / 255.0, 0x43 / 255.0, 0x58 / 255.0)
RIM_RGB = (0x7D / 255.0, 0xDF / 255.0, 0xF5 / 255.0)


def _squircle_norm(dx: float, dy: float, half: float) -> float:
    ax = abs(dx) / half
    ay = abs(dy) / half
    return (ax ** SQUIRCLE_N + ay ** SQUIRCLE_N) ** (1.0 / SQUIRCLE_N)


def _tile_alpha(x: float, y: float, cx: float, cy: float, half: float) -> float:
    """Anti-aliased squircle coverage via 4x4 subpixel sampling near the edge."""
    d = _squircle_norm(x - cx, y - cy, half)
    margin = 2.0 / half
    if d <= 1.0 - margin:
        return 1.0
    if d >= 1.0 + margin:
        return 0.0
    hits = 0
    for sy in (-0.375, -0.125, 0.125, 0.375):
        for sx in (-0.375, -0.125, 0.125, 0.375):
            if _squircle_norm((x + sx) - cx, (y + sy) - cy, half) <= 1.0:
                hits += 1
    return hits / 16.0


def _lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def _clamp01(v: float) -> float:
    return 0.0 if v < 0.0 else (1.0 if v > 1.0 else v)


def _byte(v: float) -> int:
    return min(255, max(0, math.floor(v * 255.0 + 0.5)))


def render_icon(svg_text: str, size: int) -> bytes:
    """Render a size x size RGBA PNG of the NineLives Mission Control icon."""
    x0, y0, x1, y1 = splash.content_box(svg_text)
    mark_h = y1 - y0
    tile = size * TILE_RATIO
    half = tile / 2.0
    cx = (size - 1) / 2.0
    cy = (size - 1) / 2.0

    # Centre the solid mark box inside the squircle with a slight optical
    # adjustment (-1% horizontal because the tail extends left of the wide head;
    # -0.8% vertical so the head sits comfortably balanced).
    scale = (tile * MARK_FILL) / mark_h
    dx = math.floor(size / 2.0 - scale * (x0 + x1) / 2.0 - tile * 0.014 + 0.5)
    dy = math.floor(size / 2.0 - scale * (y0 + y1) / 2.0 - tile * 0.008 + 0.5)
    mark = raster.Renderer(svg_text, scale, size, size, float(dx), float(dy)).render()

    shadow_cy = cy + size * 0.022
    shadow_half = half * 0.995
    shadow_spread = size * 0.036
    rim_width = max(1.5, size * 0.0035) / half

    rows = bytearray()
    for y in range(size):
        rows.append(0)  # PNG filter type 0 (None)
        yf = float(y)
        # Vertical position inside tile in [0, 1]
        ty = _clamp01((yf - (cy - half)) / tile)
        if ty < 0.45:
            t2 = ty / 0.45
            base_r = _lerp(TOP_RGB[0], MID_RGB[0], t2)
            base_g = _lerp(TOP_RGB[1], MID_RGB[1], t2)
            base_b = _lerp(TOP_RGB[2], MID_RGB[2], t2)
        else:
            t2 = (ty - 0.45) / 0.55
            base_r = _lerp(MID_RGB[0], BOT_RGB[0], t2)
            base_g = _lerp(MID_RGB[1], BOT_RGB[1], t2)
            base_b = _lerp(MID_RGB[2], BOT_RGB[2], t2)

        row_off = y * size
        for x in range(size):
            xf = float(x)
            ta = _tile_alpha(xf, yf, cx, cy, half)

            # Soft bottom-weighted ambient elevation shadow outside the squircle.
            sa = 0.0
            if ta < 1.0:
                sd = _squircle_norm(xf - cx, yf - shadow_cy, shadow_half)
                if sd <= 1.0:
                    sa = 0.22
                else:
                    dist_px = (sd - 1.0) * shadow_half
                    if dist_px < shadow_spread:
                        u = 1.0 - dist_px / shadow_spread
                        sa = 0.22 * u * u * (3.0 - 2.0 * u)

            if ta <= 0.0 and sa <= 0.0:
                rows += b"\x00\x00\x00\x00"
                continue

            if ta > 0.0:
                # Subtle radial glow behind the upper cat head.
                gx = (xf - cx) / (tile * 0.55)
                gy = (yf - (cy - tile * 0.10)) / (tile * 0.55)
                gr2 = gx * gx + gy * gy
                glow = max(0.0, 1.0 - gr2)
                glow = glow * glow * 0.42
                bg_r = _lerp(base_r, GLOW_RGB[0], glow)
                bg_g = _lerp(base_g, GLOW_RGB[1], glow)
                bg_b = _lerp(base_b, GLOW_RGB[2], glow)

                # Crisp luminous inner rim highlight so dark tiles separate cleanly.
                d = _squircle_norm(xf - cx, yf - cy, half)
                if d > 1.0 - rim_width and d <= 1.0:
                    rim_t = (d - (1.0 - rim_width)) / rim_width
                    rim_strength = (0.24 * (1.0 - ty) + 0.07 * ty) * (1.0 - 0.35 * rim_t)
                    bg_r = _lerp(bg_r, RIM_RGB[0], rim_strength)
                    bg_g = _lerp(bg_g, RIM_RGB[1], rim_strength)
                    bg_b = _lerp(bg_b, RIM_RGB[2], rim_strength)

                # Composite premultiplied mark over opaque tile.
                mr, mg, mb, ma = mark.px[row_off + x]
                tile_r = mr + bg_r * (1.0 - ma)
                tile_g = mg + bg_g * (1.0 - ma)
                tile_b = mb + bg_b * (1.0 - ma)

                # Composite tile (premultiplied by ta) over black shadow (alpha sa).
                out_a = ta + sa * (1.0 - ta)
                if out_a > 0.0:
                    out_r = (tile_r * ta) / out_a
                    out_g = (tile_g * ta) / out_a
                    out_b = (tile_b * ta) / out_a
                else:
                    out_r = out_g = out_b = 0.0
            else:
                out_r = out_g = out_b = 0.0
                out_a = sa

            rows.append(_byte(out_r))
            rows.append(_byte(out_g))
            rows.append(_byte(out_b))
            rows.append(_byte(out_a))

    return _encode_png_rgba(size, size, bytes(rows))


def _png_chunk(kind: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(kind + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)


def _encode_png_rgba(w: int, h: int, raw: bytes) -> bytes:
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    idat = zlib.compress(raw, level=9)
    return sig + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", idat) + _png_chunk(b"IEND", b"")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build Mission Control app icon from docs/brand/mark-dark.svg")
    ap.add_argument("--check", action="store_true", help="Exit 1 if the committed icon differs")
    args = ap.parse_args()

    svg_text = (ROOT / SOURCE).read_text(encoding="utf-8")
    png = render_icon(svg_text, 512)
    target = ROOT / ICON_512

    if args.check:
        if not target.exists() or target.read_bytes() != png:
            print(f"{ICON_512} is out of date; run: python3 scripts/brand/app_icon.py", file=sys.stderr)
            return 1
        return 0

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(png)
    print(f"wrote {ICON_512} ({len(png)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
