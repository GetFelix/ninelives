"""Build the boot splash and the console banner's mark from the dark mark.

    python3 scripts/brand/splash.py          write the three outputs
    python3 scripts/brand/splash.py --check  exit 1 if any output differs

Outputs (see docs/brand/README.md, "Boot"):

  boot/splash.bmp            the image the EFI stub shows while the UKI boots
  boot/splash.toml           its size and SHA-256, which check_image.py enforces
  init/src/banner/mark.rs    the mark in braille for init's console banner

The splash is 480 x 480 pixels, 24 bits per pixel, uncompressed, with no
metadata. The systemd stub paints the screen black, then draws the BMP
centred and unscaled, and draws nothing at all if the BMP is larger than the
display mode. 480 fits every mode down to 640 x 480. The mark sits on a
Night disc that fades to exact black at the edge, so there is no visible box
on any screen size.

The drawing is done by raster.py from the committed SVG, with Python's
standard library only, so the same inputs give the same bytes anywhere.
"""
import argparse
import hashlib
import math
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import raster  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCE = "docs/brand/mark-dark.svg"
BMP = "boot/splash.bmp"
TOML = "boot/splash.toml"
MARK_RS = "init/src/banner/mark.rs"

SIZE = 480  # pixels, square; see the module docstring for why
SCALE = 1.25  # device pixels per SVG unit: the mark is about 180 x 275 pixels
NIGHT = (0x0B, 0x1A, 0x24)
FLAT = 160  # the disc is flat Night out to this radius in pixels
EDGE = SIZE // 2  # and fades to black by this one

ART_SCALE = 0.23  # braille dots per SVG unit: 17 columns by 13 rows


def content_box(svg_text: str) -> tuple[float, float, float, float]:
    """The bounding box of every solid shape in the mark, in SVG units.
    The viewBox has margins and the mark is not centred in it, so the
    splash centres this box instead."""
    r = raster.Renderer(svg_text, 1.0, 1, 1)
    polys = []
    for el in r.root.iter():
        tag = el.tag[len(raster.SVG_NS):]
        if tag in ("path", "circle", "ellipse") and el.get("fill") != "none":
            polys += r.shape(el, tag)[0]
    return raster.bbox(polys)


def offset(svg_text: str, scale: float, w: int, h: int) -> tuple[float, float]:
    x0, y0, x1, y1 = content_box(svg_text)
    # Whole pixels, so the mark's edges land the same way on every axis.
    dx = math.floor(w / 2 - scale * (x0 + x1) / 2 + 0.5)
    dy = math.floor(h / 2 - scale * (y0 + y1) / 2 + 0.5)
    return float(dx), float(dy)


def background(x: int, y: int) -> float:
    """How much Night shows at this pixel: 1 inside FLAT, 0 at EDGE and
    beyond, smoothstep between."""
    c = (SIZE - 1) / 2
    ex, ey = x - c, y - c
    r = math.sqrt(ex * ex + ey * ey)
    if r <= FLAT:
        return 1.0
    if r >= EDGE:
        return 0.0
    t = (EDGE - r) / (EDGE - FLAT)
    return t * t * (3 - 2 * t)


def byte(v: float) -> int:
    return min(255, max(0, math.floor(v * 255 + 0.5)))


def splash_pixels(svg_text: str) -> list[tuple[int, int, int]]:
    dx, dy = offset(svg_text, SCALE, SIZE, SIZE)
    canvas = raster.Renderer(svg_text, SCALE, SIZE, SIZE, dx, dy).render()
    out = []
    for y in range(SIZE):
        for x in range(SIZE):
            r, g, b, a = canvas.px[y * SIZE + x]
            f = background(x, y) * (1 - a)
            out.append((byte(r + NIGHT[0] / 255 * f), byte(g + NIGHT[1] / 255 * f), byte(b + NIGHT[2] / 255 * f)))
    return out


def bmp(pixels: list[tuple[int, int, int]], w: int, h: int) -> bytes:
    """A Windows BMP the stub reads: BITMAPINFOHEADER, 24 bits, BI_RGB,
    rows bottom-up and padded to 4 bytes, no palette, no resolution, no
    colour space, nothing else."""
    stride = (w * 3 + 3) & ~3
    data = bytearray()
    for y in range(h - 1, -1, -1):
        row = bytearray()
        for r, g, b in pixels[y * w:(y + 1) * w]:
            row += bytes((b, g, r))
        row += b"\0" * (stride - len(row))
        data += row
    header = struct.pack("<2sIHHI", b"BM", 14 + 40 + len(data), 0, 0, 14 + 40)
    info = struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, len(data), 0, 0, 0, 0)
    return header + info + bytes(data)


# ---------------------------------------------------------------------------
# The braille mark

# Dot bits of a braille cell (U+2800 + bits), by (column, row) in the cell.
DOTS = {(0, 0): 0x01, (0, 1): 0x02, (0, 2): 0x04, (1, 0): 0x08, (1, 1): 0x10, (1, 2): 0x20, (0, 3): 0x40, (1, 3): 0x80}


def braille(svg_text: str) -> tuple[list[str], list[str]]:
    """The mark as rows of braille, with a tint letter per character:
    'h' head, 't' tail, 'a' amber (eyes and the newest record), ' ' blank.
    A dot is lit where head, tail and amber shapes cover at least half of
    it after everything drawn over them; the counter and pupils stay dark,
    and the faint parts (the ghost record, the bloom, the counter ring) are
    left out."""
    x0, y0, x1, y1 = content_box(svg_text)
    cols = math.ceil((x1 - x0) * ART_SCALE / 2)
    rows = math.ceil((y1 - y0) * ART_SCALE / 4)
    w, h = cols * 2, rows * 4
    dx, dy = offset(svg_text, ART_SCALE, w, h)
    r = raster.Renderer(svg_text, ART_SCALE, w, h, dx, dy, roles=True)
    r.render()
    text, tint = [], []
    for cy in range(rows):
        line, tints = "", ""
        for cx in range(cols):
            bits, weight = 0, [0.0, 0.0, 0.0]
            for (ox, oy), bit in DOTS.items():
                lit, h, t, a = r.roles[(cy * 4 + oy) * w + cx * 2 + ox]
                if lit >= 0.5:
                    bits |= bit
                    weight = [weight[0] + h, weight[1] + t, weight[2] + a]
            line += chr(0x2800 + bits) if bits else " "
            # Amber wins a cell it shares: the eyes and the tip are small.
            if not bits:
                tints += " "
            elif weight[2] >= 0.5:
                tints += "a"
            else:
                tints += "h" if weight[0] >= weight[1] else "t"
        text.append(line)
        tint.append(tints)
    while text and not text[-1].strip():
        text.pop()
        tint.pop()
    while text and not text[0].strip():
        text.pop(0)
        tint.pop(0)
    return [t.rstrip() for t in text], [t[:len(x.rstrip())] for t, x in zip(tint, text)]


def mark_rs(rows: list[str], tints: list[str], source_sha: str) -> str:
    out = [
        f"//! The mark in braille, generated by scripts/brand/splash.py from {SOURCE}",
        f"//! (SHA-256 {source_sha}). Do not edit; run the script.",
        "//!",
        "//! TINTS has one letter per character of ROWS: 'h' head, 't' tail,",
        "//! 'a' amber, ' ' blank.",
        "",
        f"pub(super) const ROWS: [&str; {len(rows)}] = [",
    ]
    out += [f'    "{r}",' for r in rows]
    out += ["];", "", f"pub(super) const TINTS: [&str; {len(tints)}] = ["]
    out += [f'    "{t}",' for t in tints]
    out += ["];", ""]
    return "\n".join(out)


def toml(bmp_bytes: bytes, source_sha: str) -> str:
    return "\n".join([
        "# The boot splash. Generated by scripts/brand/splash.py; do not edit.",
        "# check_image.py requires the UKI's .splash section to be exactly this file.",
        f'file = "{BMP}"',
        f"sha256 = \"{hashlib.sha256(bmp_bytes).hexdigest()}\"",
        f"width = {SIZE}",
        f"height = {SIZE}",
        "bits_per_pixel = 24",
        f'source = "{SOURCE}"',
        f'source_sha256 = "{source_sha}"',
        "",
    ])


def outputs() -> dict[str, bytes]:
    src = (ROOT / SOURCE).read_bytes()
    svg_text = src.decode()
    sha = hashlib.sha256(src).hexdigest()
    image = bmp(splash_pixels(svg_text), SIZE, SIZE)
    rows, tints = braille(svg_text)
    return {
        BMP: image,
        TOML: toml(image, sha).encode(),
        MARK_RS: mark_rs(rows, tints, sha).encode(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="compare with the committed files instead of writing")
    args = ap.parse_args()
    bad = 0
    for rel, data in outputs().items():
        path = ROOT / rel
        if args.check:
            if not path.exists() or path.read_bytes() != data:
                print(f"{rel}: differs from what {SOURCE} generates; run scripts/brand/splash.py", file=sys.stderr)
                bad = 1
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            print(f"wrote {rel}")
    return bad


if __name__ == "__main__":
    sys.exit(main())
