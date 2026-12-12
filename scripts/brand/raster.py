"""A small SVG rasterizer for the boot splash (docs/brand/README.md, "Boot").

It draws exactly the subset of SVG that scripts/brand/mark.py writes: paths
of M, L, C, A and Z with absolute coordinates, circles, ellipses, linear and
radial gradients, opacity, a stroked circle, rotate() on groups and one
feGaussianBlur. Anything else is an error, so a change to the mark that it
cannot draw fails loudly instead of drawing something else.

It exists so the splash needs no renderer outside this repository. It uses
only Python's standard library and only + - * / and sqrt on floats, which
IEEE 754 defines exactly. There is no sin, cos, exp or atan2, whose last bit
can differ between C libraries and CPUs. So the same SVG gives the same
bytes on any machine.
"""
import math
import re
import xml.etree.ElementTree as ET

SVG_NS = "{http://www.w3.org/2000/svg}"
SUBROWS = 16  # sample rows per pixel; each row's coverage is exact across x
FLAT_TOL = 0.02  # pixels a flattened curve may stray from the true one
PI = 3.141592653589793


class RasterError(ValueError):
    pass


# ---------------------------------------------------------------------------
# Numbers and colours


def num(s: str) -> float:
    try:
        return float(s)
    except (TypeError, ValueError):
        raise RasterError(f"not a number: {s!r}") from None


def frac(s: str) -> float:
    """An offset or opacity, which may be written as a percentage."""
    s = s.strip()
    return num(s[:-1]) / 100 if s.endswith("%") else num(s)


def hex_color(s: str) -> tuple[float, float, float]:
    s = s.strip()
    if re.fullmatch(r"#[0-9a-fA-F]{6}", s):
        return tuple(int(s[i:i + 2], 16) / 255 for i in (1, 3, 5))
    if re.fullmatch(r"#[0-9a-fA-F]{3}", s):
        return tuple(int(c * 2, 16) / 255 for c in s[1:])
    raise RasterError(f"unsupported colour {s!r}")


def sin_cos(degrees: float) -> tuple[float, float]:
    """sin and cos by their series, so no libm call decides a pixel.
    The angle is reduced to [-45, 45] degrees first, where 20 terms are exact
    to the last bit of a double."""
    turns = degrees / 90
    k = math.floor(turns + 0.5)
    x = (degrees - k * 90) * PI / 180
    s = c = 0.0
    term_s, term_c = x, 1.0
    for n in range(20):
        s += term_s
        c += term_c
        term_s *= -x * x / ((2 * n + 2) * (2 * n + 3))
        term_c *= -x * x / ((2 * n + 1) * (2 * n + 2))
    for _ in range(k % 4):
        s, c = c, -s
    return s, c


# ---------------------------------------------------------------------------
# Transforms: (a, b, c, d, e, f) as in SVG's matrix()


IDENTITY = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)


def mul(m, n):
    """m applied after n."""
    a, b, c, d, e, f = m
    A, B, C, D, E, F = n
    return (a * A + c * B, b * A + d * B, a * C + c * D, b * C + d * D, a * E + c * F + e, b * E + d * F + f)


def apply(m, p):
    a, b, c, d, e, f = m
    return (a * p[0] + c * p[1] + e, b * p[0] + d * p[1] + f)


def invert(m):
    a, b, c, d, e, f = m
    det = a * d - b * c
    if det == 0:
        raise RasterError("singular transform")
    return (d / det, -b / det, -c / det, a / det, (c * f - d * e) / det, (b * e - a * f) / det)


def parse_transform(s: str | None):
    if not s:
        return IDENTITY
    m = re.fullmatch(r"\s*rotate\(\s*([-\d.]+)(?:[\s,]+([-\d.]+)[\s,]+([-\d.]+))?\s*\)\s*", s)
    if not m:
        raise RasterError(f"unsupported transform {s!r}")
    angle = num(m.group(1))
    cx, cy = (num(m.group(2)), num(m.group(3))) if m.group(2) else (0.0, 0.0)
    sn, cs = sin_cos(angle)
    rot = (cs, sn, -sn, cs, 0.0, 0.0)
    return mul((1.0, 0.0, 0.0, 1.0, cx, cy), mul(rot, (1.0, 0.0, 0.0, 1.0, -cx, -cy)))


# ---------------------------------------------------------------------------
# Geometry: every shape becomes closed polylines in user space


def unit(x: float, y: float) -> tuple[float, float]:
    n = math.sqrt(x * x + y * y)
    return (x / n, y / n)


def arc_points(c, r: float, v0, v1, mid, tol: float) -> list:
    """Points on the arc of the circle (c, r) from c+v0 to c+v1 through
    c+mid, the end point included. Each half is bisected until its chord
    strays less than tol from the circle."""
    out = []

    def rec(a, m, b, depth):
        # a, m, b are unit vectors; m halves the arc from a to b.
        ex, ey = a[0] - m[0], a[1] - m[1]
        half = math.sqrt(ex * ex + ey * ey) * r / 2
        sag = r - math.sqrt(max(r * r - half * half, 0.0))
        if sag > tol and depth < 24:
            rec(a, unit(a[0] + m[0], a[1] + m[1]), m, depth + 1)
            out.append((c[0] + r * m[0], c[1] + r * m[1]))
            rec(m, unit(m[0] + b[0], m[1] + b[1]), b, depth + 1)
        else:
            out.append((c[0] + r * m[0], c[1] + r * m[1]))

    rec(v0, mid, v1, 0)
    out.append((c[0] + r * v1[0], c[1] + r * v1[1]))
    return out


def svg_arc(p0, p1, r: float, large: bool, sweep: bool, tol: float) -> list:
    """SVG's endpoint arc for a circle (rx == ry, no rotation), as points
    after p0 (SVG 1.1, F.6.5 and F.6.6)."""
    if r == 0 or p0 == p1:
        return [p1]
    x1 = (p0[0] - p1[0]) / 2
    y1 = (p0[1] - p1[1]) / 2
    lam = (x1 * x1 + y1 * y1) / (r * r)
    if lam > 1:
        r *= math.sqrt(lam)
    num_ = r * r * r * r - r * r * y1 * y1 - r * r * x1 * x1
    den = r * r * y1 * y1 + r * r * x1 * x1
    coef = math.sqrt(max(num_ / den, 0.0))
    if large == sweep:
        coef = -coef
    c = (coef * y1 + (p0[0] + p1[0]) / 2, -coef * x1 + (p0[1] + p1[1]) / 2)
    v0 = unit(p0[0] - c[0], p0[1] - c[1])
    v1 = unit(p1[0] - c[0], p1[1] - c[1])
    sx, sy = v0[0] + v1[0], v0[1] + v1[1]
    if sx * sx + sy * sy < 1e-18:
        # A half circle: the middle is a quarter turn on, in the sweep's sense.
        mid = (-v0[1], v0[0]) if sweep else (v0[1], -v0[0])
    else:
        mid = unit(sx, sy)
        if large:
            mid = (-mid[0], -mid[1])
    return arc_points(c, r, v0, v1, mid, tol)


def cubic_points(p0, p1, p2, p3, tol: float) -> list:
    """A cubic Bezier as points after p0. The step count comes from the
    control polygon's second differences, the usual flatness bound."""
    ddx = max(abs(p0[0] - 2 * p1[0] + p2[0]), abs(p1[0] - 2 * p2[0] + p3[0]))
    ddy = max(abs(p0[1] - 2 * p1[1] + p2[1]), abs(p1[1] - 2 * p2[1] + p3[1]))
    dd = math.sqrt(ddx * ddx + ddy * ddy)
    n = max(1, math.ceil(math.sqrt(3 * dd / (4 * tol))))
    out = []
    for i in range(1, n + 1):
        t = i / n
        u = 1 - t
        out.append((u * u * u * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t * t * t * p3[0],
                    u * u * u * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t * t * t * p3[1]))
    return out


TOKEN = re.compile(r"[MLCAZ]|-?\d*\.?\d+(?:[eE][-+]?\d+)?")


def path_polys(d: str, tol: float) -> list:
    tokens = TOKEN.findall(d.replace(",", " "))
    if "".join(tokens).replace(" ", "") != re.sub(r"[\s,]", "", d):
        raise RasterError(f"unsupported path data near {d[:40]!r}")
    polys, cur, pos, start, i = [], [], None, None, 0

    def take(n):
        nonlocal i
        vals = tokens[i:i + n]
        if len(vals) != n or any(v.isalpha() for v in vals):
            raise RasterError("path command is missing its numbers")
        i += n
        return [num(v) for v in vals]

    cmd = None
    while i < len(tokens):
        t = tokens[i]
        if t.isalpha():
            cmd = t
            i += 1
            if cmd == "Z":
                if cur:
                    polys.append(cur)
                cur, pos = [], start
                continue
        elif cmd in (None, "Z"):
            raise RasterError("path numbers without a command")
        elif cmd == "M":
            cmd = "L"  # numbers after M's first pair are line-tos
        if cmd == "M":
            if cur:
                polys.append(cur)
            x, y = take(2)
            pos = start = (x, y)
            cur = [pos]
        elif cmd == "L":
            x, y = take(2)
            pos = (x, y)
            cur.append(pos)
        elif cmd == "C":
            v = take(6)
            pts = cubic_points(pos, (v[0], v[1]), (v[2], v[3]), (v[4], v[5]), tol)
            cur += pts
            pos = pts[-1]
        elif cmd == "A":
            rx, ry, rot, large, sweep, x, y = take(7)
            if rx != ry or rot != 0:
                raise RasterError("only circular arcs without rotation are supported")
            cur += svg_arc(pos, (x, y), rx, large != 0, sweep != 0, tol)
            pos = (x, y)
        else:
            raise RasterError(f"unsupported path command {cmd}")
    if cur:
        polys.append(cur)
    return [p for p in polys if len(p) > 2]


def circle_poly(cx: float, cy: float, r: float, tol: float) -> list:
    pts = []
    quarters = [(1.0, 0.0), (0.0, 1.0), (-1.0, 0.0), (0.0, -1.0), (1.0, 0.0)]
    for a, b in zip(quarters, quarters[1:]):
        pts += arc_points((cx, cy), r, a, b, unit(a[0] + b[0], a[1] + b[1]), tol)
    return pts


def ellipse_poly(cx: float, cy: float, rx: float, ry: float, tol: float) -> list:
    unitc = circle_poly(0.0, 0.0, 1.0, tol / max(rx, ry))
    return [(cx + rx * x, cy + ry * y) for x, y in unitc]


def bbox(polys) -> tuple[float, float, float, float]:
    xs = [p[0] for poly in polys for p in poly]
    ys = [p[1] for poly in polys for p in poly]
    return (min(xs), min(ys), max(xs), max(ys))


# ---------------------------------------------------------------------------
# Coverage


def coverage(polys, nonzero: bool, w: int, h: int) -> tuple[int, int, int, int, list]:
    """Area coverage of the filled polygons (device pixels) in [0, 1], over
    the pixels of their bounding box clipped to the canvas: (x0, y0, x1, y1,
    rows). SUBROWS sample rows per pixel; along each row the coverage of
    every span is exact."""
    edges = []
    for poly in polys:
        for a, b in zip(poly, poly[1:] + poly[:1]):
            if a[1] != b[1]:
                edges.append((a, b))
    if not edges:
        return 0, 0, 0, 0, []
    bx0, by0, bx1, by1 = bbox(polys)
    x0, y0 = max(0, math.floor(bx0)), max(0, math.floor(by0))
    x1, y1 = min(w, math.floor(bx1) + 1), min(h, math.floor(by1) + 1)
    if x1 <= x0 or y1 <= y0:
        return 0, 0, 0, 0, []
    width = x1 - x0
    rows = []
    wt = 1 / SUBROWS
    for py in range(y0, y1):
        part = [0.0] * (width + 1)
        full = [0.0] * (width + 1)
        for k in range(SUBROWS):
            y = py + (k + 0.5) / SUBROWS
            xs = []
            for a, b in edges:
                if (a[1] <= y < b[1]) or (b[1] <= y < a[1]):
                    x = a[0] + (y - a[1]) * (b[0] - a[0]) / (b[1] - a[1])
                    xs.append((x, 1 if b[1] > a[1] else -1))
            xs.sort()
            wind = 0
            for j in range(len(xs) - 1):
                wind += xs[j][1] if nonzero else 1
                inside = wind != 0 if nonzero else wind % 2 == 1
                if not inside:
                    continue
                xa = min(max(xs[j][0] - x0, 0.0), float(width))
                xb = min(max(xs[j + 1][0] - x0, 0.0), float(width))
                if xb <= xa:
                    continue
                ia, ib = math.floor(xa), math.floor(xb)
                if ia == ib:
                    part[ia] += (xb - xa) * wt
                    continue
                part[ia] += (ia + 1 - xa) * wt
                full[ia + 1] += wt
                full[ib] -= wt
                if ib < width:
                    part[ib] += (xb - ib) * wt
        run = 0.0
        row = []
        for i in range(width):
            run += full[i]
            row.append(min(part[i] + run, 1.0))
        rows.append(row)
    return x0, y0, x1, y1, rows


# ---------------------------------------------------------------------------
# Paint


class Gradient:
    def __init__(self, el, kind: str, stops: list):
        self.kind, self.stops = kind, stops
        self.units = el.get("gradientUnits", "objectBoundingBox")
        if self.units not in ("objectBoundingBox", "userSpaceOnUse"):
            raise RasterError(f"unsupported gradientUnits {self.units}")
        if el.get("gradientTransform") or el.get("spreadMethod", "pad") != "pad" or el.get("href") or el.get("fx") or el.get("fy"):
            raise RasterError("unsupported gradient attribute")
        if kind == "linear":
            self.v = [frac(el.get(k, d)) for k, d in (("x1", "0"), ("y1", "0"), ("x2", "1"), ("y2", "0"))]
        else:
            self.v = [frac(el.get(k, ".5")) for k in ("cx", "cy", "r")]

    def color(self, p, box) -> tuple[float, float, float, float]:
        x, y = p
        if self.units == "objectBoundingBox":
            bx0, by0, bx1, by1 = box
            x, y = (x - bx0) / (bx1 - bx0), (y - by0) / (by1 - by0)
        if self.kind == "linear":
            x1, y1, x2, y2 = self.v
            dx, dy = x2 - x1, y2 - y1
            t = ((x - x1) * dx + (y - y1) * dy) / (dx * dx + dy * dy)
        else:
            cx, cy, r = self.v
            ex, ey = x - cx, y - cy
            t = math.sqrt(ex * ex + ey * ey) / r
        stops = self.stops
        if t <= stops[0][0]:
            return stops[0][1]
        for (o0, c0), (o1, c1) in zip(stops, stops[1:]):
            if t <= o1:
                f = 0.0 if o1 == o0 else (t - o0) / (o1 - o0)
                return tuple(a + (b - a) * f for a, b in zip(c0, c1))
        return stops[-1][1]


def parse_stops(el) -> list:
    stops, last = [], 0.0
    for s in el:
        if s.tag != SVG_NS + "stop":
            raise RasterError(f"unsupported gradient child {s.tag}")
        off = min(max(frac(s.get("offset", "0")), last), 1.0)
        rgb = hex_color(s.get("stop-color", "#000"))
        stops.append((off, (*rgb, frac(s.get("stop-opacity", "1")))))
        last = off
    if not stops:
        raise RasterError("a gradient has no stops")
    return stops


# ---------------------------------------------------------------------------
# The canvas: premultiplied RGBA floats


class Canvas:
    def __init__(self, w: int, h: int):
        self.w, self.h = w, h
        self.px = [[0.0, 0.0, 0.0, 0.0] for _ in range(w * h)]

    def over(self, other: "Canvas", opacity: float) -> None:
        for d, s in zip(self.px, other.px):
            a = s[3] * opacity
            if a == 0:
                continue
            k = 1 - a
            d[0] = s[0] * opacity + d[0] * k
            d[1] = s[1] * opacity + d[1] * k
            d[2] = s[2] * opacity + d[2] * k
            d[3] = a + d[3] * k


def box_blur(c: Canvas, size: int, offset: int, horizontal: bool) -> None:
    """One box blur of `size` pixels: output pixel i averages input pixels
    i - offset .. i - offset + size - 1. Outside the canvas is transparent."""
    w, h = c.w, c.h
    lines = h if horizontal else w
    n = w if horizontal else h
    for line in range(lines):
        idx = [line * w + i for i in range(n)] if horizontal else [i * w + line for i in range(n)]
        src = [c.px[j][:] for j in idx]
        for ch in range(4):
            acc = 0.0
            vals = [p[ch] for p in src]
            prefix = [0.0]
            for v in vals:
                acc += v
                prefix.append(acc)
            for i in range(n):
                lo = min(max(i - offset, 0), n)
                hi = min(max(i - offset + size, 0), n)
                c.px[idx[i]][ch] = (prefix[hi] - prefix[lo]) / size


def gaussian_blur(c: Canvas, sigma: float) -> None:
    """feGaussianBlur as SVG 1.1 (15.17) allows for sigma >= 2: three box
    blurs of d = floor(sigma * 3 * sqrt(2 pi) / 4 + 0.5) on each axis."""
    if sigma < 2:
        raise RasterError("blur radius below 2 pixels is not supported")
    d = math.floor(sigma * 3 * math.sqrt(2 * PI) / 4 + 0.5)
    for horizontal in (True, False):
        if d % 2:
            for _ in range(3):
                box_blur(c, d, d // 2, horizontal)
        else:
            box_blur(c, d, d // 2, horizontal)
            box_blur(c, d, d // 2 - 1, horizontal)
            box_blur(c, d + 1, d // 2, horizontal)


# ---------------------------------------------------------------------------
# Drawing a document


class Renderer:
    """Draws the SVG at `scale` device pixels per user unit, user (0, 0) at
    device (dx, dy). With `roles`, also composites a second, colourless
    picture: for each pixel, how much of it each role covers (see
    role_of()), as [lit, h, t, a], where a dark shape covers what is
    under it like any opaque paint."""

    def __init__(self, svg_text: str, scale: float, w: int, h: int, dx: float = 0.0, dy: float = 0.0, roles: bool = False):
        # With roles the canvas is only a by-product; filtered groups (the
        # bloom) are soft light, not shapes, so that pass leaves them out.
        self.root = ET.fromstring(svg_text)
        if self.root.tag != SVG_NS + "svg":
            raise RasterError("not an SVG document")
        self.scale, self.w, self.h = scale, w, h
        self.device = (scale, 0.0, 0.0, scale, dx, dy)
        self.tol = FLAT_TOL / scale
        self.paints: dict[str, object] = {}
        self.filters: dict[str, float] = {}
        self.roles = [[0.0, 0.0, 0.0, 0.0] for _ in range(w * h)] if roles else None

    def render(self) -> Canvas:
        out = Canvas(self.w, self.h)
        for el in self.root:
            if el.tag == SVG_NS + "defs":
                self.defs(el)
            else:
                self.draw(el, out, IDENTITY)
        return out

    def defs(self, el) -> None:
        for d in el:
            tag = d.tag[len(SVG_NS):]
            if tag == "linearGradient":
                self.paints[d.get("id")] = Gradient(d, "linear", parse_stops(d))
            elif tag == "radialGradient":
                self.paints[d.get("id")] = Gradient(d, "radial", parse_stops(d))
            elif tag == "filter":
                kids = list(d)
                if len(kids) != 1 or kids[0].tag != SVG_NS + "feGaussianBlur" or kids[0].get("in") or kids[0].get("result"):
                    raise RasterError("only a filter of one feGaussianBlur is supported")
                region = [frac(d.get(k)) for k in ("x", "y", "width", "height")]
                self.filters[d.get("id")] = (num(kids[0].get("stdDeviation")), region)
            else:
                raise RasterError(f"unsupported definition {tag}")

    def draw(self, el, out: Canvas, m) -> None:
        tag = el.tag[len(SVG_NS):]
        m = mul(m, parse_transform(el.get("transform")))
        opacity = frac(el.get("opacity", "1"))
        known = {"transform", "opacity", "class", "style", "fill", "fill-rule", "stroke", "stroke-width", "filter",
                 "d", "cx", "cy", "r", "rx", "ry", "width", "height", "x", "y"}
        if set(el.attrib) - known:
            raise RasterError(f"unsupported attributes {sorted(set(el.attrib) - known)} on {tag}")
        if el.get("style") and not re.fullmatch(r"--[\w-]+:[^;]*", el.get("style")):
            raise RasterError(f"unsupported style {el.get('style')!r}")
        if tag == "g":
            flt = el.get("filter")
            if flt and self.roles is not None:
                return
            if opacity == 1 and not flt:
                for kid in el:
                    self.draw(kid, out, m)
                return
            layer = Canvas(self.w, self.h)
            saved, self.roles = self.roles, None  # a soft or blurred group is not a solid shape
            for kid in el:
                self.draw(kid, layer, m)
            self.roles = saved
            if flt:
                self.blur(el, layer, m, flt)
            out.over(layer, opacity)
            return
        polys, fill_rule = self.shape(el, tag)
        stroke = el.get("stroke")
        if stroke:
            if tag != "circle" or el.get("fill") != "none":
                raise RasterError("only an unfilled circle may be stroked")
            sw = num(el.get("stroke-width", "1"))
            cx, cy, r = (num(el.get(k)) for k in ("cx", "cy", "r"))
            polys = [circle_poly(cx, cy, r + sw / 2, self.tol), circle_poly(cx, cy, r - sw / 2, self.tol)]
            self.fill(polys, False, stroke, m, out, opacity, el)
            return
        self.fill(polys, fill_rule == "nonzero", el.get("fill", "#000"), m, out, opacity, el)

    def shape(self, el, tag: str):
        if tag == "path":
            return path_polys(el.get("d"), self.tol), el.get("fill-rule", "nonzero")
        if tag == "circle":
            return [circle_poly(num(el.get("cx")), num(el.get("cy")), num(el.get("r")), self.tol)], "nonzero"
        if tag == "ellipse":
            return [ellipse_poly(num(el.get("cx")), num(el.get("cy")), num(el.get("rx")), num(el.get("ry")), self.tol)], "nonzero"
        if tag == "rect" and not el.get("rx"):
            x, y = num(el.get("x", "0")), num(el.get("y", "0"))
            w, h = num(el.get("width")), num(el.get("height"))
            return [[(x, y), (x + w, y), (x + w, y + h), (x, y + h)]], "nonzero"
        raise RasterError(f"unsupported element {tag}")

    def fill(self, polys, nonzero: bool, paint: str, m, out: Canvas, opacity: float, el) -> None:
        if paint == "none":
            return
        dev = mul(self.device, m)
        inv = invert(dev)
        dpolys = [[apply(dev, p) for p in poly] for poly in polys]
        box = bbox(polys)
        ref = re.fullmatch(r"url\(#([\w-]+)\)", paint)
        if ref:
            grad = self.paints.get(ref.group(1))
            if grad is None:
                raise RasterError(f"unknown paint {paint}")
            colour = lambda px, py: grad.color(apply(inv, (px + 0.5, py + 0.5)), box)  # noqa: E731
        else:
            solid = (*hex_color(paint), 1.0)
            colour = lambda px, py: solid  # noqa: E731
        x0, y0, x1, y1, rows = coverage(dpolys, nonzero, self.w, self.h)
        role = role_of(el, paint, opacity) if self.roles is not None else None
        for py, row in zip(range(y0, y1), rows):
            for px, cov in zip(range(x0, x1), row):
                if cov <= 0:
                    continue
                r, g, b, a = colour(px, py)
                a *= cov * opacity
                d = out.px[py * self.w + px]
                k = 1 - a
                d[0] = r * a + d[0] * k
                d[1] = g * a + d[1] * k
                d[2] = b * a + d[2] * k
                d[3] = a + d[3] * k
                if role is not None:
                    cell = self.roles[py * self.w + px]
                    keep = 1 - cov
                    for i in range(4):
                        cell[i] *= keep
                    if role != ".":
                        cell[0] += cov
                        cell["hta".index(role) + 1] += cov

    def blur(self, el, layer: Canvas, m, ref: str) -> None:
        name = re.fullmatch(r"url\(#([\w-]+)\)", ref)
        if not name or name.group(1) not in self.filters:
            raise RasterError(f"unknown filter {ref}")
        sigma, (fx, fy, fw, fh) = self.filters[name.group(1)]
        if m != IDENTITY:
            raise RasterError("a filtered group must not be transformed")
        polys = []
        for kid in el:
            polys += self.shape(kid, kid.tag[len(SVG_NS):])[0]
        bx0, by0, bx1, by1 = bbox(polys)
        bw, bh = bx1 - bx0, by1 - by0
        # The filter region, in device pixels; the result is clipped to it.
        rx0, ry0 = apply(self.device, (bx0 + fx * bw, by0 + fy * bh))
        rx1, ry1 = apply(self.device, (bx0 + (fx + fw) * bw, by0 + (fy + fh) * bh))
        gaussian_blur(layer, sigma * self.scale)
        for py in range(layer.h):
            for px in range(layer.w):
                if not (rx0 <= px + 0.5 < rx1 and ry0 <= py + 0.5 < ry1):
                    layer.px[py * layer.w + px] = [0.0, 0.0, 0.0, 0.0]


def role_of(el, paint: str, opacity: float) -> str | None:
    """What a solid shape is, for the console banner's braille mark:
    'h' the head, 't' a tail record, 'a' amber (eyes and the newest record),
    '.' dark (the counter, the pupils), None for anything faint, which does
    not change what the pixel shows."""
    if opacity < 0.5 or el.get("stroke"):
        return None
    if paint == "url(#ink)":
        return "h"
    if paint == "url(#tail)":
        return "t"
    if paint == "url(#glow)":
        return "a"
    if paint == "url(#night)":
        return "."
    if paint.startswith("#"):
        r, g, b = hex_color(paint)
        return "." if r + g + b < 0.5 else None
    return None
