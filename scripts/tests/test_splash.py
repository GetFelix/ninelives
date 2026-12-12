"""The boot splash and the banner's braille mark (docs/brand/README.md, "Boot")."""
import hashlib
import pathlib
import struct
import sys
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(SCRIPTS / "brand"))
import image_common as ic  # noqa: E402
import raster  # noqa: E402
import splash  # noqa: E402


def svg(body: str, defs: str = "") -> str:
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><defs>{defs}</defs>{body}</svg>'


class Committed(unittest.TestCase):
    """The committed files are exactly what the committed SVG generates, so
    nobody can change the splash without changing its source and record."""

    @classmethod
    def setUpClass(cls):
        cls.outputs = splash.outputs()

    def test_outputs_match_the_committed_files(self):
        for rel, data in self.outputs.items():
            self.assertEqual((ic.ROOT / rel).read_bytes(), data, f"{rel}: run scripts/brand/splash.py")

    def test_generation_is_repeatable(self):
        self.assertEqual(splash.outputs(), self.outputs)

    def test_the_committed_splash_passes_the_image_checks(self):
        _, data, meta = ic.read_splash()
        self.assertEqual(ic.splash_problems(data, meta), [])
        self.assertEqual(meta["sha256"], hashlib.sha256(data).hexdigest())

    def test_edges_are_black_and_the_middle_is_night(self):
        _, data, meta = ic.read_splash()
        w, h = meta["width"], meta["height"]
        stride = (w * 3 + 3) & ~3

        def px(x, y):  # top-down coordinates; the file is bottom-up and BGR
            o = 54 + (h - 1 - y) * stride + x * 3
            return data[o + 2], data[o + 1], data[o]

        for x in range(w):
            self.assertEqual(px(x, 0), (0, 0, 0))
            self.assertEqual(px(x, h - 1), (0, 0, 0))
        for y in range(h):
            self.assertEqual(px(0, y), (0, 0, 0))
            self.assertEqual(px(w - 1, y), (0, 0, 0))
        self.assertEqual(px(w // 2 + 150, h // 2), splash.NIGHT)  # inside the flat disc, beside the mark


class SplashChecks(unittest.TestCase):
    def setUp(self):
        _, self.data, self.meta = ic.read_splash()

    def problems(self, data):
        return ic.splash_problems(data, {**self.meta, "sha256": hashlib.sha256(data).hexdigest()})

    def test_a_changed_pixel_fails_the_hash(self):
        bad = bytearray(self.data)
        bad[-1] ^= 1
        self.assertTrue(any("SHA-256" in p for p in ic.splash_problems(bytes(bad), self.meta)))

    def test_other_formats_are_refused(self):
        bad = bytearray(self.data)
        struct.pack_into("<H", bad, 28, 32)  # 32 bits per pixel: the stub's alpha blend loses a level
        self.assertTrue(any("24-bit" in p for p in self.problems(bytes(bad))))
        bad = bytearray(self.data)
        struct.pack_into("<I", bad, 30, 1)  # RLE8
        self.assertTrue(any("24-bit" in p for p in self.problems(bytes(bad))))
        self.assertTrue(any("not a BMP" in p for p in self.problems(b"\x89PNG" + self.data[4:])))
        bad = bytearray(self.data)
        struct.pack_into("<i", bad, 38, 2835)  # a resolution: metadata the build does not write
        self.assertTrue(any("24-bit" in p for p in self.problems(bytes(bad))))

    def test_larger_than_the_smallest_mode_is_refused(self):
        w, h = 800, 480
        stride = w * 3
        body = bytes(stride * h)
        big = struct.pack("<2sIHHI", b"BM", 54 + len(body), 0, 0, 54) + struct.pack(
            "<IiiHHIIiiII", 40, w, h, 1, 24, 0, len(body), 0, 0, 0, 0) + body
        out = ic.splash_problems(big, {**self.meta, "width": w, "height": h, "sha256": hashlib.sha256(big).hexdigest()})
        self.assertTrue(any("does not fit" in p for p in out))

    def test_truncated_file_is_refused(self):
        self.assertTrue(any("sizes" in p for p in self.problems(self.data[:-3])))


class Raster(unittest.TestCase):
    def test_sin_cos(self):
        for deg, want in ((0, (0.0, 1.0)), (90, (1.0, 0.0)), (-90, (-1.0, 0.0)), (180, (0.0, -1.0))):
            got = raster.sin_cos(deg)
            self.assertAlmostEqual(got[0], want[0], places=15)
            self.assertAlmostEqual(got[1], want[1], places=15)
        s, c = raster.sin_cos(10)
        self.assertAlmostEqual(s, 0.17364817766693033, places=15)
        self.assertAlmostEqual(c, 0.984807753012208, places=15)

    def test_square_covers_exactly(self):
        c = raster.Renderer(svg('<path d="M2,2 L6,2 L6,6 L2,6 Z" fill="#ffffff"/>'), 1.0, 8, 8).render()
        alpha = [p[3] for p in c.px]
        self.assertEqual(sum(alpha), 16.0)
        self.assertEqual(alpha[3 * 8 + 3], 1.0)
        self.assertEqual(alpha[0], 0.0)

    def test_half_pixel_edge_is_half_covered(self):
        c = raster.Renderer(svg('<path d="M0,0 L2.5,0 L2.5,8 L0,8 Z" fill="#ffffff"/>'), 1.0, 8, 8).render()
        self.assertEqual(c.px[2][3], 0.5)

    def test_circle_area(self):
        c = raster.Renderer(svg('<circle cx="40" cy="40" r="30" fill="#ffffff"/>'), 1.0, 80, 80).render()
        area = sum(p[3] for p in c.px)
        self.assertLess(abs(area - raster.PI * 900), 3)

    def test_semicircle_arc(self):
        pts = raster.svg_arc((0.0, 0.0), (10.0, 0.0), 5.0, False, True, 0.01)
        self.assertEqual(pts[-1], (10.0, 0.0))
        self.assertTrue(all(abs(((x - 5) ** 2 + y ** 2) ** 0.5 - 5) < 1e-9 for x, y in pts))
        self.assertTrue(all(y <= 1e-12 for _, y in pts))  # sweep 1 from (0,0) to (10,0) goes through y < 0

    def test_evenodd_hole(self):
        d = "M0,0 L8,0 L8,8 L0,8 Z M2,2 L6,2 L6,6 L2,6 Z"
        c = raster.Renderer(svg(f'<path d="{d}" fill="#ffffff" fill-rule="evenodd"/>'), 1.0, 8, 8).render()
        self.assertEqual(sum(p[3] for p in c.px), 48.0)

    def test_unsupported_svg_is_an_error(self):
        for body in ('<path d="M0,0 Q1,1 2,2 Z" fill="#fff"/>', '<path d="m0,0 l1,1 l0,1 z" fill="#fff"/>',
                     '<text x="0" y="0">hi</text>', '<g transform="scale(2)"><circle cx="1" cy="1" r="1" fill="#fff"/></g>',
                     '<circle cx="1" cy="1" r="1" fill="red"/>', '<circle cx="1" cy="1" r="1" fill="#fff" stroke="#000"/>'):
            with self.assertRaises(raster.RasterError, msg=body):
                raster.Renderer(svg(body), 1.0, 8, 8).render()


class Braille(unittest.TestCase):
    def test_rows_and_tints_line_up(self):
        rows, tints = splash.braille((ic.ROOT / splash.SOURCE).read_text())
        self.assertEqual(len(rows), len(tints))
        for r, t in zip(rows, tints):
            self.assertEqual(len(r), len(t))
            for ch, tint in zip(r, t):
                self.assertTrue(ch == " " or 0x2801 <= ord(ch) <= 0x28FF, ch)
                self.assertEqual(ch == " ", tint == " ")
                self.assertIn(tint, " hta")
        self.assertLessEqual(max(len(r) for r in rows), 20)
        self.assertIn("a", "".join(tints))  # the eyes and the tip are amber


if __name__ == "__main__":
    unittest.main()
