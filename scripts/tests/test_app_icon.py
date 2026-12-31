"""Tests for the Mission Control desktop app icon (scripts/brand/app_icon.py)."""
import pathlib
import struct
import sys
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SCRIPTS / "brand"))
import app_icon  # noqa: E402


class MissionControlAppIcon(unittest.TestCase):
    def test_committed_icon_is_512x512_rgba_png_and_matches_generator(self):
        target = app_icon.ROOT / app_icon.ICON_512
        self.assertTrue(target.exists(), f"missing {target}")
        data = target.read_bytes()
        self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))
        w, h, bit_depth, color_type = struct.unpack(">IIBB", data[16:26])
        self.assertEqual((w, h, bit_depth, color_type), (512, 512, 8, 6))

        svg_text = (app_icon.ROOT / app_icon.SOURCE).read_text(encoding="utf-8")
        self.assertEqual(
            data,
            app_icon.render_icon(svg_text, 512),
            f"{app_icon.ICON_512} is out of date; run: python3 scripts/brand/app_icon.py",
        )

    def test_dioxus_toml_references_the_generated_icon(self):
        toml_text = (app_icon.ROOT / "tools/mission-control/Dioxus.toml").read_text(encoding="utf-8")
        self.assertIn('icon = ["package/icon-512.png"]', toml_text)


if __name__ == "__main__":
    unittest.main()
