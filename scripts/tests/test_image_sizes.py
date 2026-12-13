"""Unit tests for scripts/image_sizes.py.

Run from the repository root: python3 -m unittest discover -s scripts/tests
"""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import image_sizes as isz  # noqa: E402

SCRIPT = SCRIPTS / "image_sizes.py"
NAME = "ninelives-dev-0123456789ab-production-x86_64"
SHA = "0123456789abcdef0123456789abcdef01234567"


class Measure(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = pathlib.Path(self.tmp.name)
        for suffix, size in ((".raw", 1000), (".efi", 30), (".root.erofs", 500)):
            (self.out / (NAME + suffix)).write_bytes(b"x" * size)
        (self.out / "executables.proposed.toml").write_text("not an output\n")

    def tearDown(self):
        self.tmp.cleanup()

    def sums(self, names):
        (self.out / "SHA256SUMS").write_text("".join(f"{'0' * 64}  {n}\n" for n in names))

    def test_sizes_by_suffix(self):
        self.sums([NAME + s for s in (".raw", ".efi", ".root.erofs")])
        self.assertEqual(isz.measure(self.out), {".efi": 30, ".raw": 1000, ".root.erofs": 500})

    def test_only_what_sha256sums_names(self):
        self.sums([NAME + ".raw"])
        self.assertEqual(isz.measure(self.out), {".raw": 1000})

    def test_needs_one_raw(self):
        self.sums([NAME + ".efi"])
        with self.assertRaises(isz.SizeError):
            isz.measure(self.out)

    def test_rejects_a_foreign_name(self):
        self.sums([NAME + ".raw", "other.efi"])
        with self.assertRaises(isz.SizeError):
            isz.measure(self.out)

    def test_missing_sums(self):
        with self.assertRaises(isz.SizeError):
            isz.measure(self.out)

    def test_command(self):
        self.sums([NAME + ".raw", NAME + ".efi"])
        result = subprocess.run([sys.executable, "-I", str(SCRIPT), "measure", str(self.out), "--commit", SHA],
                                capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout), {"commit": SHA, "sizes": {".efi": 30, ".raw": 1000}})


class Load(unittest.TestCase):
    def load(self, data):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write(data if isinstance(data, str) else json.dumps(data))
        try:
            return isz.load(pathlib.Path(f.name))
        finally:
            pathlib.Path(f.name).unlink()

    def test_good(self):
        self.assertEqual(self.load({"commit": SHA, "sizes": {".raw": 1}}), {"commit": SHA, "sizes": {".raw": 1}})

    def test_odd_commit_is_dropped(self):
        self.assertEqual(self.load({"commit": "`evil`", "sizes": {}})["commit"], "")

    def test_rejects_bad_records(self):
        for bad in ("[", [], {"sizes": []}, {"sizes": {".raw": -1}}, {"sizes": {".raw": 1.5}},
                    {"sizes": {".raw": True}}, {"sizes": {"| x |": 1}}, {"sizes": {"raw": 1}}):
            with self.subTest(bad=bad), self.assertRaises(isz.SizeError):
                self.load(bad)


class Report(unittest.TestCase):
    def test_change_column(self):
        self.assertEqual(isz.change(1000, 1010), "+10 (+1.0%)")
        self.assertEqual(isz.change(2_000_000, 1_000_000), "-1,000,000 (-50.0%)")
        self.assertEqual(isz.change(5, 5), "0")
        self.assertEqual(isz.change(None, 5), "new")
        self.assertEqual(isz.change(5, None), "gone")
        self.assertEqual(isz.change(0, 5), "+5")

    def test_against_base(self):
        head = {"commit": SHA, "sizes": {".raw": 1100, ".efi": 30, ".spdx.json": 7}}
        base = {"commit": "f" * 40, "sizes": {".raw": 1000, ".efi": 30, ".old": 3}}
        text = isz.report("x86_64", head, base)
        self.assertIn("### Image size change, x86_64", text)
        self.assertIn("commit `ffffffffffff`", text)
        self.assertIn("| `.raw` | 1,000 | 1,100 | +100 (+10.0%) |", text)
        self.assertIn("| `.efi` | 30 | 30 | 0 |", text)
        self.assertIn("| `.spdx.json` |  | 7 | new |", text)
        self.assertIn("| `.old` | 3 |  | gone |", text)

    def test_without_base(self):
        text = isz.report("aarch64", {"commit": SHA, "sizes": {".raw": 1}}, None, "none found")
        self.assertIn("No build of the target branch to compare with: none found.", text)
        self.assertIn("| `.raw` | 1 |", text)

    def test_command_never_fails_on_the_base(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "head.json").write_text(json.dumps({"commit": SHA, "sizes": {".raw": 2}}))
            (d / "base.json").write_text("not json")
            for base in (["--base", str(d / "base.json")], ["--base", str(d / "missing.json")], []):
                result = subprocess.run([sys.executable, "-I", str(SCRIPT), "report", "--arch", "x86_64",
                                         "--head", str(d / "head.json"), *base],
                                        capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("No build of the target branch", result.stdout)
