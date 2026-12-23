"""Which kernel.org release the advisory job takes (#57)."""
import datetime
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import kernel_release as kr  # noqa: E402

NOW = datetime.datetime(2026, 12, 20, 6, 17, tzinfo=datetime.UTC)


def releases(*entries: tuple[str, str, str]) -> dict:
    return {"releases": [{"moniker": m, "version": v, "released": {"isodate": d}} for m, v, d in entries]}


class Newer(unittest.TestCase):
    def test_a_newer_release_of_the_pinned_series_is_taken(self):
        r = releases(("mainline", "6.20-rc3", "2026-12-21"), ("stable", "6.19.4", "2026-12-20"),
                     ("longterm", "6.18.66", "2026-12-19"), ("longterm", "6.12.90", "2026-12-19"))
        self.assertEqual(kr.newer(r, "6.18.64"), ("6.18.66", "2026-12-19"))

    def test_the_pin_or_older_is_nothing_to_do(self):
        r = releases(("longterm", "6.18.64", "2026-12-01"))
        self.assertIsNone(kr.newer(r, "6.18.64"))
        self.assertIsNone(kr.newer(r, "6.18.65"))

    def test_other_series_and_malformed_entries_are_ignored(self):
        r = releases(("stable", "6.19.4", "2026-12-20"), ("longterm", "6.18.x", "2026-12-20"))
        r["releases"] += [None, {"version": 7}, {"version": "6.18.70"}]
        # The last has no date; the version still counts.
        self.assertEqual(kr.newer(r, "6.18.64"), ("6.18.70", ""))
        self.assertIsNone(kr.newer({}, "6.18.64"))

    def test_numbers_compare_as_numbers(self):
        r = releases(("longterm", "6.18.100", "2026-12-20"), ("longterm", "6.18.99", "2026-12-19"))
        self.assertEqual(kr.newer(r, "6.18.64")[0], "6.18.100")


class Body(unittest.TestCase):
    def test_it_names_the_release_and_its_s9_deadline(self):
        text = kr.body("6.18.66", "2026-12-19", NOW)
        self.assertIn("Pins Linux 6.18.66", text)
        self.assertIn("released it on 2026-12-19", text)
        self.assertIn("by 2026-12-22 00:00 UTC", text)
        self.assertIn("linux-6.18.66.tar.xz", text)
        self.assertIn("<!-- s9 start=2026-12-19T00:00Z due=2026-12-22T00:00Z -->", text)

    def test_without_a_date_the_clock_runs_from_the_pull_request(self):
        self.assertIn("no release date", kr.body("6.18.66", "", NOW))
        self.assertTrue(kr.body("6.18.66", "", NOW).endswith(
            "<!-- s9 start=2026-12-20T06:17Z due=2026-12-23T06:17Z -->\n"))
        self.assertIn("no release date", kr.body("6.18.66", "soon", NOW))


class Command(unittest.TestCase):
    def run_with(self, data: dict) -> dict:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(data, f)
        self.addCleanup(lambda: pathlib.Path(f.name).unlink())
        out = subprocess.run([sys.executable, "-I", str(SCRIPTS / "kernel_release.py"), "--releases", f.name],
                             capture_output=True, text=True, check=True).stdout
        return dict(line.split("=", 1) for line in out.splitlines())

    def test_it_writes_github_output_lines(self):
        pinned = kr.fk.load_pin(kr.fk.KERNEL / "VERSION")[0]["version"]
        major, minor, patch = pinned.split(".")
        later = f"{major}.{minor}.{int(patch) + 1}"
        self.assertEqual(self.run_with(releases(("longterm", later, "2026-12-19"))),
                         {"version": later, "released": "2026-12-19"})
        self.assertEqual(self.run_with(releases(("longterm", pinned, "2026-12-01"))), {"version": ""})

    def test_the_body_takes_only_an_exact_release(self):
        ok = subprocess.run([sys.executable, "-I", str(SCRIPTS / "kernel_release.py"), "--body", "6.18.66", "2026-12-19"],
                            capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0)
        bad = subprocess.run([sys.executable, "-I", str(SCRIPTS / "kernel_release.py"), "--body", "6.18.66; rm", ""],
                             capture_output=True, text=True)
        self.assertNotEqual(bad.returncode, 0)


if __name__ == "__main__":
    unittest.main()
