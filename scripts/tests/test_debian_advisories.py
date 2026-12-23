"""Which Debian security fixes the advisory job takes, and its snapshot bump (#57)."""
import datetime
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import debian_advisories as da  # noqa: E402


def lock(*packages: tuple[str, str, str], sources: tuple[tuple[str, str], ...] = ()) -> dict:
    root = {"package": [{"name": n, "version": v, "source": s} for n, v, s in packages]}
    if sources:
        root["source"] = [{"name": n, "version": v} for n, v in sources]
    return {"root": root}


def issue(status="resolved", fixed="3.5.4-1~deb13u1", security="3.5.4-1~deb13u1", urgency="high", rel="trixie"):
    r = {"status": status, "urgency": urgency, "repositories": {rel: "3.5.1-1"}}
    if fixed is not None:
        r["fixed_version"] = fixed
    if security is not None:
        r["repositories"][f"{rel}-security"] = security
    return {"releases": {rel: r}}


class Versions(unittest.TestCase):
    def test_dpkg_order(self):
        lower = [("1.0~rc1", "1.0"), ("1.0", "1.0.1"), ("2.4", "2.40"), ("1.0-1", "1.0-1+deb13u1"),
                 ("2.0", "1:0.1"), ("1.2.3-1", "1.2.3+dfsg-1"), ("3.5.1-1", "3.5.4-1~deb13u1"),
                 ("9", "10"), ("1.0a", "1.0b"), ("1.0~~", "1.0~")]
        for a, b in lower:
            self.assertLess(da.compare(a, b), 0, (a, b))
            self.assertGreater(da.compare(b, a), 0, (b, a))
        for a, b in [("1.0", "1.0"), ("1.0", "1.0-0"), ("0:1.0", "1.0"), ("1.01", "1.1")]:
            self.assertEqual(da.compare(a, b), 0, (a, b))


class Pinned(unittest.TestCase):
    def test_lowest_version_by_source_across_locks_without_binnmus(self):
        pins = da.pinned([lock(("libssl3t64", "3.5.1-1", "openssl"), ("openssl", "3.5.1-1+b1", "openssl")),
                          lock(("libssl3t64", "3.5.2-1", "openssl"), ("zlib1g", "1:1.3.1-1", "zlib"))])
        self.assertEqual(pins, {"openssl": "3.5.1-1", "zlib": "1:1.3.1-1"})

    def test_a_source_entry_wins_over_its_binaries(self):
        pins = da.pinned([lock(("login", "1:4.17-1", "shadow"), sources=(("shadow", "1:4.16-2"),))])
        self.assertEqual(pins, {"shadow": "1:4.16-2"})


class Fixes(unittest.TestCase):
    PINS = {"openssl": "3.5.1-1", "zlib": "1:1.3.1-1"}

    def test_a_security_archive_fix_above_the_pin_counts(self):
        tracker = {"openssl": {"CVE-2026-1": issue(), "CVE-2026-2": issue(urgency="medium")},
                   "zlib": {"CVE-2026-3": issue(fixed="1:1.3.1-2", security="1:1.3.1-2", urgency="low")}}
        found = da.fixes(tracker, self.PINS, "trixie")
        self.assertEqual([(f["source"], f["issue"], f["urgent"]) for f in found],
                         [("openssl", "CVE-2026-1", True), ("openssl", "CVE-2026-2", False),
                          ("zlib", "CVE-2026-3", False)])

    def test_what_is_not_a_fix_to_take(self):
        tracker = {"openssl": {
            "open": issue(status="open"),
            "not-affected": issue(fixed="0"),
            "already": issue(fixed="3.5.1-1"),
            "older": issue(fixed="3.4.0-1"),
            "point-release-only": issue(security=None),
            "security-behind": issue(security="3.5.2-1"),
            "other-release": issue(rel="bookworm"),
            "no-fixed": issue(fixed=None),
        }, "unpinned": {"CVE-x": issue()}, "garbage": "x"}
        self.assertEqual(da.fixes(tracker, self.PINS, "trixie"), [])


class Move(unittest.TestCase):
    def test_it_moves_only_the_debian_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            tools = pathlib.Path(d) / "tools.toml"
            text = '# c\n[debian]\nsnapshot = "20261118T000000Z"\n\n[root]\nrelease = "trixie"\n'
            tools.write_text(text)
            da.move("20261223T060000Z", tools)
            self.assertEqual(tools.read_text(), text.replace("20261118T000000Z", "20261223T060000Z"))
            with self.assertRaises(SystemExit):
                da.move("2026-12-23", tools)
            tools.write_text("[debian]\nrelease = 1\n")
            with self.assertRaises(SystemExit):
                da.move("20261223T060000Z", tools)

    def test_the_real_tools_file_has_one_line_to_move(self):
        text = da.TOOLS.read_text()
        self.assertEqual(len(__import__("re").findall(r'(?m)^\[debian\]\nsnapshot = "\d{8}T\d{6}Z"$', text)), 1)


class Body(unittest.TestCase):
    def test_it_lists_what_the_move_fixes_and_what_is_still_open(self):
        before = da.fixes({"openssl": {"CVE-1": issue(), "CVE-2": issue(urgency="low")}},
                          {"openssl": "3.5.1-1"}, "trixie")
        after = [f for f in before if f["issue"] == "CVE-2"]
        now = datetime.datetime(2026, 12, 23, 6, 0, tzinfo=datetime.UTC)
        text = da.body(before, after, "20261223T060000Z", now)
        self.assertIn("snapshot to 20261223T060000Z", text)
        self.assertIn("| openssl | CVE-1 | 3.5.1-1 | 3.5.4-1~deb13u1 | high |", text)
        self.assertIn("due within 72 hours", text)
        self.assertIn("by 2026-12-26 06:00 UTC", text)
        self.assertIn("Still open after the move", text)
        self.assertIn("openssl CVE-2", text)
        self.assertTrue(text.endswith("<!-- s9 start=2026-12-23T06:00Z due=2026-12-26T06:00Z -->\n"))
        text = da.body(after, [], "20261223T060000Z", now)
        self.assertIn("7 days", text)
        self.assertIn("due=2026-12-30T06:00Z", text)
        self.assertNotIn("Still open", text)


class Command(unittest.TestCase):
    def test_check_reads_the_real_locks_and_writes_github_output(self):
        pins = da.pinned(da.load_locks())
        self.assertIn("openssl", pins)
        source, version = "openssl", pins["openssl"]
        tracker = {source: {"CVE-x": issue(fixed=version + "+zz", security=version + "+zz")}}
        with tempfile.TemporaryDirectory() as d:
            t = pathlib.Path(d) / "t.json"
            t.write_text(json.dumps(tracker))
            report = pathlib.Path(d) / "r.json"
            out = subprocess.run([sys.executable, "-I", str(SCRIPTS / "debian_advisories.py"), "check",
                                  "--tracker", str(t), "--report", str(report)],
                                 capture_output=True, text=True, check=True)
            self.assertEqual(out.stdout, "found=true\n")
            self.assertEqual(json.loads(report.read_text())[0]["issue"], "CVE-x")
            # The locks still pin the old version, so the move fixed nothing.
            body = subprocess.run([sys.executable, "-I", str(SCRIPTS / "debian_advisories.py"), "body",
                                   "--tracker", str(t), "--before", str(report), "20261223T060000Z"],
                                  capture_output=True, text=True)
            self.assertEqual(body.returncode, 3)
            self.assertEqual(body.stdout, "")
            t.write_text("{}")
            out = subprocess.run([sys.executable, "-I", str(SCRIPTS / "debian_advisories.py"), "check",
                                  "--tracker", str(t)], capture_output=True, text=True, check=True)
            self.assertEqual(out.stdout, "found=false\n")


if __name__ == "__main__":
    unittest.main()
