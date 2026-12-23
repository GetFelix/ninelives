"""The S9 report on the advisory bumps (#57)."""
import datetime
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import advisory_times as at  # noqa: E402
import debian_advisories as da  # noqa: E402
import kernel_release as kr  # noqa: E402

REPO = "GetFelix/ninelives"
UTC = datetime.UTC


def pull(number, ref, body, state="closed", merged=None, repo=REPO):
    return {"number": number, "state": state, "merged_at": merged, "body": body,
            "head": {"ref": ref, "repo": {"full_name": repo}}}


def kernel_body(day):
    return kr.body("6.18.66", day, datetime.datetime(2026, 12, 20, tzinfo=UTC))


class Bumps(unittest.TestCase):
    def test_a_kernel_bump_s_clock_comes_from_its_own_body(self):
        found, _ = at.bumps([pull(7, "bump/kernel-6.18.66", kernel_body("2026-12-19"), merged="2026-12-20T12:00:00Z")], REPO)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["start"], datetime.datetime(2026, 12, 19, tzinfo=UTC))
        self.assertEqual(found[0]["due"], datetime.datetime(2026, 12, 22, tzinfo=UTC))
        self.assertEqual(found[0]["kind"], "kernel")

    def test_a_debian_bump_s_clock_too(self):
        now = datetime.datetime(2026, 12, 20, 6, 0, tzinfo=UTC)
        fix = {"source": "openssl", "issue": "CVE-1", "pinned": "1", "fixed": "2", "urgency": "high", "urgent": True}
        body = da.body([fix], [], "20261220T060000Z", now)
        found, _ = at.bumps([pull(8, "bump/debian-20261220T060000Z", body, state="open")], REPO)
        self.assertEqual(found[0]["due"] - found[0]["start"], datetime.timedelta(hours=72))

    def test_only_this_repository_s_bump_branches_with_one_marker_count(self):
        body = kernel_body("2026-12-19")
        others = [
            pull(1, "feature/kernel", body, merged="2026-12-20T00:00:00Z"),
            pull(2, "bump/kernel-6.18.66", body, merged="2026-12-20T00:00:00Z", repo="someone/fork"),
            pull(3, "bump/kernel-6.18.66", "no marker", merged="2026-12-20T00:00:00Z"),
            pull(4, "bump/kernel-6.18.66", body + body, merged="2026-12-20T00:00:00Z"),
            pull(5, "bump/kernel-6.18.66; rm -rf", body, merged="2026-12-20T00:00:00Z"),
            # A marker whose deadline is not after its start.
            pull(6, "bump/kernel-6.18.66", "<!-- s9 start=2026-12-20T00:00Z due=2026-12-19T00:00Z -->"),
            None, {"number": "x"},
        ]
        # Ones with no clock to read are named, if they are open or merged.
        self.assertEqual(at.bumps(others, REPO), ([], [3, 4]))

    def test_a_body_edited_on_the_site_has_crlf_line_ends(self):
        body = kernel_body("2026-12-19").replace("\n", "\r\n")
        found, unread = at.bumps([pull(7, "bump/kernel-6.18.66", body, state="open")], REPO)
        self.assertEqual((len(found), unread), (1, []))


class Report(unittest.TestCase):
    def test_a_marker_with_an_impossible_date_is_skipped_not_fatal(self):
        body = "fix\n<!-- s9 start=2026-13-40T00:00Z due=2026-12-22T00:00Z -->"
        self.assertEqual(at.bumps([pull(7, "bump/kernel-6.18.66", body, state="open")], REPO), ([], [7]))
        text, late = at.report([], [7], datetime.datetime(2026, 12, 24, tzinfo=UTC))
        self.assertIn("No S9 times to read in: #7.", text)
        self.assertFalse(late)

    def test_merged_bumps_show_hours_and_whether_they_met_s9(self):
        body = kernel_body("2026-12-19")
        found, _ = at.bumps([pull(7, "bump/kernel-6.18.66", body, merged="2026-12-20T12:00:00Z"),
                             pull(9, "bump/kernel-6.18.67", body, merged="2026-12-23T06:00:00Z")], REPO)
        text, late = at.report(found, [], datetime.datetime(2026, 12, 24, tzinfo=UTC))
        self.assertFalse(late)
        self.assertIn("1 of 2 merged bumps met their deadline.", text)
        self.assertIn("| #7 | kernel | 2026-12-19 00:00 | 2026-12-20 12:00 | 36.0 | met |", text)
        self.assertIn("missed by 30.0 h", text)

    def test_an_open_bump_past_its_deadline_fails_the_run(self):
        found, _ = at.bumps([pull(8, "bump/kernel-6.18.66", kernel_body("2026-12-19"), state="open")], REPO)
        text, late = at.report(found, [], datetime.datetime(2026, 12, 21, tzinfo=UTC))
        self.assertFalse(late)
        self.assertIn("| 24.0 |", text)
        text, late = at.report(found, [], datetime.datetime(2026, 12, 22, 6, tzinfo=UTC))
        self.assertTrue(late)
        self.assertIn("past by 6.0", text)

    def test_the_command_reads_json_lines_and_exits_1_when_late(self):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "pulls.jsonl"
            path.write_text(json.dumps(pull(8, "bump/kernel-6.18.66", kernel_body("2026-12-19"), state="open")) + "\n")
            run = subprocess.run([sys.executable, "-I", str(SCRIPTS / "advisory_times.py"), str(path),
                                  "--repo", REPO, "--now", "2026-12-23T00:00:00Z"], capture_output=True, text=True)
            self.assertEqual(run.returncode, 1)
            self.assertIn("#8", run.stdout)

    def test_values_may_come_one_to_a_line_or_indented(self):
        a, b = pull(1, "x", ""), pull(2, "y", "")
        self.assertEqual(at.read_stream(json.dumps(a) + "\n" + json.dumps(b, indent=2)), [a, b])
        self.assertEqual(at.read_stream("  \n"), [])


if __name__ == "__main__":
    unittest.main()
