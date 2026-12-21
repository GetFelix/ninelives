"""Unit tests for scripts/check_ruleset.py.

Run from the repository root: python3 -m unittest discover -s scripts/tests
"""
import contextlib
import copy
import io
import json
import pathlib
import sys
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import check_ruleset as cr  # noqa: E402

EXPECTED = json.loads(cr.EXPECTED.read_text())["ruleset"]


def rule(ruleset, kind):
    return next(r for r in ruleset["rules"] if r["type"] == kind)


class Compare(unittest.TestCase):
    def setUp(self):
        self.live = copy.deepcopy(EXPECTED)

    def test_the_recorded_ruleset_protects_main(self):
        kinds = {r["type"] for r in EXPECTED["rules"]}
        self.assertEqual(kinds, {"deletion", "non_fast_forward", "pull_request", "required_status_checks"})
        self.assertEqual(rule(EXPECTED, "pull_request")["parameters"]["allowed_merge_methods"], ["squash"])
        self.assertEqual(EXPECTED["enforcement"], "active")
        self.assertIn("CI ok", [c["context"] for c in
                                rule(EXPECTED, "required_status_checks")["parameters"]["required_status_checks"]])

    def test_order_ids_and_time_zones_do_not_matter(self):
        self.live.update(id=1, node_id="x", _links={}, updated_at="2026-12-14T04:28:43.246Z")
        self.live["rules"].reverse()
        rule(self.live, "required_status_checks")["parameters"]["required_status_checks"].reverse()
        self.assertEqual(cr.compare(EXPECTED, self.live), [])

    def test_each_weakening_differs(self):
        def drop(kind):
            return lambda r: r["rules"].remove(rule(r, kind))
        changes = {
            "deletion allowed": drop("deletion"),
            "force push allowed": drop("non_fast_forward"),
            "no pull request": drop("pull_request"),
            "a required check dropped": lambda r: rule(r, "required_status_checks")["parameters"]
            ["required_status_checks"].pop(),
            "merge commits allowed": lambda r: rule(r, "pull_request")["parameters"]
            ["allowed_merge_methods"].append("merge"),
            "not enforced": lambda r: r.update(enforcement="evaluate"),
            "not the default branch": lambda r: r["conditions"]["ref_name"].update(include=[]),
            "another bypass actor": lambda r: r["bypass_actors"].append({"actor_id": 2}),
            "edited since": lambda r: r.update(updated_at="2027-01-01T00:00:00Z"),
        }
        for name, change in changes.items():
            live = copy.deepcopy(EXPECTED)
            change(live)
            with self.subTest(name):
                self.assertNotEqual(cr.compare(EXPECTED, live), [])

    def run_main(self, live):
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d) / "live.json"
            f.write_text(json.dumps(live))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                return cr.main(["--live", str(f)]), out.getvalue()

    def test_hidden_bypass_actors_are_reported_not_compared(self):
        del self.live["bypass_actors"]
        code, out = self.run_main(self.live)
        self.assertEqual(code, 0, out)
        self.assertIn("bypass_actors is not visible", out)

    def test_an_unreadable_response_fails(self):
        for live in ([], {"message": "Not Found"}, {**EXPECTED, "updated_at": "soon"}):
            with self.subTest(live=str(live)[:30]):
                self.assertEqual(self.run_main(live)[0], 1)


if __name__ == "__main__":
    unittest.main()
