"""The checks behind the site's architecture pages (site/README.md)."""
import copy
import datetime
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "site/scripts"))

import check_architecture as arch  # noqa: E402
import fetch_issues  # noqa: E402
import ship  # noqa: E402

DAY = datetime.date(2026, 12, 25)
RECORDS = {
    "0001": {"n": "0001", "title": "One", "status": "Accepted", "url": "u1"},
    "0002": {"n": "0002", "title": "Two", "status": "Proposed", "url": "u2"},
}
DATA = {
    "labels": {s: s for s in arch.STATES},
    "state": {
        "a": {"is": "built", "since": DAY, "see": ["plugins/a"], "news": "A is here."},
        "b": {"is": "proposed", "since": DAY, "see": ["0002"]},
        "name-x": {"is": "decided", "since": DAY, "see": ["0001", "#12"]},
    },
    "overview": {"names": ["x"], "people": [{"id": "a", "name": "A", "part": "p"}]},
    "parts": [{"id": "p", "at": "a", "records": ["0001", "0002"], "read": [{"name": "D", "file": "docs/d.md"}],
               "blocks": [{"rows": [{"boxes": [{"id": "a", "name": "A"}, {"id": "b", "name": "B"}]}],
                           "list": [{"id": "name-x", "name": "/x"}]}]}],
}
THERE = {"plugins/a", "docs/d.md"}


def problems(change=lambda d, r: None, there=THERE, pages=("p",)):
    data, records = copy.deepcopy(DATA), copy.deepcopy(RECORDS)
    change(data, records)
    return arch.check(data, records, list(pages), there.__contains__)


class Check(unittest.TestCase):
    def one(self, text, *args, **kwargs):
        found = problems(*args, **kwargs)
        self.assertEqual(len(found), 1, found)
        self.assertIn(text, found[0])

    def test_the_page_as_it_is(self):
        self.assertEqual(problems(), [])

    def test_a_record_without_a_place(self):
        self.one("record 0003 (Three) is on no part",
                 lambda d, r: r.update({"0003": {"n": "0003", "title": "Three", "status": "Accepted", "url": ""}}))

    def test_an_accepted_record_shown_as_proposed(self):
        self.one("b is shown as proposed, and record 0002 is accepted", lambda d, r: r["0002"].update(status="Accepted"))

    def test_a_decision_on_a_proposed_record(self):
        self.one("record 0002 is only proposed", lambda d, r: d["state"]["name-x"].update(see=["0002"]))

    def test_a_path_that_is_gone(self):
        self.one("a: plugins/a doesn't exist", there={"docs/d.md"})
        self.one("p: docs/d.md doesn't exist", there={"plugins/a"})

    def test_boxes_and_states_go_together(self):
        self.one("b is drawn and has no line", lambda d, r: d["state"].pop("b"))
        self.one("c is in [state] and drawn nowhere", lambda d, r: d["state"].update(c=d["state"]["a"]))

    def test_a_state_that_is_no_state(self):
        self.one("'done' is not one of", lambda d, r: d["state"]["a"].update({"is": "done"}))

    def test_a_part_without_a_page(self):
        self.assertTrue(problems(pages=("p", "q")))


class Reminder(unittest.TestCase):
    def test_a_change_behind_something_not_running(self):
        lines = arch.reminders(DATA, DATA, ["plugins/a/src/main.rs"])
        self.assertEqual(lines[1:], ["a (built): plugins/a"])

    def test_a_line_left_alone_while_another_moved(self):
        self.assertEqual(arch.reminders(DATA, DATA, ["plugins/a/src/main.rs", arch.DATA])[1:], ["a (built): plugins/a"])

    def test_a_design_that_changed_moves_nothing(self):
        data = copy.deepcopy(DATA)
        data["state"]["a"]["see"] = ["docs/d.md"]
        self.assertEqual(arch.reminders(data, data, ["docs/d.md"]), [])

    def test_nothing_to_say(self):
        self.assertEqual(arch.reminders(DATA, DATA, ["plugins/ab/src/main.rs", "README.md"]), [])
        moved = copy.deepcopy(DATA)
        moved["state"]["a"].update({"is": "decided", "since": datetime.date(2026, 12, 26)})
        self.assertEqual(arch.reminders(moved, DATA, ["plugins/a/src/main.rs", arch.DATA]), [])
        running = copy.deepcopy(DATA)
        running["state"]["a"]["is"] = "runs"
        self.assertEqual(arch.reminders(running, running, ["plugins/a/src/main.rs"]), [])

    def test_a_state_that_kept_its_date(self):
        moved = copy.deepcopy(DATA)
        moved["state"]["a"]["is"] = "runs"
        self.assertEqual(arch.reminders(moved, DATA, [arch.DATA]), ["a went from built to runs and kept its date, 2026-12-25"])


class Shown(unittest.TestCase):
    def test_what_the_templates_get(self):
        out = arch.view(DATA, RECORDS, lambda p: p == "plugins/a")
        self.assertEqual(out["things"]["a"]["when"], "25 December 2026")
        self.assertEqual(out["things"]["a"]["see"], [{"name": "plugins/a", "url": f"{arch.REPO}/tree/main/plugins/a"}])
        self.assertEqual([t["news"] for t in out["shipped"]], ["A is here."])
        self.assertEqual(out["decisions"][0]["parts"], ["p"])


    def test_what_was_merged(self):
        self.assertEqual(arch.merged("2026-12-26\tvm-placement: a machine gone (for good) (#333) (#692)\n2026-12-26\tpushed by hand\n"),
                         [{"date": "2026-12-26", "when": "26 December 2026", "title": "vm-placement: a machine gone (for good)",
                           "url": f"{arch.REPO}/pull/692"}])


class Roadmap(unittest.TestCase):
    LIST = [{"id": "M0", "number": 1, "status": "active", "issues": [{"n": 1}, {"n": 2}]}]

    def issue(self, n, state="closed", reason="completed", on=1):
        return {"number": n, "state": state, "state_reason": reason, "milestone": on and {"number": on}}

    def test_in_step(self):
        found = [self.issue(1), self.issue(2, "open"), self.issue(3, "open", on=None), self.issue(4, "open", on=9), self.issue(5)]
        self.assertEqual(fetch_issues.behind(self.LIST, found), [])

    def test_done_with_an_open_issue(self):
        done = [dict(self.LIST[0], status="done")]
        self.assertEqual(fetch_issues.too_early(done, [self.issue(1), self.issue(2)]), {})
        self.assertEqual(fetch_issues.too_early(done, [self.issue(1, "open", on=None), self.issue(2), self.issue(7, "open")]),
                         {"M0": [1, 7]})
        self.assertEqual(fetch_issues.too_early(self.LIST, [self.issue(1, "open")]), {})

    def test_an_issue_that_is_not_listed(self):
        found = [self.issue(2, "open"), self.issue(7, "open")]
        self.assertEqual(fetch_issues.behind(self.LIST, found), ["#7 is open in M0 on GitHub and not on the roadmap"])

    def test_a_milestone_whose_issues_are_done(self):
        self.assertEqual(fetch_issues.behind(self.LIST, [self.issue(1), self.issue(2)]),
                         ["every issue of M0 is done, and its status is active"])
        self.assertEqual(fetch_issues.behind(self.LIST, [self.issue(1), self.issue(2, reason="not_planned")]), [])


class Ship(unittest.TestCase):
    TEXT = 'a = { is = "built", since = 2026-12-01, see = ["plugins/a"] }\nab = { is = "built", since = 2026-12-01, see = ["x"] }\n'

    def test_one_line_moves(self):
        text, line = ship.move(self.TEXT, "a", "runs", [], None, DAY)
        self.assertEqual(line, 'a = { is = "runs", since = 2026-12-25, see = ["plugins/a"] }')
        self.assertEqual(text.splitlines()[1], self.TEXT.splitlines()[1])

    def test_with_proof_and_news(self):
        _, line = ship.move(self.TEXT, "a", "runs", ["ci/a", "#5"], "A runs.", DAY)
        self.assertEqual(line, 'a = { is = "runs", since = 2026-12-25, see = ["ci/a", "#5"], news = "A runs." }')
        _, again = ship.move(line, "a", "runs", [], "A runs well.", DAY)
        self.assertEqual(again, 'a = { is = "runs", since = 2026-12-25, see = ["ci/a", "#5"], news = "A runs well." }')

    def test_an_unknown_thing(self):
        with self.assertRaises(SystemExit):
            ship.move(self.TEXT, "b", "runs", [], None, DAY)


if __name__ == "__main__":
    unittest.main()
