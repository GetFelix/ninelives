"""The page checker's own parts that need no browser (#481)."""
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import mission_control_pages as mp  # noqa: E402

ROUTER = SCRIPTS.parent / "tools" / "mission-control" / "src" / "main.rs"


def seen(**changes) -> dict:
    return {"heading": "Overview", "sample": True, "cut": [], **changes}


def result(page: str, *rules: str, problems=(), wide="") -> dict:
    return {"page": page, "address": "/" + page, "width": 390, "heading": page, "problems": list(problems), "wide": wide,
            "axe": [{"id": r, "impact": "serious", "help": f"{r} help", "nodes": [{"target": ".a", "why": "a | b"}]}
                    for r in rules]}


class Pages(unittest.TestCase):
    def test_every_route_is_opened_and_none_is_made_up(self):
        router = ROUTER.read_text(encoding="utf-8")
        routes = set(re.findall(r'#\[route\("([^"]+)"\)\]', router))
        redirects = set(re.findall(r'#\[redirect\("([^"]+)",', router))
        self.assertGreater(len(routes), 10)
        self.assertEqual(redirects, {"/workloads"})
        self.assertEqual({p[0] for p in mp.PAGES}, routes | redirects)
        self.assertLessEqual(set(mp.TABS), routes)

    def test_the_tabs_are_the_apps(self):
        nav = (ROUTER.parent / "nav.rs").read_text(encoding="utf-8")
        for row, entry in (("MACHINES", "Machines"), ("ACTIVITY", "Activity")):
            tabs = re.findall(r"Tab::(\w+)", re.search(rf"const {row}: .*? = \[(.*?)\];", nav, re.S)[1])
            self.assertEqual([tab for of, tab in mp.TABS.values() if of == entry], tabs)

    def test_each_screenshot_has_its_own_name(self):
        names = [p[2] for p in mp.PAGES]
        self.assertEqual(len(names), len(set(names)))
        self.assertNotIn("drawer", names)


class Scripts(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "no node to read them with")
    def test_what_runs_in_the_page_is_javascript(self):
        for name in ("READY", "LOOK", "AXE", "MIDDLE", "PRESS", "SHOWS", "TAB", "PLACES", "OPEN", "ENTRIES",
                     "DRAWER", "READY_MS", "TIMED", "ELEMENTS", "CONTROLS", "FOCUS"):
            with self.subTest(name):
                read = subprocess.run(["node", "-e", "new Function(require('fs').readFileSync(0, 'utf8'))"],
                                      input=getattr(mp, name), text=True, capture_output=True, timeout=30)
                self.assertEqual(read.returncode, 0, read.stderr)


class Policy(unittest.TestCase):
    """The policy a host sends (0020)."""

    def test_it_lets_no_string_become_code_and_nothing_leave_the_site(self):
        text = (ROUTER.parents[1] / "csp.txt").read_text(encoding="utf-8")
        self.assertEqual(text.count("\n"), 1)
        rules = {name: values for name, *values in (r.split() for r in text.strip().split(";"))}
        self.assertEqual(rules["script-src"], ["'self'", "'wasm-unsafe-eval'"])
        self.assertEqual(rules["connect-src"], ["'self'"])
        self.assertEqual(rules["default-src"], ["'self'"])
        for name in ("object-src", "base-uri", "form-action", "frame-ancestors"):
            self.assertEqual(rules[name], ["'none'"], name)


class Problems(unittest.TestCase):
    def test_a_good_page_has_none(self):
        self.assertEqual(mp.problems(seen(), []), [])

    def test_each_fault_is_named(self):
        self.assertIn("did not render", mp.problems(seen(heading=""), [])[0])
        self.assertIn("I1", mp.problems(seen(sample=False), [])[0])
        self.assertIn("section.panel by 90 px", mp.problems(seen(cut=["section.panel by 90 px"]), [])[0])
        self.assertIn("panicked", mp.problems(seen(), ["panicked at src/main.rs"])[0])


class Keyboard(unittest.TestCase):
    def stop(self, i, **changes) -> dict:
        return {"stop": i, "name": f'a "{i}"', "seen": True, "marked": True, **changes}

    def test_a_page_whose_every_control_is_reached_seen_and_marked_is_fine(self):
        # -1 is a box the browser lets the focus into so that the keys scroll it.
        self.assertEqual(mp.tab_problems({"due": ["a", "b"], "mouse": []},
                                         [self.stop(0), self.stop(-1), self.stop(1)]), [])

    def test_each_fault_is_named(self):
        due = {"due": ["a", "b"], "mouse": []}
        self.assertEqual(mp.tab_problems(due, [self.stop(0)]), ["the Tab key never reaches b"])
        self.assertIn('hidden or covered, on a "1"', mp.tab_problems(due, [self.stop(0), self.stop(1, seen=False)])[0])
        self.assertIn('marks the focus on a "0"', mp.tab_problems(due, [self.stop(0, marked=False), self.stop(1)])[0])
        self.assertEqual(mp.tab_problems({"due": [], "mouse": ["td"]}, []), ["only the mouse can use td"])

    def test_a_long_list_is_cut(self):
        said = mp.tab_problems({"due": [str(i) for i in range(9)], "mouse": []}, [])
        self.assertEqual(said, ["the Tab key never reaches 0, 1, 2, 3, 4 and 4 more"])


class Tabs(unittest.TestCase):
    def look(self, entries, tabs, on=None) -> dict:
        return {"entries": entries, "tabs": tabs, "tabsOn": tabs if on is None else on}

    def test_the_shown_tab_and_its_entry_are_marked(self):
        self.assertEqual(mp.nav_problems("/why?:from", "/why", self.look(["Activity"], ["Why"])), [])
        self.assertIn("[]", mp.nav_problems("/why?:from", "/why", self.look(["Activity"], []))[0])
        self.assertIn("Audit", mp.nav_problems("/why?:from", "/why", self.look(["Activity"], ["Audit", "Why"]))[0])
        self.assertIn("sidebar marks []", mp.nav_problems("/cluster", "/cluster", self.look([], ["Cluster"]))[0])
        self.assertEqual(len(mp.nav_problems("/cluster", "/cluster", self.look(["Machines"], ["Cluster"], on=[]))), 1)

    def test_a_page_that_is_alone_has_no_row(self):
        self.assertEqual(mp.nav_problems("/machines/:id", "/machines/a", self.look(["Machines"], [])), [])
        self.assertIn("not []", mp.nav_problems("/machines/:id", "/machines/a", self.look(["Machines"], ["Machines"]))[0])

    def test_every_page_has_its_entry(self):
        for route, address, _ in mp.PAGES:
            mp.entry_due(route, address)  # Raises for a route no list has.
        self.assertEqual(mp.entry_due("/r/:noun/:name", "/r/vm/a"), "Virtual machines")
        # A cluster has the same entries as the sample.
        self.assertEqual(mp.entry_due("/r/:noun", "/r/network?state=ready"), "Networks")
        self.assertEqual(mp.entry_due("/r/:noun/:name", "/r/vm/db?state=failed"), "Virtual machines")
        self.assertEqual(mp.entry_due("/r/:noun/:name", "/r/volume/ledger?state=empty"), "Volumes")
        self.assertIn("sidebar marks ['Run']", mp.nav_problems("/stats", "/stats", self.look(["Run"], []))[0])
        self.assertIn("not []", mp.nav_problems("/names/:..path", "/names", self.look(["Programs"], []))[0])
        self.assertEqual(mp.nav_problems("/", "/?state=connect", self.look([], [])), [])


class Sidebar(unittest.TestCase):
    def test_every_entry_has_to_be_inside_the_window(self):
        self.assertEqual(mp.outside([["Overview", True], ["Access", True]]), [])
        self.assertEqual(mp.outside([["Overview", True], ["Stats", False], ["Access", False]]),
                         ["the sidebar's entry Stats is outside the window",
                          "the sidebar's entry Access is outside the window"])
        self.assertIn("no entries", mp.outside([])[0])


class States(unittest.TestCase):
    def test_a_state_page_may_not_show_what_only_the_sample_has(self):
        self.assertEqual(mp.state_problems("/", "14:05:00 temp-alerts", "LIVE 14:05:00"), [])
        self.assertEqual(mp.state_problems("/?state=ready", "temp-alerts", "LIVE"), [])
        self.assertIn("14:05:00", mp.state_problems("/?state=ready", "14:05:00", "LIVE")[0])
        self.assertIn("temp-alerts", mp.state_problems("/?state=refused", "temp-alerts", "NOT LIVE")[0])
        self.assertIn("pgdata", mp.state_problems("/r/volume?state=ready", "pgdata 200 GiB", "LIVE")[0])

    def test_only_a_current_page_is_live_and_the_word_can_be_seen(self):
        for state in ("ready", "empty"):
            self.assertEqual(mp.state_problems(f"/?state={state}", "", "LIVE"), [])
            self.assertEqual(len(mp.state_problems(f"/?state={state}", "", "NOT LIVE")), 1)
        for state in ("loading", "stale", "refused", "failed"):
            self.assertEqual(mp.state_problems(f"/?state={state}", "", "NOT LIVE"), [])
            self.assertEqual(len(mp.state_problems(f"/?state={state}", "", "LIVE")), 1)
            self.assertEqual(len(mp.state_problems(f"/?state={state}", "", "")), 1)

    def test_the_names_looked_for_are_the_samples(self):
        sample = (ROUTER.parent / "data.rs").read_text(encoding="utf-8")
        for name in mp.SAMPLE_WORKLOADS:
            self.assertIn(f'"{name}"', sample)
        # Where each kind's names are: the whole sample's, and those of `?state=`.
        kept = {"vm": ("plugins.rs", "vms.rs"), "volume": ("volumes.rs", "volumes/kept.rs"),
                "network": ("networks.rs", "networks/kept.rs")}
        for route, address, _ in mp.PAGES:
            if route == "/r/:noun/:name":
                noun, _, name = address.removeprefix("/r/").partition("/")
                name, _, state = name.partition("?")
                if not name.startswith("no-such-"):
                    text = (ROUTER.parent / kept[noun][1 if state else 0]).read_text(encoding="utf-8")
                    self.assertIn(f'"{name}"', text)


def measured(kind: str = "press", ms=20.0, elements: int = 900) -> dict:
    return {"what": "/x", "kind": kind, "ms": ms, "elements": elements}


class AtSize(unittest.TestCase):
    def test_each_limit_is_named(self):
        self.assertEqual(mp.size_problems([measured(), measured("ready", mp.MAX_READY_MS, mp.MAX_ELEMENTS)]), [])
        self.assertIn("over 500", mp.size_problems([measured(ms=501.0)])[0])
        self.assertIn("over 5000", mp.size_problems([measured("ready", 5001.0)])[0])
        self.assertIn("4001 elements", mp.size_problems([measured(elements=4001)])[0])
        self.assertIn("never shown", mp.size_problems([measured(ms=None)])[0])

    def test_the_numbers_are_in_the_report(self):
        sized = {**result("at size"), "measured": [measured(ms=20.4), measured(ms=None)]}
        text = mp.report([sized], {}, {})[0]
        self.assertIn("| /x | 20 | 900 |", text)
        self.assertIn("| /x | never | 900 |", text)

    def test_the_filters_and_tables_it_names_are_the_apps(self):
        pages = ROUTER.parent / "pages"
        app = (pages / "programs.rs").read_text(encoding="utf-8") + (pages / "machines" / "found.rs").read_text(
            encoding="utf-8")
        filters = [p for _, _, presses in mp.AT_SIZE for p in presses if p[0] == "filter"]
        self.assertEqual(len(filters), 2)
        for _, label, _, table in filters:
            self.assertIn(f'"aria-label": "{label}"', app)
            self.assertIn(f'label: "{table}"', app)


class Report(unittest.TestCase):
    def test_a_clean_run_passes(self):
        self.assertTrue(mp.report([result("a"), result("b")], {}, {})[1])

    def test_a_problem_fails(self):
        text, ok = mp.report([result("a", problems=["no heading"])], {}, {})
        self.assertFalse(ok)
        self.assertIn("| a | 390 | no heading | no |", text)

    def test_a_new_rule_fails_and_a_known_one_does_not(self):
        broken = [result("a", "color-contrast"), result("b", "color-contrast")]
        text, ok = mp.report(broken, {}, {})
        self.assertFalse(ok)
        self.assertIn("a \\| b", text)
        self.assertTrue(mp.report(broken, {("color-contrast", "*"): "#1"}, {})[1])

    def test_a_rule_known_on_one_page_is_new_on_another(self):
        broken = [result("a", "target-size"), result("b", "target-size")]
        text, ok = mp.report(broken, {("target-size", "a"): "#1"}, {})
        self.assertFalse(ok)
        self.assertIn("| b |", text)

    def test_a_page_wider_than_the_screen_fails_unless_it_is_known_at_that_width(self):
        wide = [result("a", wide="310 px too wide: table.x")]
        self.assertFalse(mp.report(wide, {}, {})[1])
        self.assertFalse(mp.report(wide, {}, {("a", 1024): "#1"})[1])
        self.assertTrue(mp.report(wide, {}, {("a", 390): "#1"})[1])

    def test_what_is_fixed_has_to_leave_its_list(self):
        text, ok = mp.report([result("a"), result("b", "listitem")],
                             {("color-contrast", "*"): "#1", ("listitem", "a"): "#1", ("listitem", "b"): "#1"},
                             {("a", 390): "#1"})
        self.assertFalse(ok)
        self.assertIn("known lists: color-contrast on *, listitem on a, a at 390.", text)

    def test_a_known_problem_does_not_hide_another(self):
        self.assertFalse(mp.report([result("a", "listitem", problems=["no heading"])], {("listitem", "a"): "#1"}, {})[1])


class Serve(unittest.TestCase):
    def test_files_the_app_page_for_a_route_and_404_for_a_missing_asset(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "site"
            (root / "assets").mkdir(parents=True)
            (root / "index.html").write_text("app")
            (root / "assets" / "a.wasm").write_bytes(b"\0asm")
            (pathlib.Path(tmp) / "secret").write_text("no")
            with mp.serve(root, "default-src 'self'") as base:
                def get(path):
                    with urllib.request.urlopen(base + path, timeout=10) as r:
                        return r.headers["Content-Type"], r.read()
                self.assertEqual(get("/")[1], b"app")
                with urllib.request.urlopen(base + "/", timeout=10) as r:
                    self.assertEqual(r.headers["Content-Security-Policy"], "default-src 'self'")
                self.assertEqual(get("/machines/worker-1?view=x")[1], b"app")
                self.assertEqual(get("/assets/a.wasm"), ("application/wasm", b"\0asm"))
                self.assertEqual(get("/../secret")[1], b"app")
                with self.assertRaises(urllib.error.HTTPError) as e:
                    get("/assets/gone.js")
                self.assertEqual(e.exception.code, 404)
                e.exception.close()


if __name__ == "__main__":
    unittest.main()
