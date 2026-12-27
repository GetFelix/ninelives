import pathlib
import shutil
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import mission_control_policy as mp  # noqa: E402

MAIN = ROOT / "tools" / "mission-control" / "src" / "main.rs"


class Policy(unittest.TestCase):
    def test_it_is_read_from_the_source(self):
        rules = mp.policy(MAIN.read_text(encoding="utf-8"))
        self.assertTrue(rules.startswith("default-src 'none'; "), rules)
        self.assertIn("connect-src dioxus://index.html//__events ", rules)
        # A file of the person's, loaded as a script, could be read from its error.
        self.assertIn("; script-src 'unsafe-inline' 'unsafe-eval'; ", rules)

    @unittest.skipUnless(shutil.which("node"), "no node to read it with")
    def test_what_runs_in_the_page_is_javascript(self):
        read = subprocess.run(["node", "-e", "new Function(require('fs').readFileSync(0, 'utf8'))"],
                              input=mp.SCRIPT % "[]", text=True, capture_output=True, timeout=30)
        self.assertEqual(read.returncode, 0, read.stderr)

    def test_a_wrong_answer_is_named(self):
        good = [(what, "loaded" if may else "failed", not may) for what, _, _, may in mp.TRIES]
        self.assertEqual(mp.problems(good, set()), [])
        open_ = [(what, "loaded", False) for what, _, _, _ in mp.TRIES]
        self.assertEqual(len(mp.problems(open_, set())), sum(not may for *_, may in mp.TRIES))
        shut = [(what, "failed", True) for what, _, _, _ in mp.TRIES]
        self.assertEqual(len(mp.problems(shut, set())), sum(may for *_, may in mp.TRIES))
        reached = {url for _, _, url, may in mp.TRIES if not may}
        self.assertTrue(mp.problems(good, reached))


if __name__ == "__main__":
    unittest.main()
