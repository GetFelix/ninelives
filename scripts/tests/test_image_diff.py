"""Unit tests for scripts/image_diff.py.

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
import image_diff as idf  # noqa: E402

NAME = "ninelives-dev-0123456789ab-production-x86_64"


def inventory(packages, components=(), kernel="6.18.64", config="aa", init="11"):
    return {
        "snapshot": "20261118T000000Z",
        "packages": [{"name": n, "version": v, "kept": True} for n, v in packages],
        "components": [{"name": n, "version": v, "sha256": "x"} for n, v in components],
        "kernel": {"version": kernel, "config_sha256": config, "image_sha256": "bb"},
        "init": {"sha256": init},
        "toolchain": {"rust": "1.99.1"},
    }


def f(path, kind="file", mode=0o644, uid=0, gid=0, link=None):
    return {"path": path, "type": kind, "mode": mode, "uid": uid, "gid": gid, "size": 1,
            **({"link": link} if link else {})}


class Report(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, inv, files):
        d = self.root / name
        d.mkdir()
        (d / "inventory.json").write_text(json.dumps(inv))
        (d / "files.json").write_text(json.dumps(files))
        return d

    def test_every_kind_of_change(self):
        base = self.write("base", inventory([("libc6", "2.41-1"), ("openssl", "3.5.1-1"), ("old", "1")],
                                            [("felixd", "0.2.0")]),
                          [f("/usr/bin/a", mode=0o755), f("/usr/bin/gone", mode=0o755), f("/etc/x", uid=900, gid=900),
                           f("/usr/lib/l", kind="symlink", mode=0o777, link="a")])
        head = self.write("head", inventory([("libc6", "2.41-1"), ("openssl", "3.5.4-1~deb13u1"), ("new", "2")],
                                            [("felixd", "0.2.1")], kernel="6.18.65", init="22"),
                          [f("/usr/bin/a", mode=0o755), f("/usr/bin/new", mode=0o750), f("/etc/x", uid=900, gid=901),
                           f("/usr/lib/l", kind="symlink", mode=0o777, link="b")])
        text = idf.report("x86_64", head, base)
        self.assertIn("### What changes in the `x86_64` image", text)
        self.assertIn("- `openssl` `3.5.1-1` → `3.5.4-1~deb13u1`", text)
        self.assertIn("- added `new` `2`", text)
        self.assertIn("- removed `old` `1`", text)
        self.assertNotIn("libc6", text)
        self.assertIn("- `felixd` `0.2.0` → `0.2.1`", text)
        self.assertIn("- `kernel.version` `6.18.64` → `6.18.65`", text)
        self.assertIn("- `init.sha256` `11` → `22`", text)
        self.assertIn("- added `/usr/bin/new` `0o750`", text)
        self.assertIn("- removed `/usr/bin/gone` `0o755`", text)
        self.assertIn("- `/etc/x` `900:900` → `900:901`", text)
        self.assertIn("- `/usr/lib/l` `a` → `b`", text)

    def test_nothing_changes(self):
        inv, files = inventory([("libc6", "2.41-1")]), [f("/usr/bin/a", mode=0o755)]
        text = idf.report("aarch64", self.write("h", inv, files), self.write("b", inv, files))
        self.assertIn("Nothing in the inventory or the file list changes.", text)

    def test_no_base_or_no_head(self):
        inv, files = inventory([]), []
        head = self.write("h", inv, files)
        self.assertIn("no inventory to compare with yet", idf.report("x86_64", head, None))
        self.assertIn("no inventory to compare with yet", idf.report("x86_64", head, self.root / "missing"))
        (self.root / "bad").mkdir()
        (self.root / "bad" / "inventory.json").write_text("[")
        (self.root / "bad" / "files.json").write_text("[]")
        self.assertIn("no inventory to compare with yet", idf.report("x86_64", head, self.root / "bad"))
        self.assertIn("This build has no inventory", idf.report("x86_64", self.root / "missing", head))

    def test_a_record_cannot_put_markdown_in_the_summary(self):
        base = self.write("b", inventory([]), [])
        head = self.write("h", inventory([("evil](http://x)", "1"), ("ok", "1`; rm")]), [f("/x y", mode=0o755)])
        text = idf.report("x86_64", head, base)
        self.assertNotIn("](http", text)
        self.assertNotIn("rm", text)
        self.assertEqual(text.count("`(unprintable)`"), 3)

    def test_long_sections_are_counted(self):
        base = self.write("b", inventory([]), [])
        head = self.write("h", inventory([(f"p{i:03}", "1") for i in range(70)]), [])
        text = idf.report("x86_64", head, base)
        self.assertIn("- and 10 more", text)


class Record(unittest.TestCase):
    def test_it_copies_the_one_inventory_and_file_list(self):
        with tempfile.TemporaryDirectory() as d:
            out, dest = pathlib.Path(d) / "out", pathlib.Path(d) / "dest"
            out.mkdir()
            (out / f"{NAME}.inventory.json").write_text("{}")
            (out / f"{NAME}.files.json").write_text("[]")
            r = subprocess.run([sys.executable, "-I", str(SCRIPTS / "image_diff.py"), "record", str(out), str(dest)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(sorted(p.name for p in dest.iterdir()), ["files.json", "inventory.json"])
            (out / f"{NAME}-2.inventory.json").write_text("{}")
            with self.assertRaises(idf.DiffError):
                idf.record(out, dest)


if __name__ == "__main__":
    unittest.main()
