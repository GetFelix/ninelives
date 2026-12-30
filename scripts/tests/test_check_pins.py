"""Unit tests for scripts/check_pins.py.

Run from the repository root: python3 -m unittest discover -s scripts/tests
"""
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import check_pins as cp  # noqa: E402

SCRIPT = SCRIPTS / "check_pins.py"

TOOLS = """\
[mkosi]
version = "27.1"
url = "https://example.org/mkosi-27.1.tar.gz"
sha256 = "aa"

[tools]
release = "trixie"
packages = ["apt", "tar"]

[[rust.component]]
name = "rustc"
sha256 = "r1"

[[rust.component]]
name = "cargo"
sha256 = "c1"
"""

LOCK = """\
snapshot = "20261118T000000Z"

[[root.package]]
name = "base-files"
version = "13.8"
sha256 = "b1"

[[root.package]]
name = "bash"
version = "5.2"
sha256 = "b2"
"""

KERNEL = 'version = "6.18.64"\nsha256 = "k1"\n'


def run(changed, base, head, base_dirs=frozenset({"images/keys/debian/", "kernel/keys/"})):
    return cp.check(sorted(changed), base.get, head.get, set(base_dirs))


class TomlMoves(unittest.TestCase):
    def test_changed_value_is_a_move(self):
        moves = cp.toml_moves("images/tools.toml", TOOLS, TOOLS.replace('"aa"', '"ab"'), False)
        self.assertEqual(moves, ["images/tools.toml: mkosi.sha256 'aa' -> 'ab'"])

    def test_comments_and_formatting_are_not(self):
        head = "# a comment\n" + TOOLS.replace('version = "27.1"', 'version   =   "27.1"  # pinned')
        self.assertEqual(cp.toml_moves("images/tools.toml", TOOLS, head, False), [])

    def test_a_new_entry_is_not_a_move(self):
        head = TOOLS + '\n[cosign]\nurl = "https://example.org/cosign"\nsha256 = "cc"\n'
        self.assertEqual(cp.toml_moves("images/tools.toml", TOOLS, head, False), [])

    def test_a_new_root_package_is_not_a_move(self):
        head = TOOLS.replace('["apt", "tar"]', '["apt", "e2fsprogs", "tar"]')
        self.assertEqual(cp.toml_moves("images/tools.toml", TOOLS, head, False), [])

    def test_array_entries_are_keyed_by_name_not_position(self):
        head = TOOLS.replace('[[rust.component]]\nname = "rustc"', '[[rust.component]]\nname = "rust-std"\nsha256 = "s1"\n\n[[rust.component]]\nname = "rustc"', 1)
        self.assertEqual(cp.toml_moves("images/tools.toml", TOOLS, head, False), [])
        moved = TOOLS.replace('"c1"', '"c2"')
        self.assertEqual(
            cp.toml_moves("images/tools.toml", TOOLS, moved, False),
            ["images/tools.toml: rust.component.[name=cargo].sha256 'c1' -> 'c2'"],
        )

    def test_renaming_an_entry_is_a_move(self):
        head = TOOLS.replace("[mkosi]", "[mkosi2]")
        moves = cp.toml_moves("images/tools.toml", TOOLS, head, False)
        self.assertEqual(moves, ["images/tools.toml: in top level, mkosi replaced by mkosi2"])
        head = TOOLS.replace('name = "cargo"\nsha256 = "c1"', 'name = "cargo2"\nsha256 = "c2"')
        self.assertEqual(len(cp.toml_moves("images/tools.toml", TOOLS, head, False)), 1)

    def test_a_lock_may_drop_and_add_packages(self):
        head = LOCK.replace('name = "bash"', 'name = "dash"')
        self.assertEqual(cp.toml_moves("images/debian.lock", LOCK, head, True), [])

    def test_a_lock_snapshot_or_version_is_a_move(self):
        head = LOCK.replace("20261118", "20261201").replace('"5.2"', '"5.3"')
        self.assertEqual(len(cp.toml_moves("images/debian.lock", LOCK, head, True)), 2)

    def test_a_new_or_deleted_file_moves_nothing(self):
        self.assertEqual(cp.toml_moves("images/tools.toml", None, TOOLS, False), [])
        self.assertEqual(cp.toml_moves("images/tools.toml", TOOLS, None, False), [])

    def test_invalid_toml(self):
        with self.assertRaises(cp.PinError):
            cp.toml_moves("images/tools.toml", TOOLS, "[", False)


class Check(unittest.TestCase):
    def test_no_pin_moved_allows_anything(self):
        head = TOOLS + '\n[cosign]\nurl = "u"\nsha256 = "cc"\n'
        files = ["images/tools.toml", "scripts/fetch_image.py", ".github/workflows/ci.yml"]
        self.assertEqual(run(files, {"images/tools.toml": TOOLS}, {"images/tools.toml": head}), [])

    def test_a_moved_pin_with_code_fails(self):
        files = ["images/tools.toml", "scripts/fetch_image.py"]
        errors = run(files, {"images/tools.toml": TOOLS}, {"images/tools.toml": TOOLS.replace('"aa"', '"ab"')})
        self.assertIn("  images/tools.toml: mkosi.sha256 'aa' -> 'ab'", errors)
        self.assertIn("  scripts/fetch_image.py", errors)
        self.assertNotIn("  images/tools.toml", errors)

    def test_a_moved_pin_with_pages_and_other_pins_passes(self):
        base = {"images/tools.toml": TOOLS, "images/debian.lock": LOCK}
        head = {
            "images/tools.toml": TOOLS.replace('"aa"', '"ab"'),
            "images/debian.lock": LOCK.replace("20261118", "20261201"),
        }
        files = [*head, "docs/components/image.md", "images/README.md"]
        self.assertEqual(run(files, base, head), [])

    def test_a_kernel_bump_may_bring_its_resolved_configs(self):
        base = {"kernel/VERSION": KERNEL}
        head = {"kernel/VERSION": KERNEL.replace("64", "65")}
        files = ["kernel/VERSION", "kernel/resolved/qemu-x86_64.config", "kernel/policy.toml", "kernel/fragments/x86_64.config"]
        self.assertEqual(run(files, base, head), [])
        self.assertNotEqual(run([*files, "scripts/kernel_build.sh"], base, head), [])

    def test_resolved_configs_are_not_companions_of_other_pins(self):
        base = {"images/tools.toml": TOOLS}
        head = {"images/tools.toml": TOOLS.replace('"aa"', '"ab"')}
        self.assertNotEqual(run(["images/tools.toml", "kernel/resolved/qemu-x86_64.config"], base, head), [])

    def test_a_component_bump_may_bring_dev_kit(self):
        comp = '[[component]]\nname = "felixd"\nversion = "0.2.0-preview.6"\n'
        base = {"images/components.toml": comp}
        head = {"images/components.toml": comp.replace("preview.6", "preview.7")}
        self.assertEqual(run(["images/components.toml", "scripts/dev_kit.sh"], base, head), [])
        self.assertNotEqual(run(["images/components.toml", "scripts/dev_kit.sh", "scripts/dev_cluster.py"], base, head), [])

    def test_a_key_change_in_an_existing_directory_is_a_move(self):
        files = ["images/keys/debian/trixie-stable.asc", "scripts/image_lock.py"]
        errors = run(files, {}, {})
        self.assertIn("  images/keys/debian/trixie-stable.asc: a key in images/keys/debian/ changed", errors)
        self.assertEqual(run(["kernel/keys/gregkh.asc", "kernel/README.md"], {}, {}), [])
        self.assertNotEqual(run(["kernel/keys/gregkh.asc", "kernel/policy.toml"], {}, {}), [])

    def test_a_new_key_directory_is_a_new_pin(self):
        files = ["images/keys/rust/release-key.asc", "scripts/init_toolchain.py"]
        self.assertEqual(run(files, {}, {}), [])

    def test_a_page_in_a_key_directory_is_a_page(self):
        self.assertEqual(run(["images/keys/debian/README.md", "scripts/x.py"], {}, {}), [])


class Git(unittest.TestCase):
    def git(self, *args):
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        subprocess.run(["git", *args], cwd=self.repo, check=True, capture_output=True, env=env)

    def write(self, path, text):
        p = self.repo / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = pathlib.Path(self.tmp.name)
        self.git("init", "-q", "-b", "main")
        self.write("images/tools.toml", TOOLS)
        self.write("images/keys/debian/a.asc", "key")
        self.write("scripts/x.py", "x = 1\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "base")

    def tearDown(self):
        self.tmp.cleanup()

    def check(self):
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), "HEAD~1", "HEAD"],
            cwd=self.repo, capture_output=True, text=True, check=False,
        )

    def test_end_to_end(self):
        self.write("images/tools.toml", TOOLS.replace('"aa"', '"ab"'))
        self.write("docs/bump.md", "why\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "bump")
        self.assertEqual(self.check().returncode, 0)
        self.write("scripts/x.py", "x = 2\n")
        self.write("images/keys/debian/a.asc", "other key")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "key and code")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("images/keys/debian/a.asc: a key in images/keys/debian/ changed", result.stderr)
        self.assertIn("  scripts/x.py", result.stderr)

    def test_unknown_revision(self):
        result = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), "nope", "HEAD"],
            cwd=self.repo, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("check_pins:", result.stderr)


if __name__ == "__main__":
    unittest.main()
