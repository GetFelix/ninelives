"""Unit tests for scripts/rebuild_component.py.

Run from the repository root: python3 -m unittest discover -s scripts/tests
"""
import contextlib
import copy
import hashlib
import io
import os
import pathlib
import shutil
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import check_components  # noqa: E402
import rebuild_component as rc  # noqa: E402

PINS = rc.components(rc.MANIFEST.read_text())


class Plan(unittest.TestCase):
    def test_only_changed_pins_are_rebuilt(self):
        self.assertEqual(rc.plan(PINS, PINS), ({"x86_64": [], "aarch64": []}, []))
        base = copy.deepcopy(PINS)
        base["felixd"]["artifacts"]["aarch64"]["sha256"] = "0" * 64
        builds, skipped = rc.plan(PINS, base)
        version = PINS["felixd"]["version"]
        self.assertEqual(builds["x86_64"], [{
            "component": "felixd", "repository": "GetFelix/felixd", "tag": f"v{version}",
            "stem": f"felixd-v{version}-x86_64-unknown-linux-gnu"}])
        self.assertEqual(len(builds["aarch64"]), 1)
        self.assertEqual(skipped, [])

    def test_a_component_that_is_not_rebuilt_is_named(self):
        builds, skipped = rc.plan(PINS, None)
        self.assertEqual({b["component"] for bs in builds.values() for b in bs}, {"felixd"})
        self.assertEqual(len(skipped), 1)
        self.assertIn("felix", skipped[0])
        self.assertIn("is not rebuilt", skipped[0])

    def test_a_component_nobody_classified_fails_the_manifest_check(self):
        text = rc.MANIFEST.read_text().replace('name = "felix"\n', 'name = "other"\n')
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d) / "components.toml"
            f.write_text(text)
            self.assertTrue([e for e in check_components.check(f) if "NOT_REBUILT" in e])
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(rc.main(["plan", "--all", "--manifest", str(f)]), 1)

    def test_a_component_in_both_lists_fails_the_manifest_check(self):
        with mock.patch.dict(check_components.NOT_REBUILT, {"felixd": "why"}):
            self.assertTrue([e for e in check_components.check(rc.MANIFEST) if "exactly one" in e])

    def test_a_change_to_the_rebuild_rebuilds_every_pin(self):
        def planned(changed):
            answers = {"diff": f"{changed}\n", "show": rc.MANIFEST.read_text()}
            out = io.StringIO()
            with mock.patch.object(rc, "git", lambda *a: answers[a[0]]), \
                    mock.patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(out):
                self.assertEqual(rc.main(["plan", "--since", "HEAD^1"]), 0)
            return "rebuild felixd" in out.getvalue()

        for path in ("scripts/rebuild_component.py", "scripts/check_components.py",
                     "scripts/image_common.py", ".github/workflows/rebuild.yml"):
            with self.subTest(path):
                self.assertTrue(planned(path))
        self.assertFalse(planned("README.md"))


class Compare(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = pathlib.Path(d.name)
        self.released = self.archive("release", b"the released bytes")
        digest = hashlib.sha256(self.released.read_bytes()).hexdigest()
        self.comp = {"name": "felixd", "version": "1.0.0",
                     "artifacts": {"x86_64": {"url": "https://example.org/a.tar.gz", "sha256": digest}}}

    def archive(self, name: str, body: bytes) -> pathlib.Path:
        path = self.dir / f"{name}.tar.gz"
        info = tarfile.TarInfo("felixd")
        info.size = len(body)
        with tarfile.open(path, "w:gz") as tar:
            tar.addfile(info, io.BytesIO(body))
        return path

    def compare(self, built, commit="a" * 40):
        return rc.compare(self.comp, "x86_64", built, commit, self.dir,
                          download=lambda url, dest: shutil.copy(self.released, dest))

    def test_the_same_bytes_pass(self):
        built = self.dir / "built.tar.gz"
        shutil.copy(self.released, built)
        self.assertEqual(self.compare(built), self.comp["artifacts"]["x86_64"]["sha256"])

    def test_different_bytes_fail_and_name_the_entry(self):
        with self.assertRaisesRegex(rc.RebuildError, "Differing entries: felixd"):
            self.compare(self.archive("built", b"built from other source"))

    def test_a_release_that_is_not_the_pinned_one_fails(self):
        self.comp["artifacts"]["x86_64"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(rc.RebuildError, "the manifest pins"):
            self.compare(self.released)

    def test_a_moved_tag_fails(self):
        self.comp["source_archive"] = {"commit": "b" * 40}
        with self.assertRaisesRegex(rc.RebuildError, "is at"):
            self.compare(self.released)


if __name__ == "__main__":
    unittest.main()
