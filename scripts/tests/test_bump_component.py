"""Tests for scripts/bump_component.py (#52). The verified SHA256SUMS source
is replaced, so these need neither the network nor cosign."""
import pathlib
import sys
import tempfile
import tomllib
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))

import bump_component as bc  # noqa: E402
import check_components  # noqa: E402

# A frozen copy of the manifest, so these bump from versions they know rather
# than from whatever the image pins today.
REAL = (SCRIPTS / "tests" / "fixtures" / "components.toml").read_text(encoding="utf-8")


def sums_for(name: str, version: str, archs=("x86_64", "aarch64")) -> dict[str, str]:
    comp = next(c for c in tomllib.loads(REAL)["component"] if c["name"] == name)
    files = bc.new_filenames(comp, version)
    return {files[a]: f"{i + 1:x}" * 64 for i, a in enumerate(sorted(files)) if a in archs}


class Version(unittest.TestCase):
    def test_order(self):
        order = ["0.1.0-preview.1", "0.1.0-preview.2", "0.1.0-preview.10", "0.1.0-rc.1", "0.1.0", "0.1.1", "0.2.0", "1.0.0"]
        keys = [bc.parse_version(v) for v in order]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(set(keys)), len(keys))

    def test_refuses_what_is_not_an_exact_version(self):
        for v in ("latest", "v0.1.0", "0.1", "0.1.0 ", "0.1.0/../x", "0.1.0\n", ""):
            with self.subTest(v=v), self.assertRaises(bc.BumpError):
                bc.parse_version(v)


class Retag(unittest.TestCase):
    def test_moves_whole_tags(self):
        url = "https://x/releases/download/v0.1.0/felixd-v0.1.0-x86_64.tar.gz"
        self.assertEqual(bc.retag(url, "0.1.0", "0.2.0"), "https://x/releases/download/v0.2.0/felixd-v0.2.0-x86_64.tar.gz")
        self.assertEqual(bc.retag("w.yml@refs/tags/v0.1.0", "0.1.0", "0.1.1"), "w.yml@refs/tags/v0.1.1")

    def test_leaves_longer_tags(self):
        with self.assertRaises(bc.BumpError):
            bc.retag("https://x/download/v0.1.00/f", "0.1.0", "0.2.0")
        with self.assertRaises(bc.BumpError):
            bc.retag("https://x/download/v0.1.0.1/f", "0.1.0", "0.2.0")
        with self.assertRaises(bc.BumpError):
            bc.retag("https://x/download/xv0.1.0/f", "0.1.0", "0.2.0")


class Bump(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.manifest = self.dir / "components.toml"
        self.manifest.write_text(REAL, encoding="utf-8")
        self.fetched = []

    def tearDown(self):
        self.tmp.cleanup()

    def fetch(self, sums):
        def fetch(comp, new, out):
            self.fetched.append((comp["name"], new))
            return sums
        return fetch

    def test_moves_one_component_and_keeps_every_other_byte(self):
        result, comp = bc.bump("felixd", "0.2.0", self.manifest, self.dir, self.fetch(sums_for("felixd", "0.2.0")))
        self.assertEqual(comp["version"], "0.1.0")
        self.assertEqual(self.fetched, [("felixd", "0.2.0")])
        new = {c["name"]: c for c in tomllib.loads(result)["component"]}
        felixd = new["felixd"]
        self.assertEqual(felixd["version"], "0.2.0")
        self.assertTrue(felixd["signature"]["identity"].endswith("@refs/tags/v0.2.0"))
        self.assertIn("/v0.2.0/felixd-v0.2.0-aarch64-", felixd["artifacts"]["aarch64"]["url"])
        self.assertEqual(felixd["artifacts"]["x86_64"]["sha256"], "2" * 64)
        self.assertEqual(felixd["artifacts"]["aarch64"]["sha256"], "1" * 64)
        self.assertNotIn("0.1.0", result.split("[[component]]")[1])
        # Comments, the other component and the layout are untouched.
        start, end = bc.block_span(REAL, "felixd")
        self.assertEqual(result[:start], REAL[:start])
        self.assertEqual(result[len(result) - (len(REAL) - end):], REAL[end:])
        self.assertEqual(result.count("\n"), REAL.count("\n"))
        candidate = self.dir / "out.toml"
        candidate.write_text(result, encoding="utf-8")
        self.assertEqual(check_components.check(candidate), [])

    def test_prerelease_to_release(self):
        result, _ = bc.bump("felix", "0.8.0", self.manifest, self.dir, self.fetch(sums_for("felix", "0.8.0")))
        felix = {c["name"]: c for c in tomllib.loads(result)["component"]}["felix"]
        self.assertEqual(felix["version"], "0.8.0")
        self.assertEqual(sorted(felix["artifacts"]), ["x86_64"])
        self.assertIn("# Felix publishes its server", result)

    def test_unchanged_does_not_fetch(self):
        result, comp = bc.bump("felixd", "0.1.0", self.manifest, self.dir, self.fetch({}))
        self.assertEqual(result, REAL)
        self.assertEqual(self.fetched, [])

    def test_refuses_a_downgrade_without_fetching(self):
        for v in ("0.0.9", "0.1.0-rc.1"):
            with self.subTest(v=v), self.assertRaises(bc.BumpError):
                bc.bump("felixd", v, self.manifest, self.dir, self.fetch({}))
        self.assertEqual(self.fetched, [])

    def test_refuses_an_unknown_component(self):
        with self.assertRaises(bc.BumpError):
            bc.bump("busybox", "1.0.0", self.manifest, self.dir, self.fetch({}))

    def test_refuses_a_release_whose_signed_sums_miss_an_artifact(self):
        with self.assertRaises(bc.BumpError) as e:
            bc.bump("felixd", "0.2.0", self.manifest, self.dir, self.fetch(sums_for("felixd", "0.2.0", archs=("x86_64",))))
        self.assertIn("aarch64", str(e.exception))

    def test_refuses_a_bad_digest(self):
        sums = {k: "not-a-digest" for k in sums_for("felixd", "0.2.0")}
        with self.assertRaises(bc.BumpError):
            bc.bump("felixd", "0.2.0", self.manifest, self.dir, self.fetch(sums))

    def test_refuses_a_block_it_cannot_rewrite(self):
        odd = REAL.replace('version = "0.1.0"', "version = '0.1.0'", 1)
        self.manifest.write_text(odd, encoding="utf-8")
        with self.assertRaises(bc.BumpError):
            bc.bump("felixd", "0.2.0", self.manifest, self.dir, self.fetch(sums_for("felixd", "0.2.0")))


class Body(unittest.TestCase):
    def comp(self, name):
        return next(c for c in tomllib.loads(REAL)["component"] if c["name"] == name)

    def test_names_the_contract_page_where_there_is_one(self):
        text = bc.body(self.comp("felixd"), "0.2.0", {"x86_64": "a" * 64})
        self.assertIn("felixd 0.1.0", text)
        self.assertIn("@refs/tags/v0.2.0", text)
        self.assertIn("docs/felixd-contract.md", text)
        self.assertIn("a" * 64, text)

    def test_no_contract_line_without_a_contract(self):
        self.assertNotIn("contract", bc.body(self.comp("felix"), "0.8.0", {"x86_64": "a" * 64}))


if __name__ == "__main__":
    unittest.main()
