"""S12's source pins (#100): the lock's [[root.source]] entries, made by
image_lock.py from the signed Sources index and held by its check, and the
optional [component.source_archive] that check_components.py holds."""
import hashlib
import lzma
import pathlib
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import check_components as cc  # noqa: E402
import image_common as ic  # noqa: E402
import image_lock  # noqa: E402

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures" / "sources"
SNAP = "20261118T000000Z"


def binary(name, version, source=None):
    st = {"Package": name, "Version": version, "SHA256": "a" * 64, "Filename": f"pool/main/{name[0]}/{name}/{name}.deb",
          "Architecture": "amd64", "_archive": "debian"}
    if source:
        st["Source"] = source
    return st


class SourceOf(unittest.TestCase):
    def test_the_binary_names_itself_when_it_has_no_source_field(self):
        self.assertEqual(image_lock.source_of(binary("bash", "5.2.37-2")), ("bash", "5.2.37-2"))

    def test_a_source_field_names_the_source_at_the_binary_s_version(self):
        self.assertEqual(image_lock.source_of(binary("libc6", "2.41-12", "glibc")), ("glibc", "2.41-12"))

    def test_a_binnmu_names_the_source_s_own_version(self):
        st = binary("coreutils", "9.7-3+b1", "coreutils (9.7-3)")
        self.assertEqual(image_lock.source_of(st), ("coreutils", "9.7-3"))

    def test_an_unreadable_source_field_fails(self):
        with self.assertRaises(SystemExit):
            image_lock.source_of(binary("x", "1", "a (1) b"))


class Entries(unittest.TestCase):
    def sources(self):
        out = {}
        for st in ic.parse_deb822((FIXTURES / "Sources").read_text(encoding="utf-8")):
            st["_archive"] = "debian"
            out[(st["Package"], st["Version"])] = st
        return out

    def test_one_entry_per_source_sorted_with_the_dsc_hash(self):
        universe = {
            "bash": binary("bash", "5.2.37-2"),
            "libc6": binary("libc6", "2.41-12", "glibc"),
            "libc-bin": binary("libc-bin", "2.41-12", "glibc"),
            "coreutils": binary("coreutils", "9.7-3+b1", "coreutils (9.7-3)"),
        }
        got = image_lock.source_entries(universe, sorted(universe), self.sources())
        self.assertEqual([(e["name"], e["version"]) for e in got],
                         [("bash", "5.2.37-2"), ("coreutils", "9.7-3"), ("glibc", "2.41-12")])
        glibc = got[2]
        self.assertEqual(glibc["directory"], "pool/main/g/glibc")
        self.assertEqual(glibc["archive"], "debian")
        self.assertEqual(glibc["dsc_sha256"], hashlib.sha256(b"glibc_2.41-12.dsc").hexdigest())

    def test_the_exact_version_is_taken_not_the_highest(self):
        universe = {"libc6": binary("libc6", "2.41-11", "glibc")}
        (e,) = image_lock.source_entries(universe, ["libc6"], self.sources())
        self.assertEqual(e["dsc_sha256"], hashlib.sha256(b"glibc_2.41-11.dsc").hexdigest())

    def test_a_source_the_index_does_not_list_fails_the_generation(self):
        universe = {"zsh": binary("zsh", "5.9-8")}
        with self.assertRaises(SystemExit):
            image_lock.source_entries(universe, ["zsh"], self.sources())

    def test_a_stanza_without_exactly_one_dsc_fails(self):
        sources = self.sources()
        st = sources[("bash", "5.2.37-2")]
        st["Checksums-Sha256"] = "\n".join(line for line in st["Checksums-Sha256"].split("\n") if ".dsc" not in line)
        with self.assertRaises(SystemExit):
            image_lock.source_entries({"bash": binary("bash", "5.2.37-2")}, ["bash"], sources)


class LoadSources(unittest.TestCase):
    """Sources.xz is read like Packages.xz: listed in the verified InRelease
    and refused when its hash does not match."""

    def run_load(self, digest=None):
        index = lzma.compress((FIXTURES / "Sources").read_bytes())
        want = digest or hashlib.sha256(index).hexdigest()

        def download(url, dest):
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(index if url.endswith("Sources.xz") else b"signed")
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(ic, "download", download), \
                    mock.patch.object(ic, "load_fingerprints", return_value=({}, [])), \
                    mock.patch.object(ic, "verify_inrelease", return_value="text"), \
                    mock.patch.object(ic, "release_hashes", return_value={image_lock.SOURCES: (want, len(index))}):
                return image_lock.load_sources(SNAP, "trixie", pathlib.Path(d))

    def test_every_suite_s_sources_are_read(self):
        found = self.run_load()
        self.assertIn(("glibc", "2.41-12"), found)
        self.assertIn(("glibc", "2.41-11"), found)
        self.assertEqual(found[("bash", "5.2.37-2")]["_archive"], "debian")

    def test_a_sources_index_that_does_not_match_its_inrelease_fails(self):
        with self.assertRaises(SystemExit):
            self.run_load("0" * 64)


def lock_root(sources):
    packages = [{"name": "bash", "source": "bash"}, {"name": "libc6", "source": "glibc"}]
    return {"package": packages, "source": sources}


def source(name, version, **kw):
    e = {"name": name, "version": version, "archive": "debian", "directory": f"pool/main/{name[0]}/{name}",
         "dsc_sha256": "b" * 64}
    e.update(kw)
    return e


class CheckSources(unittest.TestCase):
    def test_a_lock_without_sources_passes(self):
        self.assertEqual(image_lock.check_sources("debian.lock", {"package": []}), [])

    def test_a_complete_set_passes(self):
        root = lock_root([source("bash", "5.2.37-2"), source("glibc", "1:2.41-12")])
        self.assertEqual(image_lock.check_sources("debian.lock", root), [])

    def test_every_root_package_s_source_needs_an_entry_and_no_more(self):
        errors = image_lock.check_sources("debian.lock", lock_root([source("bash", "5.2.37-2"), source("zsh", "5.9-8")]))
        self.assertTrue(any("'glibc' has no source entry" in e for e in errors), errors)
        self.assertTrue(any("'zsh' is no root package's source" in e for e in errors), errors)

    def test_each_field_is_held_to_its_shape(self):
        bad = [
            source("Bash", "5.2.37-2"),
            source("bash", "five"),
            source("bash", "5.2.37-2", archive="ubuntu"),
            source("bash", "5.2.37-2", directory="pool/contrib/b/bash"),
            source("bash", "5.2.37-2", dsc_sha256="B" * 64),
            source("bash", "5.2.37-2", orig_sha256="b" * 64),
        ]
        for entry in bad:
            errors = image_lock.check_sources("debian.lock", lock_root([entry, source("glibc", "2.41-12")]))
            self.assertTrue(errors, entry)

    def test_entries_are_sorted_and_unique(self):
        twice = lock_root([source("bash", "5.2.37-2"), source("bash", "5.2.37-2"), source("glibc", "2.41-12")])
        self.assertTrue(any("not sorted and unique" in e for e in image_lock.check_sources("debian.lock", twice)))
        swapped = lock_root([source("glibc", "2.41-12"), source("bash", "5.2.37-2")])
        self.assertTrue(any("not sorted and unique" in e for e in image_lock.check_sources("debian.lock", swapped)))

    def test_render_writes_what_the_check_reads(self):
        sets = {w: {"release": "trixie", "inrelease": {}, "packages": []} for w in image_lock.SETS}
        sets["root"]["sources"] = [source("bash", "5.2.37-2")]
        lock = tomllib.loads(image_lock.render(SNAP, "amd64", sets))
        self.assertEqual(lock["root"]["source"], [source("bash", "5.2.37-2")])
        self.assertNotIn("source", lock["tools"])

    def test_a_regeneration_keeps_the_lock_s_shape(self):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "debian.lock"
            self.assertFalse(image_lock.holds_sources(path))
            path.write_text('[root]\nrelease = "trixie"\n', encoding="utf-8")
            self.assertFalse(image_lock.holds_sources(path))
            path.write_text('[root]\nrelease = "trixie"\n\n[[root.source]]\nname = "bash"\n', encoding="utf-8")
            self.assertTrue(image_lock.holds_sources(path))

    def test_the_committed_locks_still_pass(self):
        self.assertEqual(image_lock.check(), [])


class CheckStub(unittest.TestCase):
    """The UKI's stub comes from the tools set, whose sources are not kept."""

    def check(self, version, *sources):
        stub = {"name": "systemd-boot-efi", "version": version, "source": "systemd"}
        return image_lock.check_stub("debian.lock", {"root": lock_root(list(sources)), "tools": {"package": [stub]}})

    def test_the_root_s_sources_hold_it(self):
        self.assertEqual(self.check("257.13-1", source("systemd", "257.13-1")), [])
        self.assertEqual(self.check("257.13-1+b2", source("systemd", "257.13-1")), [])

    def test_another_version_or_none_fails(self):
        for sources in ([source("systemd", "257.12-1")], [source("bash", "5.2.37-2")]):
            errors = self.check("257.13-1", *sources)
            self.assertTrue(any("ships in the UKI" in e for e in errors), errors)

    def test_a_lock_without_sources_passes(self):
        self.assertEqual(image_lock.check_stub("debian.lock", {"root": {"package": []}}), [])


class SourceArchive(unittest.TestCase):
    def check(self, archive):
        text = (cc.ROOT / "images" / "components.toml").read_text(encoding="utf-8")
        data = tomllib.loads(text)
        felixd = next(c for c in data["component"] if c["name"] == "felixd")
        lines = ['[[component]]', 'name = "felixd"', f'version = "{felixd["version"]}"', 'license = "MIT"',
                 f'source = "{felixd["source"]}"', '', '[component.signature]']
        lines += [f'{k} = "{v}"' for k, v in felixd["signature"].items()]
        for arch, a in felixd["artifacts"].items():
            lines += ['', f'[component.artifacts.{arch}]', f'url = "{a["url"]}"', f'sha256 = "{a["sha256"]}"']
        if archive is not None:
            lines += ['', '[component.source_archive]'] + [f'{k} = "{v}"' for k, v in archive.items()]
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "components.toml"
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return cc.check(path), felixd["version"]

    def good(self, version):
        return {"url": f"https://github.com/GetFelix/felixd/archive/refs/tags/v{version}.tar.gz",
                "sha256": "c" * 64, "commit": "d" * 40}

    def test_without_one_the_manifest_passes(self):
        self.assertEqual(self.check(None)[0], [])

    def test_a_well_formed_one_passes(self):
        _, version = self.check(None)
        self.assertEqual(self.check(self.good(version))[0], [])

    def test_each_field_is_checked(self):
        _, version = self.check(None)
        cases = {
            "url": f"https://github.com/GetFelix/felix/archive/refs/tags/v{version}.tar.gz",
            "sha256": "C" * 64,
            "commit": "d" * 39,
        }
        for key, value in cases.items():
            archive = self.good(version)
            archive[key] = value
            errors, _ = self.check(archive)
            self.assertTrue(any(f"source_archive.{key}" in e for e in errors), (key, errors))
        other = self.good(version)
        other["url"] = other["url"].replace(f"v{version}", "v0.0.1")
        self.assertTrue(any("source_archive.url" in e for e in self.check(other)[0]))
        extra = self.good(version)
        extra["tag"] = f"v{version}"
        self.assertTrue(any("unknown keys" in e for e in self.check(extra)[0]))


if __name__ == "__main__":
    unittest.main()
