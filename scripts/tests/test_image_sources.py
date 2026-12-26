"""S12's source archive (#100): every file is one the pins name, and one that
is missing, changed or extra is found."""
import hashlib
import io
import pathlib
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import image_common as ic  # noqa: E402
import image_sources as src  # noqa: E402

COMMIT = "c" * 40
SNAP = "20261118T000000Z"
KERNEL = "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.18.71.tar.xz"
FELIX = "https://github.com/GetFelix/felix/archive/refs/tags/v0.8.1.tar.gz"
POOL = f"http://snapshot.debian.org/archive/debian/{SNAP}/pool/main"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dsc(name: str, version: str, files: dict[str, bytes], signed: bool = True, listed: dict | None = None) -> bytes:
    lines = [f"Format: 3.0 (quilt)\nSource: {name}\nVersion: {version}\nChecksums-Sha256:"]
    lines += [f" {sha(data)} {len(data)} {file}" for file, data in (listed or files).items()]
    lines += ["Files:"] + [f" {'d' * 32} {len(data)} {file}" for file, data in files.items()]
    body = "\n".join(lines) + "\n"
    if signed:
        body = f"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{body}\n-----BEGIN PGP SIGNATURE-----\n\nx\n-----END PGP SIGNATURE-----\n"
    return body.encode()


class Case(unittest.TestCase):
    """A small repository, and the web it is fetched from."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)
        self.store = self.dir / "store"
        self.out = self.dir / "out" / "ninelives-dev-1.source.tar"
        acl = {"acl_2.3.orig.tar.xz": b"acl", "acl_2.3-2.debian.tar.xz": b"acl debian"}
        attr = {"attr_2.5.tar.xz": b"attr"}
        self.dscs = {"acl": dsc("acl", "2.3-2", acl), "attr": dsc("attr", "1:2.5", attr, signed=False)}
        self.web = {f"{POOL}/a/acl/{f}": d for f, d in acl.items()} | {f"{POOL}/a/attr/{f}": d for f, d in attr.items()}
        self.web |= {f"{POOL}/a/acl/acl_2.3-2.dsc": self.dscs["acl"], f"{POOL}/a/attr/attr_2.5.dsc": self.dscs["attr"],
                     KERNEL: b"linux", FELIX: b"felix"}
        self.asked: list[str] = []
        repo = self.dir / "repo"
        for part in ("images", "kernel/resolved"):
            (repo / part).mkdir(parents=True)
        for arch in ic.DEB_ARCH:
            (repo / "kernel" / "resolved" / f"qemu-{arch}.config").write_text(f"CONFIG_{arch}=y\n", encoding="utf-8")
        (repo / "kernel" / "VERSION").write_text(f'version = "6.18.71"\nurl = "{KERNEL}"\nsha256 = "{sha(b"linux")}"\n', encoding="utf-8")
        self.repo = repo
        self.components(f'[component.source_archive]\nurl = "{FELIX}"\nsha256 = "{sha(b"felix")}"\n')
        self.locks()
        for name, value in (("ROOT", repo), ("IMAGES", repo / "images"), ("RESOLVED", repo / "kernel" / "resolved"),
                            ("lock_path", lambda arch: repo / "images" / f"{arch}.lock"), ("download", self.download)):
            patch = mock.patch.object(ic, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def components(self, archive: str):
        (self.repo / "images" / "components.toml").write_text(f'[[component]]\nname = "felix"\nversion = "0.8.1"\n{archive}', encoding="utf-8")

    def locks(self, **other):
        for arch in ic.DEB_ARCH:
            text = f'snapshot = "{SNAP}"\n[root]\n'
            for name, version in (("acl", "2.3-2"), ("attr", "1:2.5")):
                digest = other.get(arch, {}).get(name, sha(self.dscs[name]))
                text += (f'[[root.source]]\nname = "{name}"\nversion = "{version}"\narchive = "debian"\n'
                         f'directory = "pool/main/a/{name}"\ndsc_sha256 = "{digest}"\n')
            (self.repo / "images" / f"{arch}.lock").write_text(text, encoding="utf-8")

    def download(self, url, dest):
        self.asked.append(url)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(self.web[url])

    def packed(self) -> pathlib.Path:
        src.fetch(self.store)
        src.pack(self.store, self.out, COMMIT, 1700000000)
        return self.out

    def fails(self, what: str, call, *args):
        with self.assertRaises(SystemExit) as e:
            call(*args)
        self.assertIn(what, str(e.exception))


class Fetch(Case):
    def test_each_source_once_for_both_architectures(self):
        n, size = src.fetch(self.store)
        self.assertEqual(sorted(self.asked), sorted(self.web))
        # The web's files and the two configs, which come from the checkout.
        self.assertEqual(n, len(self.web) + 2)
        self.assertGreater(size, 0)

    def test_what_is_there_is_checked_and_fetched_again_only_when_wrong(self):
        src.fetch(self.store)
        self.asked.clear()
        src.fetch(self.store)
        self.assertEqual(self.asked, [])
        (self.store / "debian" / "acl_2.3-2" / "acl_2.3.orig.tar.xz").write_bytes(b"other")
        src.fetch(self.store)
        self.assertEqual(self.asked, [f"{POOL}/a/acl/acl_2.3.orig.tar.xz"])

    def test_bytes_that_are_not_the_pinned_ones_fail(self):
        for url in list(self.web):
            with self.subTest(url), mock.patch.dict(self.web, {url: b"tampered"}), tempfile.TemporaryDirectory() as d:
                self.fails("pinned", src.fetch, pathlib.Path(d))

    def test_a_component_with_no_source_fails(self):
        self.components("")
        self.fails("felix pins no source archive", src.fetch, self.store)

    def test_a_lock_with_no_sources_fails(self):
        (self.repo / "images" / "aarch64.lock").write_text(f'snapshot = "{SNAP}"\n[root]\n', encoding="utf-8")
        self.fails("aarch64.lock records no source packages", src.fetch, self.store)

    def test_locks_that_disagree_on_a_source_fail(self):
        self.locks(aarch64={"acl": "0" * 64})
        self.fails("two different sources", src.fetch, self.store)


class DscFiles(Case):
    def files(self, data: bytes):
        return src.dsc_files(src.debian_sources()[0], data)

    def test_the_files_are_beside_the_dsc(self):
        got = self.files(self.dscs["acl"])
        self.assertEqual([w.path for w in got], ["debian/acl_2.3-2/acl_2.3.orig.tar.xz", "debian/acl_2.3-2/acl_2.3-2.debian.tar.xz"])

    def test_one_of_another_package_or_version_fails(self):
        self.fails("is of bash 2.3-2", self.files, dsc("bash", "2.3-2", {"a": b"a"}))
        self.fails("is of acl 2.4", self.files, dsc("acl", "2.4", {"a": b"a"}))

    def test_a_name_that_leaves_the_directory_fails(self):
        for name in ("../a", "/etc/a", ".a", "a/b"):
            self.fails("unreadable", self.files, dsc("acl", "2.3-2", {name: b"a"}))

    def test_a_file_with_no_sha256_fails(self):
        self.fails("does not list", self.files, dsc("acl", "2.3-2", {"a": b"a", "b": b"b"}, listed={"a": b"a"}))
        self.fails("does not list", self.files, b"Source: acl\nVersion: 2.3-2\n")


class Archive(Case):
    def test_the_same_pins_give_the_same_bytes(self):
        first = self.packed().read_bytes()
        with tempfile.TemporaryDirectory() as d:
            src.fetch(pathlib.Path(d))
            src.pack(pathlib.Path(d), self.out, COMMIT, 1700000000)
        self.assertEqual(self.out.read_bytes(), first)

    def test_a_packed_archive_passes(self):
        self.assertEqual(src.check(self.packed()), len(self.web) + 2)
        with tarfile.open(self.out) as tar:
            names = tar.getnames()
            sums = tar.extractfile("ninelives-dev-1.source/SHA256SUMS").read().decode()
        self.assertEqual(names, sorted(names))
        self.assertIn("ninelives-dev-1.source/kernel/linux-6.18.71.tar.xz", names)
        self.assertIn("ninelives-dev-1.source/components/felix-0.8.1.tar.gz", names)
        self.assertIn(f"{sha(b'linux')}  kernel/linux-6.18.71.tar.xz\n", sums)
        self.assertEqual(len(sums.splitlines()), len(names) - 1)

    def test_packing_checks_the_store_again(self):
        src.fetch(self.store)
        path = self.store / "kernel" / "linux-6.18.71.tar.xz"
        path.write_bytes(b"other")
        self.fails("pinned", src.pack, self.store, self.out, COMMIT, 0)
        path.unlink()
        self.fails("not in the store", src.pack, self.store, self.out, COMMIT, 0)
        self.assertFalse(self.out.exists())

    def rewrite(self, change) -> pathlib.Path:
        """The archive with `change` made to its {name: bytes}."""
        with tarfile.open(self.packed()) as tar:
            files = {m.name: tar.extractfile(m).read() for m in tar}
        change(files)
        out = self.dir / "changed.tar"
        with tarfile.open(out, "w") as tar:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        return out

    def test_a_missing_changed_or_extra_file_is_found(self):
        top = "ninelives-dev-1.source"
        for path in ("debian/acl_2.3-2/acl_2.3.orig.tar.xz", "debian/attr_2.5/attr_2.5.dsc", "kernel/linux-6.18.71.tar.xz",
                     "kernel/qemu-aarch64.config", "components/felix-0.8.1.tar.gz", "SHA256SUMS", "README"):
            with self.subTest(path):
                self.fails("", src.check, self.rewrite(lambda f, p=path: f.pop(f"{top}/{p}")))
                self.fails("", src.check, self.rewrite(lambda f, p=path: f.update({f"{top}/{p}": b"other"})))
        self.fails("not pinned: ['debian/x']", src.check, self.rewrite(lambda f: f.update({f"{top}/debian/x": b"x"})))
        self.fails("not one top directory", src.check, self.rewrite(lambda f: f.update({"other/x": b"x"})))

    def test_an_archive_of_other_pins_fails(self):
        self.packed()
        config = self.repo / "kernel" / "resolved" / "qemu-x86_64.config"
        config.write_text("CONFIG_OTHER=y\n", encoding="utf-8")
        self.fails("kernel/qemu-x86_64.config", src.check, self.out)

    def test_a_link_fails(self):
        out = self.dir / "link.tar"
        with tarfile.open(out, "w") as tar:
            info = tarfile.TarInfo("a.source/README")
            info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
            tar.addfile(info)
        self.fails("not a file", src.check, out)


class Repository(unittest.TestCase):
    def test_the_committed_pins_name_every_source(self):
        self.assertGreater(len(src.debian_sources()), 50)
        paths = [w.path for w in src.other_sources()]
        self.assertTrue(any(p.startswith("components/felix-") for p in paths), paths)
        self.assertTrue(any(p.startswith("components/felixd-") for p in paths), paths)


if __name__ == "__main__":
    unittest.main()
