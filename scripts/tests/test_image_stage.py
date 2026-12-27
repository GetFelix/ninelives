"""Unit tests for scripts/image_stage.py and the fetch phase's pin checks."""
import hashlib
import io
import os
import pathlib
import sys
import tarfile
import tempfile
import tomllib
import unittest
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import fetch_image  # noqa: E402
import image_common as ic  # noqa: E402
import image_stage as st  # noqa: E402


def archive(path: pathlib.Path, members) -> None:
    with tarfile.open(path, "w:gz") as tar:
        for name, kind, payload in members:
            info = tarfile.TarInfo(name)
            if kind == "link":
                info.type, info.linkname = tarfile.SYMTYPE, payload
                tar.addfile(info)
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))


class MountPoints(unittest.TestCase):
    def test_the_data_mount_is_a_mount_point(self):
        import tomllib
        config = tomllib.loads((SCRIPTS.parent / "images" / "init.toml").read_text(encoding="utf-8"))
        self.assertIn(config["machine"]["data_mount"], st.MOUNT_POINTS)


class Faketime(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(tempfile.mkdtemp())

    def test_removes_the_library_dir(self):
        lib = self.root / st.FAKETIME_DIR
        lib.mkdir(parents=True)
        (lib / "libfaketime.so.1").write_bytes(b"x")
        st.remove_faketime(self.root)
        self.assertFalse(lib.exists())

    def test_a_copy_elsewhere_is_refused(self):
        (self.root / "usr/lib").mkdir(parents=True)
        (self.root / "usr/lib/libfaketime.so.1").write_bytes(b"x")
        with self.assertRaises(SystemExit):
            st.remove_faketime(self.root)

    def test_nothing_to_remove_passes(self):
        st.remove_faketime(self.root)


class Unpack(unittest.TestCase):
    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp())
        self.root = self.d / "root"
        self.root.mkdir()

    def test_takes_only_the_named_member_with_mode_0555(self):
        a = self.d / "a.tar.gz"
        archive(a, [("pkg/", "dir", None), ("pkg/felixd", "file", b"bin"), ("pkg/README.md", "file", b"doc")])
        got = st.safe_unpack(a, {"felixd": "/usr/lib/felixd/felixd"}, self.root)
        self.assertEqual(got, {"/usr/lib/felixd/felixd": hashlib.sha256(b"bin").hexdigest()})
        self.assertEqual(sorted(p.name for p in (self.root / "usr/lib/felixd").iterdir()), ["felixd"])
        self.assertEqual((self.root / "usr/lib/felixd/felixd").stat().st_mode & 0o7777, 0o555)

    def test_refuses_a_link(self):
        a = self.d / "a.tar.gz"
        archive(a, [("pkg/felixd", "file", b"x"), ("pkg/evil", "link", "/etc/passwd")])
        with self.assertRaises(SystemExit):
            st.safe_unpack(a, {"felixd": "/usr/bin/felixd"}, self.root)

    def test_refuses_absolute_and_dotdot_paths(self):
        for name in ("/etc/x", "pkg/../../x"):
            a = self.d / "a.tar.gz"
            archive(a, [(name, "file", b"x"), ("pkg/felixd", "file", b"x")])
            with self.assertRaises(SystemExit):
                st.safe_unpack(a, {"felixd": "/usr/bin/felixd"}, self.root)

    def test_missing_or_ambiguous_member(self):
        a = self.d / "a.tar.gz"
        archive(a, [("pkg/other", "file", b"x")])
        with self.assertRaises(SystemExit):
            st.safe_unpack(a, {"felixd": "/usr/bin/felixd"}, self.root)
        archive(a, [("a/felixd", "file", b"x"), ("b/felixd", "file", b"y")])
        with self.assertRaises(SystemExit):
            st.safe_unpack(a, {"felixd": "/usr/bin/felixd"}, self.root)


class RemovePackages(unittest.TestCase):
    def test_removes_only_unlisted_packages_files(self):
        d = pathlib.Path(tempfile.mkdtemp())
        (d / "var/lib/dpkg/info").mkdir(parents=True)
        (d / "var/lib/dpkg/status").write_text(
            "Package: keep\nStatus: install ok installed\nVersion: 1\n\nPackage: drop\nStatus: install ok installed\nVersion: 2\n")
        for p in ("usr/bin", "usr/lib/keep", "usr/lib/drop"):
            (d / p).mkdir(parents=True, exist_ok=True)
        (d / "usr/lib/keep/a").write_text("a")
        (d / "usr/lib/drop/b").write_text("b")
        (d / "usr/bin/sh").symlink_to("dash")
        (d / "var/lib/dpkg/info/keep.list").write_text("/.\n/usr\n/usr/lib\n/usr/lib/keep\n/usr/lib/keep/a\n")
        (d / "var/lib/dpkg/info/drop.list").write_text("/.\n/usr\n/usr/lib\n/usr/lib/drop\n/usr/lib/drop/b\n/usr/bin/sh\n")
        self.assertEqual(st.remove_packages(d, {"keep"}), ["drop"])
        self.assertTrue((d / "usr/lib/keep/a").exists())
        self.assertFalse((d / "usr/lib/drop").exists())
        self.assertFalse((d / "usr/bin/sh").is_symlink())
        self.assertTrue((d / "usr/lib").exists())


class Generated(unittest.TestCase):
    def test_passwd_and_group_come_from_users_toml(self):
        passwd, group = st.passwd_group(ic.load_toml(ic.IMAGES / "users.toml"))
        self.assertEqual(passwd, "root:x:0:0:root:/nonexistent:/usr/sbin/nologin\n"
                                 "init:x:900:900:init:/nonexistent:/usr/sbin/nologin\n"
                                 "time:x:910:910:time:/nonexistent:/usr/sbin/nologin\n"
                                 "time-host:x:913:913:time-host:/nonexistent:/usr/sbin/nologin\n"
                                 "network:x:911:911:network:/nonexistent:/usr/sbin/nologin\n"
                                 "network-parse:x:912:912:network-parse:/nonexistent:/usr/sbin/nologin\n")
        self.assertEqual(group, "root:x:0:\ninit:x:900:\ntime:x:910:\ntime-host:x:913:\nnetwork:x:911:\nnetwork-parse:x:912:\n"
                                "nl-stop:x:901:\nnl-inspect:x:902:\n")

    def test_the_inits_user_is_the_one_the_init_drops_to(self):
        import re
        src = (ic.ROOT / "init" / "src" / "privilege.rs").read_text()
        want = {k: int(re.search(rf"const INIT_{k}: u32 = (\d+);", src).group(1)) for k in ("UID", "GID")}
        users = ic.load_toml(ic.IMAGES / "users.toml")
        init = next(u for u in users["user"] if u["name"] == "init")
        self.assertEqual((init["uid"], init["gid"]), (want["UID"], want["GID"]))
        self.assertIn({"name": "init", "gid": want["GID"]}, [{k: g[k] for k in ("name", "gid")} for g in users["group"]])

    def test_the_request_fifos_group_is_the_inits_stop_gid(self):
        import re
        src = (ic.ROOT / "init" / "src" / "privilege.rs").read_text()
        want = int(re.search(r"const STOP_GID: u32 = (\d+);", src).group(1))
        users = ic.load_toml(ic.IMAGES / "users.toml")
        self.assertIn({"name": "nl-stop", "gid": want}, [{k: g[k] for k in ("name", "gid")} for g in users["group"]])
        self.assertFalse(any(u["gid"] == want for u in users["user"]))

    def test_procs_group_is_the_inits_inspect_gid(self):
        import re
        src = (ic.ROOT / "init" / "src" / "privilege.rs").read_text()
        want = int(re.search(r"const INSPECT_GID: u32 = (\d+);", src).group(1))
        users = ic.load_toml(ic.IMAGES / "users.toml")
        self.assertIn({"name": "nl-inspect", "gid": want}, [{k: g[k] for k in ("name", "gid")} for g in users["group"]])
        self.assertFalse(any(u["gid"] == want for u in users["user"]))

    def test_the_inits_config_names_the_inits_user(self):
        machine = ic.load_toml(ic.IMAGES / "init.toml")["machine"]
        users = ic.load_toml(ic.IMAGES / "users.toml")
        init = next(u for u in users["user"] if u["name"] == "init")
        self.assertEqual((machine["init_uid"], machine["init_gid"]), (init["uid"], init["gid"]))

    def test_os_release_names_the_variant(self):
        text = st.os_release("production", "a" * 40)
        self.assertIn("VARIANT_ID=production", text)
        self.assertIn("BUILD_ID=" + "a" * 12, text)

    @unittest.skipUnless(hasattr(os, "listxattr"), "needs Linux xattrs")
    def test_normalise_strips_write_bits_and_sets_time(self):
        d = pathlib.Path(tempfile.mkdtemp())
        (d / "f").write_text("x")
        os.chmod(d / "f", 0o4777)
        st.normalise(d, 1234)
        self.assertEqual((d / "f").stat().st_mode & 0o7777, 0o4555)
        self.assertEqual(int((d / "f").stat().st_mtime), 1234)


class FetchPins(unittest.TestCase):
    def test_inrelease_that_is_not_the_pinned_one_fails(self):
        out = pathlib.Path(tempfile.mkdtemp())
        inrel = fetch_image.mirror_path(out, "20261118T000000Z", "debian", "dists/trixie/InRelease")
        inrel.parent.mkdir(parents=True)
        inrel.write_text("a replayed, validly signed older file")
        lock = {"root": {"package": [], "suite": [{"archive": "debian", "name": "trixie", "inrelease_sha256": "0" * 64}]}}
        with self.assertRaises(SystemExit) as cm:
            fetch_image.fetch_release(out, lock, "root", "amd64", "20261118T000000Z")
        self.assertIn("lock pins", str(cm.exception))

    def test_wrong_hash_fails_and_removes_the_file(self):
        d = pathlib.Path(tempfile.mkdtemp())
        f = d / "x.tar.gz"
        f.write_bytes(b"not what was pinned")
        with self.assertRaises(SystemExit):
            fetch_image.fetch_pinned("https://example.invalid/x", "0" * 64, f)
        self.assertFalse(f.exists())

    def test_matching_hash_passes_without_a_download(self):
        d = pathlib.Path(tempfile.mkdtemp())
        f = d / "x"
        f.write_bytes(b"ok")
        fetch_image.fetch_pinned("https://example.invalid/x", hashlib.sha256(b"ok").hexdigest(), f)

    def test_downloads_only_from_https_or_the_snapshot(self):
        with self.assertRaises(ValueError):
            ic.download("http://evil.example/x", pathlib.Path(tempfile.mkdtemp()) / "x")
        with self.assertRaises(ValueError):
            ic.download("file:///etc/passwd", pathlib.Path(tempfile.mkdtemp()) / "x")


class Licenses(unittest.TestCase):
    """Licenses come from each locked .deb's copyright file, following a linked doc dir."""

    def setUp(self):
        from test_image_common import DEP5, make_deb
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        debs = {
            "x-base": make_deb([("./usr/share/doc/x-base/copyright", "file", DEP5.encode())]),
            "libx1": make_deb([("./usr/share/doc/libx1", "link", "x-base")]),
            "old": make_deb([("./usr/share/doc/old/copyright", "file", b"Old style copyright.\n")]),
            "orphan": make_deb([("./usr/share/doc/orphan", "link", "not-installed")]),
        }
        self.locked = {}
        for name, data in debs.items():
            p = {"name": name, "archive": "debian", "filename": f"pool/{name}.deb", "sha256": hashlib.sha256(data).hexdigest()}
            path = st.deb_path(self.tmp, "S", p)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            self.locked[name] = p

    def test_own_linked_unknown(self):
        got = st.package_licenses(self.tmp, "S", self.locked, set(self.locked))
        self.assertEqual(got, {"x-base": ["Expat or Apache-2.0", "GPL-2+"], "libx1": ["Expat or Apache-2.0", "GPL-2+"],
                               "old": [], "orphan": []})

    def test_a_changed_deb_is_refused(self):
        self.locked["old"]["sha256"] = "0" * 64
        with self.assertRaises(SystemExit):
            st.package_licenses(self.tmp, "S", self.locked, set(self.locked))


if __name__ == "__main__":
    unittest.main()


class FelixdFromMain(unittest.TestCase):
    """--felixd (#51) is for the test variant and names its commit."""

    def run_main(self, *extra: str) -> str:
        argv = ["image_stage.py", "--root", "/nonexistent", "--store", "/nonexistent", "--init", "/nonexistent",
                "--commit", "c", "--source-date-epoch", "0", "--meta", "/nonexistent", "--join", "/nonexistent", *extra]
        with mock.patch.object(sys, "argv", argv), self.assertRaises(SystemExit) as caught:
            st.main()
        return str(caught.exception)

    def test_refused_outside_the_test_variant(self):
        self.assertIn("test variant", self.run_main("--variant", "production", "--felixd", "/bin/true",
                                                    "--felixd-commit", "abc"))

    def test_refused_without_its_commit(self):
        self.assertIn("--felixd-commit", self.run_main("--variant", "test", "--felixd", "/bin/true"))


class IssuerBinary(unittest.TestCase):
    """--issuer is the issuer variant's nl-issuer: that variant needs it,
    and no other takes it."""

    def run_main(self, *extra: str) -> str:
        argv = ["image_stage.py", "--root", "/nonexistent", "--store", "/nonexistent", "--init", "/nonexistent",
                "--commit", "c", "--source-date-epoch", "0", "--meta", "/nonexistent", "--join", "/nonexistent", *extra]
        with mock.patch.object(sys, "argv", argv), self.assertRaises(SystemExit) as caught:
            st.main()
        return str(caught.exception)

    def test_the_issuer_variant_needs_it(self):
        self.assertIn("issuer variant", self.run_main("--variant", "issuer"))

    def test_no_other_variant_takes_it(self):
        for variant in ("production", "test", "development"):
            self.assertIn("issuer variant", self.run_main("--variant", variant, "--issuer", "/bin/true"))


class JoinPrograms(unittest.TestCase):
    """Every variant installs the join's programs (#5), so every variant's
    staging needs --join."""

    def test_every_variant_needs_it(self):
        for variant in ic.VARIANTS:
            argv = ["image_stage.py", "--root", "/nonexistent", "--store", "/nonexistent", "--init", "/nonexistent",
                    "--commit", "c", "--source-date-epoch", "0", "--meta", "/nonexistent", "--variant", variant]
            with mock.patch.object(sys, "argv", argv), mock.patch("sys.stderr"), self.assertRaises(SystemExit) as caught:
                st.main()
            self.assertEqual(caught.exception.code, 2, variant)

    def test_the_names_are_join_s_bins(self):
        bins = [b["name"] for b in tomllib.loads((ic.ROOT / "join" / "Cargo.toml").read_text())["bin"]]
        self.assertEqual(sorted(bins), sorted(ic.JOIN_BINS))

    def test_the_network_name_is_network_s_bin(self):
        bins = [b["name"] for b in tomllib.loads((ic.ROOT / "network" / "Cargo.toml").read_text())["bin"]]
        self.assertEqual(sorted(bins), sorted(ic.NETWORK_BINS))

    def test_executables_toml_lists_each_for_each_arch(self):
        execs = tomllib.loads((ic.IMAGES / "executables.toml").read_text())["executable"]
        for name in ic.JOIN_BINS + ic.NETWORK_BINS:
            arches = sorted(a for e in execs if e["path"] == f"{ic.JOIN_DIR}/{name}" for a in e["arches"])
            self.assertEqual(arches, ["aarch64", "x86_64"], name)


class Filters(unittest.TestCase):
    """The filters the image loads are what the installed init's `init
    filters` writes for the image's config, each at the path the init reads
    it from."""

    def fake_init(self, d: pathlib.Path, body: str) -> pathlib.Path:
        init = d / "init"
        init.write_text("#!/bin/sh\nset -eu\n" + body)
        init.chmod(0o755)
        return init

    def test_every_file_it_writes_goes_under_the_filters_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = pathlib.Path(tmp)
            (d / "init.toml").write_text("[machine]\n")
            init = self.fake_init(d, '[ "$1" = filters ] && grep -q machine "$2"\n'
                                     'printf own > "$3/own.bpf"; printf fw > "$3/firewall-core.batch"\n')
            self.assertEqual(st.compile_filters(init, d / "init.toml"), {
                "/usr/lib/ninelives/filters/firewall-core.batch": b"fw",
                "/usr/lib/ninelives/filters/own.bpf": b"own",
            })

    def test_a_config_it_refuses_stops_the_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = pathlib.Path(tmp)
            init = self.fake_init(d, "exit 1\n")
            with self.assertRaises(st.subprocess.CalledProcessError):
                st.compile_filters(init, d / "init.toml")

    def test_the_filters_dir_is_the_one_the_init_reads(self):
        rs = (SCRIPTS.parent / "init" / "src" / "filters.rs").read_text(encoding="utf-8")
        self.assertIn(f'pub(crate) const DIR: &str = "{st.FILTERS_DIR}";', rs)
