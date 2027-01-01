"""Unit tests for scripts/release.py and scripts/third_party_licenses.py.

Run from the repository root: python3 -m unittest discover -s scripts/tests
"""
import contextlib
import datetime
import hashlib
import io
import json
import lzma
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import release  # noqa: E402
import third_party_licenses as licenses  # noqa: E402

COMMIT = "1a2f7ac060e2" + "0" * 28
VERSION = "v0.1.0-preview.1"
RUNNER = {"job": "image", "url": "https://example.org", "image": "ubuntu-24.04", "version": "20261129.29.1"}
NOW = datetime.datetime(2026, 12, 27, 19, 41, tzinfo=datetime.timezone.utc)


def write(path: pathlib.Path, data: bytes | str) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode() if isinstance(data, str) else data)
    return path


def sums(folder: pathlib.Path, name: str = "SHA256SUMS", pattern: str = "*") -> None:
    found = [p for p in sorted(folder.glob(pattern)) if p.is_file()]
    write(folder / name, "".join(f"{release.sha256(p)}  {p.name}\n" for p in found))


def ci_artifacts(folder: pathlib.Path) -> None:
    """The images' artifacts as a CI run leaves them, in small."""
    for image in release.IMAGES:
        stem = folder / image.artifact / f"ninelives-dev-{COMMIT[:12]}-{image.stem}"
        raw = write(stem.with_name(stem.name + ".raw"), bytes(4096) + image.name.encode())
        write(stem.with_name(stem.name + ".spdx.json"), json.dumps({"spdxVersion": "SPDX-2.3", "sum": release.sha256(raw)}))
        write(stem.with_name(stem.name + ".inventory.json"), json.dumps({"source_date_epoch": 1798000000}))
        for part in ("files.json", "origins.json"):
            write(stem.with_name(f"{stem.name}.{part}"), "{}")
        write(stem.with_name(stem.name + ".roothash"), "ab" * 32 + "\n")
        sums(folder / image.artifact)


def kit(folder: pathlib.Path, kind: str, ci: pathlib.Path, over: dict[str, bytes] | None = None, link: bool = False) -> None:
    """A kit as dev-kit.yml packs one."""
    arch, magic = release.KITS[kind]
    raws = {v: next((ci / f"image-{a}qemu-{arch}").glob("*.raw")).read_bytes() for v, a in (("ninelives", ""), ("issuer", "issuer-"))}
    files = {name: b"words" for name in release.KIT_FILES if name != "SHA256SUMS"}
    files |= {name: magic + name.encode() for name in files if name.startswith("bin/")}
    files |= {"COMMIT": COMMIT.encode() + b"\n", "wasm/library/route.wasm": b"module", "bin/order-shop": magic,
              **{f"images/{v}.raw": data for v, data in raws.items()}, **(over or {})}
    listed = "".join(f"{hashlib.sha256(d).hexdigest()}  {n}\n" for n, d in sorted(files.items()))
    files.setdefault("SHA256SUMS", listed.encode())
    if kind.startswith("macos"):
        files["NineLives mission control.app/Contents/MacOS/mission-control"] = magic
    path = folder / f"ninelives-dev-kit-{kind}.tar.gz"
    path.parent.mkdir(parents=True, exist_ok=True)
    with release.tar_gz(path, 0) as tar:
        top = tarfile.TarInfo(".")
        top.type = tarfile.DIRTYPE
        tar.addfile(top)
        for name, data in files.items():
            release.add(tar, f"./{name}", data, 0, 0o755 if name.startswith("bin/") else 0o644)
        if link:
            to = tarfile.TarInfo("./bin/x")
            to.type, to.linkname = tarfile.SYMTYPE, "/etc/passwd"
            tar.addfile(to)


def parts(folder: pathlib.Path, version: str = VERSION) -> None:
    """Everything that `assemble` takes."""
    ci_artifacts(folder / "ci")
    release.images(version, COMMIT, folder / "ci", folder / "parts" / "release-part-images")
    p = folder / "parts"
    write(p / release.TOOLS / "fx", b"\x7fELF linux")
    write(p / release.TOOLS / "felixd", b"\x7fELF felixd")
    for name in release.PROGRAMS:
        write(p / release.TOOLS / "programs" / f"{name}.wasm", b"\0asm\x0d\0\x01\0" + name.encode())
    write(p / "release-part-fx-aarch64-unknown-linux-gnu" / "fx", b"\x7fELF arm")
    write(p / "release-part-fx-aarch64-apple-darwin" / "fx", b"\xcf\xfa\xed\xfe mac")
    write(p / "release-part-licenses" / "licenses.txt",
          "AGPL-3.0-only ninelives-fx ninelives-mission-control nl-vm-driver felixd SIL OPEN FONT LICENSE")
    write(p / "mission-control-dmg" / "NineLives mission control_0.1.0_aarch64.dmg", b"dmg")
    write(p / "mission-control-deb" / "app.deb", b"!<arch>\ndeb")
    sums(p / "mission-control-dmg", "SHA256SUMS-dmg", "*.dmg")
    sums(p / "mission-control-deb", "SHA256SUMS-deb", "*.deb")
    for kind in release.KITS:
        kit(p / f"ninelives-dev-kit-{kind}", kind, folder / "ci")
    source = p / "image-source" / f"ninelives-dev-{COMMIT[:12]}.source.tar"
    source.parent.mkdir()
    with tarfile.open(source, "w") as tar:
        release.add(tar, "x/README", f"The source of what NineLives {COMMIT} ships".encode(), 0)


def assemble(folder: pathlib.Path) -> pathlib.Path:
    with (mock.patch.object(release, "commit_time", return_value=1798000000),
          mock.patch.object(release, "runner_images", return_value=[RUNNER])):
        release.assemble(VERSION, COMMIT, "preview", 7, folder / "parts", folder / "release")
    return folder / "release"


class Made(unittest.TestCase):
    """One small release, made once and copied for each test."""

    @classmethod
    def setUpClass(cls):
        if shutil.which("xz") is None:
            raise unittest.SkipTest("needs xz")
        cls.tmp = pathlib.Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.tmp)
        with contextlib.redirect_stdout(io.StringIO()):
            parts(cls.tmp)
        cls.made = assemble(cls.tmp)

    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp(dir=self.tmp)) / "release"
        shutil.copytree(self.made, self.dir)

    def check(self, **over):
        return release.check(self.dir, **{"version": VERSION, "commit": COMMIT, "deep": True, "signed": False, **over})

    def again(self) -> None:
        """SHA256SUMS and release.json as the files are now: what is left is
        what --deep reads."""
        about = json.loads((self.dir / "release.json").read_text())
        for f in about["files"]:
            f["sha256"] = release.sha256(self.dir / f["name"])
        (self.dir / "release.json").write_text(json.dumps(about))
        (self.dir / "SHA256SUMS").unlink()
        sums(self.dir)

    def assertRefused(self, words: str, **over):
        with self.assertRaisesRegex((release.ReleaseError, release.VerifyError), words):
            self.check(**over)


class Checking(Made):
    def test_a_whole_release_passes_and_says_what_it_is(self):
        about = self.check()
        self.assertEqual({p.name for p in self.dir.iterdir()}, {*release.files(VERSION), "SHA256SUMS"})
        self.assertEqual(about["commit"], COMMIT)
        self.assertEqual(about["images"][0]["raw"]["built_as"], f"ninelives-dev-{COMMIT[:12]}-production-x86_64.raw")
        self.assertEqual(about["runners"][0], RUNNER)

    def test_the_same_parts_give_the_same_archives(self):
        with tempfile.TemporaryDirectory(dir=self.tmp) as other, contextlib.redirect_stdout(io.StringIO()):
            parts(pathlib.Path(other))
            made = assemble(pathlib.Path(other))
            for name in release.files(VERSION):
                self.assertEqual((made / name).read_bytes(), (self.made / name).read_bytes(), name)

    def test_a_missing_a_changed_and_an_extra_file_fail(self):
        for name in (f"ninelives-{VERSION}.source.tar", f"ninelives-{VERSION}-issuer-aarch64.spdx.json", "SHA256SUMS"):
            with self.subTest(name=name):
                held = (self.dir / name).read_bytes()
                (self.dir / name).unlink()
                self.assertRefused("missing")
                (self.dir / name).write_bytes(held)
        write(self.dir / "notes.txt", "x")
        self.assertRefused("not a release's")
        (self.dir / "notes.txt").unlink()
        name = f"mission-control-{VERSION}-amd64.deb"
        (self.dir / name).write_bytes(b"other")
        self.assertRefused("not the file SHA256SUMS lists")

    def test_another_version_or_commit_fails(self):
        self.assertRefused("not v0.1.0-preview.1 of", commit="f" * 40)
        self.assertRefused("missing", version="v0.1.0-preview.2")
        self.assertRefused("is no version", version="main")

    def test_a_signed_release_needs_both_signatures(self):
        self.assertRefused("missing", signed=True)
        for name in release.SIGNATURES:
            write(self.dir / name, "{}")
        self.check(signed=True)
        self.assertRefused("not a release's")

    def test_a_file_too_large_for_github_fails(self):
        with mock.patch.object(release, "FILE_LIMIT", 1000):
            self.assertRefused("GitHub takes files of up to")

    def test_an_image_that_unpacks_to_another_fails(self):
        with lzma.open(self.dir / f"ninelives-{VERSION}-issuer-x86_64.raw.xz", "wb") as f:
            f.write(b"another disk")
        self.again()
        self.check(deep=False)
        self.assertRefused("doesn't unpack to the image CI built")

    def test_a_program_in_the_wrong_place_fails(self):
        name = f"fx-{VERSION}-aarch64-apple-darwin.tar.gz"
        shutil.copy(self.dir / f"fx-{VERSION}-aarch64-unknown-linux-gnu.tar.gz", self.dir / name)
        self.again()
        self.assertRefused("no file under")
        with tarfile.open(self.dir / name, "w:gz") as tar:
            release.add(tar, f"fx-{VERSION}-aarch64-apple-darwin/../../fx", b"x", 0)
        self.again()
        self.assertRefused("no file under")

    def test_a_link_in_an_archive_fails(self):
        name = f"ninelives-{VERSION}-programs.tar.gz"
        with tarfile.open(self.dir / name, "w:gz") as tar:
            link = tarfile.TarInfo(f"ninelives-{VERSION}-programs/ipam.wasm")
            link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
            tar.addfile(link)
        self.again()
        self.assertRefused("no file under")

    def test_a_kit_that_is_not_this_releases_fails(self):
        magic = b"\x7fELF"
        for words, over in (("is of commit", {"COMMIT": b"e" * 40}), ("holds other images", {"images/issuer.raw": b"another"}),
                            ("no program for linux", {"bin/fx": b"\xcf\xfa\xed\xfe"}), ("isn't what its SHA256SUMS lists", {"SHA256SUMS": b""})):
            with self.subTest(words=words):
                kit(self.dir, "linux-x86_64", self.tmp / "ci", over)
                self.again()
                self.assertRefused(words)
        kit(self.dir, "linux-x86_64", self.tmp / "ci", link=True)
        self.again()
        self.assertRefused("no file or folder of its own")
        # A program more than the start command needs is no fault.
        kit(self.dir, "linux-x86_64", self.tmp / "ci", {"bin/another": magic})
        self.again()
        self.check()

    def test_the_source_of_another_commit_fails(self):
        with tarfile.open(self.dir / f"ninelives-{VERSION}.source.tar", "w") as tar:
            release.add(tar, "x/README", b"The source of what NineLives " + b"e" * 40, 0)
        self.again()
        self.assertRefused("the source of another commit")

    def test_the_notes_list_every_file_and_how_to_check_it(self):
        text = release.notes(VERSION, self.dir)
        self.assertTrue(text.startswith("The first downloads"), text[:80])
        for name in release.files(VERSION):
            self.assertIn(f"`{name}`", text)
        self.assertIn(f"--source-ref refs/tags/{VERSION}", text)
        with self.assertRaisesRegex(release.ReleaseError, "write what works"):
            release.notes("v9.9.9", self.dir)

    def test_a_package_that_its_build_does_not_list_fails(self):
        with tempfile.TemporaryDirectory(dir=self.tmp) as t:
            path = write(pathlib.Path(t) / "a b.dmg", "one")
            sums(path.parent, "SUMS", "*.dmg")
            self.assertEqual(release.same_as_sums(path.parent, "SUMS", path), path)
            path.write_text("two")
            with self.assertRaisesRegex(release.ReleaseError, "not the file SUMS lists"):
                release.same_as_sums(path.parent, "SUMS", path)

    def test_images_that_their_build_does_not_list_fail(self):
        with tempfile.TemporaryDirectory(dir=self.tmp) as t:
            t = pathlib.Path(t)
            ci_artifacts(t / "ci")
            raw = next((t / "ci" / "image-issuer-qemu-aarch64").glob("*.raw"))
            raw.write_bytes(b"other")
            with self.assertRaisesRegex(release.ReleaseError, "not the file its SHA256SUMS lists"), contextlib.redirect_stdout(io.StringIO()):
                release.images(VERSION, COMMIT, t / "ci", t / "out")

    def test_dry_run_tolerates_pre_merge_missing_names_while_releases_require_it(self):
        dry_version = f"dryrun-7-{COMMIT[:12]}"
        old_kit_files = tuple(f for f in release.KIT_FILES if f not in release.DRY_RUN_OPTIONAL_KIT_FILES)

        def make_parts(folder: pathlib.Path, version: str) -> None:
            parts(folder, version)
            (folder / "parts" / release.TOOLS / "programs" / "names.wasm").unlink()
            with mock.patch.object(release, "KIT_FILES", old_kit_files):
                for kind in release.KITS:
                    kit(folder / "parts" / f"ninelives-dev-kit-{kind}", kind, folder / "ci")

        with tempfile.TemporaryDirectory(dir=self.tmp) as t, contextlib.redirect_stdout(io.StringIO()):
            base = pathlib.Path(t)
            with (mock.patch.object(release, "commit_time", return_value=1798000000),
                  mock.patch.object(release, "runner_images", return_value=[RUNNER])):
                # Preview and nightly releases strictly require names.wasm.
                for kind, ver in (("preview", VERSION), ("nightly", f"nightly-20261227-{COMMIT[:12]}")):
                    work = base / kind
                    make_parts(work, ver)
                    with self.assertRaisesRegex(release.ReleaseError, "the programs are"):
                        release.assemble(ver, COMMIT, kind, 7, work / "parts", work / "release")
                # A dry run against pre-merge main artifacts passes assemble and deep check.
                dry = base / "dry"
                make_parts(dry, dry_version)
                release.assemble(dry_version, COMMIT, "dry-run", 7, dry / "parts", dry / "release")
                release.check(dry / "release", dry_version, COMMIT, deep=True, signed=False)
                # A dry run still fails if another required program is missing.
                bad_dry = base / "bad-dry"
                make_parts(bad_dry, dry_version)
                (bad_dry / "parts" / release.TOOLS / "programs" / "ipam.wasm").unlink()
                with self.assertRaisesRegex(release.ReleaseError, "the programs are"):
                    release.assemble(dry_version, COMMIT, "dry-run", 7, bad_dry / "parts", bad_dry / "release")
            # A preview release still fails deep check if a kit lacks wasm/names.wasm.
            with mock.patch.object(release, "KIT_FILES", old_kit_files):
                kit(self.dir, "linux-x86_64", self.tmp / "ci")
            self.again()
            self.assertRefused("lacks wasm/names.wasm")


class FakeGitHub:
    """What publish and prune ask of GitHub, kept in memory."""

    def __init__(self, releases=(), breaks: str | None = None):
        self.releases = [dict(r) for r in releases]
        self.assets: dict[int, bytes] = {}
        self.names: dict[int, str] = {}
        self.breaks, self.said = breaks, []

    def run(self, args, stdout=None, text=False, **_):
        assert args[:2] == ["gh", "api"]
        args = args[2:]
        method = args[args.index("--method") + 1] if "--method" in args else "GET"
        path = next(a for a in args if a.startswith(("repos/", "https://")))
        where = path.split("GetFelix/ninelives/")[1]
        self.said.append((method, where))
        fields = dict(a.split("=", 1) for a in args if re.match(r"[a-z_]+=", a))
        out = b""
        if method == "POST" and where == "releases":
            self.releases.append({"id": 99, "tag_name": fields["tag_name"], "draft": fields["draft"] == "true",
                                  "prerelease": fields["prerelease"] == "true", "target": fields["target_commitish"]})
            out = json.dumps({"id": 99})
        elif method == "POST":
            name, number = where.split("name=")[1], len(self.names)
            self.names[number] = name
            data = pathlib.Path(args[args.index("--input") + 1]).read_bytes()
            self.assets[number] = data + (b"!" if name == self.breaks else b"")
        elif where.startswith("releases/99/assets"):
            out = json.dumps([{"id": i, "name": n} for i, n in self.names.items()])
        elif where.startswith("releases/assets/"):
            out = self.assets[int(where.rsplit("/", 1)[1])]
        elif method == "PATCH":
            self.releases[-1].update(draft=fields["draft"] == "true", latest=fields["make_latest"])
            out = json.dumps({"html_url": "https://example.org/r"})
        elif method == "DELETE" and where.startswith("releases/"):
            self.releases = [r for r in self.releases if r["id"] != int(where.rsplit("/", 1)[1])]
        elif where.startswith("releases?"):
            out = json.dumps(self.releases)
        elif where.startswith("commits/"):
            out = json.dumps({"sha": COMMIT})
        out = out.encode() if isinstance(out, str) else out
        if stdout is not None and hasattr(stdout, "write"):
            stdout.write(out)
        # A log or a program may hold escape sequences: gh asks for a flag.
        if where.startswith("releases/assets/") and "--allow-escape-sequences" not in args:
            return subprocess.CompletedProcess(args, 1, b"", b"pass --allow-escape-sequences to output it anyway")
        return subprocess.CompletedProcess(args, 0, out.decode("latin-1") if text else out, "")


class Publishing(Made):
    def setUp(self):
        super().setUp()
        for name in release.SIGNATURES:
            write(self.dir / name, "{}")
        self.notes = write(self.dir.parent / "notes.md", "words")

    def publish(self, github: FakeGitHub, commit: str = COMMIT) -> str:
        with mock.patch.object(release.subprocess, "run", github.run):
            return release.publish(VERSION, commit, self.dir, self.notes)

    def test_it_is_a_draft_until_it_was_downloaded_and_checked(self):
        github = FakeGitHub()
        self.assertEqual(self.publish(github), "https://example.org/r")
        made = github.releases[0]
        self.assertEqual((made["draft"], made["prerelease"], made["latest"], made["target"]), (False, True, "false", COMMIT))
        self.assertEqual(set(github.names.values()), {p.name for p in self.dir.iterdir()})
        self.assertEqual(github.said[-1], ("PATCH", "releases/99"))

    def test_a_draft_with_a_changed_file_is_deleted(self):
        for name in (f"ninelives-{VERSION}-compute-x86_64.raw.xz", release.PROVENANCE):
            github = FakeGitHub(breaks=name)
            with self.assertRaises(release.ReleaseError):
                self.publish(github)
            self.assertEqual(github.releases, [])
            self.assertNotIn("PATCH", [m for m, _ in github.said])

    def test_a_release_is_never_published_twice_or_from_another_commit(self):
        for draft in (True, False):
            github = FakeGitHub([{"id": 1, "tag_name": VERSION, "draft": draft, "prerelease": True}])
            with self.assertRaisesRegex(release.ReleaseError, "already"):
                self.publish(github)
            self.assertEqual(len(github.releases), 1)
        with self.assertRaises(release.ReleaseError):
            self.publish(FakeGitHub(), commit="e" * 40)

    def test_only_old_nightlies_are_deleted(self):
        def r(n, tag, **over):
            return {"id": n, "tag_name": tag, "draft": False, "prerelease": True, "published_at": f"2026-12-{n:02}T00:00:00Z", **over}
        kept = [r(1, VERSION), r(2, "nightly"), r(3, "nightly-20261203-0123456789ab", prerelease=False),
                r(4, "nightly-20261204-0123456789ab", draft=True), r(20, "nightly-20261220-0123456789ab"), r(21, "nightly-20261221-0123456789ab")]
        old = [r(10, "nightly-20261210-0123456789ab"), r(11, "nightly-20261211-0123456789ab")]
        github = FakeGitHub([*kept, *old])
        with mock.patch.object(release.subprocess, "run", github.run):
            self.assertEqual(sorted(release.prune(2)), [o["tag_name"] for o in old])
            with self.assertRaises(release.ReleaseError):
                release.prune(0)
        self.assertEqual(github.releases, kept)
        self.assertEqual({w for m, w in github.said if m == "DELETE" and "tags" in w}, {f"git/refs/tags/{o['tag_name']}" for o in old})


class Plan(unittest.TestCase):
    def plan(self, kind, tag=None, *, runs, status="ahead", artifacts=release.ARTIFACTS, out=()):
        def api(path, *_):
            if path.startswith("commits/"):
                return {"sha": COMMIT}
            if path.startswith("compare/"):
                return {"status": status}
            if "/artifacts" in path:
                return {"artifacts": [{"name": a, "expired": False} for a in artifacts]}
            if path.startswith("releases"):
                return [{"tag_name": t, "prerelease": True, "draft": False, "published_at": "x"} for t in out]
            head = re.search(r"head_sha=(\w+)", path)
            return {"workflow_runs": [r for r in runs if not head or r["head_sha"] == head[1]]}
        with mock.patch.object(release, "api", api), contextlib.redirect_stderr(io.StringIO()):
            return release.plan(kind, tag, NOW)

    @staticmethod
    def run_of(commit=COMMIT, repository="GetFelix/ninelives", event="push", at="2026-12-27T11:23:00Z"):
        return {"id": 5, "head_sha": commit, "event": event, "created_at": at,
                "head_repository": {"full_name": repository}, "repository": {"full_name": "GetFelix/ninelives"}}

    def test_a_tag_on_main_with_a_green_run(self):
        self.assertEqual(self.plan("preview", VERSION, runs=[self.run_of()]),
                         {"publish": "true", "version": VERSION, "commit": COMMIT, "run": "5"})

    def test_a_tag_that_releases_nothing(self):
        for tag in ("v1", "v1.0", "1.0.0", "v1.0.0-", "v1.0.0-rc", "v1.0.0;x", "nightly", None):
            with self.subTest(tag=tag), self.assertRaisesRegex(release.ReleaseError, "no release tag"):
                self.plan("preview", tag, runs=[self.run_of()])
        for status in ("diverged", "behind"):
            with self.assertRaisesRegex(release.ReleaseError, "not on main"):
                self.plan("preview", VERSION, runs=[self.run_of()], status=status)

    def test_a_commit_without_a_usable_run_names_one_that_has(self):
        with self.assertRaisesRegex(release.ReleaseError, "newest commit that has one is " + "b" * 40):
            self.plan("preview", VERSION, runs=[self.run_of("b" * 40)])
        with self.assertRaisesRegex(release.ReleaseError, "no run of CI"):
            self.plan("preview", VERSION, runs=[self.run_of()], artifacts=release.ARTIFACTS[1:])
        # A fork's branch called main, and a pull request's run.
        for run in (self.run_of(repository="someone/ninelives"), self.run_of(event="pull_request")):
            with self.assertRaisesRegex(release.ReleaseError, "no run of CI"):
                self.plan("preview", VERSION, runs=[run])

    def test_a_nightly(self):
        self.assertEqual(self.plan("nightly", runs=[self.run_of(event="schedule")])["version"], f"nightly-20261227-{COMMIT[:12]}")
        self.assertEqual(self.plan("nightly", runs=[self.run_of(at="2026-12-26T07:00:00Z")]), {"publish": "false"})
        self.assertEqual(self.plan("nightly", runs=[self.run_of()], out=[f"nightly-20261226-{COMMIT[:12]}"]), {"publish": "false"})


class Lists(unittest.TestCase):
    def test_the_programs_are_the_ones_fx_starts(self):
        text = (release.ROOT / "tools/fx/src/cluster/programs.rs").read_text()
        ids = re.findall(r'^        id: "([a-z-]+)",$', text, re.M)
        opt_ids = re.findall(r'    optional\(\n        "([a-z-]+)",', text)
        names = re.search(r'^pub\(crate\) const NAMES_ID: &str = "([a-z-]+)";$', text, re.M)
        self.assertTrue(ids)
        self.assertTrue(opt_ids)
        self.assertIsNotNone(names)
        self.assertEqual(sorted([*ids, *opt_ids, "admission", names.group(1)]), list(release.PROGRAMS))

    def test_the_kits_are_the_ones_the_start_command_fetches(self):
        import dev_cluster
        self.assertEqual({f"ninelives-dev-kit-{k}" for k in release.KITS}, set(dev_cluster.KITS))
        self.assertLessEqual(set(dev_cluster.Kit.FILES.values()), set(release.KIT_FILES))
        for k in dev_cluster.KITS:
            self.assertIn(f"{k}.tar.gz", release.files(VERSION))

    def test_ci_makes_every_artifact_a_release_takes(self):
        ci = (release.ROOT / ".github/workflows/ci.yml").read_text()
        for name in release.ARTIFACTS:
            self.assertIn(f"name: {name}\n", ci)

    def test_there_is_a_compute_image_for_each_architecture_it_is_built_for(self):
        import tomllib
        arch = tomllib.loads((release.ROOT / "images/profiles/compute.toml").read_text())["arch"]
        self.assertEqual([i.arch for i in release.IMAGES if i.variant == "compute"], arch)

    def test_a_job_log_names_its_runner_image(self):
        log = "\ufeff" + "".join(f"2026-12-26T21:17:45.1757150Z {line}\n" for line in (
            "Current runner version: '2.338.2'", "##[group]Runner Image Provisioner", "Version: 1", "##[endgroup]",
            "##[group]Runner Image", "Image: ubuntu-24.04", "Version: 20261129.29.1", "##[endgroup]"))
        self.assertEqual(release.runner_image(log), {"image": "ubuntu-24.04", "version": "20261129.29.1"})
        with self.assertRaises(release.ReleaseError):
            release.runner_image("nothing")

    def test_runner_images_uses_small_job_pages(self):
        seen_paths = []
        log = b"2026-12-26T21:17:45Z ##[group]Runner Image\n2026-12-26T21:17:45Z Image: ubuntu-24.04\n2026-12-26T21:17:45Z Version: 20261129.29.1\n"

        def fake_api(path, *_args):
            seen_paths.append(path)
            return {"jobs": [{"id": 9, "name": "image", "conclusion": "success", "html_url": "https://example.org/9"}]}

        with (mock.patch.object(release, "api", side_effect=fake_api),
              mock.patch.object(release, "gh_bytes", return_value=log)):
            got = release.runner_images(12345, release.BUILDERS)
        self.assertEqual(seen_paths, ["actions/runs/12345/jobs?filter=latest&per_page=30&page=1"])
        self.assertEqual(got, [{"job": "image", "url": "https://example.org/9", "image": "ubuntu-24.04", "version": "20261129.29.1"}])

    def test_gh_retries_transient_5xx_only(self):
        calls = [
            subprocess.CompletedProcess(["gh"], 1, "", "gh: Server Error (HTTP 502)\n"),
            subprocess.CompletedProcess(["gh"], 0, '{"ok":true}', ""),
        ]
        with (mock.patch.object(subprocess, "run", side_effect=calls),
              mock.patch.object(release.time, "sleep") as sleep):
            self.assertEqual(release.gh("api", "test"), '{"ok":true}')
            sleep.assert_called_once_with(1.0)
        not_found = subprocess.CompletedProcess(["gh"], 1, "", "gh: Not Found (HTTP 404)\n")
        with (mock.patch.object(subprocess, "run", return_value=not_found),
              mock.patch.object(release.time, "sleep") as sleep):
            with self.assertRaises(release.ReleaseError):
                release.gh("api", "missing")
            sleep.assert_not_called()


class Licenses(unittest.TestCase):
    def test_only_what_is_linked_counts(self):
        def dep(name, kind):
            return {"pkg": name, "dep_kinds": [{"kind": kind}]}
        meta = {"workspace_members": ["a"], "packages": [{"id": i} for i in "abcd"],
                "resolve": {"nodes": [{"id": "a", "deps": [dep("b", None), dep("c", "dev"), dep("d", "build")]},
                                      *({"id": i, "deps": []} for i in "bcd")]}}
        self.assertEqual([p["id"] for p in licenses.linked(meta)], ["a", "b"])

    def test_a_crates_texts(self):
        with tempfile.TemporaryDirectory() as t:
            root = pathlib.Path(t)
            write(root / "Cargo.toml", "")
            write(root / "LICENSE-MIT", "mit words\n")
            write(root / "COPYING", "copying words")
            write(root / "license.rs", "code")
            crate = {"manifest_path": str(root / "Cargo.toml"), "source": "registry+x"}
            self.assertEqual(licenses.texts(crate), ["copying words", "mit words"])
            # A crate in a repository's folder has the repository's.
            write(root / ".git" / "HEAD", "")
            write(root / "crates" / "x" / "Cargo.toml", "")
            inner = {"manifest_path": str(root / "crates/x/Cargo.toml")}
            self.assertEqual(licenses.texts({**inner, "source": "git+x"}), ["copying words", "mit words"])
            self.assertEqual(licenses.texts({**inner, "source": "registry+x"}), [])

    def test_every_program_of_an_image_is_covered(self):
        ours = licenses.our_programs(licenses.ROOT)
        for crate in ("system/tunnel", "plugins/vm-driver", "init", "tools/mission-control"):
            self.assertIn(crate, ours)
        for crate in ours:
            self.assertTrue((licenses.ROOT / crate / "Cargo.lock").is_file(), crate)

    def test_the_librarys_own_programs_are_covered(self):
        with tempfile.TemporaryDirectory() as folder:
            source = pathlib.Path(folder)
            write(source / "scripts" / "image_common.py", "PROGRAMS = {}\n")
            for program in ("library/programs/order-check", "library/programs/another"):
                write(source / program / "Cargo.toml", "")
                self.assertEqual(licenses.our_programs(source)[program], licenses.WASM)


if __name__ == "__main__":
    unittest.main()
