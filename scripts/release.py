#!/usr/bin/env python3
"""What a release of NineLives holds, and the steps that make and publish one
(S12, #620; docs/components/release.md).

  release.py plan --kind preview|nightly|dry-run [--tag TAG]
        the CI run a release is made from, as GITHUB_OUTPUT lines
  release.py images --version V --commit SHA --in DIR --out DIR
        the machine images of that run, checked and compressed
  release.py assemble --version V --commit SHA --kind K --run ID --parts DIR --out DIR
        every file of the release, release.json and SHA256SUMS
  release.py check --dir DIR --version V [--commit SHA] [--deep]
        fail unless DIR holds exactly a whole release; --deep also unpacks it
  release.py notes --version V --dir DIR
        the text of the release's page
  release.py publish --version V --commit SHA --dir DIR --notes FILE
        a draft, downloaded again and checked, then public
  release.py prune --keep N
        delete all but the newest N nightlies

A release is made from a run of ci.yml that passed on main, so the images it
holds are the files that run booted, compared with a second build and formed
clusters from. Nothing here signs: release-publish.yml does, between
`assemble` and `publish`.

Python's standard library, `gh` and `xz`, all on GitHub's runners.
"""
import argparse
import contextlib
import datetime
import gzip
import hashlib
import io
import json
import lzma
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from collections.abc import Iterator
from typing import NamedTuple

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from sigstore_verify import VerifyError, parse_sums  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPOSITORY = os.environ.get("GITHUB_REPOSITORY", "GetFelix/ninelives")
CI = "ci.yml"
PREVIEW = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(-[a-z]+\.[0-9]+)?")
NIGHTLY = re.compile(r"nightly-([0-9]{8})-([0-9a-f]{12})")
DRY_RUN = re.compile(r"dryrun-[0-9]+-([0-9a-f]{12})")
COMMIT = re.compile(r"[0-9a-f]{40}")
# GitHub refuses a release file of 2 GiB or more.
FILE_LIMIT = 2 << 30
SUMS, BUNDLE, PROVENANCE = "SHA256SUMS", "SHA256SUMS.sigstore.json", "provenance.sigstore.json"
SIGNATURES = (BUNDLE, PROVENANCE)
# How old a green run may be for a nightly to be made from it.
NIGHTLY_HOURS = 36


class ReleaseError(Exception):
    """Said to whoever reads the run; the release stops there."""


class Image(NamedTuple):
    """One machine image: what a release calls it, and where CI leaves it."""
    variant: str
    arch: str
    artifact: str
    # The end of its files' names in CI, after ninelives-dev-<commit>-.
    stem: str

    @property
    def name(self) -> str:
        return f"{self.variant}-{self.arch}"


IMAGES = (
    Image("production", "x86_64", "image-qemu-x86_64", "production-x86_64"),
    Image("production", "aarch64", "image-qemu-aarch64", "production-aarch64"),
    Image("issuer", "x86_64", "image-issuer-qemu-x86_64", "issuer-x86_64"),
    Image("issuer", "aarch64", "image-issuer-qemu-aarch64", "issuer-aarch64"),
    Image("compute", "x86_64", "image-qemu-compute-x86_64", "compute-production-x86_64"),
    Image("compute", "aarch64", "image-qemu-compute-aarch64", "compute-production-aarch64"),
)
# fx, felixd and NineLives' programs for `system`, which the formation test
# started a cluster with.
TOOLS = "formation-tools-x86_64"
SOURCE = "image-source"
ARTIFACTS = (*(i.artifact for i in IMAGES), TOOLS, SOURCE)
# The artifacts that release-files.yml makes itself.
PART = "release-part-"
# What `fx cluster init --programs` takes: tools/fx/src/cluster/programs.rs,
# admission and names. A unit test holds this list to that file.
PROGRAMS = ("admission", "alerts", "figures", "images", "ipam", "names", "tunnel", "vm-backup", "vm-ha", "vm-placement", "volume-copies")
# A pull-request dry run tests this script against main's latest green CI run,
# which predates a program added in the same PR. Preview and nightly releases
# strictly require every entry of PROGRAMS and KIT_FILES.
DRY_RUN_OPTIONAL_PROGRAMS = ("alerts", "figures", "names")
FX = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-apple-darwin")
# The development kit (scripts/dev_kit.sh), by the kind of computer: which
# images it holds, and what a program on that computer begins with. Its names
# carry no version, so tools/cluster.sh finds them at any tag.
KITS = {"macos-aarch64": ("aarch64", b"\xcf\xfa\xed\xfe"), "linux-x86_64": ("x86_64", b"\x7fELF")}
# What the start command can't do without. A kit may hold more programs.
KIT_FILES = ("COMMIT", "SHA256SUMS", "images/ninelives.raw", "images/issuer.raw", "bin/fx", "bin/felixd", "bin/felixctl",
             "bin/nl-test-ceremony", "wasm/admission.wasm", "wasm/names.wasm", "licenses/felix-LICENSE", "licenses/felixd-LICENSE", "licenses/ninelives-LICENSE")
DRY_RUN_OPTIONAL_KIT_FILES = ("wasm/names.wasm",)
# What of an image's records goes in the records archive. The disk image holds
# the root, its hash tree and the kernel image, so those aren't shipped apart.
RECORDS = ("inventory.json", "files.json", "origins.json", "roothash")
# The CI jobs that make those artifacts and what goes into them, whose runner
# images release.json names: a hosted runner can't be pinned (S21).
BUILDERS = re.compile(
    r"kernel( \(.*\))?|kernel-compute(-aarch64)?|init-binary(-aarch64)?|programs-compute(-aarch64)?|image(-issuer)?(-aarch64)?|"
    r"image-compute(-aarch64)?|formation-tools|image-sources")


def fail(msg: str) -> "None":
    raise ReleaseError(msg)


def files(version: str) -> dict[str, str]:
    """Every file of a release that SHA256SUMS lists, and what it is."""
    out = {}
    for i in IMAGES:
        out[f"ninelives-{version}-{i.name}.raw.xz"] = {
            "production": f"The disk image of a machine, {i.arch}",
            "issuer": f"The disk image of the issuer, which signs machines in, {i.arch}",
            "compute": f"The disk image of a machine that runs VMs, {i.arch}"}[i.variant]
        out[f"ninelives-{version}-{i.name}.spdx.json"] = "What that image holds (SPDX 2.3)"
    for target in FX:
        out[f"fx-{version}-{target}.tar.gz"] = f"The command line client, {target}"
    out[f"ninelives-{version}-programs.tar.gz"] = "The programs that `fx cluster init --programs` starts a cluster with"
    out["ninelives-dev-kit-macos-aarch64.tar.gz"] = "What `tools/cluster.sh` starts a cluster in VMs with, on a Mac with Apple silicon: images, tools and the app"
    out["ninelives-dev-kit-linux-x86_64.tar.gz"] = "The same for Linux, x86_64, without the app"
    out[f"mission-control-{version}-macos-aarch64.dmg"] = "The desktop app for Macs with Apple silicon"
    out[f"mission-control-{version}-amd64.deb"] = "The desktop app for Ubuntu 24.04, Debian 13 and later, x86_64"
    out[f"ninelives-{version}-records.tar.xz"] = "Every package, component and file of each image"
    out[f"ninelives-{version}.source.tar"] = "The source of what the images hold from other projects"
    out[f"ninelives-{version}-licenses.txt"] = "The licences of the Rust crates in NineLives', Felix's and felixd's programs"
    out["release.json"] = "What this release was made from, for programs"
    return out


def sha256(path: pathlib.Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def commit_of(version: str) -> str | None:
    """The start of the commit that a nightly's or dry run's version names."""
    for pattern, group in ((NIGHTLY, 2), (DRY_RUN, 1)):
        if m := pattern.fullmatch(version):
            return m.group(group)
    if not PREVIEW.fullmatch(version):
        fail(f"{version!r} is no version: v1.2.3, v1.2.3-preview.4, nightly-<date>-<commit> or dryrun-<run>-<commit>")
    return None


TRANSIENT_HTTP = re.compile(r"HTTP 50[0234]\b")


def _retry_delay(attempt: int) -> float:
    return float(1 << attempt)


def gh(*args: str) -> str:
    for attempt in range(4):
        r = subprocess.run(["gh", *args], capture_output=True, text=True)
        if r.returncode == 0:
            return r.stdout
        detail = r.stderr.strip() or r.stdout.strip()
        if attempt < 3 and TRANSIENT_HTTP.search(detail):
            time.sleep(_retry_delay(attempt))
            continue
        raise ReleaseError(f"gh {' '.join(args[:3])}: {detail}")
    raise AssertionError("unreachable")


def gh_bytes(path: str, *args: str) -> bytes:
    """What GitHub answers, as it is. gh refuses a log or a program with a
    terminal's escape sequences in it unless told to go on, and an older gh
    doesn't know the flag."""
    for attempt in range(4):
        detail = ""
        for flag in ([], ["--allow-escape-sequences"]):
            r = subprocess.run(["gh", "api", *flag, *args, f"repos/{REPOSITORY}/{path}"], capture_output=True)
            if r.returncode == 0:
                return r.stdout
            detail = r.stderr.decode(errors="replace").strip()
            if b"--allow-escape-sequences" not in r.stderr:
                break
        if attempt < 3 and TRANSIENT_HTTP.search(detail):
            time.sleep(_retry_delay(attempt))
            continue
        raise ReleaseError(f"gh api {path}: {detail}")
    raise AssertionError("unreachable")


def api(path: str, *args: str):
    return json.loads(gh("api", f"repos/{REPOSITORY}/{path}", *args) or "null")


def pages(path: str, key: str | None, *, per_page: int = 100) -> Iterator[dict]:
    """Every item of a list, page by page."""
    for page in range(1, 100):
        got = api(f"{path}{'&' if '?' in path else '?'}per_page={per_page}&page={page}")
        got = got[key] if key else got
        yield from got
        if len(got) < per_page:
            return


# --- plan ---------------------------------------------------------------------

def missing_artifacts(run: int) -> list[str]:
    kept = {a["name"] for a in pages(f"actions/runs/{run}/artifacts", "artifacts") if not a["expired"]}
    return [a for a in ARTIFACTS if a not in kept]


def green_runs(**query: str) -> list[dict]:
    """main's runs of ci.yml that passed, newest first. A fork's branch may be
    called main too, so the repository is compared."""
    args = "&".join(f"{k}={v}" for k, v in {"branch": "main", "status": "success", **query}.items())
    found = api(f"actions/workflows/{CI}/runs?{args}&per_page=30")["workflow_runs"]
    return [r for r in found if r["head_repository"]["full_name"] == r["repository"]["full_name"]
            and r["event"] in ("push", "schedule", "workflow_dispatch")]


def usable(runs: list[dict]) -> dict | None:
    for r in runs:
        if missing := missing_artifacts(r["id"]):
            print(f"run {r['id']} ({r['head_sha'][:12]}) has no {', '.join(missing)}", file=sys.stderr)
        else:
            return r
    return None


def plan(kind: str, tag: str | None, now: datetime.datetime) -> dict[str, str]:
    """The version, the commit and the CI run of a release, or why not."""
    if kind == "preview":
        if not tag or not PREVIEW.fullmatch(tag):
            fail(f"{tag!r} is no release tag: v1.2.3 or v1.2.3-preview.4")
        commit = api(f"commits/{tag}")["sha"]
        # main is at the commit or after it: a tag on an unmerged branch
        # releases nothing.
        if api(f"compare/{commit}...main")["status"] not in ("identical", "ahead"):
            fail(f"{tag} is on {commit[:12]}, which is not on main")
        run = usable(green_runs(head_sha=commit))
        if run is None:
            newest = usable(green_runs())
            fail(f"no run of CI on main that passed for {commit[:12]} still has its files."
                 + (f" The newest commit that has one is {newest['head_sha']}" if newest else ""))
        version = tag
    else:
        run = usable(green_runs())
        if run is None:
            fail("no run of CI on main that passed has every file a release needs")
        commit = run["head_sha"]
        version = f"dryrun-{os.environ.get('GITHUB_RUN_ID', '0')}-{commit[:12]}"
        if kind == "nightly":
            made = datetime.datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
            age = now - made
            if age > datetime.timedelta(hours=NIGHTLY_HOURS):
                print(f"main's newest run that passed is {age.days} days old: no nightly", file=sys.stderr)
                return {"publish": "false"}
            if any(r["tag_name"].endswith(f"-{commit[:12]}") for r in nightlies()):
                print(f"{commit[:12]} is already out as a nightly", file=sys.stderr)
                return {"publish": "false"}
            version = f"nightly-{now:%Y%m%d}-{commit[:12]}"
    return {"publish": "true", "version": version, "commit": commit, "run": str(run["id"])}


# --- images -------------------------------------------------------------------

def tree(path: pathlib.Path) -> list[pathlib.Path]:
    return sorted(p for p in path.rglob("*") if p.is_file() or p.is_symlink())


def add(tar: tarfile.TarFile, name: str, data: bytes | pathlib.Path, epoch: int, mode: int = 0o644) -> None:
    info = tarfile.TarInfo(name)
    info.mtime, info.mode = epoch, mode
    info.uname = info.gname = "root"
    if isinstance(data, bytes):
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    else:
        info.size = data.stat().st_size
        with data.open("rb") as f:
            tar.addfile(info, f)


@contextlib.contextmanager
def tar_gz(path: pathlib.Path, epoch: int) -> Iterator[tarfile.TarFile]:
    """A .tar.gz whose bytes depend on its files alone."""
    with (path.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=epoch) as z,
          tarfile.open(fileobj=z, mode="w", format=tarfile.PAX_FORMAT) as tar):
        yield tar


def images(version: str, commit: str, src: pathlib.Path, out: pathlib.Path) -> None:
    """Each image as its artifact holds it: checked against the build's own
    SHA256SUMS and renamed for the release. images.json says which file of CI's
    each was."""
    out.mkdir(parents=True, exist_ok=True)
    said = []
    with tarfile.open(out / f"ninelives-{version}-records.tar.xz", "w:xz", format=tarfile.PAX_FORMAT) as records:
        for image in IMAGES:
            folder = src / image.artifact
            stem = f"ninelives-dev-{commit[:12]}-{image.stem}"
            sums = parse_sums((folder / SUMS).read_text(encoding="utf-8"))
            for need in ("raw", "spdx.json", *RECORDS):
                if f"{stem}.{need}" not in sums:
                    fail(f"{image.artifact}: its SHA256SUMS has no {stem}.{need}")
            for name, digest in sums.items():
                if sha256(folder / name) != digest:
                    fail(f"{image.artifact}: {name} is not the file its SHA256SUMS lists")
            raw = folder / f"{stem}.raw"
            shipped = out / f"ninelives-{version}-{image.name}.raw.xz"
            # CRC64 and no filter of a newer xz, so macOS's python3 reads it.
            with shipped.open("wb") as f:
                subprocess.run(["xz", "--threads=0", "-6", "--check=crc64", "--stdout", str(raw)], stdout=f, check=True)
            (out / f"ninelives-{version}-{image.name}.spdx.json").write_bytes((folder / f"{stem}.spdx.json").read_bytes())
            epoch = json.loads((folder / f"{stem}.inventory.json").read_text()).get("source_date_epoch", 0)
            for part in (*RECORDS, None):
                name = f"{stem}.{part}" if part else SUMS
                add(records, f"ninelives-{version}-records/{image.name}/{name}", folder / name, epoch)
            said.append({"file": shipped.name, "variant": image.variant, "arch": image.arch,
                         "raw": {"built_as": raw.name, "sha256": sums[raw.name], "size": raw.stat().st_size},
                         "root_hash": (folder / f"{stem}.roothash").read_text().strip()})
            print(f"{shipped.name}: {raw.stat().st_size} -> {shipped.stat().st_size} bytes")
    (out / "images.json").write_text(json.dumps(said, indent=2) + "\n", encoding="utf-8")


# --- assemble -----------------------------------------------------------------

def runner_images(run: int, wanted: re.Pattern | None) -> list[dict]:
    """The runner image of each of a run's finished build jobs, from the first
    lines of its log: nothing else says which one a job got."""
    out = []
    # GitHub's jobs endpoint embeds every job's steps; per_page=100 returns
    # HTTP 502 on large CI runs (120+ jobs), whereas per_page=30 stays small.
    for job in pages(f"actions/runs/{run}/jobs?filter=latest", "jobs", per_page=30):
        if job["conclusion"] != "success" or (wanted and not wanted.fullmatch(job["name"])):
            continue
        out.append({"job": job["name"], "url": job["html_url"], **runner_image(gh_bytes(f"actions/jobs/{job['id']}/logs").decode(errors="replace"))})
    return sorted(out, key=lambda j: j["job"])


def runner_image(log: str) -> dict[str, str]:
    lines = [line.split(" ", 1)[-1] for line in log.lstrip("\ufeff").splitlines()[:60]]
    try:
        at = next(n for n, line in enumerate(lines) if "[group]" in line and line.endswith("]Runner Image"))
        image, version = lines[at + 1], lines[at + 2]
        if not image.startswith("Image: ") or not version.startswith("Version: "):
            raise StopIteration
    except (StopIteration, IndexError):
        raise ReleaseError("a job's log doesn't say which runner image it had") from None
    return {"image": image.removeprefix("Image: "), "version": version.removeprefix("Version: ")}


def one(folder: pathlib.Path, pattern: str) -> pathlib.Path:
    found = [p for p in folder.glob(pattern) if p.is_file() and not p.is_symlink()]
    if len(found) != 1:
        fail(f"{folder.name} holds {len(found)} files like {pattern}, not one")
    return found[0]


def same_as_sums(folder: pathlib.Path, sums: str, path: pathlib.Path) -> pathlib.Path:
    # The app's name has spaces, which parse_sums takes in no file of a release.
    if f"{sha256(path)}  {path.name}" not in (folder / sums).read_text(encoding="utf-8").splitlines():
        fail(f"{path.name} is not the file {sums} lists")
    return path


def assemble(version: str, commit: str, kind: str, run: int, parts: pathlib.Path, out: pathlib.Path) -> None:
    """PARTS holds a folder for each artifact: PART-images (above),
    PART-fx-<target> and PART-licenses, the two kits as dev-kit.yml made them,
    the CI run's tools and source archive, and mission control's two packages."""
    out.mkdir(parents=True)
    prefix = commit_of(version)
    if not COMMIT.fullmatch(commit) or (prefix and not commit.startswith(prefix)):
        fail(f"{commit!r} is not the commit of {version}")
    epoch = commit_time(commit)
    said = json.loads((parts / f"{PART}images" / "images.json").read_text(encoding="utf-8"))
    for path in (parts / f"{PART}images").iterdir():
        if path.name != "images.json":
            path.rename(out / path.name)
    license_text = (ROOT / "LICENSE").read_bytes()
    for target in FX:
        folder = parts / (TOOLS if target.startswith("x86_64") else f"{PART}fx-{target}")
        top = f"fx-{version}-{target}"
        with tar_gz(out / f"{top}.tar.gz", epoch) as tar:
            add(tar, f"{top}/fx", one(folder, "fx"), epoch, 0o755)
            add(tar, f"{top}/LICENSE", license_text, epoch)
    top = f"ninelives-{version}-programs"
    got = sorted(p.name for p in (parts / TOOLS / "programs").iterdir())
    want = [f"{p}.wasm" for p in PROGRAMS]
    optional = {f"{p}.wasm" for p in DRY_RUN_OPTIONAL_PROGRAMS} if kind == "dry-run" else set()
    if not (set(want) - optional <= set(got) <= set(want)):
        fail(f"the programs are {got}, not {list(PROGRAMS)}")
    with tar_gz(out / f"{top}.tar.gz", epoch) as tar:
        for name in got:
            add(tar, f"{top}/{name}", parts / TOOLS / "programs" / name, epoch)
        add(tar, f"{top}/LICENSE", license_text, epoch)
    for kit in KITS:
        name = f"ninelives-dev-kit-{kit}"
        one(parts / name, f"{name}.tar.gz").rename(out / f"{name}.tar.gz")
    for folder, sums, pattern, name in (
            ("mission-control-dmg", "SHA256SUMS-dmg", "*.dmg", f"mission-control-{version}-macos-aarch64.dmg"),
            ("mission-control-deb", "SHA256SUMS-deb", "*.deb", f"mission-control-{version}-amd64.deb")):
        same_as_sums(parts / folder, sums, one(parts / folder, pattern)).rename(out / name)
    one(parts / SOURCE, "*.source.tar").rename(out / f"ninelives-{version}.source.tar")
    one(parts / f"{PART}licenses", "licenses.txt").rename(out / f"ninelives-{version}-licenses.txt")

    made_here = int(os.environ.get("GITHUB_RUN_ID", "0"))
    about = {
        "format": 1, "version": version, "kind": kind, "commit": commit,
        "source": f"https://github.com/{REPOSITORY}/tree/{commit}",
        # The run that built and tested the images, fx for Linux on x86_64 and
        # the programs; the rest was built by this one.
        "tested_by": f"https://github.com/{REPOSITORY}/actions/runs/{run}",
        "made_by": f"https://github.com/{REPOSITORY}/actions/runs/{made_here}",
        "images": said,
        "files": [{"name": p.name, "sha256": sha256(p), "size": p.stat().st_size} for p in tree(out)],
        "runners": [*runner_images(run, BUILDERS), *(runner_images(made_here, None) if made_here else [])],
    }
    (out / "release.json").write_text(json.dumps(about, indent=2) + "\n", encoding="utf-8")
    (out / SUMS).write_text("".join(f"{sha256(p)}  {p.name}\n" for p in tree(out)), encoding="utf-8")


def commit_time(commit: str) -> int:
    """The commit's time, which dates the archives made here."""
    when = api(f"commits/{commit}")["commit"]["committer"]["date"]
    return int(datetime.datetime.fromisoformat(when.replace("Z", "+00:00")).timestamp())


# --- check --------------------------------------------------------------------

def members(path: pathlib.Path) -> Iterator[tuple[tarfile.TarInfo, bytes]]:
    """A tar's files, none of which leaves its one top folder."""
    top = path.name.split(".tar")[0]
    with tarfile.open(path) as tar:
        for m in tar:
            parts = pathlib.PurePosixPath(m.name).parts
            if not m.isreg() or m.name.startswith("/") or ".." in parts or parts[0] != top:
                fail(f"{path.name} holds {m.name!r}, which is no file under {top}/")
            yield m, tar.extractfile(m).read()


def check(folder: pathlib.Path, version: str, commit: str | None, deep: bool, signed: bool) -> dict:
    prefix = commit_of(version)
    want = files(version)
    have = {p.name for p in folder.iterdir()}
    expected = {*want, SUMS, *(SIGNATURES if signed else ())}
    if have != expected:
        fail(f"missing: {sorted(expected - have) or 'nothing'}; not a release's: {sorted(have - expected) or 'nothing'}")
    sums = parse_sums((folder / SUMS).read_text(encoding="utf-8"))
    if set(sums) != set(want):
        fail(f"SHA256SUMS and the release differ on {sorted(set(sums) ^ set(want))}")
    for name, digest in sums.items():
        path = folder / name
        if path.is_symlink() or not path.is_file():
            fail(f"{name} is no file")
        if not 0 < path.stat().st_size < FILE_LIMIT:
            fail(f"{name} has {path.stat().st_size} bytes, and GitHub takes files of up to 2 GiB")
        if sha256(path) != digest:
            fail(f"{name} is not the file SHA256SUMS lists")
    about = json.loads((folder / "release.json").read_text(encoding="utf-8"))
    if about["version"] != version or (commit and about["commit"] != commit) or (prefix and not about["commit"].startswith(prefix)):
        fail(f"release.json is {about['version']} of {about['commit']}, not {version} of {commit or prefix}")
    if {f["name"]: f["sha256"] for f in about["files"]} != {n: d for n, d in sums.items() if n != "release.json"}:
        fail("release.json and SHA256SUMS list different files")
    if [i["file"] for i in about["images"]] != [f"ninelives-{version}-{i.name}.raw.xz" for i in IMAGES]:
        fail("release.json lists other images than the release has")
    if not about["runners"]:
        fail("release.json names no runner image")
    if deep:
        check_deep(folder, version, about)
    return about


def check_deep(folder: pathlib.Path, version: str, about: dict) -> None:
    """Each file is what its name says, read from its own bytes."""
    for image in about["images"]:
        digest, size = hashlib.sha256(), 0
        with lzma.open(folder / image["file"]) as f:
            while chunk := f.read(1 << 22):
                digest.update(chunk)
                size += len(chunk)
        if (digest.hexdigest(), size) != (image["raw"]["sha256"], image["raw"]["size"]):
            fail(f"{image['file']} doesn't unpack to the image CI built")
        sbom = (folder / image["file"].replace(".raw.xz", ".spdx.json")).read_text(encoding="utf-8")
        if json.loads(sbom)["spdxVersion"] != "SPDX-2.3" or image["raw"]["sha256"] not in sbom:
            fail(f"the SBOM of {image['file']} is another image's")
    for target in FX:
        top = f"fx-{version}-{target}"
        got = {m.name: (m.mode, data[:4]) for m, data in members(folder / f"{top}.tar.gz")}
        magic = b"\xcf\xfa\xed\xfe" if "apple" in target else b"\x7fELF"
        if set(got) != {f"{top}/fx", f"{top}/LICENSE"} or got[f"{top}/fx"] != (0o755, magic):
            fail(f"{top}.tar.gz doesn't hold a program fx for {target} and its licence")
    top = f"ninelives-{version}-programs"
    got = {m.name: data[:8] for m, data in members(folder / f"{top}.tar.gz")}
    # A component, not a plain module: felixd runs no other.
    wasm = {n for n in got if n.endswith(".wasm")}
    components = {n for n, head in got.items() if head == b"\0asm\x0d\0\x01\0"}
    want = {f"{top}/{p}.wasm" for p in PROGRAMS}
    optional = {f"{top}/{p}.wasm" for p in DRY_RUN_OPTIONAL_PROGRAMS} if about.get("kind") == "dry-run" else set()
    if components != wasm or not (want - optional <= components <= want):
        fail(f"{top}.tar.gz doesn't hold every program as a component")
    for kit in KITS:
        check_kit(folder / f"ninelives-dev-kit-{kit}.tar.gz", kit, about)
    records = {m.name for m, _ in members(folder / f"ninelives-{version}-records.tar.xz")}
    for i in IMAGES:
        for part in RECORDS:
            if not any(r.startswith(f"ninelives-{version}-records/{i.name}/") and r.endswith(f".{part}") for r in records):
                fail(f"the records of {i.name} have no {part}")
    source = folder / f"ninelives-{version}.source.tar"
    with tarfile.open(source) as tar:
        readme = next((tar.extractfile(m).read().decode() for m in tar if m.isreg() and m.name.endswith("/README")), "")
    if about["commit"] not in readme:
        fail(f"{source.name} is the source of another commit")
    licenses = (folder / f"ninelives-{version}-licenses.txt").read_text(encoding="utf-8")
    for word in ("AGPL-3.0-only", "ninelives-fx", "ninelives-mission-control", "nl-vm-driver", "felixd", "SIL OPEN FONT LICENSE"):
        if word not in licenses:
            fail(f"the licences don't mention {word}")
    with (folder / f"mission-control-{version}-amd64.deb").open("rb") as f:
        head = f.read(8)
    if head != b"!<arch>\n":
        fail("the Debian package is no Debian package")


def check_kit(path: pathlib.Path, kit: str, about: dict) -> None:
    """The kit is whole by its own SHA256SUMS, of this commit, and its images
    are the release's."""
    arch, magic = KITS[kit]
    digests, small, folders = {}, {}, set()
    with tarfile.open(path) as tar:
        for m in tar:
            name = m.name.removeprefix("./")
            if name.startswith("/") or ".." in pathlib.PurePosixPath(name).parts or not (m.isreg() or m.isdir()):
                fail(f"{path.name} holds {m.name!r}, which is no file or folder of its own")
            folders.add(name.split("/")[0])
            if not m.isreg():
                continue
            digest, head, f = hashlib.sha256(), b"", tar.extractfile(m)
            while chunk := f.read(1 << 22):
                head = head or chunk
                digest.update(chunk)
            digests[name] = digest.hexdigest()
            if name in ("COMMIT", SUMS):
                small[name] = head.decode()
            if name.startswith("bin/") and (head[:4] != magic or not m.mode & 0o100):
                fail(f"{name} in {path.name} is no program for {kit}")
    required_kit = [f for f in KIT_FILES if about.get("kind") != "dry-run" or f not in DRY_RUN_OPTIONAL_KIT_FILES]
    if missing := [f for f in required_kit if f not in digests]:
        fail(f"{path.name} lacks {', '.join(missing)}")
    if small["COMMIT"].strip() != about["commit"]:
        fail(f"{path.name} is of commit {small['COMMIT'].strip()}")
    # The app is a bundle with a signature of its own, and in no list.
    listed = parse_sums(small[SUMS])
    if listed != {n: d for n, d in digests.items() if n != SUMS and ".app/" not in n}:
        fail(f"{path.name} isn't what its SHA256SUMS lists")
    raws = {(i["variant"], i["arch"]): i["raw"]["sha256"] for i in about["images"]}
    if (digests["images/ninelives.raw"], digests["images/issuer.raw"]) != (raws["production", arch], raws["issuer", arch]):
        fail(f"{path.name} holds other images than the release")
    if not any(n.startswith("wasm/library/") for n in digests):
        fail(f"{path.name} holds no program of the library")
    if any(f.endswith(".app") for f in folders) != kit.startswith("macos"):
        fail(f"{path.name}: mission control goes with the Mac's kit, and only that one")


# --- notes --------------------------------------------------------------------

def size_text(n: int) -> str:
    return f"{n / 1e6:.0f} MB" if n >= 1e6 else f"{max(n / 1e3, 1):.0f} KB"


def notes(version: str, folder: pathlib.Path) -> str:
    """docs/releases/<version>.md for a tag, nightly.md for the rest, then
    what every release says the same way: its files and how to check them."""
    about = json.loads((folder / "release.json").read_text(encoding="utf-8"))
    path = ROOT / "docs" / "releases" / (f"{version}.md" if PREVIEW.fullmatch(version) else "nightly.md")
    if not path.is_file():
        fail(f"docs/releases/ has no {path.name}: write what works and what doesn't before the tag")
    text = path.read_text(encoding="utf-8").strip()
    if not text.startswith("# "):
        fail(f"{path.name} doesn't start with a title")
    body = text.split("\n", 1)[1].strip()
    rows = "\n".join(f"| `{name}` | {size_text((folder / name).stat().st_size)} | {what} |" for name, what in files(version).items())
    ref = f"refs/tags/{version}" if PREVIEW.fullmatch(version) else "refs/heads/main"
    return f"""{body}

## The files

| File | Size | What it is |
|---|---|---|
{rows}

Built from [`{about['commit'][:12]}`](https://github.com/{REPOSITORY}/commit/{about['commit']}). The images are the files that [this CI run]({about['tested_by']}) tested; they name themselves `dev-{about['commit'][:12]}`.

## Checking a download

Each file's SHA-256 is in `SHA256SUMS`:

```sh
sha256sum --check --ignore-missing SHA256SUMS        # on a Mac: shasum -a 256 -c --ignore-missing SHA256SUMS
```

Where a file came from, with the GitHub CLI:

```sh
gh attestation verify FILE --repo {REPOSITORY} \\
  --signer-workflow {REPOSITORY}/.github/workflows/release-publish.yml --source-ref {ref}
```

`SHA256SUMS.sigstore.json` is a Sigstore signature of `SHA256SUMS` by the same workflow, for `cosign verify-blob`.
"""


# --- publish ------------------------------------------------------------------

def nightlies() -> list[dict]:
    """The published nightlies, newest first. Only a pre-release whose tag is
    a nightly's is one."""
    found = [r for r in pages("releases", None) if NIGHTLY.fullmatch(r["tag_name"]) and r["prerelease"] and not r["draft"]]
    return sorted(found, key=lambda r: r["published_at"], reverse=True)


def publish(version: str, commit: str, folder: pathlib.Path, text: pathlib.Path) -> str:
    check(folder, version, commit, deep=False, signed=True)
    tagged = bool(PREVIEW.fullmatch(version))
    if tagged and api(f"commits/{version}")["sha"] != commit:
        fail(f"{version} is no longer on {commit[:12]}")
    if any(r["tag_name"] == version for r in pages("releases", None)):
        fail(f"there is a release {version} already; a release is never changed")
    title = f"NineLives {version}" if tagged else f"Nightly {version.split('-')[1]} ({commit[:12]}), untested by people"
    draft = api("releases", "--method", "POST", "-f", f"tag_name={version}", "-f", f"target_commitish={commit}",
                "-f", f"name={title}", "-F", f"body=@{text}", "-F", "draft=true", "-F", "prerelease=true")["id"]
    try:
        # A draft's files can only be named by the release's id.
        for path in tree(folder):
            gh("api", "--method", "POST", "-H", "Content-Type: application/octet-stream",
               f"https://uploads.github.com/repos/{REPOSITORY}/releases/{draft}/assets?name={path.name}", "--input", str(path))
        with tempfile.TemporaryDirectory(dir=folder.parent) as back:
            for asset in pages(f"releases/{draft}/assets", None):
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", asset["name"]):
                    fail(f"the draft has a file called {asset['name']!r}")
                (pathlib.Path(back) / asset["name"]).write_bytes(
                    gh_bytes(f"releases/assets/{asset['id']}", "-H", "Accept: application/octet-stream"))
            check(pathlib.Path(back), version, commit, deep=True, signed=True)
            for name in SIGNATURES:
                if sha256(pathlib.Path(back) / name) != sha256(folder / name):
                    fail(f"the draft's {name} is another file")
        done = api(f"releases/{draft}", "--method", "PATCH", "-F", "draft=false", "-F", "prerelease=true", "-f", "make_latest=false")
    except BaseException:
        gh("api", "--method", "DELETE", f"repos/{REPOSITORY}/releases/{draft}")
        raise
    return done["html_url"]


def prune(keep: int) -> list[str]:
    if keep < 1:
        fail("keep at least one nightly")
    gone = []
    for r in nightlies()[keep:]:
        gh("api", "--method", "DELETE", f"repos/{REPOSITORY}/releases/{r['id']}")
        gh("api", "--method", "DELETE", f"repos/{REPOSITORY}/git/refs/tags/{r['tag_name']}")
        gone.append(r["tag_name"])
    return gone


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--kind", choices=("preview", "nightly", "dry-run"), required=True)
    p.add_argument("--tag")
    p = sub.add_parser("images")
    p.add_argument("--in", dest="src", type=pathlib.Path, required=True)
    p.add_argument("--out", type=pathlib.Path, required=True)
    p = sub.add_parser("assemble")
    p.add_argument("--kind", required=True)
    p.add_argument("--run", type=int, required=True)
    p.add_argument("--parts", type=pathlib.Path, required=True)
    p.add_argument("--out", type=pathlib.Path, required=True)
    p = sub.add_parser("check")
    p.add_argument("--dir", type=pathlib.Path, required=True)
    p.add_argument("--deep", action="store_true")
    p.add_argument("--signed", action="store_true")
    p = sub.add_parser("notes")
    p.add_argument("--dir", type=pathlib.Path, required=True)
    p = sub.add_parser("publish")
    p.add_argument("--dir", type=pathlib.Path, required=True)
    p.add_argument("--notes", type=pathlib.Path, required=True)
    p = sub.add_parser("prune")
    p.add_argument("--keep", type=int, required=True)
    for name in ("images", "assemble", "check", "notes", "publish"):
        sub.choices[name].add_argument("--version", required=True)
    for name in ("images", "assemble", "publish"):
        sub.choices[name].add_argument("--commit", required=True)
    sub.choices["check"].add_argument("--commit")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "plan":
            for name, value in plan(args.kind, args.tag, datetime.datetime.now(datetime.timezone.utc)).items():
                print(f"{name}={value}")
        elif args.cmd == "images":
            images(args.version, args.commit, args.src, args.out)
        elif args.cmd == "assemble":
            assemble(args.version, args.commit, args.kind, args.run, args.parts, args.out)
        elif args.cmd == "check":
            check(args.dir, args.version, args.commit, args.deep, args.signed)
            print(f"{args.version} is whole: {len(files(args.version))} files")
        elif args.cmd == "notes":
            print(notes(args.version, args.dir), end="")
        elif args.cmd == "publish":
            print(publish(args.version, args.commit, args.dir, args.notes))
        elif args.cmd == "prune":
            print("\n".join(prune(args.keep)) or "nothing to delete")
    except (ReleaseError, VerifyError) as e:
        print(f"release: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
