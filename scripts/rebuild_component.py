#!/usr/bin/env python3
"""Rebuild a component from its tag and compare it with its release (S23, #67).

  rebuild_component.py plan (--all | --since REV | --base FILE) [--manifest FILE]
  rebuild_component.py compare NAME ARCH BUILT --commit SHA [--manifest FILE]

`plan` lists, per architecture, the pins to rebuild: with --base those that
differ from that manifest; with --since those that differ from REV, or all of
them when the rebuild itself changed since REV; with --all, all. It writes
`x86_64=` and `aarch64=` JSON lists to $GITHUB_OUTPUT, or to stdout, and
names the components that are never rebuilt.

`compare` downloads the released archive, requires the pinned SHA-256, and
requires BUILT to be the same bytes. --commit is the commit BUILT came from,
which must be the manifest's source_archive.commit where it has one.

.github/workflows/rebuild.yml builds with the tag's own
scripts/release-build.sh and compares in a job that did not run it. The build runs the tagged source, so this catches a
release that was not built from it, not a tag that is itself malicious.
"""
import argparse
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_components  # noqa: E402
import image_common as ic  # noqa: E402

MANIFEST = ic.ROOT / "images" / "components.toml"
ARCHES = ("x86_64", "aarch64")
# A change to any of these rebuilds every pin, so it is tried before it merges.
# check_components.py says which components are rebuilt, so moving one out and
# back must not leave its pin untried.
MACHINERY = ("scripts/rebuild_component.py", "scripts/check_components.py", "scripts/image_common.py",
             ".github/workflows/rebuild.yml")


class RebuildError(Exception):
    pass


def components(text: str) -> dict[str, dict]:
    return {c["name"]: c for c in tomllib.loads(text).get("component", [])}


def plan(head: dict, base: dict | None) -> tuple[dict[str, list[dict]], list[str]]:
    """What to build on each architecture, and a line for each changed
    component that is not rebuilt. base None means every component."""
    builds = {arch: [] for arch in ARCHES}
    skipped = []
    for name, c in head.items():
        if base is not None and base.get(name) == c:
            continue
        if name in check_components.NOT_REBUILT:
            skipped.append(f"{name} {c['version']} is not rebuilt: {check_components.NOT_REBUILT[name]}")
            continue
        for arch, art in c["artifacts"].items():
            builds[arch].append({
                "component": name,
                "repository": c["source"].removeprefix("https://github.com/").rstrip("/"),
                "tag": f"v{c['version']}",
                "stem": art["url"].rsplit("/", 1)[1].removesuffix(".tar.gz"),
            })
    return builds, skipped


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ic.ROOT), *args], check=True, capture_output=True, text=True).stdout


def members(path: pathlib.Path) -> dict[str, tuple]:
    with tarfile.open(path) as tar:
        return {m.name: (m.mode, m.uid, m.gid, m.mtime,
                         hashlib.sha256(tar.extractfile(m).read()).hexdigest() if m.isfile() else None)
                for m in tar.getmembers()}


def comment(data: bytes) -> list[str]:
    """What the compilers and linker wrote into an ELF's .comment; empty for
    anything else."""
    if data[:6] != b"\x7fELF\x02\x01":
        return []
    try:
        shoff = struct.unpack_from("<Q", data, 0x28)[0]
        size, count, names_at = struct.unpack_from("<HHH", data, 0x3A)
        headers = [struct.unpack_from("<IIQQQQ", data, shoff + i * size) for i in range(count)]
        names = data[headers[names_at][4]:][:headers[names_at][5]]
        for name, _, _, _, offset, length in headers:
            if names[name:].split(b"\0")[0] == b".comment":
                return [s.decode("utf-8", "replace") for s in data[offset:offset + length].split(b"\0") if s]
    except (struct.error, IndexError):
        pass
    return []


def toolchain(path: pathlib.Path, entry: str) -> list[str]:
    with tarfile.open(path) as tar:
        try:
            f = tar.extractfile(entry)
        except KeyError:
            return []
        return comment(f.read()) if f else []


def compare(comp: dict, arch: str, built: pathlib.Path, commit: str, work: pathlib.Path,
            download=ic.download) -> str:
    """The SHA-256 both archives have; RebuildError when they differ."""
    name, version = comp["name"], comp["version"]
    pinned_commit = comp.get("source_archive", {}).get("commit")
    if pinned_commit and pinned_commit != commit:
        raise RebuildError(f"tag v{version} of {name} is at {commit}, the manifest pins {pinned_commit}")
    art = comp["artifacts"][arch]
    released = work / "released.tar.gz"
    download(art["url"], released)
    digest = ic.sha256_file(released)
    if digest != art["sha256"]:
        raise RebuildError(f"{art['url']} is {digest}, the manifest pins {art['sha256']}")
    if built.read_bytes() == released.read_bytes():
        return digest
    ours, theirs = members(built), members(released)
    differing = sorted(n for n in ours.keys() | theirs.keys() if ours.get(n) != theirs.get(n))
    tools = ""
    for n in differing:
        a, b = toolchain(built, n), toolchain(released, n)
        if a or b:
            tools += f"\n  {n} .comment, rebuilt: {'; '.join(a)}\n  {n} .comment, release: {'; '.join(b)}"
    raise RebuildError(
        f"{name} v{version} {arch}: rebuilt from {commit}, the archive is {ic.sha256_file(built)}, "
        f"the release {digest}. Differing entries: {', '.join(differing) or 'none, only the archive encoding'}{tools}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("plan")
    how = p.add_mutually_exclusive_group(required=True)
    how.add_argument("--all", action="store_true")
    how.add_argument("--since")
    how.add_argument("--base", type=pathlib.Path)
    c = sub.add_parser("compare")
    c.add_argument("name")
    c.add_argument("arch", choices=ARCHES)
    c.add_argument("built", type=pathlib.Path)
    c.add_argument("--commit", required=True)
    for s in (p, c):
        s.add_argument("--manifest", type=pathlib.Path, default=MANIFEST)
    args = ap.parse_args(argv)
    try:
        # The plan names repositories to build and run, so the manifest is
        # held to its rules first.
        errors = check_components.check(args.manifest)
        if errors:
            raise RebuildError("; ".join(errors))
        head = components(args.manifest.read_text(encoding="utf-8"))
        if args.command == "compare":
            with tempfile.TemporaryDirectory() as d:
                digest = compare(head[args.name], args.arch, args.built, args.commit, pathlib.Path(d))
            print(f"rebuild_component: {args.name} {args.arch} matches its release, {digest}")
            return 0
        base = None
        if args.base:
            base = components(args.base.read_text(encoding="utf-8"))
        elif args.since:
            changed = git("diff", "--name-only", args.since, "--").splitlines()
            if not set(changed) & set(MACHINERY):
                base = components(git("show", f"{args.since}:images/components.toml"))
        builds, skipped = plan(head, base)
        out = "".join(f"{arch}={json.dumps(b, separators=(',', ':'))}\n" for arch, b in builds.items())
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
                f.write(out)
        print(out, end="")
        summary = [f"rebuild {b['component']} {b['tag']} on {arch}" for arch, bs in builds.items() for b in bs]
        summary = summary + skipped or ["no pin to rebuild"]
        print("\n".join(summary))
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
                f.write("".join(f"- {line}\n" for line in summary))
        return 0
    except (RebuildError, OSError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as e:
        print(f"rebuild_component: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
