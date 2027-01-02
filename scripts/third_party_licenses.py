#!/usr/bin/env python3
"""The licences of what NineLives' programs are compiled from (S12, #620;
docs/components/release.md, "Licences").

  third_party_licenses.py --out FILE [--source DIR] [--source-archive FILE.source.tar]

Rust links every crate into the program, and nearly every crate's licence asks
that its text goes with the binary. This writes one file with each text once
and the crates it covers, for every program a release holds: NineLives' own,
from the Cargo.lock of each, and with the source archive Felix's and felixd's.
Then the texts of Rust's standard library and of the font in mission control.

It fails on a crate that says no licence, and lists the crates that name one
but ship no text. DIR is a checkout of the commit that is released, by default
this one. Needs cargo and the network: cargo fetches each crate at the
version and hash its lock pins, and nothing is built.
"""
import argparse
import collections
import html.parser
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-apple-darwin")
WASM = ("wasm32-unknown-unknown",)
# NineLives' own crates and workspaces that a release has a program of, and
# what each is built for; the programs an image installs are in PROGRAMS of
# scripts/image_common.py.
OURS = {
    "init": TARGETS[:2], "issuer": TARGETS[:2], "join": TARGETS[:2], "network": TARGETS[:2],
    "system/admission": WASM, "system/controllers": WASM, "system/names": WASM,
    "tools/fx": TARGETS, "tools/mission-control": TARGETS,
}
TEXT = re.compile(r"(licen[cs]e|copying|copyright|notice|unlicense)([-_. ].*)?", re.I)
NO_TEXT = re.compile(r".*\.(rs|toml|json|html|py|sh)$", re.I)
LINE = "=" * 78


def our_programs(source: pathlib.Path) -> dict[str, tuple[str, ...]]:
    spec = importlib.util.spec_from_file_location("image_common_of_the_release", source / "scripts" / "image_common.py")
    common = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(common)
    # fx carries the workload library's own programs (library/modules).
    library = {str(f.parent.relative_to(source)): WASM for f in sorted(source.glob("library/programs/*/Cargo.toml"))}
    # Extra host binaries that a dev kit holds, where the commit has them.
    examples = {
        d: TARGETS
        for d in ("examples/order-shop", "system/web-gateway")
        if (source / d / "Cargo.lock").is_file()
    }
    return {**OURS, **library, **examples, **{crate: TARGETS[:2] for crate in common.PROGRAMS.values()}}


def metadata(folder: pathlib.Path, targets: tuple[str, ...]) -> dict:
    args = [a for t in targets for a in ("--filter-platform", t)]
    r = subprocess.run(["cargo", "metadata", "--locked", "--format-version", "1", *args], cwd=folder,
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"third_party_licenses: {folder}: {r.stderr.strip()[-2000:]}")
    return json.loads(r.stdout)


def linked(meta: dict) -> list[dict]:
    """The packages that end up in a program: what the workspace depends on,
    without what only its tests or build scripts need."""
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    seen, todo = set(), list(meta["workspace_members"])
    while todo:
        at = todo.pop()
        if at not in seen:
            seen.add(at)
            todo += [d["pkg"] for d in nodes[at]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
    return [p for p in meta["packages"] if p["id"] in seen]


def texts(package: dict) -> list[str]:
    """The licence files a crate ships: beside its Cargo.toml, or for a crate
    from a git repository at a folder above it."""
    folder = pathlib.Path(package["manifest_path"]).parent
    named = [folder / package["license_file"]] if package.get("license_file") else []
    while True:
        found = [p for p in (*named, *sorted(folder.iterdir()))
                 if p.is_file() and (p in named or TEXT.fullmatch(p.name) and not NO_TEXT.fullmatch(p.name))]
        if not found and (folder / "LICENSES").is_dir():
            found = sorted(p for p in (folder / "LICENSES").iterdir() if p.is_file())
        # The root of a checkout, or of an unpacked crate, is the last place.
        if found or not (package["source"] or "").startswith("git+") or (folder / ".git").exists() or folder.parent == folder:
            return [t for p in dict.fromkeys(found) if (t := p.read_text(encoding="utf-8", errors="replace").strip())]
        folder = folder.parent


class Text(html.parser.HTMLParser):
    """A page's words, without its tags."""
    def __init__(self):
        super().__init__()
        self.out: list[str] = []

    def handle_data(self, data: str) -> None:
        self.out.append(data)


def rust_text(source: pathlib.Path) -> str:
    """What Rust's standard library is made of and asks to be passed on, from
    the page the toolchain ships."""
    # Run in a crate, so it is the toolchain the programs are built with.
    root = subprocess.run(["rustc", "--print", "sysroot"], cwd=source / "issuer", capture_output=True, text=True, check=True).stdout.strip()
    page = pathlib.Path(root) / "share/doc/rust/COPYRIGHT-library.html"
    if not page.is_file():
        raise SystemExit(f"third_party_licenses: the toolchain has no {page.name}")
    text = Text()
    text.feed(page.read_text(encoding="utf-8"))
    return re.sub(r"\n\s*\n+", "\n\n", "".join(text.out)).strip()


def collect(source: pathlib.Path, programs: dict[str, tuple[pathlib.Path, tuple[str, ...]]]) -> str:
    covers: dict[str, set[str]] = collections.defaultdict(set)
    says: dict[str, str] = {}
    silent, ours = set(), []
    for name, (folder, targets) in programs.items():
        meta = metadata(folder, targets)
        packages = linked(meta)
        roots = sorted(p["name"] for p in packages if p["id"] in meta["workspace_members"])
        ours.append(f"  {name}: {', '.join(roots)}")
        for p in packages:
            if p["source"] is None:
                continue
            crate = f"{p['name']} {p['version']}"
            says[crate] = p["license"] or (f"see {p['license_file']}" if p.get("license_file") else "")
            if not says[crate]:
                raise SystemExit(f"third_party_licenses: {crate} says no licence")
            found = texts(p)
            for text in found:
                covers["\n".join(line.rstrip() for line in text.splitlines())].add(crate)
            if not found:
                silent.add(f"{crate}, by {', '.join(p['authors']) or 'its contributors'}, {p['repository'] or 'no repository named'}")
        print(f"{name}: {len(packages)} packages", file=sys.stderr)
    covers[rust_text(source)].add("the Rust standard library")
    font = ROOT / "tools" / "mission-control" / "assets" / "OFL.txt"
    covers[font.read_text(encoding="utf-8").strip()].add("Inter, the font in mission control")
    mono_font = ROOT / "tools" / "mission-control" / "assets" / "OFL-JetBrainsMono.txt"
    covers[mono_font.read_text(encoding="utf-8").strip()].add(
        "JetBrains Mono, the monospace font in mission control"
    )
    out = ["The programs of this release, and the crates each workspace builds:", "", *ours, "",
           "NineLives and felixd are under the MIT licence, Felix under AGPL-3.0-only.",
           "The source archive beside this file holds Felix's and felixd's source and that",
           "of every Debian package and the kernel in the images, with their licences.", "",
           "Every crate linked into them, and the licence it declares:", "",
           *(f"  {crate}: {licence}" for crate, licence in sorted(says.items())), ""]
    if silent:
        out += ["These declare a licence and ship no copy of its text; the standard text is among those below:", "", *(f"  {c}" for c in sorted(silent)), ""]
    for text, crates in sorted(covers.items(), key=lambda kv: (-len(kv[1]), sorted(kv[1]))):
        out += [LINE, *sorted(crates), LINE, "", text, ""]
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=pathlib.Path, required=True)
    ap.add_argument("--source-archive", type=pathlib.Path)
    ap.add_argument("--source", type=pathlib.Path, default=ROOT)
    args = ap.parse_args(argv)
    source = args.source.resolve()
    programs = {name: (source / name, targets) for name, targets in sorted(our_programs(source).items())}
    ours = len(programs)
    with tempfile.TemporaryDirectory() as tmp:
        if args.source_archive:
            with tarfile.open(args.source_archive) as tar:
                for m in tar:
                    if m.isreg() and "/components/" in m.name and m.name.endswith(".tar.gz"):
                        with tarfile.open(fileobj=tar.extractfile(m)) as inner:
                            inner.extractall(tmp, filter="data")
            for folder in sorted(pathlib.Path(tmp).iterdir()):
                programs[folder.name] = (folder, TARGETS[:2])
            if len(programs) != ours + 2:
                raise SystemExit("third_party_licenses: the source archive doesn't hold Felix and felixd")
            # felixd's workload modules, which the library's entries name, are a workspace of their own.
            for folder in sorted(pathlib.Path(tmp).glob("felixd-*/workloads")):
                programs[f"{folder.parent.name}/workloads"] = (folder, WASM)
        args.out.write_text(collect(source, programs), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
