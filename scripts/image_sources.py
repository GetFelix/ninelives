#!/usr/bin/env python3
"""The source of what the image ships (S12, docs/components/image.md, "Outputs").

  image_sources.py fetch --store DIR
        download every source the pins name into DIR, reusing what is there,
        and check each file
  image_sources.py pack --store DIR --out FILE --commit SHA --source-date-epoch N
        write the source archive from DIR, offline, checking each file again
  image_sources.py check FILE
        fail unless FILE holds exactly the sources this checkout pins

One archive serves both architectures and every variant. It holds:

  debian/NAME_VERSION/   the source package of everything in the root: the
                         `.dsc`, whose SHA-256 is in the locks, and the files
                         the `.dsc` lists with theirs
  kernel/                the kernel's tarball (kernel/VERSION) and the qemu
                         kernels' resolved configs (kernel/resolved/)
  components/            the tagged source of each component
                         (images/components.toml)
  README, SHA256SUMS

A file of the wrong hash, a missing or an extra file, and a component that
pins no source all fail. The archive depends only on the pins, the commit and
the epoch.
"""
import argparse
import hashlib
import io
import pathlib
import re
import sys
import tarfile
from collections.abc import Callable, Iterator
from typing import NamedTuple

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import image_common as ic  # noqa: E402
import image_lock  # noqa: E402

FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9+.~_-]*")
COMMIT = re.compile(r"[0-9a-f]{40}")
README = """\
The source of what NineLives {commit} ships
from other projects, for both architectures and every variant of the image.

debian/       the Debian source packages of the root's packages. The boot stub
              in the .efi is built from systemd's.
kernel/       the kernel's tarball and the configs it is built with
components/   Felix and felixd

SHA256SUMS lists every other file. NineLives' own source, with the scripts that
build the kernel and the image from these files, is commit {commit}
of https://github.com/GetFelix/ninelives.
"""


def fail(msg: str) -> "None":
    raise SystemExit(f"image_sources: {msg}")


class Want(NamedTuple):
    """One file of the archive, as pinned. `url` is None for one from this checkout."""
    path: str
    sha256: str
    url: str | None
    local: pathlib.Path | None = None


class Dsc(NamedTuple):
    """A Debian source package: its directory in the archive, its `.dsc`, and
    where its files are."""
    name: str
    version: str
    dir: str
    want: Want
    base: str


def debian_sources() -> list[Dsc]:
    """The root's source packages in every architecture's lock, once each."""
    found: dict[str, Dsc] = {}
    for arch in ic.DEB_ARCH:
        lock = ic.load_toml(ic.lock_path(arch))
        sources = lock["root"].get("source")
        if not sources:
            fail(f"{ic.lock_path(arch).name} records no source packages")
        for s in sources:
            # A Debian file name has the version without its epoch.
            stem = f"{s['name']}_{s['version'].split(':', 1)[-1]}"
            base = f"{image_lock.ARCHIVE_URL}/{s['archive']}/{lock['snapshot']}/{s['directory']}"
            where = f"debian/{stem}"
            dsc = Dsc(s["name"], s["version"], where, Want(f"{where}/{stem}.dsc", s["dsc_sha256"], f"{base}/{stem}.dsc"), base)
            other = found.setdefault(where, dsc)
            if (other.version, other.want.sha256) != (dsc.version, dsc.want.sha256):
                fail(f"{where}: the locks pin two different sources")
    return [found[k] for k in sorted(found)]


def other_sources() -> list[Want]:
    """The kernel's and the components' files."""
    pin = ic.load_toml(ic.ROOT / "kernel" / "VERSION")
    out = [Want(f"kernel/{pin['url'].rsplit('/', 1)[1]}", pin["sha256"], pin["url"])]
    for arch in ic.DEB_ARCH:
        config = ic.RESOLVED / f"qemu-{arch}.config"
        out.append(Want(f"kernel/{config.name}", ic.sha256_file(config), None, config))
    for c in ic.load_toml(ic.IMAGES / "components.toml")["component"]:
        src = c.get("source_archive")
        if src is None:
            fail(f"components.toml: {c['name']} pins no source archive")
        out.append(Want(f"components/{c['name']}-{c['version']}.tar.gz", src["sha256"], src["url"]))
    return out


def dsc_files(dsc: Dsc, data: bytes) -> list[Want]:
    """The files a `.dsc` lists. `data` has the pinned hash already."""
    text = data.decode("utf-8")
    if text.startswith("-----BEGIN PGP SIGNED MESSAGE-----"):
        # Without the signature: Debian's archive vouches for the file, and
        # the lock has its hash.
        text = text.split("\n\n", 1)[-1].split("\n-----BEGIN PGP SIGNATURE-----", 1)[0]
    stanza = ic.parse_deb822(text)[0]
    if (stanza.get("Source"), stanza.get("Version")) != (dsc.name, dsc.version):
        fail(f"{dsc.want.path} is of {stanza.get('Source')} {stanza.get('Version')}, not {dsc.name} {dsc.version}")
    out = []
    for line in filter(None, stanza.get("Checksums-Sha256", "").split("\n")):
        parts = line.split()
        if len(parts) != 3 or not ic.SHA256.fullmatch(parts[0]) or not FILE.fullmatch(parts[2]):
            fail(f"{dsc.want.path}: unreadable Checksums-Sha256 line {line!r}")
        out.append(Want(f"{dsc.dir}/{parts[2]}", parts[0], f"{dsc.base}/{parts[2]}"))
    listed = {f.split()[2] for f in stanza.get("Files", "").split("\n") if len(f.split()) == 3}
    if not out or listed != {w.path.rsplit("/", 1)[1] for w in out}:
        fail(f"{dsc.want.path}: Checksums-Sha256 does not list the package's files")
    return out


def wanted(read: Callable[[Want], bytes]) -> Iterator[Want]:
    """Every file of the archive but README and SHA256SUMS. `read` gives a
    `.dsc`'s bytes, checked against its hash."""
    for dsc in debian_sources():
        yield dsc.want
        yield from dsc_files(dsc, read(dsc.want))
    yield from other_sources()


def by_path(files: Iterator[Want]) -> dict[str, Want]:
    out: dict[str, Want] = {}
    for w in files:
        if w.path in out:
            fail(f"{w.path} is pinned twice")
        out[w.path] = w
    return dict(sorted(out.items()))


def stored(store: pathlib.Path, w: Want) -> pathlib.Path:
    """The file, from this checkout or the store, checked against its pin."""
    path = w.local or store / w.path
    if not path.is_file():
        fail(f"{w.path} is not in the store; run fetch")
    digest = ic.sha256_file(path)
    if digest != w.sha256:
        fail(f"{w.path} is {digest}, pinned {w.sha256}")
    return path


def fetch(store: pathlib.Path) -> tuple[int, int]:
    """How many files there are, and their bytes."""
    def get(w: Want) -> pathlib.Path:
        dest = store / w.path
        if w.url is not None:
            # A file left by an earlier run is used only when it is right.
            if dest.exists() and ic.sha256_file(dest) != w.sha256:
                dest.unlink()
            if not dest.exists():
                ic.download(w.url, dest)
        return stored(store, w)

    sizes = [get(w).stat().st_size for w in by_path(wanted(lambda w: get(w).read_bytes())).values()]
    return len(sizes), sum(sizes)


def sums(files: dict[str, str]) -> bytes:
    """SHA256SUMS over `files`, by path, as `sha256sum -c` reads it."""
    return "".join(f"{digest}  {path}\n" for path, digest in sorted(files.items())).encode()


def pack(store: pathlib.Path, out: pathlib.Path, commit: str, epoch: int) -> int:
    """Writes the archive and gives the number of files in it."""
    if not COMMIT.fullmatch(commit):
        fail(f"{commit!r} is not a full commit")
    top = out.name.removesuffix(".tar")
    if not out.name.endswith(".source.tar") or not FILE.fullmatch(top):
        fail(f"{out.name}: the archive's name ends in .source.tar")
    files = by_path(wanted(lambda w: stored(store, w).read_bytes()))
    readme = README.format(commit=commit).encode()
    listed = {path: w.sha256 for path, w in files.items()} | {"README": hashlib.sha256(readme).hexdigest()}
    made = {"README": readme, "SHA256SUMS": sums(listed)}
    part = out.with_name(out.name + ".part")
    out.parent.mkdir(parents=True, exist_ok=True)
    # Not compressed: nearly all of it is compressed already.
    with tarfile.open(part, "w", format=tarfile.USTAR_FORMAT) as tar:
        for path in sorted([*files, *made]):
            info = tarfile.TarInfo(f"{top}/{path}")
            info.mtime, info.mode = epoch, 0o644
            if path in made:
                info.size = len(made[path])
                tar.addfile(info, io.BytesIO(made[path]))
                continue
            source = stored(store, files[path])
            info.size = source.stat().st_size
            with source.open("rb") as f:
                tar.addfile(info, f)
    part.rename(out)
    return len(files)


def check(archive: pathlib.Path) -> int:
    """Holds `archive` against this checkout's pins, and gives the number of
    files in it. It takes nothing in the archive for granted but a file whose
    hash is pinned."""
    digests: dict[str, str] = {}
    small: dict[str, bytes] = {}
    tops = set()
    with tarfile.open(archive, "r:") as tar:
        for member in tar:
            top, _, path = member.name.partition("/")
            tops.add(top)
            body = tar.extractfile(member) if member.isreg() else None
            if body is None or not path or path in digests:
                fail(f"{member.name}: not a file, or there twice")
            h = hashlib.sha256()
            kept = path.endswith(".dsc") or path in ("README", "SHA256SUMS")
            if kept and member.size > 1 << 20:
                fail(f"{member.name} is {member.size} bytes")
            while chunk := body.read(1 << 20):
                h.update(chunk)
                if kept:
                    small[path] = small.get(path, b"") + chunk
            digests[path] = h.hexdigest()
    if len(tops) != 1:
        fail(f"not one top directory: {sorted(tops)}")

    def read(w: Want) -> bytes:
        if digests.get(w.path) != w.sha256:
            fail(f"{w.path} is {digests.get(w.path, 'missing')}, pinned {w.sha256}")
        return small[w.path]

    files = by_path(wanted(read))
    want = {path: w.sha256 for path, w in files.items()}
    wrong = [p for p in sorted(want) if digests.get(p) != want[p]]
    extra = sorted(set(digests) - set(want) - {"README", "SHA256SUMS"})
    if wrong or extra:
        fail(f"missing or not as pinned: {wrong or 'none'}; not pinned: {extra or 'none'}")
    if "README" not in digests or small.get("SHA256SUMS") != sums(want | {"README": digests["README"]}):
        fail("no README, or SHA256SUMS does not list the archive's files")
    return len(files)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    f = sub.add_parser("fetch")
    p = sub.add_parser("pack")
    c = sub.add_parser("check")
    for s in (f, p):
        s.add_argument("--store", type=pathlib.Path, required=True)
    p.add_argument("--out", type=pathlib.Path, required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--source-date-epoch", type=int, required=True)
    c.add_argument("archive", type=pathlib.Path)
    args = ap.parse_args()
    if args.command == "fetch":
        n, size = fetch(args.store)
        print(f"sources: {n} files, {size / 1e6:.0f} MB in {args.store}")
    elif args.command == "pack":
        n = pack(args.store, args.out, args.commit, args.source_date_epoch)
        print(f"sources: {n} files in {args.out}")
    else:
        print(f"sources: {args.archive.name} holds the {check(args.archive)} files the pins name")
    return 0


if __name__ == "__main__":
    sys.exit(main())
