#!/usr/bin/env python3
"""Check that a pull request which moves a pin changes nothing else (I12).

  check_pins.py BASE HEAD    compare two commits; CI passes the pull
                             request's merge commit and its first parent

A pin moves when a value the build trusts changes: a version, URL, hash,
digest, snapshot or release in a pin file, or any file in a key directory
that already exists on BASE. Such a pull request may change only pin files,
Markdown pages, and the files a pin's own bump procedure regenerates (for
the kernel, the rest of kernel/). See docs/components/image.md, "How a bump
flows through review".

Adding a pin is not moving one. A new entry, a new tool or a new key
directory is reviewed with the code that uses it, so it may come with other
changes. Lists of package names in tools.toml are the roots resolution
starts from, not pins: the snapshot pins what they resolve to. Comments and
formatting are not pins either.

A key that disappears from a hand-written pin file while another appears
in the same table counts as a move, so renaming an entry cannot hide one.
The Debian locks are generated, so there a removed package is only removed.
"""
import argparse
import subprocess
import sys
import tomllib

# Hand-written TOML pin files.
TOML_PINS = (
    "images/components.toml", "images/tools.toml", "kernel/VERSION", "init/rust-toolchain.toml",
    "plugins/vm-qemu/guest-images.toml",
)
# Generated TOML pin files.
LOCKS = ("images/debian.lock", "images/debian-aarch64.lock")
# Each directory under these holds one set of trusted keys.
KEY_PARENTS = ("images/keys/",)
KEY_DIRS = ("kernel/keys/",)
# Files a pin's own bump regenerates or adjusts (kernel/README.md, "Bumping
# the version"). kernel/keys/ is a pin of its own; fetch_kernel.py refuses
# it together with kernel/VERSION. scripts/dev_kit.sh holds the dev kit's
# felixd/felix release hashes, which test_dev_cluster.py holds equal to
# images/components.toml.
COMPANIONS = {
    "kernel/VERSION": ("kernel/",),
    "images/components.toml": ("scripts/dev_kit.sh",),
}
# Fields that name an entry in an array of tables, in this order.
IDENTITY = ("archive", "name", "architecture")


class PinError(Exception):
    pass


def flatten(value, path=(), out=None):
    """Return {path: scalar} for every scalar leaf. Arrays of scalars are
    skipped; tables in an array are keyed by their identity fields."""
    if out is None:
        out = {}
    if isinstance(value, dict):
        for key, child in value.items():
            flatten(child, (*path, key), out)
    elif isinstance(value, list):
        if value and all(isinstance(v, dict) for v in value):
            seen: dict[str, int] = {}
            for index, item in enumerate(value):
                ident = ",".join(f"{k}={item[k]}" for k in IDENTITY if k in item) or f"#{index}"
                n = seen.get(ident, 0)
                seen[ident] = n + 1
                flatten(item, (*path, f"[{ident}]" if n == 0 else f"[{ident}]{n}"), out)
    else:
        out[path] = value
    return out


def children(paths) -> dict[tuple, set]:
    """Map each container path to the names directly under it."""
    out: dict[tuple, set] = {}
    for path in paths:
        for depth in range(len(path)):
            out.setdefault(path[:depth], set()).add(path[depth])
    return out


def toml_moves(name: str, base: str | None, head: str | None, generated: bool) -> list[str]:
    """Describe each moved pin between two versions of a TOML pin file."""
    if base is None or head is None:
        return []
    try:
        old = flatten(tomllib.loads(base))
        new = flatten(tomllib.loads(head))
    except tomllib.TOMLDecodeError as e:
        raise PinError(f"{name}: not valid TOML: {e}") from e
    moves = [
        f"{name}: {'.'.join(map(str, p))} {old[p]!r} -> {new[p]!r}"
        for p in sorted(old.keys() & new.keys(), key=str)
        if old[p] != new[p] or type(old[p]) is not type(new[p])
    ]
    if not generated:
        before, after = children(old), children(new)
        for container in sorted(before.keys() & after.keys(), key=str):
            gone = before[container] - after[container]
            added = after[container] - before[container]
            if gone and added:
                where = ".".join(map(str, container)) or "top level"
                moves.append(f"{name}: in {where}, {', '.join(sorted(map(str, gone)))} replaced by {', '.join(sorted(map(str, added)))}")
    return moves


def key_dir(path: str) -> str | None:
    """The key directory a path belongs to, or None."""
    for parent in KEY_PARENTS:
        if path.startswith(parent):
            rest = path[len(parent):]
            if "/" in rest:
                return parent + rest.split("/", 1)[0] + "/"
    for d in KEY_DIRS:
        if path.startswith(d):
            return d
    return None


def is_page(path: str) -> bool:
    return path.endswith(".md")


def is_pin_file(path: str) -> bool:
    return path in TOML_PINS or path in LOCKS or key_dir(path) is not None


def check(changed: list[str], read_base, read_head, base_dirs: set[str]) -> list[str]:
    """changed: paths that differ. read_base/read_head: path -> text or None.
    base_dirs: the key directories that exist on the base."""
    moves: list[str] = []
    moved_files: set[str] = set()
    for path in changed:
        if path in TOML_PINS or path in LOCKS:
            found = toml_moves(path, read_base(path), read_head(path), path in LOCKS)
        elif (d := key_dir(path)) is not None and d in base_dirs and not is_page(path):
            found = [f"{path}: a key in {d} changed"]
        else:
            continue
        if found:
            moves.extend(found)
            moved_files.add(path)
    if not moves:
        return []
    allowed = tuple(prefix for f in moved_files for prefix in COMPANIONS.get(f, ()))
    others = [
        p for p in changed
        if not (is_pin_file(p) or is_page(p) or p.startswith(allowed))
    ]
    if not others:
        return []
    return [
        "this pull request moves a pin and changes other files (I12).",
        "Move the pin in a pull request of its own, with only pin files and Markdown pages.",
        "Pins moved:",
        *(f"  {m}" for m in moves),
        "Other files changed:",
        *(f"  {p}" for p in others),
    ]


def git(*args: str) -> str:
    result = subprocess.run(["git", *args], capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise PinError(f"git {' '.join(args)}: {result.stderr.strip()}")
    return result.stdout


def show(rev: str, path: str) -> str | None:
    result = subprocess.run(["git", "show", f"{rev}:{path}"], capture_output=True, text=True, check=False)
    return result.stdout if result.returncode == 0 else None


def base_key_dirs(rev: str) -> set[str]:
    dirs = set()
    for line in git("ls-tree", "-r", "--name-only", rev, "--", *KEY_PARENTS, *KEY_DIRS).splitlines():
        if (d := key_dir(line)) is not None:
            dirs.add(d)
    return dirs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("base")
    parser.add_argument("head")
    args = parser.parse_args()
    try:
        changed = git("diff", "--name-only", "--no-renames", "-z", args.base, args.head).split("\0")
        changed = sorted(p for p in changed if p)
        errors = check(
            changed,
            lambda p: show(args.base, p),
            lambda p: show(args.head, p),
            base_key_dirs(args.base),
        )
    except PinError as e:
        print(f"check_pins: {e}", file=sys.stderr)
        return 1
    for line in errors:
        print(line, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
