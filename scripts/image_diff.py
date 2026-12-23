#!/usr/bin/env python3
"""What a pull request changes in the image, against the target branch's
build (docs/components/image.md, "How a bump flows through review", step 2;
#57).

  image_diff.py record OUT DEST    copy the build's NAME.inventory.json and
                                   NAME.files.json from OUT into DEST as
                                   inventory.json and files.json
  image_diff.py report --arch A --head DIR [--base DIR]
                                   print Markdown for the job summary:
                                   packages and components added, removed
                                   or changed, the kernel and NineLives'
                                   programs, and new or removed executables,
                                   owners and symlinks

The report never fails a build and changes nothing; a reviewer reads it
against the upstream's release notes and advisories. It goes in the job
summary, not a comment, so the pull request's workflow keeps its read-only
token (S21). A missing or unreadable base prints a line saying so.

Every name and version from the records is shown as code and limited to the
characters such names have, so a record cannot put Markdown in the summary.
"""
import argparse
import json
import pathlib
import re
import shutil
import sys

SAFE = re.compile(r"[A-Za-z0-9._+:~@/=,-]{1,200}")
# More lines than this per section are counted, not listed.
LISTED = 60


class DiffError(Exception):
    pass


def code(s: object) -> str:
    text = str(s)
    return f"`{text}`" if SAFE.fullmatch(text) else "`(unprintable)`"


def record(out: pathlib.Path, dest: pathlib.Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    for suffix in ("inventory.json", "files.json"):
        found = sorted(out.glob(f"*.{suffix}"))
        if len(found) != 1:
            raise DiffError(f"{out} holds {len(found)} *.{suffix}, not one")
        shutil.copyfile(found[0], dest / suffix)


def load(d: pathlib.Path | None) -> tuple[dict, list] | None:
    if d is None:
        return None
    try:
        inv = json.loads((d / "inventory.json").read_text(encoding="utf-8"))
        files = json.loads((d / "files.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(inv, dict) or not isinstance(files, list):
        return None
    return inv, files


def versions(items: object) -> dict[str, str]:
    """name -> version (or sha256) from a list of {name, version} records."""
    out = {}
    for p in items if isinstance(items, list) else []:
        if isinstance(p, dict) and isinstance(p.get("name"), str):
            out[p["name"]] = str(p.get("version") or p.get("sha256") or "")
    return out


def changes(base: dict[str, str], head: dict[str, str]) -> list[str]:
    lines = []
    for name in sorted(set(base) | set(head)):
        b, h = base.get(name), head.get(name)
        if b is None:
            lines.append(f"- added {code(name)} {code(h)}")
        elif h is None:
            lines.append(f"- removed {code(name)} {code(b)}")
        elif b != h:
            lines.append(f"- {code(name)} {code(b)} → {code(h)}")
    return lines


def flat(inv: dict) -> dict[str, str]:
    """The inventory's single values: kernel, programs, snapshot, toolchain."""
    out = {"snapshot": str(inv.get("snapshot", ""))}
    kernel = inv.get("kernel") if isinstance(inv.get("kernel"), dict) else {}
    for k in ("version", "config_sha256", "image_sha256"):
        out[f"kernel.{k}"] = str(kernel.get(k, ""))
    for prog in ("init", "issuer"):
        p = inv.get(prog)
        if isinstance(p, dict):
            out[f"{prog}.sha256"] = str(p.get("sha256", ""))
    tc = inv.get("toolchain") if isinstance(inv.get("toolchain"), dict) else {}
    out["rust"] = str(tc.get("rust", ""))
    return out


def tree(files: list) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    """Executables (path -> mode), owners (path -> uid:gid of anything not
    root-owned) and symlinks (path -> target)."""
    execs, owners, links = {}, {}, {}
    for e in files:
        if not isinstance(e, dict) or not isinstance(e.get("path"), str):
            continue
        path, mode = e["path"], e.get("mode")
        if e.get("type") == "file" and isinstance(mode, int) and mode & 0o111:
            execs[path] = oct(mode)
        if (e.get("uid"), e.get("gid")) != (0, 0):
            owners[path] = f"{e.get('uid')}:{e.get('gid')}"
        if e.get("type") == "symlink":
            links[path] = str(e.get("link", ""))
    return execs, owners, links


def section(title: str, lines: list[str]) -> list[str]:
    if not lines:
        return []
    shown = lines[:LISTED]
    more = len(lines) - len(shown)
    return [f"**{title}**", "", *shown, *([f"- and {more} more"] if more > 0 else []), ""]


def report(arch: str, head_dir: pathlib.Path, base_dir: pathlib.Path | None) -> str:
    out = [f"### What changes in the {code(arch)} image", ""]
    head = load(head_dir)
    if head is None:
        return "\n".join(out + ["This build has no inventory to compare.", ""])
    base = load(base_dir)
    if base is None:
        return "\n".join(out + ["The target branch has no inventory to compare with yet.", ""])
    (hinv, hfiles), (binv, bfiles) = head, base
    body = []
    body += section("Packages", changes(versions(binv.get("packages")), versions(hinv.get("packages"))))
    body += section("Components", changes(versions(binv.get("components")), versions(hinv.get("components"))))
    body += section("Kernel, programs and toolchain", changes(flat(binv), flat(hinv)))
    bx, bo, bl = tree(bfiles)
    hx, ho, hl = tree(hfiles)
    body += section("Executables", changes(bx, hx))
    body += section("Files not owned by root", changes(bo, ho))
    body += section("Symlinks", changes(bl, hl))
    if not body:
        body = ["Nothing in the inventory or the file list changes.", ""]
    return "\n".join(out + body)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    r = sub.add_parser("record")
    r.add_argument("out", type=pathlib.Path)
    r.add_argument("dest", type=pathlib.Path)
    p = sub.add_parser("report")
    p.add_argument("--arch", required=True)
    p.add_argument("--head", type=pathlib.Path, required=True)
    p.add_argument("--base", type=pathlib.Path)
    args = ap.parse_args()
    try:
        if args.command == "record":
            record(args.out, args.dest)
        else:
            print(report(args.arch, args.head, args.base), end="")
    except DiffError as e:
        print(f"image_diff: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
