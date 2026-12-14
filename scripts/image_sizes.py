#!/usr/bin/env python3
"""Measure an image build's outputs and report the change against the target
branch's build (docs/components/image.md, "Checks": size budget; #103).

  image_sizes.py measure OUT --commit SHA   print JSON: the size in bytes of
                                            every output SHA256SUMS names,
                                            keyed by its suffix (.raw, .efi, ...)
  image_sizes.py report --arch A --head F [--base F]
                                            print a Markdown table of the
                                            change, for the job summary

The report never fails a build: images/budget.toml is the limit, enforced by
check_image.py. A missing or unreadable base prints a line saying so.
"""
import argparse
import json
import pathlib
import re
import sys

# What an output's suffix may look like, so a record cannot put Markdown in
# the summary.
SUFFIX = re.compile(r"\.[a-z0-9][a-z0-9.-]{0,40}")


class SizeError(Exception):
    pass


def measure(out: pathlib.Path) -> dict[str, int]:
    """Size of each output named in OUT/SHA256SUMS, keyed by its suffix after
    the image name (the name the .raw output has without .raw)."""
    sums = out / "SHA256SUMS"
    try:
        names = [line.split(None, 1)[1].strip() for line in sums.read_text(encoding="utf-8").splitlines() if line.strip()]
    except (OSError, IndexError) as e:
        raise SizeError(f"{sums}: cannot read the list of outputs: {e}") from e
    raws = [n for n in names if n.endswith(".raw")]
    if len(raws) != 1:
        raise SizeError(f"{sums}: expected exactly one .raw output, found {len(raws)}")
    stem = raws[0].removesuffix(".raw")
    sizes = {}
    for name in names:
        if not name.startswith(stem + "."):
            raise SizeError(f"{sums}: {name} is not an output of {stem}")
        sizes[name.removeprefix(stem)] = (out / name).stat().st_size
    return dict(sorted(sizes.items()))


def load(path: pathlib.Path) -> dict:
    """Read a measure result. Raises SizeError if it is not one."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise SizeError(f"{path}: {e}") from e
    sizes = data.get("sizes") if isinstance(data, dict) else None
    if not isinstance(sizes, dict) or not all(
        isinstance(k, str) and SUFFIX.fullmatch(k) and type(v) is int and v >= 0 for k, v in sizes.items()
    ):
        raise SizeError(f"{path}: not a size record")
    commit = data.get("commit")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        commit = ""
    return {"commit": commit, "sizes": sizes}


def change(old: int | None, new: int | None) -> str:
    if old is None:
        return "new"
    if new is None:
        return "gone"
    delta = new - old
    if delta == 0:
        return "0"
    pct = f" ({delta / old:+.1%})" if old else ""
    return f"{delta:+,}{pct}"


def report(arch: str, head: dict, base: dict | None, base_note: str = "") -> str:
    lines = [f"### Image size change, {arch}", ""]
    if base is None:
        lines.append(f"No build of the target branch to compare with{': ' + base_note if base_note else ''}.")
        lines.append("")
        lines += ["| Output | This pull request |", "|---|--:|"]
        lines += [f"| `{k}` | {v:,} |" for k, v in head["sizes"].items()]
        return "\n".join(lines) + "\n"
    lines.append(f"Against the target branch's latest build, commit `{base['commit'][:12] or 'unknown'}`.")
    lines.append("")
    lines += ["| Output | Target branch | This pull request | Change |", "|---|--:|--:|--:|"]
    for key in sorted(head["sizes"].keys() | base["sizes"].keys()):
        old, new = base["sizes"].get(key), head["sizes"].get(key)
        fmt = lambda v: "" if v is None else f"{v:,}"  # noqa: E731
        lines.append(f"| `{key}` | {fmt(old)} | {fmt(new)} | {change(old, new)} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("measure")
    m.add_argument("out", type=pathlib.Path)
    m.add_argument("--commit", required=True)
    r = sub.add_parser("report")
    r.add_argument("--arch", required=True)
    r.add_argument("--head", type=pathlib.Path, required=True)
    r.add_argument("--base", type=pathlib.Path)
    args = parser.parse_args()
    try:
        if args.cmd == "measure":
            print(json.dumps({"commit": args.commit, "sizes": measure(args.out)}, indent=1))
            return 0
        head = load(args.head)
    except SizeError as e:
        print(f"image_sizes: {e}", file=sys.stderr)
        return 1
    base, note = None, ""
    if args.base is None or not args.base.exists():
        note = "none found"
    else:
        try:
            base = load(args.base)
        except SizeError as e:
            note = str(e)
    print(report(args.arch, head, base, note), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
