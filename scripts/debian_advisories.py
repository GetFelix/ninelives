#!/usr/bin/env python3
"""Debian security fixes for the image's packages, and the snapshot bump
that takes them (#57, S9).

  debian_advisories.py check [--tracker FILE] [--save FILE] [--report FILE]
      read Debian's security tracker (or a saved copy) and print `found=true`
      or `found=false` for `$GITHUB_OUTPUT`; --save keeps the tracker data,
      --report writes the fixes found as JSON
  debian_advisories.py move SNAPSHOT
      set images/tools.toml's Debian snapshot to SNAPSHOT (YYYYMMDDTHHMMSSZ)
  debian_advisories.py body --tracker FILE --before REPORT SNAPSHOT
      the pull request's text: what the bump fixes, checked against the
      regenerated locks, and what is still open; exit 3 when the new
      snapshot fixes none of them yet, so there is nothing to open

A fix counts when Debian's tracker marks an issue resolved for the image's
release with a version above the one the image pins, and that version is in
the release's security archive (`<release>-security`). Issues Debian fixes
only in point releases follow those (S9), so they are left out. Urgency
`high` is due within 72 hours, anything else within 7 days.

The image's packages are the root packages of both locks, by source package.
A source's pinned version is the lowest of its binaries' versions with a
binNMU suffix (`+bN`) removed, or its `[[root.source]]` entry where the lock
has one. Versions compare as dpkg compares them.

The tracker only says what to look at. The bump regenerates the locks from
the new snapshot with scripts/image_lock.py, which checks every index
against the archive's signed InRelease, and CI builds and boots the result.
"""
import argparse
import datetime
import json
import pathlib
import re
import sys
import tomllib
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
IMAGES = ROOT / "images"
LOCKS = (IMAGES / "debian.lock", IMAGES / "debian-aarch64.lock")
TOOLS = IMAGES / "tools.toml"
TRACKER = "https://security-tracker.debian.org/tracker/data/json"
# The tracker's JSON is tens of megabytes; past this it is not what we asked for.
MAX_BYTES = 512 << 20
SNAPSHOT = re.compile(r"\d{8}T\d{6}Z")
BINNMU = re.compile(r"\+b\d+$")
URGENT = {"high"}
DUE = {True: datetime.timedelta(hours=72), False: datetime.timedelta(days=7)}


# --- dpkg version order ------------------------------------------------------

def _order(c: str) -> int:
    if c.isascii() and c.isdigit():
        return 0
    if c.isascii() and c.isalpha():
        return ord(c)
    if c == "~":
        return -1
    return ord(c) + 256


def _verrevcmp(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not (a[i].isascii() and a[i].isdigit())) or \
                (j < len(b) and not (b[j].isascii() and b[j].isdigit())):
            ac = _order(a[i]) if i < len(a) else 0
            bc = _order(b[j]) if j < len(b) else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isascii() and a[i].isdigit() and j < len(b) and b[j].isascii() and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isascii() and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isascii() and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def _split(v: str) -> tuple[int, str, str]:
    epoch, _, rest = v.partition(":") if ":" in v else ("0", "", v)
    upstream, dash, revision = rest.rpartition("-")
    if not dash:
        upstream, revision = rest, ""
    return int(epoch or 0), upstream, revision


def compare(a: str, b: str) -> int:
    """<0, 0 or >0 as Debian version `a` is lower, equal or higher than `b`."""
    ea, ua, ra = _split(a)
    eb, ub, rb = _split(b)
    if ea != eb:
        return ea - eb
    return _verrevcmp(ua, ub) or _verrevcmp(ra, rb)


# --- what the image pins -----------------------------------------------------

def pinned(locks: list[dict]) -> dict[str, str]:
    """Source package to the lowest version the image pins of it, over the
    root packages of every lock."""
    out: dict[str, str] = {}

    def take(source: str, version: str) -> None:
        if source not in out or compare(version, out[source]) < 0:
            out[source] = version

    for lock in locks:
        root = lock.get("root", {})
        sources = {s["name"]: s["version"] for s in root.get("source", [])}
        for p in root.get("package", []):
            source = p.get("source") or p["name"]
            take(source, sources.get(source) or BINNMU.sub("", p["version"]))
    return out


def release() -> str:
    return tomllib.loads(TOOLS.read_text(encoding="utf-8"))["root"]["release"]


def load_locks(paths=LOCKS) -> list[dict]:
    return [tomllib.loads(p.read_text(encoding="utf-8")) for p in paths if p.exists()]


# --- the tracker -------------------------------------------------------------

def fixes(tracker: dict, pins: dict[str, str], rel: str) -> list[dict]:
    """The security archive's fixes above what the image pins, one per issue
    and source, most urgent first."""
    security = f"{rel}-security"
    out = []
    for source, version in sorted(pins.items()):
        issues = tracker.get(source)
        if not isinstance(issues, dict):
            continue
        for issue, data in sorted(issues.items()):
            r = (data.get("releases") or {}).get(rel) if isinstance(data, dict) else None
            if not isinstance(r, dict) or r.get("status") != "resolved":
                continue
            fixed = r.get("fixed_version")
            if not isinstance(fixed, str) or fixed in ("", "0") or compare(fixed, version) <= 0:
                continue
            archived = (r.get("repositories") or {}).get(security)
            if not isinstance(archived, str) or compare(archived, fixed) < 0:
                continue
            urgency = r.get("urgency") if isinstance(r.get("urgency"), str) else "not yet assigned"
            out.append({"source": source, "issue": issue, "pinned": version, "fixed": fixed,
                        "urgency": urgency, "urgent": urgency in URGENT})
    out.sort(key=lambda f: (not f["urgent"], f["source"], f["issue"]))
    return out


def read_tracker(path: pathlib.Path | None) -> bytes:
    if path is not None:
        return path.read_bytes()
    with urllib.request.urlopen(TRACKER, timeout=300) as r:
        raw = r.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise SystemExit("the security tracker's data is larger than expected")
    return raw


# --- the bump ----------------------------------------------------------------

def move(snapshot: str, tools: pathlib.Path = TOOLS) -> None:
    """Set the [debian] table's snapshot in tools.toml, keeping the rest of
    the file as it is."""
    if not SNAPSHOT.fullmatch(snapshot):
        raise SystemExit(f"{snapshot!r} is not a snapshot timestamp (YYYYMMDDTHHMMSSZ)")
    text = tools.read_text(encoding="utf-8")
    new, n = re.subn(r'(?m)^(\[debian\]\nsnapshot = ")\d{8}T\d{6}Z(")$', rf"\g<1>{snapshot}\g<2>", text)
    if n != 1:
        raise SystemExit(f"{tools.name}: no single [debian] snapshot line to move")
    tools.write_text(new, encoding="utf-8")


def body(before: list[dict], after: list[dict], snapshot: str, now: datetime.datetime) -> str:
    """The pull request's text: what moving to `snapshot` fixes, found at
    `now`, and what is still open after it."""
    still = {(f["source"], f["issue"]) for f in after}
    fixed = [f for f in before if (f["source"], f["issue"]) not in still]
    urgent = any(f["urgent"] for f in fixed)
    due = now + DUE[urgent]
    lines = [
        f"Moves the Debian snapshot to {snapshot} to take security fixes for the image's packages, "
        f"and regenerates both locks from it.",
        "",
        f"Found {now:%Y-%m-%d %H:%M} UTC. S9: {'a fix rated high is' if urgent else 'these are'} due within "
        f"{'72 hours' if urgent else '7 days'} of Debian's fix, so by {due:%Y-%m-%d %H:%M} UTC at the latest.",
        "",
        "| Source | Issue | Pinned | Fixed | Urgency |",
        "|---|---|---|---|---|",
    ]
    lines += [f"| {f['source']} | {f['issue']} | {f['pinned']} | {f['fixed']} | {f['urgency']} |" for f in fixed]
    if after:
        lines += ["", "Still open after the move (the snapshot does not have the fix yet):", ""]
        lines += [f"- {f['source']} {f['issue']}: pinned {f['pinned']}, fixed in {f['fixed']}" for f in after]
    lines += [
        "",
        "The locks were regenerated with `scripts/image_lock.py generate`, which checks every index against "
        "the archive's signed InRelease. Review the inventory diff CI shows against the advisories above.",
        "",
        "Opened by `.github/workflows/advisories.yml` (#57).",
        "",
        # The clock runs from when the fix was found, the earliest time
        # this job knows it was out.
        f"<!-- s9 start={now:%Y-%m-%dT%H:%MZ} due={due:%Y-%m-%dT%H:%MZ} -->",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check")
    c.add_argument("--tracker", type=pathlib.Path)
    c.add_argument("--save", type=pathlib.Path)
    c.add_argument("--report", type=pathlib.Path)
    m = sub.add_parser("move")
    m.add_argument("snapshot")
    b = sub.add_parser("body")
    b.add_argument("--tracker", type=pathlib.Path, required=True)
    b.add_argument("--before", type=pathlib.Path, required=True)
    b.add_argument("snapshot")
    args = ap.parse_args()
    if args.command == "move":
        move(args.snapshot)
        return 0
    if args.command == "body":
        tracker = json.loads(args.tracker.read_bytes())
        after = fixes(tracker, pinned(load_locks()), release())
        before = json.loads(args.before.read_text(encoding="utf-8"))
        still = {(f["source"], f["issue"]) for f in after}
        if all((f["source"], f["issue"]) in still for f in before):
            print("the new snapshot has none of the fixes yet", file=sys.stderr)
            return 3
        now = datetime.datetime.now(datetime.UTC)
        print(body(before, after, args.snapshot, now), end="")
        return 0
    raw = read_tracker(args.tracker)
    if args.save:
        args.save.write_bytes(raw)
    found = fixes(json.loads(raw), pinned(load_locks()), release())
    if args.report:
        args.report.write_text(json.dumps(found, indent=1) + "\n", encoding="utf-8")
    print(f"found={'true' if found else 'false'}")
    for f in found:
        print(f"{f['source']} {f['issue']}: pinned {f['pinned']}, fixed in {f['fixed']} ({f['urgency']})",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
