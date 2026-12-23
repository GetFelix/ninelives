#!/usr/bin/env python3
"""Whether kernel.org has a newer release of the pinned series (#57, S9).

  kernel_release.py                      read https://www.kernel.org/releases.json
  kernel_release.py --releases FILE      read a copy instead
  kernel_release.py --body VERSION DATE  print the pull request's text for it

Prints `version=X.Y.Z` and `released=YYYY-MM-DD` when kernel.org lists a
release of the pinned series (fetch_kernel.SERIES) newer than kernel/VERSION,
and `version=` alone when it does not, for `$GITHUB_OUTPUT`. kernel.org lists
only the newest release of each series, which is the one to take: every
stable point release of the pinned series is taken, and upstream does not
rate kernel fixes, so S9 treats each as high, due within 72 hours of its
release.

The list only says which release to look at. Nothing in it is trusted:
`fetch_kernel.py --bump` checks the release's signature against kernel/keys/
before it writes the pin.
"""
import argparse
import datetime
import json
import pathlib
import sys
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import fetch_kernel as fk  # noqa: E402

RELEASES = "https://www.kernel.org/releases.json"
# releases.json is small; a bigger answer is not it.
MAX_BYTES = 1 << 20


def newer(releases: dict, pinned: str) -> tuple[str, str] | None:
    """The newest release of the pinned series newer than `pinned`, with its
    release date, from releases.json's contents; None if there is none."""
    best = None
    for r in releases.get("releases", []):
        if not isinstance(r, dict):
            continue
        v = r.get("version")
        if not isinstance(v, str) or not fk.VERSION.fullmatch(v):
            continue
        t = fk.version_tuple(v)
        if t[:2] != fk.SERIES or t <= fk.version_tuple(pinned):
            continue
        if best is None or t > fk.version_tuple(best[0]):
            date = (r.get("released") or {}).get("isodate", "")
            best = (v, date if isinstance(date, str) else "")
    return best


# S9: an unrated kernel release is treated as high, due within 72 hours.
DUE = datetime.timedelta(hours=72)


def s9_marker(start: datetime.datetime, due: datetime.datetime) -> str:
    """The line `scripts/advisory_times.py` reads S9's clock from: when the
    fix was out and when the fixed image is due, in UTC, to the minute."""
    return f"<!-- s9 start={start:%Y-%m-%dT%H:%MZ} due={due:%Y-%m-%dT%H:%MZ} -->\n"


def body(version: str, released: str, now: datetime.datetime) -> str:
    """The pull request's text for a bump to `version`, released on
    `released` (YYYY-MM-DD, or empty when kernel.org gave none), opened at
    `now`."""
    try:
        day = datetime.date.fromisoformat(released)
    except ValueError:
        day = None
    if day is None:
        clock = ("kernel.org gave no release date, so S9's 72 hours run from when this pull request "
                 "was opened.")
        start = now
    else:
        start = datetime.datetime.combine(day, datetime.time(), datetime.UTC)
        due = start + DUE
        clock = (f"kernel.org released it on {day.isoformat()}. S9 treats an unrated kernel release as "
                 f"high, so the fixed image is due within 72 hours: by {due:%Y-%m-%d %H:%M} UTC.")
    return f"""Pins Linux {version}, the newest release of the pinned series on kernel.org.

{clock}

`scripts/fetch_kernel.py --bump` checked the release's signature against `kernel/keys/` before it
wrote `kernel/VERSION`. Check the hash against the `linux-{version}.tar.xz` line of
https://cdn.kernel.org/pub/linux/kernel/v6.x/sha256sums.asc. If the release changed the resolved
config, CI's check 1 fails and uploads the new one as `kernel-config-qemu-<arch>`: review it line by
line and commit it to `kernel/resolved/` (`kernel/README.md`, "Bumping the version").

Opened by `.github/workflows/advisories.yml` (#57).

{s9_marker(start, start + DUE)}"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--releases", type=pathlib.Path, help="a copy of releases.json")
    ap.add_argument("--body", nargs=2, metavar=("VERSION", "DATE"), help="print the pull request's text")
    args = ap.parse_args()
    if args.body:
        if not fk.VERSION.fullmatch(args.body[0]):
            raise SystemExit(f"{args.body[0]!r} is not an exact x.y.z release")
        print(body(*args.body, datetime.datetime.now(datetime.UTC)), end="")
        return 0
    pin, errors = fk.load_pin(fk.KERNEL / "VERSION")
    if errors:
        raise SystemExit("\n".join(errors))
    if args.releases:
        raw = args.releases.read_bytes()
    else:
        with urllib.request.urlopen(RELEASES, timeout=60) as r:
            raw = r.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise SystemExit("releases.json is larger than expected")
    found = newer(json.loads(raw), pin["version"])
    if found is None:
        print("version=")
    else:
        print(f"version={found[0]}")
        print(f"released={found[1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
