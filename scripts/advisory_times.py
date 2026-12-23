#!/usr/bin/env python3
"""How long each advisory bump took from the fix to the merged image (#57, S9).

  advisory_times.py PULLS.jsonl --repo OWNER/NAME [--now ISO]

PULLS.jsonl is the pull requests one after another, as the GitHub API lists them
(`gh api --paginate .../pulls?state=all --jq '.[]'`). The bumps are the ones
`.github/workflows/advisories.yml` opened: from a `bump/kernel-` or
`bump/debian-` branch of this repository, with the `<!-- s9 start=... due=...
-->` line its body ends with. Prints a Markdown report for the job summary:
each merged bump with the hours it took and whether it met its S9 deadline,
then each open bump with the hours left, and exits 1 when an open bump is past
its deadline, so the scheduled run shows red. A bump whose line does not read
has no clock, so it is named rather than left out.

A pull request's text is anyone's to write, so nothing from it but the two
times is printed, and those only in the marker's exact form.
"""
import argparse
import datetime
import json
import pathlib
import re
import sys

PREFIXES = ("bump/kernel-", "bump/debian-")
# A text edited on GitHub's site comes back with CRLF line ends.
MARKER = re.compile(r"^<!-- s9 start=(\d{4}-\d\d-\d\dT\d\d:\d\dZ) due=(\d{4}-\d\d-\d\dT\d\d:\d\dZ) -->\r?$",
                    re.M)
BRANCH = re.compile(r"^bump/(kernel|debian)-[0-9A-Za-z.]{1,40}$")


def _time(text: str) -> datetime.datetime:
    return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%MZ").replace(tzinfo=datetime.UTC)


def _api_time(text) -> datetime.datetime | None:
    if not isinstance(text, str):
        return None
    try:
        return datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def read_stream(text: str) -> list:
    """JSON values one after another, as `gh api --jq` writes them, one to
    a line or indented."""
    decoder = json.JSONDecoder()
    out, at = [], 0
    while True:
        while at < len(text) and text[at].isspace():
            at += 1
        if at == len(text):
            return out
        value, at = decoder.raw_decode(text, at)
        out.append(value)


def _clock(body) -> tuple[datetime.datetime, datetime.datetime] | None:
    """The two times of the one marker in `body`, or None."""
    found = MARKER.findall(body) if isinstance(body, str) else []
    if len(found) != 1:
        return None
    try:
        start, due = (_time(t) for t in found[0])
    except ValueError:
        # The pattern lets through a month 13 or a 31st of June.
        return None
    return (start, due) if start < due else None


def bumps(pulls: list, repo: str) -> tuple[list[dict], list[int]]:
    """The advisory bumps among `pulls`, each with its clock, and the numbers
    of the open or merged ones whose clock does not read."""
    out, unread = [], []
    for p in pulls:
        if not isinstance(p, dict):
            continue
        head = p.get("head") or {}
        ref = head.get("ref")
        if not isinstance(ref, str) or not BRANCH.match(ref):
            continue
        if (head.get("repo") or {}).get("full_name") != repo:
            continue
        number = p.get("number")
        if not isinstance(number, int):
            continue
        merged, is_open = _api_time(p.get("merged_at")), p.get("state") == "open"
        clock = _clock(p.get("body"))
        if clock is None:
            if merged or is_open:
                unread.append(number)
            continue
        start, due = clock
        out.append({
            "number": number,
            "kind": ref.split("-", 1)[0].removeprefix("bump/"),
            "start": start,
            "due": due,
            "merged": merged,
            "open": is_open,
        })
    out.sort(key=lambda b: b["start"])
    return out, sorted(unread)


def _hours(d: datetime.timedelta) -> str:
    return f"{d.total_seconds() / 3600:.1f}"


def report(found: list[dict], unread: list[int], now: datetime.datetime) -> tuple[str, bool]:
    """The Markdown report, and whether an open bump is past its deadline."""
    merged = [b for b in found if b["merged"]]
    waiting = [b for b in found if b["open"] and not b["merged"]]
    lines = ["## Advisory bumps against S9", ""]
    if merged:
        met = sum(1 for b in merged if b["merged"] <= b["due"])
        lines += [f"{met} of {len(merged)} merged bumps met their deadline.", "",
                  "| Pull request | Kind | Fix out | Merged | Hours | Deadline |", "|---|---|---|---|---|---|"]
        for b in merged:
            ok = "met" if b["merged"] <= b["due"] else f"missed by {_hours(b['merged'] - b['due'])} h"
            lines.append(f"| #{b['number']} | {b['kind']} | {b['start']:%Y-%m-%d %H:%M} | "
                         f"{b['merged']:%Y-%m-%d %H:%M} | {_hours(b['merged'] - b['start'])} | {ok} |")
    else:
        lines.append("No advisory bump has merged yet.")
    late = False
    if waiting:
        lines += ["", "| Open | Kind | Fix out | Due | Hours left |", "|---|---|---|---|---|"]
        for b in waiting:
            left = b["due"] - now
            late = late or left.total_seconds() < 0
            shown = _hours(left) if left.total_seconds() >= 0 else f"past by {_hours(-left)}"
            lines.append(f"| #{b['number']} | {b['kind']} | {b['start']:%Y-%m-%d %H:%M} | "
                         f"{b['due']:%Y-%m-%d %H:%M} | {shown} |")
    if unread:
        lines += ["", "No S9 times to read in: " + ", ".join(f"#{n}" for n in unread) + "."]
    lines.append("")
    return "\n".join(lines), late


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("pulls", type=pathlib.Path)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--now")
    args = ap.parse_args()
    pulls = read_stream(args.pulls.read_text(encoding="utf-8"))
    now = _api_time(args.now) if args.now else datetime.datetime.now(datetime.UTC)
    if now is None:
        print("--now is not an ISO time", file=sys.stderr)
        return 2
    text, late = report(*bumps(pulls, args.repo), now)
    print(text, end="")
    return 1 if late else 0


if __name__ == "__main__":
    sys.exit(main())
