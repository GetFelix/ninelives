#!/usr/bin/env python3
"""Compare the main branch ruleset with .github/rulesets/main.json (S21, #65).

  check_ruleset.py [--repo OWNER/NAME] [--expected FILE] [--live FILE]

Reads the ruleset of that name from the GitHub API, with GH_TOKEN if set, or
from --live, a saved API response. Exit 0 when they match; otherwise a diff,
exit 1. A ruleset that cannot be read also fails.

GitHub returns `bypass_actors` only to a caller with write access to the
ruleset, which a workflow's token never has. When it is absent the check says
so and compares the rest. `updated_at` is compared, so an edit this token
cannot see is still expected to fail here (not tested against a live edit).
"""
import argparse
import datetime
import difflib
import json
import os
import pathlib
import sys
import urllib.request

REPO = pathlib.Path(__file__).resolve().parent.parent
EXPECTED = REPO / ".github" / "rulesets" / "main.json"
API = "https://api.github.com"
# Identifiers, links and facts about the caller, not settings.
IGNORED = ("id", "node_id", "created_at", "source", "source_type", "current_user_can_bypass", "_links")


def get(path: str):
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if os.environ.get("GH_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GH_TOKEN']}"
    with urllib.request.urlopen(urllib.request.Request(API + path, headers=headers), timeout=60) as r:
        return json.load(r)


def fetch(repo: str, name: str):
    found = [r for r in get(f"/repos/{repo}/rulesets?per_page=100")
             if r.get("name") == name and r.get("target") == "branch"]
    if len(found) != 1:
        raise ValueError(f"{len(found)} branch rulesets named {name!r}, expected 1")
    return get(f"/repos/{repo}/rulesets/{int(found[0]['id'])}")


def normalize(ruleset: dict) -> dict:
    """The settings, with everything GitHub may reorder or reformat made stable."""
    out = {k: v for k, v in ruleset.items() if k not in IGNORED}
    if "updated_at" in out:
        # The offset GitHub writes can differ between callers.
        when = datetime.datetime.fromisoformat(out["updated_at"].replace("Z", "+00:00"))
        out["updated_at"] = when.astimezone(datetime.timezone.utc).isoformat()
    rules = []
    for rule in out.get("rules", []):
        params = dict(rule.get("parameters", {}))
        if "required_status_checks" in params:
            params["required_status_checks"] = sorted(params["required_status_checks"], key=lambda c: c["context"])
        rules.append({**rule, "parameters": params} if params else rule)
    out["rules"] = sorted(rules, key=lambda r: r["type"])
    return out


def compare(expected: dict, live: dict) -> list[str]:
    """Diff lines, empty when they match."""
    want, have = normalize(expected), normalize(live)
    if "bypass_actors" not in have:
        want.pop("bypass_actors", None)
    a, b = (json.dumps(x, indent=2, sort_keys=True).splitlines() for x in (want, have))
    return list(difflib.unified_diff(a, b, "expected", "live", lineterm="", n=6))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "GetFelix/ninelives"))
    ap.add_argument("--expected", type=pathlib.Path, default=EXPECTED)
    ap.add_argument("--live", type=pathlib.Path)
    args = ap.parse_args(argv)
    try:
        expected = json.loads(args.expected.read_text(encoding="utf-8"))["ruleset"]
        live = json.loads(args.live.read_text(encoding="utf-8")) if args.live else fetch(args.repo, expected["name"])
        diff = compare(expected, live)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        print(f"check_ruleset: cannot check: {e!r}")
        return 1
    if "bypass_actors" not in live:
        print("check_ruleset: bypass_actors is not visible to this token and was not compared")
    if diff:
        print("\n".join(diff))
        print(f"check_ruleset: the ruleset differs from {args.expected.name}")
        return 1
    print("check_ruleset: the ruleset matches")
    return 0


if __name__ == "__main__":
    sys.exit(main())
