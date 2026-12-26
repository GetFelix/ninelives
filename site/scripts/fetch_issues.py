#!/usr/bin/env python3
"""Write which issues are done, for the roadmap, to site/data/done_issues.json, and say
where data/milestones.toml is behind GitHub. The status that the pages show for each
milestone comes from here too: one with an open issue is never shown as done.

Run by build.sh. An issue is done when it is closed as completed on GitHub.
GH_TOKEN is used when set. In CI a failed read fails the build, so a deploy
never shows a guess; elsewhere it warns and every issue shows as open. A pull
request's build fails when a milestone says done and has an open issue. A deploy shows
that milestone as in progress instead, so an issue that is reopened can't hold one up.
"""
import json
import os
import pathlib
import sys
import time
import tomllib
import urllib.request

API = "https://api.github.com/repos/GetFelix/ninelives/issues"
MILESTONES = "site/data/milestones.toml"
OUT = pathlib.Path(__file__).resolve().parents[1] / "data" / "done_issues.json"


def get(url):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "ninelives-site"}
    if token := os.environ.get("GH_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as r:
                return json.load(r)
        except (OSError, ValueError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def issues():
    found, page = [], 1
    while batch := get(f"{API}?state=all&per_page=100&page={page}"):
        found += [i for i in batch if "pull_request" not in i]
        page += 1
    return found


def is_done(issue):
    return issue["state"] == "closed" and issue.get("state_reason") != "not_planned"


def too_early(milestones, found):
    """The milestones that say done, with their open issues: those listed and those that
    GitHub has in the milestone."""
    is_open = {i["number"]: (i.get("milestone") or {}).get("number") for i in found if i["state"] == "open"}
    early = {}
    for m in milestones:
        listed = {i["n"] for i in m["issues"]}
        if left := sorted(n for n, on in is_open.items() if n in listed or on == m["number"]):
            if m["status"] == "done":
                early[m["id"]] = left
    return early


def behind(milestones, found):
    """Where the roadmap no longer says what GitHub does, as lines."""
    lines, done = [], {i["number"] for i in found if is_done(i)}
    listed = {i["n"] for m in milestones for i in m["issues"]}
    names = {m["number"]: m["id"] for m in milestones}
    for i in sorted(found, key=lambda i: i["number"]):
        on = names.get((i.get("milestone") or {}).get("number"))
        if on and i["state"] == "open" and i["number"] not in listed:
            lines.append(f"#{i['number']} is open in {on} on GitHub and not on the roadmap")
    lines += [f"every issue of {m['id']} is done, and its status is {m['status']}"
              for m in milestones if m["status"] != "done" and done.issuperset(i["n"] for i in m["issues"])]
    return lines


def main():
    try:
        found = issues()
    except (OSError, ValueError) as e:
        if os.environ.get("CI"):
            sys.exit(f"could not read the issues from GitHub: {e}")
        print(f"warning: could not read the issues from GitHub ({e}); all show as open", file=sys.stderr)
        found = []
    milestones = tomllib.loads((OUT.parent / "milestones.toml").read_text(encoding="utf-8"))["milestones"]
    early = too_early(milestones, found)
    OUT.write_text(json.dumps({"done": sorted(i["number"] for i in found if is_done(i)),
                               "status": {m["id"]: "active" if m["id"] in early else m["status"] for m in milestones}}) + "\n",
                   encoding="utf-8")
    if lines := found and behind(milestones, found):
        print("\n".join(lines))
        print(f"::notice file={MILESTONES},title=Roadmap::" + "%0A".join(lines))
    if early:
        lines = [f"{m} says done, and these issues are open: {', '.join(f'#{n}' for n in left)}" for m, left in early.items()]
        print(f"::error file={MILESTONES},title=Roadmap::" + "%0A".join(lines))
        if os.environ.get("GITHUB_EVENT_NAME") == "pull_request":
            sys.exit("\n".join(lines))


if __name__ == "__main__":
    main()
