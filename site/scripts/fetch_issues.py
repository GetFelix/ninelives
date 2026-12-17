#!/usr/bin/env python3
"""Write which issues are done, for the roadmap, to site/data/done_issues.json.

Run by build.sh. An issue is done when it is closed as completed on GitHub.
GH_TOKEN is used when set. In CI a failed read fails the build, so a deploy
never shows a guess; elsewhere it warns and every issue shows as open.
"""
import json
import os
import pathlib
import sys
import time
import urllib.request

API = "https://api.github.com/repos/GetFelix/ninelives/issues"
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


def done_issues():
    done, page = [], 1
    while batch := get(f"{API}?state=closed&per_page=100&page={page}"):
        done += [i["number"] for i in batch
                 if "pull_request" not in i and i.get("state_reason") != "not_planned"]
        page += 1
    return sorted(done)


try:
    done = done_issues()
except (OSError, ValueError) as e:
    if os.environ.get("CI"):
        sys.exit(f"could not read the issues from GitHub: {e}")
    print(f"warning: could not read the issues from GitHub ({e}); all show as open", file=sys.stderr)
    done = []
OUT.write_text(json.dumps({"done": done}) + "\n", encoding="utf-8")
