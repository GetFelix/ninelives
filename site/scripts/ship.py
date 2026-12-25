#!/usr/bin/env python3
"""Move one thing on the architecture pages, when a feature ships.

  ship.py vm-driver runs                        it runs now, as of today
  ship.py vm-driver runs plugins/vm-driver      and this is what shows it
  ship.py vm-driver runs --news "VMs start."    and a line under "Recently shipped"
  ship.py vm-driver                             print its line

Changes its line in site/data/architecture.toml and checks the file. The things are listed
there under [state].
"""
import argparse
import datetime
import json
import re
import subprocess
import sys

import check_architecture as arch


def move(text, thing, state, see, news, today):
    """The file with thing's line moved to state."""
    line = re.search(rf"^{re.escape(thing)} = \{{ is = .*$", text, re.M)
    if not line:
        sys.exit(f"there is no {thing} in [state] of {arch.DATA}")
    new = re.sub(r'is = "\w*"', f'is = "{state}"', line[0], count=1)
    new = re.sub(r"since = [\d-]+", f"since = {today}", new, count=1)
    if see:
        new = re.sub(r"see = \[.*\]", lambda _: "see = " + json.dumps(see), new, count=1)
    if news:
        new = re.sub(r', news = ".*?"(?= \})|(?= \}$)', lambda _: f', news = {json.dumps(news, ensure_ascii=False)}', new, count=1)
    return text[:line.start()] + new + text[line.end():], new


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("thing")
    args.add_argument("state", nargs="?", choices=arch.STATES)
    args.add_argument("see", nargs="*", help="a path, a record, an issue or a pull request")
    args.add_argument("--news", help="a line for the list of what shipped")
    args.add_argument("--on", type=datetime.date.fromisoformat, default=datetime.date.today(), help="the day, if not today")
    args = args.parse_args()
    path = arch.ROOT / arch.DATA
    text = path.read_text(encoding="utf-8")
    if args.state:
        text, line = move(text, args.thing, args.state, args.see, args.news, args.on)
        path.write_text(text, encoding="utf-8")
        print(line)
        sys.exit(subprocess.run([sys.executable, arch.__file__]).returncode)
    print(re.search(rf"^{re.escape(args.thing)} = .*$|\Z", text, re.M)[0] or f"there is no {args.thing}")


if __name__ == "__main__":
    main()
