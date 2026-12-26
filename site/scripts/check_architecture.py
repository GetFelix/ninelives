#!/usr/bin/env python3
"""Hold the architecture pages to the repository, and work out what they show.

  check_architecture.py               check, and write site/data/architecture_view.json
  check_architecture.py --base REV    the same, and print a reminder when the change since
                                      REV touches something on the pages and not its line

Reads site/data/architecture.toml, docs/decisions/ and site/content/architecture/. Run by
build.sh, and by CI on every pull request.

Fails when a decision record is on no part; when a path, record or page that is named
doesn't exist; when a box has no line in [state], or a line no box; when something proposed
waits for a record that is accepted, or something decided rests on one that is only
proposed. A record's title and status always come from the record. The reminder never fails.
"""
import argparse
import datetime
import json
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[2]
DATA = "site/data/architecture.toml"
REPO = "https://github.com/GetFelix/ninelives"
STATES = ("runs", "built", "decided", "proposed")
SHIPPED = 6  # how many the overview lists
LATEST = 4   # how many merged changes a part lists, and twice that the roadmap


def read_records(folder):
    records = {}
    for path in sorted(folder.glob("[0-9][0-9][0-9][0-9]-*.md")):
        text = path.read_text(encoding="utf-8")
        title = re.match(r"# (\d{4}): (.+)\n", text)
        status = re.search(r"^\*\*Status:\*\* (\w+)", text, re.M)
        if not title or not status or title[1] != path.name[:4]:
            sys.exit(f"{path}: no '# NNNN: title' or '**Status:** word' line")
        records[title[1]] = {"n": title[1], "title": title[2].replace("`", ""), "status": status[1],
                             "url": f"{REPO}/blob/main/docs/decisions/{path.name}"}
    return records


def boxes(value):
    """Every table with an id and a name below value: the boxes, list lines and steps."""
    if isinstance(value, dict):
        if "id" in value and "name" in value:
            yield value
        for v in value.values():
            yield from boxes(v)
    elif isinstance(value, list):
        for v in value:
            yield from boxes(v)


def check(data, records, pages, exists):
    """The problems, as lines. pages are the ids that have a page, in order; exists says
    whether a path is in the repository."""
    problems = []
    states, parts = data["state"], {p["id"]: p for p in data["parts"]}
    if list(parts) != pages:
        problems.append(f"[[parts]] are {list(parts)}, and content/architecture/ has {pages} by weight")

    overview = list(boxes(data["overview"]))
    drawn = {b["id"] for b in overview} | {b["id"] for p in parts.values() for b in boxes(p["blocks"])}
    drawn |= {f"name-{n}" for n in data["overview"]["names"]}
    problems += [f"{i} is drawn and has no line in [state]" for i in sorted(drawn - set(states))]
    problems += [f"{i} is in [state] and drawn nowhere" for i in sorted(set(states) - drawn)]

    for i, s in states.items():
        if s.get("is") not in STATES:
            problems.append(f"{i}: is = {s.get('is')!r} is not one of {', '.join(STATES)}")
        if type(s.get("since")) is not datetime.date:
            problems.append(f"{i}: since is not a day, such as 2026-12-25")
        if not s.get("see"):
            problems.append(f"{i}: see names nothing that shows it")
        for ref in s.get("see", []):
            if re.fullmatch(r"\d{4}", ref):
                status = records[ref]["status"] if ref in records else None
                if status is None:
                    problems.append(f"{i}: there is no record {ref}")
                elif s["is"] == "proposed" and status != "Proposed":
                    problems.append(f"{i} is shown as proposed, and record {ref} is {status.lower()}")
                elif s["is"] == "decided" and status == "Proposed":
                    problems.append(f"{i} is shown as decided, and record {ref} is only proposed")
            elif not re.fullmatch(r"#\d+|https://github\.com/GetFelix/\S+", ref) and not exists(ref):
                problems.append(f"{i}: {ref} doesn't exist")

    anchors = {b["id"] for b in overview} | {"log", "names"}
    problems += [f"overview: {b['id']} opens {b['part']}, which is no part" for b in overview if b["part"] not in parts]
    placed = set()
    for p in parts.values():
        placed |= set(p["records"])
        problems += [f"{p['id']}: there is no record {n}" for n in p["records"] if n not in records]
        problems += [f"{p['id']}: {r['file']} doesn't exist" for r in p["read"] if "file" in r and not exists(r["file"])]
        if p["at"] not in anchors:
            problems.append(f"{p['id']}: at = {p['at']} is not on the overview")
    problems += [f"record {n} ({records[n]['title']}) is on no part: add it to the records of one"
                 for n in sorted(set(records) - placed)]
    return problems


def link(ref, records, is_dir):
    if ref in records:
        return {"name": f"Decision {ref}", "url": records[ref]["url"]}
    if ref.startswith("#"):
        return {"name": ref, "url": f"{REPO}/issues/{ref[1:]}"}
    if ref.startswith("https://"):
        repo, _, path = ref.removeprefix("https://github.com/GetFelix/").partition("/")
        return {"name": f"{repo}: {path.split('/', 2)[-1]}", "url": ref}
    return {"name": ref, "url": f"{REPO}/{'tree' if is_dir(ref) else 'blob'}/main/{ref}"}


def day(d):
    return f"{d.day} {d:%B %Y}"


def view(data, records, is_dir):
    """What the templates can't work out for themselves."""
    where = {}
    for p in data["parts"]:
        for b in boxes(p["blocks"]):
            where.setdefault(b["id"], (b["name"], p["id"]))
    for b in boxes(data["overview"]):
        where.setdefault(b["id"], (b["name"], b["part"]))
    things = {}
    for i, s in data["state"].items():
        name, part = where[i]
        things[i] = {"id": i, "name": name, "part": part, "is": s["is"], "label": data["labels"][s["is"]],
                     "news": s.get("news", ""), "since": str(s["since"]), "when": day(s["since"]), "see": [link(r, records, is_dir) for r in s["see"]]}
    shipped = [t for t in things.values() if t["news"] and t["is"] in ("runs", "built")]
    shipped.sort(key=lambda t: (t["since"], t["is"] == "runs"), reverse=True)
    pieces = {p["id"]: list(dict.fromkeys(b["id"] for b in boxes(p["blocks"]))) for p in data["parts"]}
    changed = {p["id"]: day(max(data["state"][b["id"]]["since"] for b in boxes(p["blocks"]))) for p in data["parts"]}
    return {"decisions": [dict(r, parts=[p["id"] for p in data["parts"] if r["n"] in p["records"]]) for r in records.values()],
            "things": things, "shipped": shipped[:SHIPPED], "pieces": pieces, "changed": changed}


def merged(log):
    """The changes in git's log, one `day<TAB>subject` a line, with a link to each pull request."""
    out = []
    for line in log.splitlines():
        on, _, subject = line.partition("\t")
        if m := re.fullmatch(r"(.*?)((?: \(#\d+(?:, #\d+)*\))*) \(#(\d+)\)", subject):
            out.append({"date": on, "when": day(datetime.date.fromisoformat(on)), "title": m[1], "url": f"{REPO}/pull/{m[3]}"})
    return out


def latest(data):
    """What was merged last, for all of it and for each part: by the code its things name, so
    it moves on by itself. Tests and documents don't count, since many parts share them."""
    def log(n, paths):
        return merged(git("log", f"-{n}", "--first-parent", "--format=%cs%x09%s", "--", *paths))
    out = {"all": log(2 * LATEST, [".", ":!site", ":!docs"])}
    for p in data["parts"]:
        see = {r for b in boxes(p["blocks"]) for r in data["state"][b["id"]]["see"]}
        paths = sorted(r for r in see if not re.match(r"#|\d{4}$|https:|scripts/|docs/", r))
        out[p["id"]] = log(LATEST, paths) if paths else []
    return out


def reminders(data, old, changed):
    """Lines for a pull request that changes these files; old is the data before it."""
    lines, before = [], (old or data)["state"]
    for i, s in data["state"].items():
        hit = [r for r in s["see"] if not r.startswith("docs/") and any(f == r or f.startswith(r.rstrip("/") + "/") for f in changed)]
        if hit and s["is"] != "runs" and before.get(i) == s:
            lines.append(f"{i} ({s['is']}): {', '.join(hit)}")
    if lines:
        lines.insert(0, "This changes files behind parts of the architecture page. If one of them moved on, "
                        f"say so with site/scripts/ship.py or in {DATA}. If not, there is nothing to do.")
    for i, s in data["state"].items():
        if i in before and before[i]["is"] != s["is"] and before[i]["since"] == s["since"] < datetime.date.today():
            lines.append(f"{i} went from {before[i]['is']} to {s['is']} and kept its date, {s['since']}")
    return lines


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, check=True).stdout


def load():
    return tomllib.loads((ROOT / DATA).read_text(encoding="utf-8"))


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--base", help="the commit to compare with")
    args = args.parse_args()

    data, records = load(), read_records(ROOT / "docs/decisions")
    weights = {}
    for path in (ROOT / "site/content/architecture").glob("[!_]*.md"):
        weights[path.stem] = int(re.search(r"^weight = (\d+)$", path.read_text(encoding="utf-8"), re.M)[1])
    problems = check(data, records, sorted(weights, key=weights.get), lambda p: (ROOT / p).exists())
    if problems:
        sys.exit(f"{DATA}:\n  " + "\n  ".join(problems))
    out = view(data, records, lambda p: (ROOT / p).is_dir()) | {"latest": latest(data)}
    (ROOT / "site/data/architecture_view.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    print(f"architecture: {len(records)} decisions and {len(data['state'])} things on {len(data['parts'])} parts")

    if args.base:
        changed = git("diff", "--name-only", args.base, "HEAD").split("\n")
        try:
            old = tomllib.loads(git("show", f"{args.base}:{DATA}"))
        except subprocess.CalledProcessError:
            old = None
        if lines := reminders(data, old, changed):
            print("\n  ".join(lines))
            print(f"::notice file={DATA},title=Architecture page::" + "%0A".join(lines))


if __name__ == "__main__":
    main()
