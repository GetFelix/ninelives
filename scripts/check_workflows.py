#!/usr/bin/env python3
"""Check every GitHub workflow against the Actions hygiene rules (S21, #65).

  check_workflows.py [FILE...]    default: every .github/workflows/*.yml and *.yaml

docs/components/image.md, "Actions hygiene". A workflow fails on:

- a `runs-on` that is not a single runner label with a version, such as
  `ubuntu-24.04`: `ubuntu-latest`, an expression, a list or a self-hosted
  label moves or cannot be read here;
- a job `container` or service image not pinned by sha256 digest;
- an Action, Docker image or reusable workflow not pinned by full commit
  SHA (a Docker image by sha256 digest); a local `./` path is part of the
  commit and passes;
- a `pull_request_target` trigger;
- top-level `permissions` that is not `{}`: each job asks for what it needs;
- `actions/checkout` without `persist-credentials: false`;
- a release job that can run on anything but a push of a `v*` tag or, in a
  workflow with a schedule, main with the nightly switched on (NIGHTLY), or
  that restores a cache (`actions/cache`, or a `cache` input to another Action);
- a `run` step that downloads with curl or wget and pipes it into a shell,
  or does not check a SHA-256 (`sha256sum -c`) in the same step;
- a job that the workflow's `ci-ok` job doesn't wait for, since `ci-ok` is
  all that a merge requires. UNGATED names those that are left out on purpose.

A release job is one that can sign or publish: it holds `id-token`,
`attestations` or `packages` write. The Pages deployment is the one
exception: a job whose only step is `actions/deploy-pages` and whose
permissions are exactly `pages` and `id-token` write, since that token is
good only for the Pages site. That the `v*` tags are protected is the
ruleset's to enforce, not a workflow's. A workflow that only others call
(`workflow_call` and nothing else) gets no permission its caller doesn't
hold, so its jobs are held to the rule through their callers.

Workflows are read with the small YAML reader below, not a YAML library, so
the check needs nothing outside the standard library. It reads the block
mappings, sequences, block and flow scalars and flow collections workflows
use, and refuses anything else (anchors, aliases, tags, several documents),
so a workflow it cannot read fails rather than passing unread.
Exit 0 when every workflow passes; otherwise one line per problem, exit 1.
"""
import argparse
import pathlib
import re
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS = REPO / ".github" / "workflows"


class YamlError(ValueError):
    pass


# --- The YAML reader --------------------------------------------------------

def _strip_comment(s: str) -> str:
    """The line without a trailing comment, quotes respected."""
    quote = None
    for i, c in enumerate(s):
        if quote:
            if c == quote:
                quote = None
        elif c in "'\"" and (i == 0 or s[i - 1] in " \t[{,:-"):
            quote = c
        elif c == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
    return s.rstrip()


def _scalar(s: str, where: str):
    s = s.strip()
    if not s:
        return None
    if s[0] in "&*!|>%@`":
        raise YamlError(f"{where}: unsupported YAML ({s[:20]!r})")
    if s[0] == "'":
        if len(s) < 2 or s[-1] != "'":
            raise YamlError(f"{where}: unterminated quote")
        body = s[1:-1]
        if re.search(r"(?<!')'(?!')", body.replace("''", "")):
            raise YamlError(f"{where}: stray quote")
        return body.replace("''", "'")
    if s[0] == '"':
        if len(s) < 2 or s[-1] != '"':
            raise YamlError(f"{where}: unterminated quote")
        out, i, body = [], 0, s[1:-1]
        escapes = {"\\": "\\", '"': '"', "n": "\n", "t": "\t", "/": "/"}
        while i < len(body):
            c = body[i]
            if c == "\\":
                if i + 1 >= len(body) or body[i + 1] not in escapes:
                    raise YamlError(f"{where}: unsupported escape")
                out.append(escapes[body[i + 1]])
                i += 2
            elif c == '"':
                raise YamlError(f"{where}: stray quote")
            else:
                out.append(c)
                i += 1
        return "".join(out)
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if s in ("null", "Null", "NULL", "~"):
        return None
    if re.fullmatch(r"[-+]?[0-9]+", s):
        return int(s)
    # YAML does not allow these in a plain scalar; a reader that let them
    # through would read a mapping as a string.
    if ": " in s or s.endswith(":") or " #" in s:
        raise YamlError(f"{where}: `: ` or ` #` in an unquoted value")
    return s


def _flow(s: str, where: str):
    """A flow sequence or mapping of scalars and flow collections."""
    pos = 0

    def skip():
        nonlocal pos
        while pos < len(s) and s[pos] in " \t":
            pos += 1

    def item():
        nonlocal pos
        skip()
        if pos < len(s) and s[pos] in "[{":
            return coll()
        start, quote = pos, None
        while pos < len(s):
            c = s[pos]
            if quote:
                if c == quote:
                    quote = None
            elif c in "'\"" and pos == start:
                quote = c
            elif c in ",]}":
                break
            elif c in "[{":
                raise YamlError(f"{where}: unsupported flow scalar")
            pos += 1
        return s[start:pos]

    def coll():
        nonlocal pos
        close = "]" if s[pos] == "[" else "}"
        out = [] if close == "]" else {}
        pos += 1
        skip()
        if pos < len(s) and s[pos] == close:
            pos += 1
            return out
        while True:
            if close == "}":
                skip()
                m = re.compile(r"([^,:\[\]{}'\"]+):(\s|(?=[\[{]))").match(s, pos)
                if not m:
                    raise YamlError(f"{where}: flow mapping entry without a key")
                key = _scalar(m.group(1), where)
                pos = m.end()
                raw = item()
                if key in out:
                    raise YamlError(f"{where}: duplicate key {key!r}")
                out[key] = raw if isinstance(raw, (list, dict)) else _scalar(raw, where)
            else:
                raw = item()
                out.append(raw if isinstance(raw, (list, dict)) else _scalar(raw, where))
            skip()
            if pos >= len(s):
                raise YamlError(f"{where}: unterminated flow collection")
            if s[pos] == ",":
                pos += 1
                continue
            if s[pos] == close:
                pos += 1
                return out
            raise YamlError(f"{where}: bad flow collection")

    value = coll()
    skip()
    if pos != len(s):
        raise YamlError(f"{where}: text after a flow collection")
    return value


def _value(s: str, where: str):
    s = s.strip()
    if s[:1] in "[{":
        return _flow(s, where)
    return _scalar(s, where)


def _split_key(content: str, where: str):
    """(key, rest) when the line is `key:` or `key: value`, else None."""
    if content[:1] in "'\"":
        end = content.find(content[0], 1)
        if end < 0:
            raise YamlError(f"{where}: unterminated quote")
        after = content[end + 1:]
        if after.startswith(":") and (len(after) == 1 or after[1] in " \t"):
            return _scalar(content[:end + 1], where), after[1:]
        return None
    m = re.match(r"([^\s#'\"\[\]{},][^:#]*?)\s*:(\s|$)", content)
    if not m:
        return None
    return m.group(1), content[m.end():] if m.group(2) else ""


class _Reader:
    def __init__(self, text: str, name: str):
        self.raw = text.split("\n")
        self.name = name
        # (indent, content, line number) of each line that is not blank or a comment.
        self.lines = []
        for n, line in enumerate(self.raw):
            content = _strip_comment(line.strip())
            if content:
                self.lines.append([len(line) - len(line.lstrip(" ")), content, n])
            # A document marker or directive starts in the first column, so
            # it cannot be a line of a block scalar.
            if line.startswith(("---", "...", "%")):
                raise YamlError(f"{name}:{n + 1}: document markers and directives are not supported")
        self.i = 0

    def structural(self) -> None:
        """Refuses a tab in the indentation of a line read as structure
        (a block scalar's own lines may hold tabs)."""
        line = self.raw[self.lines[self.i][2]]
        if "\t" in line[:len(line) - len(line.lstrip())]:
            raise YamlError(f"{self.where()}: tab in indentation")

    def where(self) -> str:
        return f"{self.name}:{self.lines[self.i][2] + 1}" if self.i < len(self.lines) else f"{self.name}:end"

    def block(self, indent: int):
        indent_here, content, _ = self.lines[self.i]
        if indent_here != indent:
            raise YamlError(f"{self.where()}: unexpected indentation")
        if content == "-" or content.startswith("- "):
            return self.sequence(indent)
        return self.mapping(indent)

    def child(self, indent: int, allow_sequence_here: bool):
        """The value under a key or dash whose own value was empty."""
        if self.i >= len(self.lines):
            return None
        nxt_indent, nxt, _ = self.lines[self.i]
        if nxt_indent > indent:
            return self.block(nxt_indent)
        if allow_sequence_here and nxt_indent == indent and (nxt == "-" or nxt.startswith("- ")):
            return self.sequence(indent)
        return None

    def block_scalar(self, indicator: str, indent: int, line_no: int) -> str:
        if not re.fullmatch(r"[|>][-+]?", indicator):
            raise YamlError(f"{self.name}:{line_no + 1}: unsupported block scalar header {indicator!r}")
        body, n = [], line_no + 1
        while n < len(self.raw):
            line = self.raw[n]
            if line.strip() and len(line) - len(line.lstrip(" ")) <= indent:
                break
            body.append(line)
            n += 1
        while self.i < len(self.lines) and self.lines[self.i][2] < n:
            self.i += 1
        while body and not body[-1].strip():
            body.pop()
        first = next((l for l in body if l.strip()), "")
        cut = len(first) - len(first.lstrip(" "))
        text = "\n".join(l[cut:] for l in body)
        if indicator[0] == ">":
            text = re.sub(r"(?<=\S)\n(?=\S)", " ", text)
        return text + ("" if indicator.endswith("-") else "\n")

    def inline(self, rest: str, indent: int, line_no: int):
        rest = rest.strip()
        if rest[:1] in "|>":
            return self.block_scalar(rest, indent, line_no)
        # A plain scalar may go on over more deeply indented lines.
        while (rest[:1] not in "[{'\"" and self.i < len(self.lines)
               and self.lines[self.i][0] > indent):
            rest += " " + self.lines[self.i][1]
            self.i += 1
        return _value(rest, f"{self.name}:{line_no + 1}")

    def mapping(self, indent: int) -> dict:
        out = {}
        while self.i < len(self.lines) and self.lines[self.i][0] == indent:
            _, content, n = self.lines[self.i]
            if content == "-" or content.startswith("- "):
                break
            self.structural()
            kv = _split_key(content, self.where())
            if kv is None:
                raise YamlError(f"{self.where()}: expected `key: value`")
            key, rest = kv
            if key in out:
                raise YamlError(f"{self.where()}: duplicate key {key!r}")
            self.i += 1
            out[key] = self.inline(rest, indent, n) if rest.strip() else self.child(indent, True)
        if self.i < len(self.lines) and self.lines[self.i][0] > indent:
            raise YamlError(f"{self.where()}: unexpected indentation")
        return out

    def sequence(self, indent: int) -> list:
        out = []
        while self.i < len(self.lines) and self.lines[self.i][0] == indent:
            _, content, n = self.lines[self.i]
            if not (content == "-" or content.startswith("- ")):
                break
            self.structural()
            rest = content[1:]
            body = rest.lstrip(" ")
            if not body:
                self.i += 1
                out.append(self.child(indent, False))
            elif body[:1] not in "[{'\"" and _split_key(body, self.where()) or body[:1] in "'\"" and _split_key(body, self.where()):
                # `- key: value` opens a mapping indented to the key.
                self.lines[self.i] = [indent + 1 + len(rest) - len(body), body, n]
                out.append(self.mapping(self.lines[self.i][0]))
            else:
                self.i += 1
                out.append(self.inline(body, indent, n))
        return out


def load(text: str, name: str = "<workflow>"):
    r = _Reader(text, name)
    if not r.lines:
        return None
    value = r.block(r.lines[0][0])
    if r.i != len(r.lines):
        raise YamlError(f"{r.where()}: unexpected content")
    return value


# --- The rules --------------------------------------------------------------

PINNED_ACTION = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}")
PINNED_DOCKER = re.compile(r"docker://[^@\s]+@sha256:[0-9a-f]{64}")
# A hosted label that names an OS version. The image behind it still moves.
VERSIONED_RUNNER = re.compile(r"ubuntu-\d\d\.\d\d(-arm)?|macos-\d+(-(intel|large|xlarge))?|windows-\d{4}(-arm)?")
PINNED_IMAGE = re.compile(r"[^@\s$]+@sha256:[0-9a-f]{64}")
SIGNING = ("id-token", "attestations", "packages")
DOWNLOAD = re.compile(r"\b(curl|wget)\b")
PIPE_TO_SHELL = re.compile(r"\|\s*(sudo\s+)?(\S*/)?(sh|bash|dash|zsh|python3?|perl)\b")
# Jobs of ci.yml that may fail without holding up a merge, each for the reason
# above it there.
UNGATED = {"felixd-main", "image-test-felixd-main", "smoke-felixd-main", "felixd-main-report", "sizes"}
# The one way to publish from a branch: the nightly, on main and only while
# the repository variable is set. A job of it says exactly this.
NIGHTLY = "github.ref == 'refs/heads/main' && vars.NL_NIGHTLY == 'on'"
HASH_CHECK = re.compile(r"\bsha256sum\s+(-c|--check)\b")


def events(on) -> dict:
    """The workflow's triggers as {event: its settings}."""
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {e: None for e in on}
    if isinstance(on, dict):
        return dict(on)
    return {}


def pinned(uses: str) -> bool:
    return uses.startswith("./") or bool(PINNED_ACTION.fullmatch(uses) or PINNED_DOCKER.fullmatch(uses))


def writes(perms) -> set:
    if perms == "write-all":
        return {"*"}
    if isinstance(perms, dict):
        return {k for k, v in perms.items() if v == "write"}
    return set()


def is_pages_deploy(job: dict) -> bool:
    steps = job.get("steps") or []
    return (writes(job.get("permissions")) == {"pages", "id-token"}
            and job.get("permissions") == {"pages": "write", "id-token": "write"}
            and len(steps) == 1 and isinstance(steps[0], dict)
            and str(steps[0].get("uses", "")).startswith("actions/deploy-pages@"))


def tag_push_only(on) -> bool:
    ev = events(on)
    if set(ev) != {"push"} or not isinstance(ev["push"], dict):
        return False
    push = ev["push"]
    tags = push.get("tags")
    return (set(push) == {"tags"} and isinstance(tags, list) and bool(tags)
            and all(isinstance(t, str) and t.startswith("v") for t in tags))


def nightly_only(on, job: dict) -> bool:
    ev = events(on)
    return "schedule" in ev and set(ev) <= {"schedule", "workflow_dispatch"} and job.get("if") == NIGHTLY


def check(wf, name: str) -> list[str]:
    if not isinstance(wf, dict):
        return [f"{name}: not a workflow"]
    problems = []
    on = wf.get("on")
    if "pull_request_target" in events(on):
        problems.append(f"{name}: a pull_request_target trigger")
    if wf.get("permissions") != {}:
        problems.append(f"{name}: top-level permissions is {wf.get('permissions')!r}, not {{}}")
    jobs = wf.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return problems + [f"{name}: no jobs"]
    if "ci-ok" in jobs:
        needs = (jobs["ci-ok"] or {}).get("needs") or []
        needs = {needs} if isinstance(needs, str) else set(needs)
        for job_name in jobs:
            if job_name != "ci-ok" and job_name not in needs | UNGATED:
                problems.append(f"{name}: ci-ok does not wait for job {job_name}")
    for job_name, job in jobs.items():
        at = f"{name}: job {job_name}"
        if not isinstance(job, dict):
            problems.append(f"{at}: not a mapping")
            continue
        if "uses" in job and not pinned(str(job["uses"])):
            problems.append(f"{at}: reusable workflow {job['uses']} is not pinned by commit SHA")
        runner = job.get("runs-on")
        if "uses" not in job and not (isinstance(runner, str) and VERSIONED_RUNNER.fullmatch(runner)):
            problems.append(f"{at}: runs-on {runner!r} is not a runner label with a version")
        services = job.get("services") or {}
        if not isinstance(services, dict):
            problems.append(f"{at}: services is not a mapping")
            services = {}
        images = [(f"service {k}", v) for k, v in services.items()]
        if "container" in job:
            images.append(("container", job["container"]))
        for what, spec in images:
            image = spec.get("image") if isinstance(spec, dict) else spec
            if not (isinstance(image, str) and PINNED_IMAGE.fullmatch(image)):
                problems.append(f"{at}: {what} image {image!r} is not pinned by sha256 digest")
        release = bool(writes(job.get("permissions")) & {*SIGNING, "*"}) and not is_pages_deploy(job)
        called = set(events(on)) == {"workflow_call"}
        if release and not (called or tag_push_only(on) or nightly_only(on, job)):
            problems.append(f"{at}: can sign or publish but runs on more than a push of a v* tag")
        steps = job.get("steps") or []
        if not isinstance(steps, list):
            problems.append(f"{at}: steps is not a list")
            continue
        for n, step in enumerate(steps, 1):
            where = f"{at} step {step.get('name') or step.get('id') or n}" if isinstance(step, dict) else f"{at} step {n}"
            if not isinstance(step, dict):
                problems.append(f"{where}: not a mapping")
                continue
            uses = step.get("uses")
            with_ = step.get("with") if isinstance(step.get("with"), dict) else {}
            if uses is not None:
                uses = str(uses)
                if not pinned(uses):
                    problems.append(f"{where}: {uses} is not pinned by commit SHA")
                if uses.startswith("actions/checkout@") and with_.get("persist-credentials") not in (False, "false"):
                    problems.append(f"{where}: actions/checkout without persist-credentials: false")
                if release and (uses.startswith("actions/cache@") or uses.startswith("actions/cache/")
                                or with_.get("cache") not in (None, False, "false", "")):
                    problems.append(f"{where}: a release job restores a cache")
            run = step.get("run")
            if isinstance(run, str) and DOWNLOAD.search(run):
                if PIPE_TO_SHELL.search(run):
                    problems.append(f"{where}: a download piped into an interpreter")
                elif not HASH_CHECK.search(run):
                    problems.append(f"{where}: a download with no sha256sum -c in the same step")
    return problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("files", nargs="*", type=pathlib.Path)
    args = ap.parse_args(argv)
    files = args.files or sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])
    if not files:
        print("check_workflows: no workflows found", file=sys.stderr)
        return 1
    problems = []
    for f in files:
        try:
            problems += check(load(f.read_text(encoding="utf-8"), str(f)), f.name)
        except (OSError, UnicodeDecodeError, YamlError) as e:
            problems.append(f"{f.name}: cannot read: {e}")
    for p in problems:
        print(p)
    if not problems:
        print(f"check_workflows: {len(files)} workflows ok")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
