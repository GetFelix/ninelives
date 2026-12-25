#!/usr/bin/env python3
"""Open every mission control page in a browser and say what is wrong with it.

  mission_control_pages.py --site DIR --axe axe.min.js --out DIR

DIR is the web build (`dx bundle --platform web --release`). It is served on
127.0.0.1 with every unknown path answered by index.html, as the router needs,
and each page in PAGES is opened at each width in SIZES with headless Chrome.

Written to --out: a screenshot of what a person sees first, a second one of
the whole page when it scrolls, report.json, and report.md, which also goes to
the job's summary.

A page fails when it:

- has no heading, so it did not render;
- does not say "Sample data" (I1 in docs/components/mission-control.md);
- logs an error, which is also where a Rust panic shows;
- is wider than the screen, unless KNOWN_WIDE lists it.

axe-core's WCAG 2.2 A and AA rules run on every page too. A rule that breaks
fails the run unless KNOWN_RULES lists it. Both lists name the issue that will
fix each entry, and an entry that is fixed has to leave its list.

Chrome is driven through ChromeDriver's HTTP interface, so this needs nothing
outside the standard library. Both come with the runner's image.
"""
import argparse
import base64
import contextlib
import functools
import http.server
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

# (route in src/main.rs, address, screenshot name). A test holds the first
# column to the router, so a new route needs a line here.
PAGES = [
    ("/", "/", "overview"),
    ("/cluster", "/cluster", "cluster"),
    ("/capacity", "/capacity", "capacity"),
    ("/workloads", "/workloads", "workloads"),
    ("/why", "/why", "why"),
    ("/run", "/run", "run"),
    ("/run/:noun", "/run/vm", "run-vm"),
    ("/stats", "/stats", "stats"),
    ("/machines?:view", "/machines", "machines"),
    ("/machines/:id", "/machines/worker-1", "machine"),
    ("/machines/:id", "/machines/worker-2", "machine-lost"),
    ("/machines/:id", "/machines/no-such-machine", "machine-unknown"),
    ("/r/:noun", "/r/vm", "vms"),
    ("/r/:noun", "/r/volume", "volumes"),
    ("/r/:noun", "/r/network", "networks"),
    ("/r/:noun/:name", "/r/vm/build-runner", "vm"),
    ("/r/:noun/:name", "/r/volume/win-test-root", "volume"),
    ("/r/:noun/:name", "/r/vm/no-such-vm", "vm-unknown"),
    ("/access", "/access", "access"),
    ("/audit", "/audit", "audit"),
]

# A laptop, a small window beside something else, and a phone.
SIZES = [(1440, 900), (1024, 768), (390, 844)]

# What is wrong today, each with the issue that will fix it: axe rules by page,
# and pages wider than the screen by width. "*" is every page, for a fault in
# what surrounds them.
KNOWN_RULES = dict.fromkeys([
    ("aria-required-children", "*"), ("html-has-lang", "*"), ("link-in-text-block", "*"), ("listitem", "*"),
    ("scrollable-region-focusable", "capacity"), ("scrollable-region-focusable", "stats"),
    ("scrollable-region-focusable", "workloads"), ("target-size", "cluster")], "#485")
KNOWN_WIDE = dict.fromkeys([("access", 1024), ("access", 390), ("audit", 390), ("stats", 390), ("vm", 390)], "#485")

AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]

# Tallest screenshot Chrome will reliably make.
MAX_HEIGHT = 12000

# What a page has to show before it counts as drawn.
READY = """
const h = document.querySelector('h1');
return !!(h && h.textContent.trim()) && document.fonts.status === 'loaded'
  && [...document.images].every((i) => i.complete);
"""

LOOK = """
// The screen's width: a phone's innerWidth grows with a page that is too wide.
const screen = arguments[0];
// The closed drawer is drawn beside the screen, so having a size is not enough.
const shown = (e) => {
  const r = e.getBoundingClientRect();
  return r.width > 0 && r.height > 0 && r.right > 0 && r.left < screen;
};
const doc = document.scrollingElement;
const page = document.querySelector('.page');
// Above phone size the page scrolls in its own box, which hides a page that is
// too wide from the document's width.
const over = Math.max(doc.scrollWidth - screen, page ? page.scrollWidth - page.clientWidth : 0);
const edge = page && page.scrollWidth > page.clientWidth ? page.getBoundingClientRect().right : screen;
const wide = [];
if (over > 0) {
  for (const e of document.querySelectorAll('body *')) {
    if (e.getBoundingClientRect().right > edge + 1 && wide.length < 5) {
      wide.push(e.tagName.toLowerCase() + (e.classList.length ? '.' + [...e.classList].join('.') : ''));
    }
  }
}
const inner = page ? page.scrollHeight - page.clientHeight : 0;
return {
  heading: (document.querySelector('h1')?.textContent || '').trim(),
  sample: [...document.querySelectorAll('.chip')].some((c) => c.textContent.trim() === 'Sample data' && shown(c)),
  over,
  wide,
  height: Math.max(doc.scrollHeight, window.innerHeight + inner),
};
"""

AXE = """
const done = arguments[arguments.length - 1];
axe.run(document, { runOnly: { type: 'tag', values: arguments[0] }, resultTypes: ['violations'] })
  .then((r) => done({ violations: r.violations.map((v) => ({
    id: v.id, impact: v.impact, help: v.help,
    nodes: v.nodes.map((n) => ({ target: n.html.slice(0, 160), why: (n.failureSummary || '').split('\\n').slice(1).join(' ').trim() })),
  })) }), (e) => done({ error: String(e) }));
"""


class Site(http.server.SimpleHTTPRequestHandler):
    """The web build's files, and index.html for every address that is not one."""

    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".wasm": "application/wasm",
                      ".js": "text/javascript", ".woff2": "font/woff2"}

    def send_head(self):
        if not os.path.isfile(self.translate_path(self.path)):
            if self.path.startswith("/assets/"):
                self.send_error(404)
                return None
            self.path = "/index.html"
        return super().send_head()

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def serve(root: pathlib.Path):
    """The site's address while the block runs."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Site, directory=str(root)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


class Browser:
    """One headless Chrome, through ChromeDriver."""

    def __init__(self, driver_url: str):
        self.url = driver_url
        self.session = None
        value = self.call("POST", "/session", {"capabilities": {"alwaysMatch": {
            "browserName": "chrome",
            "goog:chromeOptions": {"args": ["--headless=new", "--hide-scrollbars", "--force-color-profile=srgb"]},
            "goog:loggingPrefs": {"browser": "ALL"},
            "timeouts": {"script": 60000, "pageLoad": 60000},
        }}})
        self.session = value["sessionId"]

    def call(self, method: str, path: str, body=None):
        prefix = f"/session/{self.session}" if self.session else ""
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.url + prefix + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.load(r)["value"]
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"ChromeDriver: {e.read().decode(errors='replace')[:600]}") from None

    def cdp(self, cmd: str, **params):
        return self.call("POST", "/goog/cdp/execute", {"cmd": cmd, "params": params})

    def run(self, script: str, *args, wait: bool = False):
        return self.call("POST", "/execute/" + ("async" if wait else "sync"), {"script": script, "args": list(args)})

    def size(self, width: int, height: int):
        self.cdp("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1,
                 mobile=width < 720)

    def shot(self, path: pathlib.Path):
        path.write_bytes(base64.b64decode(self.cdp("Page.captureScreenshot", format="png")["data"]))

    def errors(self) -> list[str]:
        """What the page logged as an error since the last call."""
        return [e["message"] for e in self.call("POST", "/se/log", {"type": "browser"}) if e["level"] == "SEVERE"]

    def close(self):
        with contextlib.suppress(Exception):
            self.call("DELETE", "")


@contextlib.contextmanager
def chrome():
    """A Browser while the block runs; ChromeDriver from CHROMEWEBDRIVER or the path."""
    driver = shutil.which("chromedriver", path=os.environ.get("CHROMEWEBDRIVER")) or shutil.which("chromedriver")
    if not driver:
        raise SystemExit("mission_control_pages: no chromedriver")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen([driver, f"--port={port}"], stdout=subprocess.DEVNULL)
    browser = None
    try:
        for _ in range(100):
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            time.sleep(0.1)
        browser = Browser(f"http://127.0.0.1:{port}")
        yield browser
    finally:
        if browser:
            browser.close()
        proc.terminate()
        proc.wait(timeout=20)


def problems(look: dict, errors: list[str]) -> list[str]:
    """What fails the page whatever its width, from what LOOK and the console say."""
    out = []
    if not look["heading"]:
        out.append("no heading: the page did not render")
    if not look["sample"]:
        out.append('no visible "Sample data" chip (I1)')
    return out + [f"console: {e[:400]}" for e in errors]


def visit(browser: Browser, base: str, axe: str, page: tuple, size: tuple, out: pathlib.Path) -> dict:
    _, address, name = page
    width, height = size
    browser.size(width, height)
    browser.errors()
    browser.call("POST", "/url", {"url": base + address})
    deadline = time.monotonic() + 20
    while not (ready := browser.run(READY)) and time.monotonic() < deadline:
        time.sleep(0.1)
    time.sleep(0.3)  # for transitions to end
    folder = out / str(width)
    folder.mkdir(parents=True, exist_ok=True)
    browser.shot(folder / f"{name}.png")
    look = browser.run(LOOK, width)
    if look["height"] > height:
        browser.size(width, min(look["height"], MAX_HEIGHT))
        time.sleep(0.2)
        browser.shot(folder / f"{name}-whole.png")
        browser.size(width, height)
    browser.run(axe + "\n;window.axe = axe;")
    found = browser.run(AXE, AXE_TAGS, wait=True)
    bad = problems(look, browser.errors())
    if not ready:
        bad.append("not ready after 20 s: the heading, a font or an image is missing")
    if "error" in found:
        bad.append(f"axe: {found['error']}")
    return {"page": name, "address": address, "width": width, "heading": look["heading"], "problems": bad,
            "wide": f"{look['over']} px too wide: {', '.join(look['wide'])}" if look["over"] > 0 else "",
            "axe": found.get("violations", [])}


def by_rule(results: list[dict]) -> dict[str, dict]:
    """The axe violations grouped by rule: how many elements, on which pages, and examples."""
    rules: dict[str, dict] = {}
    for r in results:
        for v in r["axe"]:
            rule = rules.setdefault(v["id"], {"impact": v["impact"], "help": v["help"], "nodes": 0, "pages": [], "examples": []})
            rule["nodes"] += len(v["nodes"])
            rule["pages"].append(f"{r['page']}@{r['width']}")
            for n in v["nodes"]:
                if n["target"] not in [e["target"] for e in rule["examples"]] and len(rule["examples"]) < 5:
                    rule["examples"].append(n)
    return rules


def cell(text: str) -> str:
    return re.sub(r"\s+", " ", text).replace("|", "\\|").replace("<", "&lt;")


def report(results: list[dict], known_rules: dict, known_wide: dict) -> tuple[str, bool]:
    """The report as Markdown, and whether nothing is wrong but what is known."""
    rules = by_rule(results)
    broken = {(v["id"], r["page"]) for r in results for v in r["axe"]}
    unknown = sorted((i, p) for i, p in broken if (i, p) not in known_rules and (i, "*") not in known_rules)
    wide = {(r["page"], r["width"]): r["wide"] for r in results if r["wide"]}
    problems = [(r["page"], r["width"], p, "no") for r in results for p in r["problems"]]
    problems += [(*view, text, known_wide.get(view, "no")) for view, text in wide.items()]
    fixed = [f"{i} on {p}" for i, p in known_rules if not (i in rules if p == "*" else (i, p) in broken)]
    fixed += [f"{p} at {w}" for p, w in known_wide if (p, w) not in wide]
    new = sum(p[3] == "no" for p in problems) + len(unknown)
    lines = ["## Mission control pages", "",
             f"{len(results)} views of {len({r['page'] for r in results})} pages: {len(problems)} problems and "
             f"{len(rules)} broken accessibility rules, {new} of them new."]
    if problems:
        lines += ["", "| Page | Width | Problem | Known |", "|---|---|---|---|"]
        lines += [f"| {page} | {width} | {cell(text)} | {known} |" for page, width, text, known in problems]
    if rules:
        lines += ["", "| Rule | Impact | Elements | Views | What it says | New on | For example |", "|---|---|---|---|---|---|---|"]
        for i, v in sorted(rules.items(), key=lambda kv: -kv[1]["nodes"]):
            example = "; ".join(f"{e['target']}: {e['why']}" for e in v["examples"][:2])
            lines.append(f"| {i} | {v['impact']} | {v['nodes']} | {len(v['pages'])} | {cell(v['help'])} | "
                         f"{', '.join(p for rule, p in unknown if rule == i) or 'none'} | {cell(example)[:500]} |")
    if fixed:
        lines += ["", f"Fixed, so take them out of the known lists: {', '.join(fixed)}."]
    return "\n".join(lines) + "\n", not (new or fixed)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--site", required=True, type=pathlib.Path)
    ap.add_argument("--axe", required=True, type=pathlib.Path)
    ap.add_argument("--out", required=True, type=pathlib.Path)
    args = ap.parse_args()
    if not (args.site / "index.html").is_file():
        raise SystemExit(f"mission_control_pages: no index.html in {args.site}")
    axe = args.axe.read_text(encoding="utf-8")
    args.out.mkdir(parents=True, exist_ok=True)
    results = []
    with serve(args.site) as base, chrome() as browser:
        for size in SIZES:
            for page in PAGES:
                result = visit(browser, base, axe, page, size, args.out)
                results.append(result)
                print(f"{size[0]:>5} {result['address']:<28} {'; '.join(filter(None, [*result['problems'], result['wide']])) or 'ok'}", flush=True)
    text, ok = report(results, KNOWN_RULES, KNOWN_WIDE)
    (args.out / "report.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    (args.out / "report.md").write_text(text, encoding="utf-8")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as f:
            f.write(text)
    print(text)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
