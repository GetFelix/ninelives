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
- is wider than the screen.

axe-core's WCAG 2.2 A and AA rules run on every page too. A rule that fails is
an error unless KNOWN lists it with the issue that will fix it.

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

# axe rules that fail today, each with the issue that will fix it.
KNOWN: dict[str, str] = {}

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
const shown = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
const doc = document.scrollingElement;
const page = document.querySelector('.page');
const wide = [];
if (doc.scrollWidth > window.innerWidth) {
  for (const e of document.querySelectorAll('body *')) {
    if (e.getBoundingClientRect().right > window.innerWidth + 1 && wide.length < 5) {
      wide.push(e.tagName.toLowerCase() + (e.classList.length ? '.' + [...e.classList].join('.') : ''));
    }
  }
}
const inner = page ? page.scrollHeight - page.clientHeight : 0;
return {
  heading: (document.querySelector('h1')?.textContent || '').trim(),
  sample: [...document.querySelectorAll('.chip')].some((c) => c.textContent.trim() === 'Sample data' && shown(c)),
  width: doc.scrollWidth,
  wide,
  height: Math.max(doc.scrollHeight, window.innerHeight + inner),
};
"""

AXE = """
const done = arguments[arguments.length - 1];
axe.run(document, { runOnly: { type: 'tag', values: arguments[0] }, resultTypes: ['violations'] })
  .then((r) => done({ violations: r.violations.map((v) => ({
    id: v.id, impact: v.impact, help: v.help,
    nodes: v.nodes.map((n) => ({ target: n.target.join(' '), why: (n.failureSummary || '').split('\\n').slice(1).join(' ').trim() })),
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


def problems(look: dict, errors: list[str], width: int) -> list[str]:
    """What fails the page, from what LOOK and the console say."""
    out = []
    if not look["heading"]:
        out.append("no heading: the page did not render")
    if not look["sample"]:
        out.append('no visible "Sample data" chip (I1)')
    if look["width"] > width:
        out.append(f"{look['width']} px wide on a {width} px screen: {', '.join(look['wide']) or 'unknown element'}")
    return out + [f"console: {e[:400]}" for e in errors]


def visit(browser: Browser, base: str, axe: str, page: tuple, size: tuple, out: pathlib.Path) -> dict:
    _, address, name = page
    width, height = size
    browser.size(width, height)
    browser.errors()
    browser.call("POST", "/url", {"url": base + address})
    deadline = time.monotonic() + 20
    while not browser.run(READY) and time.monotonic() < deadline:
        time.sleep(0.1)
    time.sleep(0.3)  # for transitions to end
    folder = out / str(width)
    folder.mkdir(parents=True, exist_ok=True)
    browser.shot(folder / f"{name}.png")
    look = browser.run(LOOK)
    if look["height"] > height:
        browser.size(width, min(look["height"], MAX_HEIGHT))
        time.sleep(0.2)
        browser.shot(folder / f"{name}-whole.png")
        browser.size(width, height)
    browser.run(axe + "\n;window.axe = axe;")
    found = browser.run(AXE, AXE_TAGS, wait=True)
    bad = problems(look, browser.errors(), width)
    if "error" in found:
        bad.append(f"axe: {found['error']}")
    return {"page": name, "address": address, "width": width, "heading": look["heading"], "problems": bad,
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


def report(results: list[dict], known: dict[str, str]) -> tuple[str, bool]:
    """The report as Markdown, and whether every page passes."""
    rules = by_rule(results)
    failing = [r for r in results if r["problems"]]
    new = [i for i in rules if i not in known]
    fixed = [i for i in known if i not in rules]
    lines = ["## Mission control pages", "",
             f"{len(results)} views of {len({r['page'] for r in results})} pages; {len(failing)} with a problem, "
             f"{len(rules)} accessibility rules broken, {len(new)} of them not known."]
    if failing:
        lines += ["", "| Page | Width | Problem |", "|---|---|---|"]
        lines += [f"| {r['page']} | {r['width']} | {cell(p)} |" for r in failing for p in r["problems"]]
    if rules:
        lines += ["", "| Rule | Impact | Elements | Pages | What it says | Known | For example |", "|---|---|---|---|---|---|---|"]
        for i, v in sorted(rules.items(), key=lambda kv: -kv[1]["nodes"]):
            example = "; ".join(f"{e['target']}: {e['why']}" for e in v["examples"][:2])
            lines.append(f"| {i} | {v['impact']} | {v['nodes']} | {len(v['pages'])} | {cell(v['help'])} | "
                         f"{known.get(i, 'no')} | {cell(example)[:500]} |")
    if fixed:
        lines += ["", f"No longer broken, so take them out of KNOWN: {', '.join(fixed)}."]
    return "\n".join(lines) + "\n", not (failing or new or fixed)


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
                print(f"{size[0]:>5} {result['address']:<28} {'; '.join(result['problems']) or 'ok'}", flush=True)
    text, ok = report(results, KNOWN)
    (args.out / "report.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    (args.out / "report.md").write_text(text, encoding="utf-8")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as f:
            f.write(text)
    print(text)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
