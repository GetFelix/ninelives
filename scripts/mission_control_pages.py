#!/usr/bin/env python3
"""Open every mission control page in a browser and say what is wrong with it.

  mission_control_pages.py --site DIR --csp csp.txt --axe axe.min.js --out DIR

DIR is the web build (`dx bundle --platform web --release`). It is served on
127.0.0.1 with every unknown path answered by index.html, as the router needs,
under the content security policy a host has to send (decision 0020). Chrome
logs what the policy refuses as an error, so that fails the page. Each page in PAGES is opened at each width in SIZES with headless Chrome.

Then the parts that reach outside Dioxus are used as a person would: the keys,
a press on Cluster's timeline, the tabs above a page with the way back, a
redirect, and an export saved from Audit. On a phone, the button that opens the
drawer. Last, the sample at a large cluster's size (`?state=big`) is timed.

Then the Tab key goes through every page at the widest size, as somebody
without a mouse does. A page fails when a control is never reached, when the
focus lands on something that cannot be seen or shows no mark of it, or when
something answers only to the mouse.

Written to --out: a screenshot of what a person sees first, a second one of
the whole page when it scrolls, report.json, and report.md, which also goes to
the job's summary.

A page fails when it:

- has no heading, so it did not render;
- does not say "Sample data" (I1 in docs/components/mission-control.md);
- logs an error, which is also where a Rust panic shows;
- is wider than the screen, unless KNOWN_WIDE lists it;
- has a box that cuts off what does not fit, with no way to scroll to it;
- marks another tab or another entry of the sidebar than TABS and ENTRY_OF say;
- is the whole sample, wider than a phone, and has an entry of the sidebar
  outside the window;
- is shown in one state of its reads (`?state=`) and still has text only the
  whole sample may show, or says it is live when that state is not;
- at a large cluster's size, holds too many elements or is slow to show or to
  answer a press (MAX_ELEMENTS, MAX_READY_MS, MAX_PRESS_MS).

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

# (route or redirect in src/main.rs, address, screenshot name). A test holds the
# first column to the router, so a new route needs a line here.
PAGES = [
    ("/", "/", "overview"),
    ("/waiting", "/waiting", "waiting"),
    ("/cluster", "/cluster", "cluster"),
    ("/capacity", "/capacity", "capacity"),
    ("/programs", "/programs", "programs"),
    ("/programs/:name", "/programs/temp-alerts", "program"),
    ("/apps", "/apps", "apps"),
    ("/apps/:name", "/apps/vault", "app"),
    ("/apps/:name", "/apps/no-such-app", "app-unknown"),
    ("/connections?:from", "/connections", "connections"),
    ("/connections?:from", "/connections?from=orders-fold", "connections-connect"),
    ("/connections?:from", "/connections?state=ready", "connections-ready"),
    ("/connections?:from", "/connections?state=empty", "connections-empty"),
    ("/connections?:from", "/connections?state=failed", "connections-failed"),
    # Redirects to it, with what may follow an address.
    ("/workloads", "/workloads?state=ready", "programs-redirected"),
    ("/library?:find", "/library", "library"),
    ("/library?:find", "/library?find=in-routing", "library-category"),
    # "alert", and "alert" in a category that has none.
    ("/library?:find", "/library?find=q-616c657274", "library-search"),
    ("/library?:find", "/library?find=q-616c657274_in-routing", "library-none"),
    ("/library/:publisher/:name", "/library/getfelix/threshold-alert", "library-entry"),
    ("/library/:publisher/:name", "/library/getfelix/no-such-entry", "library-unknown"),
    ("/library/:publisher/:name/start?:from&:like", "/library/getfelix/threshold-alert/start", "start"),
    ("/library/:publisher/:name/start?:from&:like", "/library/getfelix/check-records/start", "start-json"),
    ("/library/:publisher/:name/start?:from&:like", "/library/getfelix/no-such-entry/start", "start-unknown"),
    # Fed by another program, and a second one of one that runs.
    ("/library/:publisher/:name/start?:from&:like", "/library/getfelix/threshold-alert/start?from=/proc/orders-fold/summary", "start-from"),
    ("/library/:publisher/:name/start?:from&:like", "/library/getfelix/latest-value/start?from=/proc/ingest-sensors/readings&like=billing-fold", "start-like"),
    # What a look at a cluster finds, and what becomes of a request
    # (src/start.rs).
    ("/library/:publisher/:name/start?:from&:like", "/library/getfelix/threshold-alert/start?state=start-ready", "start-ready"),
    ("/library/:publisher/:name/start?:from&:like", "/library/getfelix/threshold-alert/start?state=start-missing", "start-missing"),
    ("/library/:publisher/:name/start?:from&:like", "/library/getfelix/threshold-alert/start?state=start-failed", "start-failed"),
    ("/library/:publisher/:name/start?:from&:like", "/library/getfelix/threshold-alert/start?state=start-asking", "start-asking"),
    ("/library/:publisher/:name/start?:from&:like", "/library/getfelix/threshold-alert/start?state=start-refused", "start-refused"),
    ("/library/:publisher/:name/start?:from&:like", "/library/getfelix/threshold-alert/start?state=start-maybe", "start-maybe"),
    ("/library/:publisher/:name/start?:from&:like", "/library/getfelix/threshold-alert/start?state=start-accepted", "start-accepted"),
    ("/why?:from", "/why", "why"),
    ("/why?:from", "/why?from=/proc/temp-stats@20511", "why-record"),
    ("/run", "/run", "run"),
    # The form that runs one's own module, and what becomes of it (src/run.rs).
    ("/run", "/run?state=run-looking", "run-looking-own"),
    ("/run", "/run?state=run-ready", "run-checked-own"),
    ("/run", "/run?state=run-missing", "run-missing-own"),
    ("/run", "/run?state=run-failed", "run-failed-own"),
    ("/run", "/run?state=run-asking", "run-asking-own"),
    ("/run", "/run?state=run-refused", "run-refused-own"),
    ("/run", "/run?state=run-maybe", "run-maybe-own"),
    ("/run", "/run?state=run-denied", "run-denied-own"),
    ("/run", "/run?state=run-accepted", "run-accepted-own"),
    ("/run/:noun", "/run/vm", "run-vm"),
    ("/run/:noun", "/run/volume", "run-volume"),
    ("/run/:noun", "/run/network", "run-network"),
    ("/run/:noun", "/run/vm?state=ready", "run-vm-ready"),
    ("/run/:noun", "/run/volume?state=ready", "run-volume-ready"),
    ("/run/:noun", "/run/network?state=ready", "run-network-ready"),
    ("/run/vm/template/:template", "/run/vm/template/debian-13", "run-vm-template"),
    ("/run/vm/template/:template", "/run/vm/template/debian-13?state=ready", "run-vm-template-ready"),
    ("/activity", "/activity", "activity"),
    ("/stats", "/stats", "stats"),
    ("/machines?:view", "/machines", "machines"),
    ("/machines/:id", "/machines/worker-1", "machine"),
    ("/machines/:id", "/machines/worker-2", "machine-lost"),
    ("/machines/:id", "/machines/no-such-machine", "machine-unknown"),
    ("/r/:noun", "/r/vm", "vms"),
    ("/r/:noun", "/r/volume", "volumes"),
    ("/r/:noun", "/r/network", "networks"),
    ("/r/:noun/:name", "/r/vm/build-runner", "vm"),
    ("/r/:noun/:name", "/r/volume/pgdata", "volume"),
    ("/r/:noun/:name", "/r/volume/old-wiki", "volume-free"),
    ("/r/:noun/:name", "/r/volume/archive", "volume-not-placed"),
    ("/r/:noun/:name", "/r/volume/scratch", "volume-detaching"),
    ("/r/:noun/:name", "/r/volume/ci-cache-disk1", "volume-machine-down"),
    ("/r/:noun/:name", "/r/network/lab", "network"),
    ("/r/:noun/:name", "/r/network/office", "network-lan"),
    ("/r/:noun/:name", "/r/network/plant", "network-cut-off"),
    ("/r/:noun/:name", "/r/network/shop", "network-tunnel"),
    ("/r/:noun/:name", "/r/vm/no-such-vm", "vm-unknown"),
    ("/names/:..path", "/names", "names"),
    ("/names/:..path", "/names/plant/temperature", "names-directory"),
    ("/names/:..path", "/names/plant/line-4/vision", "names-name"),
    ("/names/:..path", "/names/node", "names-machines"),
    ("/names/:..path", "/names/svc/no-such", "names-unknown"),
    ("/names/:..path", "/names/node/worker-2", "names-lost-machine"),
    ("/access", "/access", "access"),
    ("/audit", "/audit", "audit"),
    # What a cluster can fill, in each state a read can be in (src/feed.rs).
    ("/", "/?state=ready", "overview-ready"),
    ("/", "/?state=loading", "overview-loading"),
    ("/", "/?state=stale", "overview-stale"),
    ("/", "/?state=refused", "overview-refused"),
    ("/programs", "/programs?state=ready", "programs-ready"),
    ("/programs", "/programs?state=empty", "programs-empty"),
    ("/programs", "/programs?state=stale", "programs-stale"),
    ("/programs", "/programs?state=failed", "programs-failed"),
    ("/programs/:name", "/programs/orders-fold?state=ready", "program-ready"),
    ("/programs/:name", "/programs/no-such-program?state=ready", "program-ready-unknown"),
    ("/apps", "/apps?state=ready", "apps-ready"),
    ("/apps", "/apps?state=empty", "apps-empty"),
    ("/apps", "/apps?state=stale", "apps-stale"),
    ("/apps", "/apps?state=failed", "apps-failed"),
    ("/apps/:name", "/apps/vault?state=ready", "app-ready"),
    ("/apps/:name", "/apps/no-such-app?state=ready", "app-ready-unknown"),
    ("/machines?:view", "/machines?state=ready", "machines-ready"),
    ("/machines?:view", "/machines?state=empty", "machines-empty"),
    ("/machines?:view", "/machines?state=loading", "machines-loading"),
    ("/machines?:view", "/machines?state=stale", "machines-stale"),
    ("/machines?:view", "/machines?state=refused", "machines-refused"),
    ("/machines?:view", "/machines?state=failed", "machines-failed"),
    ("/machines/:id", "/machines/worker-3?state=ready", "machine-ready"),
    ("/machines/:id", "/machines/worker-2?state=ready", "machine-ready-lost"),
    ("/machines/:id", "/machines/no-such-machine?state=ready", "machine-ready-unknown"),
    ("/machines/:id", "/machines/worker-3?state=empty", "machine-empty"),
    ("/machines/:id", "/machines/worker-3?state=loading", "machine-loading"),
    ("/machines/:id", "/machines/worker-3?state=stale", "machine-stale"),
    ("/machines/:id", "/machines/worker-3?state=refused", "machine-refused"),
    ("/machines/:id", "/machines/worker-3?state=failed", "machine-failed"),
    ("/cluster", "/cluster?state=ready", "cluster-ready"),
    ("/cluster", "/cluster?state=empty", "cluster-empty"),
    ("/capacity", "/capacity?state=ready", "capacity-ready"),
    ("/capacity", "/capacity?state=empty", "capacity-empty"),
    ("/stats", "/stats?state=ready", "stats-ready"),
    ("/stats", "/stats?state=empty", "stats-empty"),
    ("/access", "/access?state=ready", "access-not-yet"),
    ("/r/:noun", "/r/volume?state=ready", "volumes-ready"),
    ("/r/:noun", "/r/volume?state=empty", "volumes-empty"),
    ("/r/:noun", "/r/volume?state=loading", "volumes-loading"),
    ("/r/:noun", "/r/volume?state=stale", "volumes-stale"),
    ("/r/:noun", "/r/volume?state=refused", "volumes-refused"),
    ("/r/:noun", "/r/volume?state=failed", "volumes-failed"),
    ("/r/:noun/:name", "/r/volume/ledger?state=ready", "volume-ready"),
    ("/r/:noun/:name", "/r/volume/reports?state=ready", "volume-ready-free"),
    ("/r/:noun/:name", "/r/volume/cold-store?state=ready", "volume-ready-not-placed"),
    ("/r/:noun/:name", "/r/volume/ci-data?state=ready", "volume-ready-machine-down"),
    ("/r/:noun/:name", "/r/volume/photos?state=ready", "volume-ready-problem"),
    ("/r/:noun/:name", "/r/volume/attic?state=ready", "volume-ready-deleting"),
    ("/r/:noun/:name", "/r/volume/mail?state=ready", "volume-ready-unreadable"),
    ("/r/:noun/:name", "/r/volume/no-such-volume?state=ready", "volume-ready-unknown"),
    ("/r/:noun/:name", "/r/volume/ledger?state=empty", "volume-empty"),
    ("/r/:noun/:name", "/r/volume/ledger?state=loading", "volume-loading"),
    ("/r/:noun/:name", "/r/volume/ledger?state=stale", "volume-stale"),
    ("/r/:noun/:name", "/r/volume/ledger?state=refused", "volume-refused"),
    ("/r/:noun/:name", "/r/volume/ledger?state=failed", "volume-failed"),
    ("/r/:noun", "/r/vm?state=ready", "vms-ready"),
    ("/r/:noun", "/r/vm?state=empty", "vms-empty"),
    ("/r/:noun", "/r/vm?state=loading", "vms-loading"),
    ("/r/:noun", "/r/vm?state=stale", "vms-stale"),
    ("/r/:noun", "/r/vm?state=refused", "vms-refused"),
    ("/r/:noun", "/r/vm?state=failed", "vms-failed"),
    ("/r/:noun/:name", "/r/vm/db?state=ready", "vm-ready"),
    ("/r/:noun/:name", "/r/vm/ci?state=ready", "vm-ready-machine-down"),
    ("/r/:noun/:name", "/r/vm/files?state=ready", "vm-ready-problem"),
    ("/r/:noun/:name", "/r/vm/batch?state=ready", "vm-ready-stopped"),
    ("/r/:noun/:name", "/r/vm/legacy?state=ready", "vm-ready-unreadable"),
    ("/r/:noun/:name", "/r/vm/no-such-vm?state=ready", "vm-ready-unknown"),
    ("/r/:noun/:name", "/r/vm/db?state=empty", "vm-empty"),
    ("/r/:noun/:name", "/r/vm/db?state=loading", "vm-loading"),
    ("/r/:noun/:name", "/r/vm/db?state=stale", "vm-stale"),
    ("/r/:noun/:name", "/r/vm/db?state=refused", "vm-refused"),
    ("/r/:noun/:name", "/r/vm/db?state=failed", "vm-failed"),
    ("/r/:noun", "/r/network?state=ready", "networks-ready"),
    ("/r/:noun", "/r/network?state=empty", "networks-empty"),
    ("/r/:noun", "/r/network?state=loading", "networks-loading"),
    ("/r/:noun", "/r/network?state=stale", "networks-stale"),
    ("/r/:noun", "/r/network?state=refused", "networks-refused"),
    ("/r/:noun", "/r/network?state=failed", "networks-failed"),
    ("/r/:noun/:name", "/r/network/backend?state=ready", "network-ready"),
    ("/r/:noun/:name", "/r/network/house?state=ready", "network-ready-lan"),
    ("/r/:noun/:name", "/r/network/vault?state=ready", "network-ready-tunnel"),
    ("/r/:noun/:name", "/r/network/older?state=ready", "network-ready-unreadable"),
    ("/r/:noun/:name", "/r/network/no-such-network?state=ready", "network-ready-unknown"),
    ("/r/:noun/:name", "/r/network/backend?state=empty", "network-empty"),
    ("/r/:noun/:name", "/r/network/backend?state=loading", "network-loading"),
    ("/r/:noun/:name", "/r/network/backend?state=stale", "network-stale"),
    ("/r/:noun/:name", "/r/network/backend?state=refused", "network-refused"),
    ("/r/:noun/:name", "/r/network/backend?state=failed", "network-failed"),
    ("/library?:find", "/library?state=ready", "library-ready"),
    ("/run", "/run?state=ready", "run-ready"),
    ("/activity", "/activity?state=ready", "activity-ready"),
    ("/activity", "/activity?state=empty", "activity-empty"),
    ("/activity", "/activity?state=refused", "activity-refused"),
    ("/why?:from", "/why?state=ready", "why-start"),
    ("/why?:from", "/why?from=/proc/temp-alerts@9412&state=ready", "why-ready"),
    ("/why?:from", "/why?from=/proc/no-such@1&state=ready", "why-unknown"),
    ("/names/:..path", "/names?state=ready", "names-ready"),
    # A cluster with no name service.
    ("/names/:..path", "/names?state=empty", "names-not-running"),
    ("/names/:..path", "/names/svc?state=stale", "names-stale"),
    ("/names/:..path", "/names/svc?state=refused", "names-refused"),
    # The desktop app's first screen, with two settings at fault.
    ("/", "/?state=connect", "connect"),
]

# The routes that share an entry of the sidebar (src/nav.rs): the entry, and the
# tab marked as the page shown. No other route has a row of tabs above it.
TABS = {
    "/machines?:view": ("Machines", "Machines"),
    "/cluster": ("Machines", "Cluster"),
    "/capacity": ("Machines", "Capacity"),
    "/activity": ("Activity", "Requests"),
    "/why?:from": ("Activity", "Why"),
    "/audit": ("Activity", "Audit"),
}

# The entry of the sidebar marked on every other page (src/nav.rs). The tree of
# names marks its own rows, and no entry.
ENTRY_OF = {
    "/": "Overview",
    "/waiting": "Waiting for you",
    "/programs": "Programs",
    "/programs/:name": "Programs",
    "/apps": "Apps",
    "/apps/:name": "Apps",
    "/workloads": "Programs",
    "/connections?:from": "Connections",
    "/library?:find": "Library",
    "/library/:publisher/:name": "Library",
    "/library/:publisher/:name/start?:from&:like": "Library",
    "/run": "Run",
    "/run/:noun": "Run",
    "/run/vm/template/:template": "Run",
    "/machines/:id": "Machines",
    "/stats": "Stats",
    "/access": "Access",
    "/names/:..path": None,
}
# A plugin's resources have an entry for each noun.
NOUNS = {"vm": "Virtual machines", "volume": "Volumes", "network": "Networks"}

# A laptop, a small window beside something else, and a phone.
SIZES = [(1440, 900), (1024, 768), (390, 844)]

# What is wrong and has to wait, each with the issue that will fix it: axe rules
# by (rule, page), and pages wider than the screen by (page, width). The page
# "*" is every page, for a fault in what surrounds them.
KNOWN_RULES: dict[tuple[str, str], str] = {}
KNOWN_WIDE: dict[tuple[str, int], str] = {}

AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]

# Tallest screenshot Chrome will reliably make.
MAX_HEIGHT = 12000

# At 500 machines and 5,000 programs.
# Lists are cut, so the document stays this small; a list drawn whole does not.
MAX_ELEMENTS = 4000
# A runner downloads nothing over a network, so more than this is the app's own work.
MAX_READY_MS = 5000
# Longer than this and a press feels stuck.
MAX_PRESS_MS = 500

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
  return r.width > 0 && r.height > 0 && r.right > 0 && r.left < screen
    && e.checkVisibility({ opacityProperty: true, visibilityProperty: true });
};
const name = (e) => e.tagName.toLowerCase() + (e.classList.length ? '.' + [...e.classList].join('.') : '');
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
      wide.push(name(e));
    }
  }
}
// A box that hides what does not fit cuts it off where nobody can scroll to
// it. Text that ends in an ellipsis, and text only a screen reader gets, are
// meant to be cut, and a field scrolls with its cursor. What CSS draws around
// the content, such as a glow, is not content.
// scrollWidth counts what CSS draws too, so the content is measured as well:
// every box and text inside, down to the next box that clips or scrolls.
const cutBy = (e) => {
  const line = document.createRange();
  let right = -Infinity;
  const measure = (box) => {
    for (const n of box.childNodes) {
      if (n.nodeType === Node.TEXT_NODE && n.data.trim()) {
        line.selectNodeContents(n);
        right = Math.max(right, line.getBoundingClientRect().right);
      } else if (n.nodeType === Node.ELEMENT_NODE) {
        right = Math.max(right, n.getBoundingClientRect().right);
        if (getComputedStyle(n).overflowX === 'visible') measure(n);
      }
    }
  };
  measure(e);
  return Math.min(right - e.getBoundingClientRect().right, e.scrollWidth - e.clientWidth);
};
const cut = [...document.querySelectorAll('body *')].filter((e) => {
  if (!(e instanceof HTMLElement) || e.closest('.sr') || e.matches('input, textarea, select')) return false;
  const s = getComputedStyle(e);
  return ['hidden', 'clip'].includes(s.overflowX) && s.textOverflow !== 'ellipsis' && cutBy(e) > 1;
}).slice(0, 5).map((e) => `${name(e)} by ${Math.round(cutBy(e))} px`);
const inner = page ? page.scrollHeight - page.clientHeight : 0;
const texts = (found) => [...document.querySelectorAll(found)].map((e) => e.textContent.trim());
return {
  entries: texts('.tree .nav a.on'),
  tabs: texts('.page-tabs a[aria-current="page"]'),
  tabsOn: texts('.page-tabs a.on'),
  heading: (document.querySelector('h1')?.textContent || '').trim(),
  sample: [...document.querySelectorAll('.chip')].some((c) => c.textContent.trim() === 'Sample data' && shown(c)),
  over,
  wide,
  cut,
  height: Math.max(doc.scrollHeight, window.innerHeight + inner),
};
"""

# Each entry of the sidebar, and whether all of it is inside the window.
ENTRIES = """
return [...document.querySelectorAll('.tree .nav a')].map((a) => {
  const r = a.getBoundingClientRect();
  return [a.textContent.trim(),
    r.height > 0 && r.top >= 0 && r.left >= 0 && r.bottom <= window.innerHeight && r.right <= window.innerWidth];
});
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
    """The web build's files, and index.html for every address that is not one,
    under the policy `csp`."""

    def __init__(self, *args, csp: str, **kwargs):
        self.csp = csp
        super().__init__(*args, **kwargs)

    def end_headers(self):
        self.send_header("Content-Security-Policy", self.csp)
        super().end_headers()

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
def serve(root: pathlib.Path, csp: str):
    """The site's address while the block runs."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Site, directory=str(root), csp=csp))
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

    def press(self, key: str, code: str, ctrl: bool = False):
        """Presses and releases a key, as the keyboard does."""
        text = {} if ctrl else {"text": "\r" if key == "Enter" else key}
        self.cdp("Input.dispatchKeyEvent", type="keyDown", key=key, code=code, modifiers=2 if ctrl else 0, **text)
        self.cdp("Input.dispatchKeyEvent", type="keyUp", key=key, code=code, modifiers=2 if ctrl else 0)

    def tab(self):
        """Moves the focus on, as the Tab key does."""
        key = {"key": "Tab", "code": "Tab", "windowsVirtualKeyCode": 9}
        self.cdp("Input.dispatchKeyEvent", type="rawKeyDown", **key)
        self.cdp("Input.dispatchKeyEvent", type="keyUp", **key)

    def click(self, x: float, y: float):
        for kind in ("mousePressed", "mouseReleased"):
            self.cdp("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", clickCount=1)

    def until(self, script: str, *args, seconds: float = 20) -> bool:
        """Whether `script` returns true within `seconds`."""
        deadline = time.monotonic() + seconds
        while not self.run(script, *args):
            if time.monotonic() > deadline:
                return False
            time.sleep(0.1)
        return True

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
    out += [f"cut off with no way to scroll to it: {c}" for c in look["cut"]]
    return out + [f"console: {e[:400]}" for e in errors]


def entry_due(route: str, address: str) -> str | None:
    """The sidebar's entry a page marks, or None for none."""
    if address == "/?state=connect":
        return None  # The first screen has no sidebar.
    if route in TABS:
        return TABS[route][0]
    if route.startswith("/r/"):
        return NOUNS[address.split("/")[2].split("?")[0]]
    return ENTRY_OF[route]


def nav_problems(route: str, address: str, look: dict) -> list[str]:
    """What is wrong with the tabs and the sidebar's entry marked on a page at
    `address`, from what LOOK says."""
    entry, tab = entry_due(route, address), TABS.get(route, (None, None))[1]
    out = []
    due = [tab] if tab else []
    for what in ("tabs", "tabsOn"):
        if look[what] != due:
            out.append(f"the tab marked as the page shown is {look[what]}, not {due}")
            break
    due = [entry] if entry else []
    if look["entries"] != due:
        out.append(f"the sidebar marks {look['entries']}, not {due}")
    return out


def outside(entries: list) -> list[str]:
    """What is wrong with where the sidebar's entries are, from what ENTRIES says."""
    if not entries:
        return ["the sidebar has no entries"]
    return [f"the sidebar's entry {name} is outside the window" for name, inside in entries if not inside]


# Text only the whole sample may show, and workloads that a list which was
# empty, refused or never read cannot name.
SAMPLE_ONLY = ["14:05:00", "REPLAY", "Effect time", "13:52", "CPU in use", "temp-alerts @",
               "pgdata", "192.168.1.", "build-runner"]
SAMPLE_WORKLOADS = ["temp-alerts", "cam-dedupe", "ingest-sensors", "line-4-vision"]


def state_problems(address: str, text: str, moment: str) -> list[str]:
    """What a page shown in one state of its reads (`?state=`) gives away of
    the sample, or claims to be current when it is not. `text` is all there is
    on the page, `moment` what a person sees on the top bar's button."""
    _, asked, state = re.split(r"([?&]state=|$)", address, maxsplit=1)
    # The first screen is not a view of a cluster.
    if not asked or state == "connect":
        return []
    # The Run form's states are drawn over the whole sample (src/run.rs).
    if state.startswith("run-"):
        return []
    # How a start stands, on a cluster that answers (src/start.rs).
    if state.startswith("start-"):
        state = "ready"
    wrong = [t for t in SAMPLE_ONLY if t in text]
    if state not in ("ready", "stale"):
        wrong += [t for t in SAMPLE_WORKLOADS if t in text]
    out = [f'shows "{t}", which only the sample has' for t in wrong]
    due = "LIVE" if state in ("ready", "empty") else "NOT LIVE"
    if moment.strip() != due:
        out.append(f'the top bar says "{moment.strip()}", not "{due}"')
    return out


def visit(browser: Browser, base: str, axe: str, page: tuple, size: tuple, out: pathlib.Path) -> dict:
    route, address, name = page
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
    bad = problems(look, browser.errors()) + nav_problems(route, address, look)
    bad += state_problems(address, browser.run("return document.querySelector('.console')?.textContent ?? '';"),
                          browser.run("return document.querySelector('.pos')?.innerText ?? '';"))
    # On a phone the sidebar is a drawer, closed until its button is pressed.
    if width != SIZES[-1][0] and "state=" not in address:
        bad += outside(browser.run(ENTRIES))
    if not ready:
        bad.append("not ready after 20 s: the heading, a font or an image is missing")
    if "error" in found:
        bad.append(f"axe: {found['error']}")
    return {"page": name, "address": address, "width": width, "heading": look["heading"], "problems": bad,
            "wide": f"{look['over']} px too wide: {', '.join(look['wide'])}" if look["over"] > 0 else "",
            "axe": found.get("violations", [])}


# The moment every page shows, from the button in the top bar.
SHOWS = "return document.querySelector('.pos').textContent.includes(arguments[0]);"
MIDDLE = """
const s = document.querySelector('.strip');
s.scrollIntoView({ block: 'center' });
const r = s.getBoundingClientRect();
return [r.left + r.width / 2, r.top + r.height / 2];
"""
PRESS = """
const b = [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === arguments[0]);
if (b) b.click();
return !!b;
"""
# Presses the tab with this name.
TAB = """
const a = [...document.querySelectorAll('.page-tabs a')].find((a) => a.textContent.trim() === arguments[0]);
if (a) a.click();
return !!a;
"""
# Where the row of tabs and each tab in it are.
PLACES = """
return JSON.stringify([...document.querySelectorAll('.page-tabs, .page-tabs a')].map((e) => {
  const r = e.getBoundingClientRect();
  return [r.left, r.top, r.width, r.height].map(Math.round);
}));
"""
OPEN = """
return document.title.startsWith(arguments[0] + ' ') && location.pathname === arguments[1]
  && (document.querySelector('.page-tabs a[aria-current="page"]')?.textContent.trim() ?? '') === arguments[2];
"""


# The middle of the button that opens the drawer.
DRAWER = """
const r = document.querySelector('.tree-toggle').getBoundingClientRect();
return [r.left + r.width / 2, r.top + r.height / 2];
"""


# Scrolls down, and says whether anything did.
DOWN = """
document.querySelector('main').scrollTop = 300;
window.scrollTo(0, 300);
return document.querySelector('main').scrollTop > 0 || window.scrollY > 0;
"""
AT_TOP = "document.querySelector('main').scrollTop === 0 && window.scrollY === 0;"
ENTRY = """
const entry = [...document.querySelectorAll('.nav a')].find((a) => a.textContent.trim() === arguments[0]);
if (entry) entry.click();
return !!entry;
"""


def drawer(browser: Browser, base: str, out: pathlib.Path) -> dict:
    """Opens the drawer on a phone, where every entry has to be in view."""
    width, height = SIZES[-1]
    browser.size(width, height)
    browser.errors()
    browser.call("POST", "/url", {"url": base + "/"})
    bad = [] if browser.until(READY) else ["the page did not render"]
    if not bad:
        browser.click(*browser.run(DRAWER))
        deadline = time.monotonic() + 5
        while (wrong := outside(browser.run(ENTRIES))) and time.monotonic() < deadline:
            time.sleep(0.1)
        bad += wrong
        time.sleep(0.3)  # for the slide to end
        browser.shot(out / str(width) / "drawer.png")
    bad += [f"console: {e[:400]}" for e in browser.errors()]
    return {"page": "drawer", "address": "/", "width": width, "heading": "", "problems": bad, "wide": "", "axe": []}


def use(browser: Browser, base: str, out: pathlib.Path) -> dict:
    """Uses the parts of the app that reach outside Dioxus, which a policy or
    a renderer change breaks without breaking a page."""
    width, height = SIZES[0]
    bad = []

    def expect(what: str, held: bool):
        if not held:
            bad.append(f"does not work: {what}")

    browser.size(width, height)
    browser.errors()
    browser.call("POST", "/url", {"url": base + "/cluster"})
    expect("Cluster opens", browser.until(READY))
    browser.press("[", "BracketLeft")
    expect("[ steps back 30 seconds", browser.until(SHOWS, "14:04:30", seconds=5))
    browser.press("l", "KeyL")
    expect("L returns to live", browser.until(SHOWS, "LIVE", seconds=5))
    expect("the tab is named after the page", browser.run("return document.title.startsWith('Cluster ');"))
    # The timeline runs from 13:40:00 to 14:05:00; its middle is 13:52:30.
    browser.click(*browser.run(MIDDLE))
    expect("a press on the timeline moves there", browser.until(SHOWS, "13:52:", seconds=5))
    browser.press("k", "KeyK", ctrl=True)
    expect("Ctrl K goes to the search box", browser.until("return document.activeElement.id === 'jump';", seconds=5))
    browser.press("l", "KeyL")
    time.sleep(0.5)
    expect("a key typed in the search box is only typed", browser.run(SHOWS, "13:52:")
           and browser.run("return document.getElementById('jump').value === 'l';"))
    # Ctrl K also selects what is there, so this replaces it.
    browser.press("k", "KeyK", ctrl=True)
    for key in "counter":
        browser.press(key, f"Key{key.upper()}")
    browser.press("Enter", "Enter")
    expect("the search box is empty after it goes to a page, and keeps the focus", browser.until(
        "return document.title.startsWith('counter ') && document.activeElement.id === 'jump' && document.activeElement.value === '';", seconds=5))

    # A new page, so the Tab key starts at its first stop.
    browser.call("POST", "/url", {"url": base + "/programs"})
    expect("Programs opens", browser.until(READY))
    browser.tab()
    expect("the first stop of the Tab key is Skip to the page", browser.until(
        "return document.activeElement.textContent === 'Skip to the page';", seconds=5))
    browser.press("Enter", "Enter")
    expect("Skip to the page takes the focus there", browser.until(
        "return document.activeElement === document.querySelector('main');", seconds=5))
    expect("a screen reader is told which page is open", browser.until(
        "return document.querySelector('.top [role=status]').textContent === 'Programs';", seconds=5))

    for first, *others in ([("Machines", "/machines"), ("Cluster", "/cluster"), ("Capacity", "/capacity")],
                           [("Requests", "/activity"), ("Why", "/why"), ("Audit", "/audit")]):
        browser.call("POST", "/url", {"url": base + first[1]})
        expect(f"{first[0]} opens", browser.until(READY) and browser.until(OPEN, *first, first[0]))
        places = browser.run(PLACES)
        for name, path in others:
            expect(f"the tab {name} opens its page and is marked", browser.run(TAB, name)
                   and browser.until(OPEN, name, path, name, seconds=5))
            expect(f"the tabs stay where they are on {name}", browser.run(PLACES) == places)
        browser.call("POST", "/back", {})
        expect(f"back from {others[1][0]} goes to {others[0][0]}",
               browser.until(OPEN, *others[0], others[0][0], seconds=5))
    browser.call("POST", "/url", {"url": base + "/workloads?state=ready"})
    expect("/workloads goes to Programs, in the state it asks for",
           browser.until(READY) and browser.until(OPEN, "Programs", "/programs", "")
           and not browser.run("return document.querySelector('.console').textContent.includes('14:05:00');"))

    # A wide window scrolls the page, and a phone the whole console.
    for size in (SIZES[0], SIZES[-1]):
        browser.size(*size)
        browser.call("POST", "/url", {"url": base + "/programs"})
        expect(f"Programs opens and scrolls at {size[0]}", browser.until(READY) and browser.until(DOWN, seconds=5))
        expect(f"another page opens at its top at {size[0]}", browser.run(ENTRY, "Library")
               and browser.until("return location.pathname === '/library' && " + AT_TOP, seconds=5))
    browser.size(width, height)

    saved = out / "saved"
    shutil.rmtree(saved, ignore_errors=True)  # an earlier run's file would pass for this one's
    saved.mkdir(parents=True, exist_ok=True)
    browser.cdp("Browser.setDownloadBehavior", behavior="allow", downloadPath=str(saved.resolve()))
    browser.call("POST", "/url", {"url": base + "/audit"})
    expect("Audit opens", browser.until(READY))
    expect("Export CSV is on Audit", browser.until(PRESS, "Export CSV", seconds=5))
    expect("Download is offered", browser.until(PRESS, "Download", seconds=5))
    deadline = time.monotonic() + 10
    while not list(saved.glob("*.csv")) and time.monotonic() < deadline:
        time.sleep(0.1)
    expect("the export is saved as a file", any(f.stat().st_size for f in saved.glob("*.csv")))
    bad += [f"console: {e[:400]}" for e in browser.errors()]
    return {"page": "keys, timeline, tabs and export", "address": "/cluster", "width": width, "heading": "",
            "problems": bad, "wide": "", "axe": []}


# When the page is drawn, in milliseconds since it was asked for, or null after
# arguments[0] of them.
READY_MS = """
const done = arguments[arguments.length - 1];
const limit = arguments[0];
const poll = () => {
  const h = document.querySelector('h1');
  if (h && h.textContent.trim() && document.fonts.status === 'loaded' && [...document.images].every((i) => i.complete)) {
    done(performance.now());
  } else if (performance.now() > limit) {
    done(null);
  } else {
    requestAnimationFrame(poll);
  }
};
poll();
"""
# Presses a sidebar entry or a grouping of the tree, or types into a filter, and
# gives the milliseconds until the page shows it, or null after 10 s. The
# arguments are the kind, the entry's, button's or filter's name, and for a
# filter what to type and its table's name.
TIMED = """
const done = arguments[arguments.length - 1];
const [kind, name, text, list] = arguments;
const named = (found) => [...document.querySelectorAll(found)].find((e) => e.textContent.trim() === name);
const target = kind === 'entry' ? named('.tree .nav a')
  : kind === 'grouping' ? named('.tree-by button')
  : document.querySelector(`input[aria-label="${name}"]`);
const shown = () => {
  if (kind === 'entry') return document.querySelector('h1')?.textContent.trim() === name;
  if (kind === 'grouping') return document.querySelector('.tree-by button.on')?.textContent.trim() === name;
  const rows = [...document.querySelectorAll(`.scroll[aria-label="${list}"] tbody tr`)];
  return rows.length > 0 && rows.every((r) => r.textContent.includes(text));
};
if (!target) {
  done(null);
} else {
  const start = performance.now();
  if (kind === 'filter') {
    target.value = text;
    target.dispatchEvent(new Event('input', { bubbles: true }));
  } else {
    target.click();
  }
  const check = () => {
    if (shown()) {
      requestAnimationFrame(() => requestAnimationFrame(() => done(performance.now() - start)));
    } else if (performance.now() - start > 10000) {
      done(null);
    } else {
      requestAnimationFrame(check);
    }
  };
  requestAnimationFrame(check);
}
"""
ELEMENTS = "return document.getElementsByTagName('*').length;"

# Each page at a large cluster's size: its address, its screenshot, and what is
# pressed on it, as TIMED takes it.
AT_SIZE = [
    ("/?state=big", "big-overview", [("grouping", "Machine"), ("grouping", "State"), ("entry", "Programs")]),
    ("/programs?state=big", "big-programs",
     [("filter", "Filter programs", "vision", "All programs"), ("entry", "Machines")]),
    ("/machines?state=big", "big-machines",
     [("filter", "Filter machines", "birch", "Machines"), ("entry", "Programs")]),
    ("/connections?state=big", "big-connections", [("entry", "Programs")]),
]


def size_problems(measured: list[dict]) -> list[str]:
    """What is too large or too slow in what was measured at size."""
    out = []
    for m in measured:
        limit = MAX_READY_MS if m["kind"] == "ready" else MAX_PRESS_MS
        if m["ms"] is None:
            out.append(f"{m['what']}: never shown")
        elif m["ms"] > limit:
            out.append(f"{m['what']}: {m['ms']:.0f} ms, over {limit}")
        if m["elements"] > MAX_ELEMENTS:
            out.append(f"{m['what']}: {m['elements']} elements, over {MAX_ELEMENTS}")
    return out


def at_size(browser: Browser, base: str, out: pathlib.Path) -> dict:
    """Times the pages with 500 machines and 5,000 programs."""
    width, height = SIZES[0]
    folder = out / str(width)
    folder.mkdir(parents=True, exist_ok=True)
    browser.size(width, height)
    browser.errors()
    measured = []

    def note(what: str, kind: str, ms: float | None):
        measured.append({"what": what, "kind": kind, "ms": ms, "elements": browser.run(ELEMENTS)})

    for address, name, presses in AT_SIZE:
        browser.call("POST", "/url", {"url": base + address})
        note(address, "ready", browser.run(READY_MS, 20000, wait=True))
        time.sleep(0.3)  # for transitions to end
        browser.shot(folder / f"{name}.png")
        for press in presses:
            ms = browser.run(TIMED, *press, wait=True)
            note(f"{address}: {press[0]} {press[1]}", "press", ms)
    bad = size_problems(measured) + [f"console: {e[:400]}" for e in browser.errors()]
    return {"page": "at size", "address": "?state=big", "width": width, "heading": "", "problems": bad,
            "wide": "", "axe": [], "measured": measured}


# Numbers what the Tab key should stop at, and names what only the mouse can use:
# it has the hand for a cursor, and no control in or around it.
CONTROLS = """
const shown = (e) => {
  const r = e.getBoundingClientRect();
  return r.width > 0 && r.height > 0 && e.checkVisibility({ opacityProperty: true, visibilityProperty: true })
    && !e.closest('[inert]');
};
const words = (e) => (e.getAttribute('aria-label') || e.innerText || e.id || e.className || '').toString()
  .trim().replace(/\\s+/g, ' ').slice(0, 50);
const all = 'a[href], button, input, select, textarea, summary, [tabindex]';
window.stops = new Map();
window.nameOf = (e) => `${e.tagName.toLowerCase()} "${words(e)}"`;
const due = [...document.querySelectorAll(all)].filter((e) => {
  if (e.tabIndex < 0 || e.disabled || !shown(e)) return false;
  if (e.type !== 'radio' || !e.name) return true;
  // The arrow keys go between the radio buttons of a group.
  const group = [...document.querySelectorAll(`input[type="radio"][name="${CSS.escape(e.name)}"]`)];
  return e === (group.find((r) => r.checked) || group[0]);
});
due.forEach((e, i) => window.stops.set(e, i));
const hand = (e) => e && getComputedStyle(e).cursor === 'pointer';
const mouse = [...document.querySelectorAll('body *')].filter((e) => hand(e) && !hand(e.parentElement) && shown(e)
  && !e.closest(all) && !e.querySelector(all) && !(e.closest('label') || {}).control);
return { due: due.map(window.nameOf), mouse: mouse.map(window.nameOf) };
"""

# Where the focus is: its number, whether any of it can be seen, and whether
# something marks it. The mark is an outline, its own, one drawn around it or its
# label's.
FOCUS = """
const e = document.activeElement;
if (!e || e === document.body) return null;
const line = (s) => s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) >= 1;
const marked = [null, '::before', '::after'].some((p) => line(getComputedStyle(e, p)))
  || !!e.closest('label') && line(getComputedStyle(e.closest('label')));
const seen = [...e.getClientRects()].some((r) => {
  const [left, top] = [Math.max(r.left, 0), Math.max(r.top, 0)];
  const [right, bottom] = [Math.min(r.right, innerWidth), Math.min(r.bottom, innerHeight)];
  if (right - left < 1 || bottom - top < 1) return false;
  return [0.5, 0.1, 0.9].some((x) => [0.5, 0.1, 0.9].some((y) => {
    const at = document.elementFromPoint(left + (right - left) * x, top + (bottom - top) * y);
    return at && (e.contains(at) || at.contains(e) && at.closest('label'));
  }));
});
return { stop: window.stops.get(e) ?? -1, name: window.nameOf(e), seen, marked };
"""

# More stops than any page has.
MOST_STOPS = 600


def tab_problems(controls: dict, stops: list[dict]) -> list[str]:
    """What is wrong with the way the Tab key goes through a page."""
    due, reached = controls["due"], {s["stop"] for s in stops}
    missed = [name for i, name in enumerate(due) if i not in reached]
    out = []
    for what, names in (("the Tab key never reaches", missed),
                        ("the focus cannot be seen, being hidden or covered, on",
                         [s["name"] for s in stops if not s["seen"]]),
                        ("nothing marks the focus on", [s["name"] for s in stops if not s["marked"]]),
                        ("only the mouse can use", controls["mouse"])):
        if names:
            more = f" and {len(names) - 5} more" if len(names) > 5 else ""
            out.append(f"{what} {', '.join(names[:5])}{more}")
    return out


def by_keyboard(browser: Browser, base: str, page: tuple) -> dict:
    """Goes through a page with the Tab key until it comes round."""
    _, address, name = page
    width, height = SIZES[0]
    browser.size(width, height)
    browser.errors()
    browser.call("POST", "/url", {"url": base + address})
    bad = [] if browser.until(READY) else ["the page did not render"]
    stops: list[dict] = []
    if not bad:
        controls = browser.run(CONTROLS)
        met, ended = set(), False
        for _ in range(MOST_STOPS):
            browser.tab()
            at = browser.run(FOCUS)
            if at and not at["seen"]:
                time.sleep(0.2)  # for a scroll to end
                at = browser.run(FOCUS)
            if at is None and not ended:
                # The end of the page. Where the page put the focus further down
                # by itself, what is above is still to come.
                ended = True
                continue
            key = at and (at["stop"], at["name"])
            if at is None or key in met:
                break
            met.add(key)
            stops.append(at)
        bad = tab_problems(controls, stops)
    return {"page": f"{name} by keyboard", "address": address, "width": width, "heading": "", "problems": bad,
            "wide": "", "axe": [], "stops": [s["name"] for s in stops]}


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
    measured = [m for r in results for m in r.get("measured", [])]
    if measured:
        lines += ["", "| At 500 machines and 5,000 programs | Ready or press, ms | Elements |", "|---|---|---|"]
        lines += [f"| {cell(m['what'])} | {'never' if m['ms'] is None else round(m['ms'])} | {m['elements']} |"
                  for m in measured]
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
    ap.add_argument("--csp", required=True, type=pathlib.Path)
    ap.add_argument("--axe", required=True, type=pathlib.Path)
    ap.add_argument("--out", required=True, type=pathlib.Path)
    args = ap.parse_args()
    if not (args.site / "index.html").is_file():
        raise SystemExit(f"mission_control_pages: no index.html in {args.site}")
    axe = args.axe.read_text(encoding="utf-8")
    args.out.mkdir(parents=True, exist_ok=True)
    results = []
    csp = args.csp.read_text(encoding="utf-8").strip()
    with serve(args.site, csp) as base, chrome() as browser:
        for size in SIZES:
            for page in PAGES:
                result = visit(browser, base, axe, page, size, args.out)
                results.append(result)
                print(f"{size[0]:>5} {result['address']:<28} {'; '.join(filter(None, [*result['problems'], result['wide']])) or 'ok'}", flush=True)
        for used in (drawer(browser, base, args.out), use(browser, base, args.out), at_size(browser, base, args.out)):
            results.append(used)
            print(f"{used['width']:>5} {used['page']:<28} {'; '.join(used['problems']) or 'ok'}", flush=True)
            for m in used.get("measured", []):
                print(f"      {m['what']:<48} {m['ms']} ms, {m['elements']} elements", flush=True)
        for page in PAGES:
            used = by_keyboard(browser, base, page)
            results.append(used)
            print(f"{used['width']:>5} {used['page']:<40} {len(used['stops'])} stops: {'; '.join(used['problems']) or 'ok'}", flush=True)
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
