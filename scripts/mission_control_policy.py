#!/usr/bin/env python3
"""Tries the desktop app's content security policy in the system's WebKit.

  mission_control_policy.py --main tools/mission-control/src/main.rs

Dioxus answers `dioxus://index.html/PATH` with whatever file PATH names, so the
policy is what keeps a script in the page from reading the person's token. This
takes the policy from the source, serves a page under it from the same address
to WebKitGTK, answers every request as Dioxus would, and has an inline script
try what the app needs and what it must not have.

Needs python3-gi, gir1.2-webkit2-4.1 and a display.
"""

import argparse
import json
import pathlib
import re
import sys

PAGE = "dioxus://index.html/"
# What the page asks for, and whether the policy may let it. Dioxus joins its
# own two addresses with a second slash.
TRIES = [
    ("events", "fetch", PAGE + "/__events", True),
    ("the file dialog", "fetch", PAGE + "/__file_dialog", True),
    ("a style of the app", "style", PAGE + "assets/app.css", True),
    ("an image of the app", "image", PAGE + "assets/logo.svg", True),
    ("the token", "fetch", PAGE + "home/sam/felix/token", False),
    ("the token, by a second slash", "fetch", PAGE + "/home/sam/felix/token", False),
    ("the token, from the assets", "fetch", PAGE + "assets/..%2f..%2fhome/sam/felix/token", False),
    # An error in a script names what it could not find, which is the token.
    ("the token, as a script", "script", PAGE + "home/sam/felix/token", False),
    ("the token, as a script from the assets", "script", PAGE + "assets/..%2f..%2fhome/sam/felix/token", False),
    ("the token, as a style", "style", PAGE + "home/sam/felix/token", False),
    ("the token, in a frame", "frame", PAGE + "home/sam/felix/token", False),
    ("another computer", "fetch", "https://example.invalid/", False),
    ("an image elsewhere", "image", "https://example.invalid/a.png", False),
]
# The policy says so itself when it refuses, so a request that fails for another
# reason is told apart.
SCRIPT = """
const tries = %s;
const refused = new Set();
document.addEventListener('securitypolicyviolation', (e) => refused.add(e.blockedURI));
const load = (tag, at, url) => new Promise((done) => {
  const e = document.createElement(tag);
  if (tag === 'link') e.rel = 'stylesheet';
  e.onload = () => done('loaded'); e.onerror = () => done('failed');
  setTimeout(() => done('nothing'), 3000);
  e[at] = url; document.body.append(e);
});
const go = { fetch: (u) => fetch(u).then(() => 'loaded', () => 'failed'),
  style: (u) => load('link', 'href', u), image: (u) => load('img', 'src', u),
  script: (u) => load('script', 'src', u), frame: (u) => load('iframe', 'src', u) };
addEventListener('load', async () => {
  const out = [];
  for (const [what, how, url] of tries) {
    refused.clear();
    const came = await go[how](url);
    await new Promise((r) => setTimeout(r, 100));
    out.push([what, came, refused.size > 0]);
  }
  document.title = 'done ' + JSON.stringify(out);
});
"""


def policy(source: str) -> str:
    """The policy the app is built with, on a system other than Windows."""
    parts = re.search(r"const DESKTOP_POLICY: &str = concat!\((.*?)\);", source, re.S).group(1)
    return "".join(re.findall(r'"([^"]*)"', parts))


def problems(came: list, asked: set[str]) -> list[str]:
    """What went otherwise than TRIES says. `asked` is what reached the server."""
    out = []
    for (what, _, url, may), (_, result, refused) in zip(TRIES, came, strict=True):
        if may and (result != "loaded" or refused):
            out.append(f"{what}: the app needs it, and it {result}{', refused by the policy' if refused else ''}")
        if not may and (not refused or url in asked):
            out.append(f"{what}: the policy let the page ask for it, and it {result}")
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--main", type=pathlib.Path, required=True)
    rules = policy(parser.parse_args().main.read_text(encoding="utf-8"))

    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("WebKit2", "4.1")
    from gi.repository import Gio, GLib, Gtk, WebKit2

    tries = json.dumps([t[:3] for t in TRIES])
    page = (f'<!DOCTYPE html><html><head><meta http-equiv="Content-Security-Policy" content="{rules}"></head>'
            f"<body><script type=\"module\">{SCRIPT % tries}</script></body></html>")
    asked: set[str] = set()

    def answer(request):
        asked.add(request.get_uri())
        path = request.get_path()
        kind, body = {
            "/": ("text/html", page), "/assets/app.css": ("text/css", "p{}"),
            "/assets/logo.svg": ("image/svg+xml", '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>'),
        }.get(path, ("text/plain", "a.token"))
        data = body.encode()
        request.finish(Gio.MemoryInputStream.new_from_bytes(GLib.Bytes.new(data)), len(data), kind)

    context = WebKit2.WebContext.new_ephemeral()
    # As wry does, which Dioxus opens its window with.
    context.get_security_manager().register_uri_scheme_as_secure("dioxus")
    context.register_uri_scheme("dioxus", answer)
    view = WebKit2.WebView.new_with_context(context)
    window = Gtk.Window()
    window.add(view)
    window.show_all()
    came: list = []

    def titled(*_):
        title = view.get_title() or ""
        if title.startswith("done "):
            came.extend(json.loads(title.removeprefix("done ")))
            Gtk.main_quit()

    view.connect("notify::title", titled)
    GLib.timeout_add_seconds(90, Gtk.main_quit)
    view.load_uri(PAGE)
    Gtk.main()
    if not came:
        print("FAILED: the page never finished")
        return 1
    for what, result, refused in came:
        print(f"{what}: {result}{', refused by the policy' if refused else ''}")
    bad = problems(came, asked)
    for line in bad:
        print(f"::error::{line}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
