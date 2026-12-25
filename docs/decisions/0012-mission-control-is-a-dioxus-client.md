# 0012: Mission control is a Dioxus client in tools/mission-control

**Status:** Accepted, 2026-12-24. The first build of mission control
([tools/mission-control](../../tools/mission-control/)), on sample data,
was built on it. [0020](0020-browser-read-path.md) settles which builds may
read a cluster: the desktop and mobile apps, and not a browser tab.
[0014](0014-mission-control-manages-machines.md) widens its writes to
machine operations.

## Context

`fx` ([0011](0011-fx-is-a-client.md)) answers one question at a time in a
terminal. People running a cluster also want to see it whole: which machines
are up and what runs where, how much room is left, which workloads keep up,
why a record exists, and how to start new work. A mockup of that view, seven
pages from Overview to Stats, was drawn on the GetFelix design language, the
tokens NineLives shares with KBL (`getfelix-tokens.css`, v1.1). The target
look is the design language's dark specimen.

Three things have to be settled before it is built, because each is hard to
change once there is code:

- **What it is built with**, given that the same screens should run in a
  browser, as a desktop app and later on a phone, and look the same in each.
- **Where it lives.** It is not part of the image (S1), like fx.
- **Whose authority it uses** once it reads a real cluster.

## Decision

**Mission control is one Rust crate, `ninelives-mission-control`, in
`tools/mission-control`, written with Dioxus 0.7. The same code builds for the
web (WebAssembly), the desktop (a system web view: WebKitGTK on Linux,
WebView2 on Windows, WKWebView on macOS) and mobile, chosen by a Cargo
feature, and is built with Dioxus' `dx` tool. Its styles are the shared
tokens file copied byte for byte, plus one stylesheet of its own that uses
only those tokens, so it matches KBL and the specimen. Like fx, it is a
client a person runs with their own credentials, never a program in an
image, and it follows 0011's rules: everything it shows is read from records,
everything it changes is a recorded request through felixd's intake, and it
keeps no state of its own.**

**The first build reads nothing.** It shows a fixed sample cluster, marked
"Sample data" on every page, so the screens can be judged before the read
path exists. Its two writes, Submit on Run and Stop on a workload, show the
request they would send and are switched off.

## Options considered

**Keep the mockup as a web page (HTML, CSS and JavaScript).** Fastest to
start, and the mockup already runs. Turned down: it is a browser page only, a
desktop or phone app would wrap it in another toolkit, and its logic would be
JavaScript beside a Rust codebase whose record decoders (fx's) mission control
should share.

**A native Rust toolkit (GPUI, egui, Iced).** One language and real native
widgets. Turned down: the design language is CSS, and each of these would
need it redrawn by hand, so NineLives and KBL would drift apart. A GPUI
prototype for KBL reached the same verdict: stay on web technology. None of
them run in a plain browser tab, which is where most people will first open
mission control. Under [0020](0020-browser-read-path.md) a browser tab shows
the sample only; a live cluster is opened in the desktop or mobile app.

**Tauri, or a Rust web framework (Leptos, Yew) for the browser.** Tauri wraps
a web front end in a native shell and would serve the desktop well, but the
front end is still a separate web project, and its mobile support is younger
than its desktop support. Leptos and Yew target the browser only. Dioxus
covers web, desktop and mobile from one crate with the same components and
the same CSS.

**Put mission control in felixd, or serve it from a machine.** A page served
by the cluster would run with the server's authority, the confused deputy
0011 turns down for fx, and would add a listener to the image (S7).

## Consequences

- Building the web and desktop apps needs `dx`, the Dioxus command-line tool,
  which fetches `wasm-bindgen`, `wasm-opt` and `esbuild` on first use. For
  CI, these are pinned like every other tool (S21) when a build job is added;
  the first CI job only formats, lints, tests and runs `cargo deny`.
- The desktop app uses the system's web view. On Linux that is WebKitGTK,
  whose development packages a builder needs installed.
- Mobile builds need the Android SDK or Xcode, which the build machines do
  not have yet. The layout already works at phone width in a browser.
- The web build's WebAssembly is about 900 KB after `wasm-opt`.
- Dioxus brings many crates, and several of them in two versions. The crate's
  `cargo deny` allows duplicate versions, which fx and the init deny. It adds
  two permissive licenses (BSD-2-Clause, CC0-1.0), allows MPL-2.0 for one
  crate (`option-ext`, under the desktop build's `dirs`), and ignores two
  "unmaintained" advisories for build-time macros the desktop build pulls in
  (`paste`, `proc-macro-error`). Each is listed in `deny.toml` with the path
  that brings it.
- Mission control reads the same records fx decodes. When it gets a read path,
  the decoders move into a crate both use, so there is one decoder per
  record format on this side, kept honest by fx's fixture test.

## Reopen when

- Dioxus 0.8 changes the component model enough that porting costs more than
  the shared web, desktop and mobile build saves.
- The read path is designed: it needs a person's own Felix credentials in a
  browser, which raises questions (where the client certificate lives, how a
  token reaches the page) that fx does not have, and gets its own record.
- KBL leaves the shared design language, so the two products no longer share one look.
