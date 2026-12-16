# Mission control

NineLives mission control: one app that shows a cluster in a browser, as a
desktop app and on a phone, built with [Dioxus 0.7](https://dioxuslabs.com/learn/0.7/).
Why it is built this way is [decision 0012](../../docs/decisions/0012-mission-control-is-a-dioxus-client.md);
what it shows and promises is [docs/components/mission-control.md](../../docs/components/mission-control.md).

This first build reads no cluster. It shows a fixed sample cluster
(`src/data.rs`), marked "Sample data" in the top bar of every page, and
nothing in it sends a request: Submit on Run and Stop on a workload show the
request they would write and are switched off.

## Pages

| Page | Answers |
|---|---|
| Overview | Where the cluster stands and what needs you |
| Cluster | Which machines are up and what each runs, at any past moment |
| Capacity | How much room is left, and what happens if a machine is lost |
| Workloads | Is each workload keeping up: records, lease history, effects, spec, state |
| Why | What caused a record, step by step (the walk `fx why` does) |
| Run | Start new work: plan it against admission, then submit |
| Stats | How the last hour, day or week went |

The moment is shared: move Cluster's timeline, or pick a step in Why, and
every page shows that moment. `[` and `]` step 30 seconds, `L` returns to
live, `Ctrl K` jumps to a workload, machine or record.

## Look

`assets/tokens.css` is the GetFelix design language's `getfelix-tokens.css`
v1.1, copied byte for byte, the same file KBL uses. `assets/app.css` sets
NineLives' brand mark and the components, with tokens only, following the
design language's dark specimen: gradient hero cards, raised panels, pill
chips and tabs, smooth area charts with a Max label, and the sidebar's
magenta group headings with a violet current page. Change a colour in the
shared file, not here.

## Building

Needs the toolchain `rust-toolchain.toml` pins, the `wasm32-unknown-unknown`
target and `dx` (`cargo install dioxus-cli`, 0.7). On Linux the desktop build
also needs the WebKitGTK 4.1 development packages.

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo deny --locked check

dx serve                                   # web, at http://127.0.0.1:8080
dx bundle --platform web --release         # target/dx/mission-control/release/web/public
dx build --platform desktop --release      # target/dx/mission-control/release/linux/app
```

The web build is static files; the router needs every unknown path to serve
`index.html`. Mobile (`--platform android` or `ios`) needs the Android SDK or
Xcode and has not been built yet.

## Layout

- `src/main.rs`: routes, the shared moment, the desktop window.
- `src/shell.rs`: sidebar, top bar, keys and search.
- `src/pages/`: one file per page.
- `src/ui.rs`: cards, panels, gauges, donut, area chart.
- `src/chart.rs`: chart geometry as strings, tested without a renderer.
- `src/data.rs`: the sample cluster.
