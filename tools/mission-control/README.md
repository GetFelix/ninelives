# Mission control

NineLives mission control: one app that shows a cluster in a browser, as a
desktop app and on a phone, built with [Dioxus 0.7](https://dioxuslabs.com/learn/0.7/).
Why it is built this way is [decision 0012](../../docs/decisions/0012-mission-control-is-a-dioxus-client.md);
what it shows and promises is [docs/components/mission-control.md](../../docs/components/mission-control.md).

The desktop app shows a real cluster on Overview, Programs, Machines, Virtual machines, Volumes, Networks, Names,
Requests, Why, Audit (requests only), the resource tree and the request strip.
It starts entries of the workload library there, and on Programs stops a program and
says how often its data should come, which Overview warns about when it stops.
Machines and each machine's page only read: draining and the other operations
come later. Virtual machines, Volumes, Networks and the page of each one only read
too. They show what the cluster's records hold, which is not yet the CPU, memory and
room used, snapshots, a console or history. Run also runs a WebAssembly
module of your own: it checks it without compiling it (the app carries no Wasm
engine, so the cluster is the first to run it), shows the request, and sends it
as `fx run` does. The web build shows a fixed sample cluster (`src/data.rs`), marked
"Sample data" in the top bar of every page, and sends nothing. There, Submit on
Run and Stop on a program show a request and are switched off.

## Connecting to a cluster

The desktop app asks for the settings [`fx`](../fx/README.md) takes and checks
that it can read the cluster as you. It fills them in from fx's `FX_*`
variables, or from the last check that passed. When something is wrong it says
so beside the setting. It keeps the settings but never
your token or key. When the check passes, the app opens on the cluster and
follows it. The same screen also opens the sample.

The web build has no network client and shows the sample only
([decision 0020](../../docs/decisions/0020-browser-read-path.md)).

## Packages

`.github/workflows/mission-control-packages.yml` builds a Debian package (x86-64,
Ubuntu 24.04 or Debian 13 and newer) and a macOS disk image (Apple silicon, macOS
13 and newer), installs and starts each, and keeps them with their SHA-256 sums as
the run's artifacts for 14 days..

On Debian or Ubuntu:

```sh
sha256sum -c SHA256SUMS-deb
sudo apt install ./mission-control_*.deb
```

On macOS, run `shasum -a 256 -c SHA256SUMS-dmg`, open the disk image and drag the
app to Applications. macOS then refuses to open it the first time, because nobody
vouches for who made it: the app is signed without an identity. If its checksum is
right, open System Settings, Privacy & Security, and press Open Anyway beside the
app's name. macOS asks this once for each version.

The app does not update itself. Install a newer package over the old one; the
connection settings stay.

## Layout

An admin console in four parts (design: "Layout"): a top bar with the cluster,
the tenant (switching signs in to that tenant), search, the replay position
and the signed-in person; a sidebar on the left with the pages and, below them,
the resource tree, by name as `fx ls` lists it, or grouped by machine, state or
tenant; the page, under a row of tabs where a few pages share an entry; and a strip of the
tenant's latest requests and admission's answers at the bottom, on every page but
Activity's list of them. On a phone the sidebar is a drawer.

The sample signs in as gabriel@getfelix.dev. The role menu under the name
previews what each role template sees (decision 0016); a real build reads
the token instead.

## Pages

| Page | Answers |
|---|---|
| Overview | Where the cluster stands and what needs you |
| Programs (`/programs`) | Is each program keeping up: records, lease history, effects, spec, state. felixd calls them workloads |
| Library (`/library`, `/library/<publisher>/<name>`) | What can be started without writing code, by category and with a search, and what each entry may see and be told |
| Start (`/library/<publisher>/<name>/start`) | The form that starts an entry: its name, records and settings, what the cluster still lacks, the `fx library start` command that does the same, and admission's answer |
| Names (`/names/<path>`) | What is at a path of the tree of names: a directory, or what a name is bound to, by whom and in whose view ([names.md](../../docs/components/names.md)) |
| Run | Start new work. On a cluster, the way to the Library, and a form that runs a module of your own as `fx run` does: check, request, admission's answer. On the sample, a spec to plan |
| Requests, under Activity (`/activity`) | What was asked for, and admission's answers: the last 50 on a cluster |
| Why, under Activity (`/why?from=<record>`) | What caused a record, step by step (the walk `fx why` does) |
| Stats | How the last hour, day or week went; each machine's CPU, memory, disk and network; alert rules, whether each is firing now, and where they notify |
| Machines | Every machine in a dense table; drain, reboot or power off any selection, previewed as one request per machine and admission's verdict on the set. On a cluster: what each machine says of itself and how it stands, those needing attention first, read only |
| Cluster, under Machines | Which machines are up and what each runs, at any past moment |
| Capacity, under Machines | How much room is left, and what happens if a machine is lost |
| Node (`/machines/<id>`) | One machine: summary, programs, drains, hardware and its requests; each operation previewed as the exact request, who carries it out, the grants it needs and admission's answer with the quorum check; issuer actions in the desktop and mobile builds only. On a cluster: the machine's facts, the programs it holds and the virtual machines last seen on it |
| A plugin's resources (`/r/<noun>`, `/r/<noun>/<name>`) | Drawn from the plugin's declarations ([docs/plugins.md](../../docs/plugins.md#fx-and-mission-control)): the list with its declared columns, and a resource's page with its declared sections, each drawn by a widget (fields, table, rows, history, why, console), and its actions previewed as a request and admission's grant check. The sample has VMs, volumes and networks, in one group of the sidebar, Infrastructure. Each links to the others it is attached to; VMs also sit under their host in the tree. On a cluster: its virtual machines, volumes and networks, from their controllers' records, those needing attention first, read only |
| Create (`/run/<noun>`) | A create wizard on Run: steps from the plugin's create action, fields from its request schema, then the request and admission's answer: the grant, the name, the image and whether a machine serving the plugin has room |
| Access | The tenant's roles and who holds them, what you can do and which grant you lack, and how sign-in works |
| Audit, under Activity | The control plane's audit log and NineLives' records in one timeline, exported as CSV or JSON Lines with a manifest of what was read. On a cluster it reads only the requests on `sys.intake` and admission's answers, and says so |

The Machines table's filter, sort, columns and grouping are in its address,
so a view is a link.

The moment is shared: move Cluster's timeline, or pick a step in Why, and
every page shows that moment. `[` and `]` step 30 seconds, `L` returns to
live, `Ctrl K` jumps to a program, machine, page or path.

## Look

`assets/tokens.css` is the GetFelix design language's `getfelix-tokens.css`
v1.2. KBL uses the same tokens, and adds its own accent and heat colours. `assets/app.css` sets
NineLives' brand mark and the components, with tokens only, following the
design language's dark specimen: gradient hero cards, raised panels, small
corners, tabs as one control in parts, smooth area charts with a Max label, and a violet
current page in the sidebar. Change a colour in the
shared file, not here.

The top bar shows the brand's horizontal lockup, the 9 mark and the
"ninelives" wordmark, on the bar itself. `assets/logo-dark.svg` and
`assets/logo-light.svg` are byte copies of `docs/brand/horizontal-dark.svg`
and `horizontal-light.svg`; change those first.

## Building

Needs the toolchain `rust-toolchain.toml` pins, the `wasm32-unknown-unknown`
target and `dx` (`cargo install dioxus-cli`, 0.7). On Linux the desktop build
also needs the WebKitGTK 4.1 development packages. There, Run asks for the module
file through the desktop's file portal, or `zenity` where there is no portal.

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo deny --locked check

dx serve                                   # web, at http://127.0.0.1:8080
dx bundle --platform web --release         # target/dx/mission-control/release/web/public
dx build --platform desktop --release      # target/dx/mission-control/release/linux/app
dx bundle --platform desktop --release --package-types deb   # on macOS, dmg
```

CI opens every page of the web build in Chrome at three widths and keeps the
screenshots as the run's `mission-control-pages` artifact. To do the same on
Linux, with Chrome, ChromeDriver and axe-core's `axe.min.js`:

```sh
python3 ../../scripts/mission_control_pages.py --site target/dx/mission-control/release/web/public \
  --csp csp.txt --axe axe.min.js --out pages
```

A new route needs a line in that script's `PAGES`. `?state=big` on the web build
shows the sample with 500 machines and 5,000 programs, which the script times.

The web build is static files; the router needs every unknown path to serve
`index.html`. Send the one line in `csp.txt` as the `Content-Security-Policy`
header of every response. Mobile (`--platform android` or `ios`) needs the Android SDK or
Xcode and has not been built yet.

## Layout

- `src/main.rs`: routes, the shared moment, the desktop window.
- `src/shell.rs`: top bar, resource tree, request strip, keys and search.
- `src/nav.rs`: the sidebar's entries, the rows of tabs, and the names a page is
  found by.
- `src/pages/`: one file per page.
- `src/ui.rs`: cards, panels, gauges, donut, area chart.
- `src/page.rs`: what goes around Dioxus to the page itself, keys and saving a
  file, for the browser and for the desktop's web view.
- `src/chart.rs`: chart geometry as strings, tested without a renderer.
- `src/data.rs`: the sample cluster.
- `src/connect.rs`: the desktop app's first screen, a field for each setting.
- `src/live.rs`: checking a connection and keeping its settings, in the desktop
  build only.
- `src/feed.rs`: what the pages read, and how much is known of it.
- `src/follow.rs`: fills that from a cluster, in the desktop build only.
- `src/names.rs`: the tree of names, and what each path shows.
  `src/names/read.rs` takes it from a cluster, in the desktop build only.
- `src/volumes.rs`: the sample's volumes, and the states a volume can be in.
  `src/volumes/kept.rs` is what a cluster's records say of them, and `src/volumes/read.rs`
  takes it from the reader, in the desktop build only.
- `src/run.rs`: the form that runs a module of one's own, and what became of
  the request. `src/running.rs` checks the module and asks the cluster, in the
  desktop build only.
- `src/vms.rs`: a cluster's virtual machines, how each stands, and what of them was
  not read. `src/vms/read.rs` takes them from the reader, in the desktop build only.
- `src/networks.rs`: the sample's networks and leases. `src/networks/kept.rs` is what a
  cluster's records say of them, and `src/networks/read.rs` takes it from the reader, in
  the desktop build only.
- `src/trail.rs`: what Why shows, and a workload's last records. `src/walk.rs` reads it from a cluster, in the
  desktop build only.
- `src/library.rs`: the workload library's entries in the pages' words. `nl-library` reads and checks them. `src/library/find.rs` groups and searches them. `src/library/form.rs` is what a person fills in to start one, `src/start.rs` what became of it, and `src/starting.rs` asks the cluster, in the desktop build only.
- `src/spec.rs`: a workload's spec in the page's words, in the desktop build only.
- `src/teams.rs`: the sample's tenants, roles, holders, session and audit records.
- `src/access.rs`: grants, Felix's matching rules, what each control needs,
  and the role templates.
- `src/audit.rs`: the merged timeline, its filter and the export.
  `src/auditing.rs` reads a cluster's requests for it, in the desktop build only.
- `src/plan.rs`: a bulk machine action planned as admission would.
- `src/view.rs`: a table view as an address.
