# Mission control

Decision: [0012](../decisions/0012-mission-control-is-a-dioxus-client.md)
(proposed). Code: [tools/mission-control](../../tools/mission-control/).

## What it does

Mission control shows a NineLives cluster on one screen, in a browser, as a
desktop app or on a phone. Seven pages answer seven questions: Overview (where
the cluster stands and what needs you), Cluster (which machines are up and
what each runs, at any past moment), Capacity (how much room is left and what
happens if a machine is lost), Workloads (is each workload keeping up, with
its records, lease history, effects, spec and state), Why (what caused this
record, the same walk as `fx why`), Run (start new work: plan it against
admission, then submit) and Stats (how the last hour, day or week went). One
moment is shared by every page: live by default, or a past moment picked on
Cluster's timeline or in Why, with `[` and `]` stepping 30 seconds and `L`
returning to live.

## What it does not do

- It reads no cluster yet. The first build shows a fixed sample cluster and
  says so on every page.
- It never runs on a NineLives machine and is never served by one (S1, S7).
- It does not manage machines in this build. Drain, reboot, power, join
  tokens and revocation are designed in
  [0014](../decisions/0014-mission-control-manages-machines.md) and are not
  built.
- It keeps nothing of its own. Every figure comes from records or the
  metrics a reader is allowed to see, and nothing it shows is cached past the
  page.
- It does not write anything fx cannot: `fx run`'s spec through intake, a
  stop request for one workload, and the machine operations in 0014. In this
  build none is wired up.
- It does not invent a look. Colours, type, spacing and radii are the shared
  tokens; the specimen sets the component shapes.

## Interfaces

**Styles.** `assets/tokens.css` is `getfelix-tokens.css` v1.1 copied byte for
byte; a pull request that changes it changes the shared file first.
`assets/app.css` sets NineLives' `--brand-mark` and the components, using
tokens only. Inter is bundled (`assets/inter-latin.woff2`); JetBrains Mono is
not, and monospace text falls back to `ui-monospace`.

**Data (planned, not built).** The same records `fx` reads
([fx.md](fx.md#interfaces)): workload output streams, claims, spec records in
`sys.specs`, merge logs, the `workloads` cache and intake requests in
`sys.intake`, read with the person's own Felix token and client certificate.
Machine figures (CPU, memory, disk, network) need the collector's machine
reports, whose read path is not designed. The sample in `src/data.rs` has the
shape the pages need and is the only source in this build.

**Writes (planned, not built).** Submit on Run writes one request to
`sys.intake`, the same request `fx run` writes; Stop writes a stop request for
one workload. Each shows the exact request before it is sent, and admission
decides.

**Builds.** `--features web` (the default), `desktop` or `mobile`, built with
`dx`. Keys: `[` and `]` step the moment, `L` returns to live, `Ctrl K`
focuses the search box.

## Invariants

- I1. Every page shows that the data is a sample while it is one: the top bar
  carries a "Sample data" chip on every route.
- I2. Nothing sends. The Submit and Send stop request buttons are disabled
  in this build, and no code path writes to a network.
- I3. One moment for every page. Picking a moment on Cluster or Why changes
  the moment every other page shows, and the top-bar button returns all of
  them to live.
- I4. Styles use tokens only. `assets/tokens.css` is identical to the shared
  file, and `assets/app.css` defines no token but `--brand-mark`.
- I5. The sample tells one consistent story: worker-2 stops reporting at
  13:52:02, temp-stats moves to worker-3, exactly one machine holds each
  lease at any moment, and the workload that needs an operator is listed
  first.

## Failure modes

- **The read path fails or is slow** (planned). A page shows what it last
  read with its time, and says it is stale; it never shows a sample in place
  of real data.
- **A record version it does not know** (planned). Shown as raw bytes in hex
  with "no schema for version N", as the sample shows for record 9,407,
  never guessed at.
- **The web view lacks a feature** (desktop on an old WebKitGTK). The pages
  use plain CSS grid and SVG; a missing feature degrades layout, not data.
- **It panics.** The app stops and has to be reopened. Nothing is written,
  so nothing is left half done, and the lints that deny `unwrap`, `expect`,
  indexing and unchecked integer arithmetic keep the known causes out.

## Security

It runs as the person who opened it, on their own computer, with nothing
installed on any machine. In this build it has no credentials and makes no
network request except loading its own files. When it reads a cluster it
follows [0011](../decisions/0011-fx-is-a-client.md): the person's own token
and client certificate (S10), reads limited by their grants, and its only
writes recorded requests that admission decides. Holding a client
certificate in a browser is an open question below.

Everything it shows from the log is rendered as text, never as markup, so a
record cannot inject a page element. The Why page and the record views show
payloads as escaped text or hex.

## Test plan

- I1: a test renders each route and finds the chip (to add with a renderer
  test; today checked by the screenshots in the pull request).
- I2: the buttons are rendered with `disabled`; a test checks no module
  depends on a networking crate.
- I3: a unit test on the shared moment; manually, `[` on Cluster then Why.
- I4: a CI check compares `assets/tokens.css` with the shared file's hash
  when the shared file has a home in a repository.
- I5: unit tests in `src/data.rs` (worker-2 is the only lost machine, one
  temp-stats holder at each moment, needs-operator first) and in the pages
  (the lose-a-machine simulator, the presets' admission verdicts, the
  heatmap's timeouts).
- Chart geometry is tested in `src/chart.rs` without a renderer.

## Open questions

- How a browser holds a Felix client certificate and token. Gabriel decides,
  with the read path's decision record.
- Where machine figures come from: the collector's reports need a read path
  over mutual TLS.
- Whether the decoders move from fx into a shared crate now or when mission
  control first reads.
- How the web build is served for a team: a static site anyone can load is
  harmless while it reads nothing, but the hosting choice matters once it
  holds credentials.
