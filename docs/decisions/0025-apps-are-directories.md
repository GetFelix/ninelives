# 0025: An app is a directory of programs, not a new kind of thing

**Status:** Accepted, 2026-12-25. Extends [0024](0024-workload-library.md), whose entries
start one workload each. Nothing in it is built. In which namespace each of an app's
programs runs is in [0036](0036-one-admission-for-every-namespace.md): its Wasm
programs in `default`, unless an operator names another, and its VMs under
`vm-placement`, by the one decision of `system`'s admission.

## Context

Most things people want to run are more than one program: a service that keeps
its state on the log, a VM that does work only existing software can do, a
database. A library entry (0024) holds one workload, so such an app is three
entries, three requests and three updates, and nothing says that they belong
together.

Other systems answer this with a new object. Kubernetes has a deployment, a
chart and an operator for each application. Golem Cloud has an application,
with environments and deployments under it. Each brings its own state, its own
history and its own permissions, beside those of the programs inside.

NineLives has a place for the grouping already. Everything has a name in one
tree ([names](../components/names.md)), as in Plan 9, and a directory is a
group of names.

The library's first signed entries are about to fix the entry format, so room
for several programs is cheapest now.

## Decision

**An app is a directory. `/app/<name>` holds the programs, streams and VMs that
one entry started, and nothing below admission knows that apps exist. An entry
lists one or more programs, each of one of 0024's three kinds. Starting an app
is one request, and admission answers it with one decision that holds every
program's spec, so all of it starts or none does. An app's version names one
exact version of every program in it.**

- **Programs stay what they are.** A felixd workload in an app is a felixd
  workload, with its lease, its history and its path under `/proc`. A VM is a
  VM under `/vm`. The paths under `/app` point at the same things.
- **The paths are computed** from admission's decisions, as `/proc` is. They
  are not stored in the name service, so they cannot be wrong and do not count
  against its bound of 3,072 names.
- **One program is an app too.** An entry with a single program needs no other
  form and gets the same page.
- **Stopping** an app is one request that stops its programs. It deletes no
  stream and no volume. Deleting those is a request of its own that names them.
- **An update has steps**, such as a snapshot before a database changes and a
  health check after. A system program, `apps`, carries them out in order and
  records each one. If a step fails it goes back, for the programs where that
  loses nothing, and stops and says so for the others.
- **Streams an app makes are its own.** `in`, `out` and any stream between its
  programs live under its directory. A stream that existed before is bound by
  name when the app starts, and stays when it goes.
- **The third kind gets another name.** 0024 calls container images in a small
  VM an *app*. With this record that word means the directory, so the kind is
  `container` in the format. No entry has been signed yet.

## Options considered

- **An app object with its own controller for everything**, as Kubernetes
  operators do. Turned down: a second place that says what should run, with its
  own history, which can disagree with the first.
- **A controller that asks admission for each program in turn.** Turned down: a
  refusal on the third program leaves two running, and something has to clean
  up. One decision cannot be half accepted.
- **A label on each program.** felixd has labels. Turned down as the whole
  answer: a label groups what is there and cannot say what should be there, so
  nothing could tell that a program is missing.
- **A Compose file or a chart.** Turned down in 0024, for the same reasons.
- **Leave it to Mission control** to show related programs together. Turned
  down: `fx` and `fx why` would not know, and two people could see two apps.

## Consequences

- The entry format gets a list of programs. It has to be in before the first
  signed entry, or it is a second format.
- Admission's decision can hold more than one spec, and felixd's gate, which
  checks that a decision accepted exactly the spec it runs, looks in the list
  ([#504](https://github.com/GetFelix/ninelives/issues/504)).
- A decision is bounded by what one record holds, so an app has a most number
  of programs. 32 is the proposal.
- `vm-placement` reads VMs from the same decisions as single VM requests.
- An app cannot be rewound as a whole. Its workloads can be read as they were
  at any input still kept. Its VMs go back to a backup. No screen offers one
  button for both.
- `app` joins the path segments nobody can bind
  ([#505](https://github.com/GetFelix/ninelives/issues/505)).

## Reopen when

- An app needs something of its own that none of its programs can hold, such as
  a budget shared across them.
- Apps are commonly larger than one decision can hold.
- Two apps have to share a program, not only a stream.
