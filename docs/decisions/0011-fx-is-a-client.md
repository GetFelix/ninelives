# 0011: fx is a client run with the user's own credentials

**Status:** Proposed. The first slice of `fx` ([#12](https://github.com/GetFelix/ninelives/issues/12))
depends on it, in its own pull request after this one.

## Context

M5 ends with "the scheduler, the name service and the `fx` shell run as
programs on the log". felixd's design sketches the commands
([felixd design](https://github.com/GetFelix/felixd/blob/main/docs/design.md)):

```
$ fx run stats.wasm --in /sensors/temp --as /proc/temp-stats
$ fx at "2026-10-24 14:02" /proc/temp-stats inspect
$ fx why /proc/temp-alerts@9412      # which inputs produced this record
```

Three things have to be settled before any of it is built, because each is
hard to change once people use the tool:

- **Where fx runs.** A production image has no interactive shell (S1), and a
  production machine is diagnosed without one (S11).
- **Whose authority it uses.** Every command reads the log, and `fx run`
  writes to it. "A program's token is its capability"
  ([design](../design.md#what-runs-on-a-machine)), so the credential fx
  presents decides what it can see and change.
- **How it reads felixd's records.** `fx why` and `fx at` interpret output
  streams, merge logs and spec records, whose formats belong to felixd and
  change with its releases.

The pinned felixd (0.2.0-preview.4, [felixd-contract.md](../felixd-contract.md))
already rebuilds a workload's state at an offset or time
(`felixd replay --to`) and submits work through admission (`felixd run`).
What it lacks is names and the `why` walk.

## Decision

**`fx` is a command-line client that a person runs on their own computer,
never a program in a production image. It talks to Felix's brokers as that
person, with their own token and client certificate, and never with a
machine's credentials. Its reads are limited by that person's grants, and its
only write, `fx run`, goes through felixd's intake, so admission decides every
change it makes and the request is a record on the log. "On the log" in M5
means this for fx: everything it shows is read from records, everything it
changes is a recorded request, and it keeps no state of its own. It decodes
the records it reads with its own decoders for the felixd release the image
pins, tested against bytes written by that release's `felixd-core`, and it
refuses a record version it does not know. Until the name service
([#11](https://github.com/GetFelix/ninelives/issues/11)) exists, fx names
workloads and streams with a fixed mapping (`/proc/<id>`, `/stream/<name>`,
`/sys/<name>`) that the name service takes over without changing the
syntax.**

The commands, their paths and the security rules are in the
[component design](../components/fx.md).

## Options considered

**fx as an interactive shell in the image** (on the serial console, or
reachable over the network). Turned down: S1 forbids an interactive shell in a
production image, S11 already gives an authenticated way to diagnose a machine
without one, and a shell on a machine would run with that machine's
credentials, which reach every workload in felixd's namespace (T27).

**fx as a workload that people send commands to on a stream.** It would be a
program on the log in the most literal sense. Turned down: the workload would
need grants to read everything any user might ask about, and would answer with
its own authority instead of the asker's, a confused deputy that widens every
user's reach to the workload's. It also needs a healthy cluster to answer at
all, which is when people need it least, and it adds a round trip through the
log to every read.

**fx wraps the `felixd` binary and parses its output.** Small to build. Turned
down: felixd's text output is for people and is not in the contract, so a
felixd release could change it silently. Typed interfaces are a lesson from
Plan 9 ([design](../design.md#lessons-from-plan-9)). It would also need
`felixd` installed wherever fx runs.

**fx depends on `felixd-core` for the record formats.** This was the first
choice: `felixd-core` does no I/O, is MIT, and is exactly what felixd uses.
Turned down for now: it is not published on crates.io, and at v0.1.0 its
manifest pins `serde = "=1.0.229"`, which crates.io has yanked. It resolves
only with felixd's own lock file, and NineLives' `cargo deny` refuses yanked
crates. fx carries decoders for the few records it reads instead, and its
tests decode bytes that felixd-core v0.1.0 itself wrote
([fixtures](../../tools/fx/tests/fixtures/README.md)).

**Put `why` and names in felixd.** felixd is the right home for the walk over
its own records, and if it grows one fx should call it. Names and per-user
views belong to the operating system around felixd
([design](../design.md#what-runs-on-a-machine)), so the client people type
into lives here.

## Consequences

- fx needs a person's own credentials: a Felix token, a client certificate
  issued to the token's subject (S10), and the cluster CA. Who issues them is
  the operator tooling design, which is not written
  ([join.md](../components/join.md)). Until it is, fx works against
  development clusters whose credentials an operator script mints, and is not
  for production clusters.
- felixd 0.1 has no read-only role. `fx why` needs `stream.subscribe` on the
  workload namespace and on `sys.specs`, and `cache.read` on `workloads`. The
  [design](../components/fx.md#grants) lists the rules; a felixd role for
  them is an open question.
- fx follows felixd's releases. A pull request that bumps felixd in
  [`images/components.toml`](../../images/components.toml) also checks fx's
  decoders against the new release's records, and CI fails if the version
  fx says it decodes differs from the pinned one.
- Two decoders of the same formats exist, felixd's and fx's. The fixture test
  is what keeps them from drifting, so it is regenerated on every felixd bump.
- `fx` is not in the image, so it adds nothing to the machines' attack
  surface. It is a program people install, and when it is published it ships
  like the components do: reproducible, with checksums and a signature.

## Amended 2026-12-24

**fx reads felixd's records with felixd-core's decoders, not its own.** The
reason for its own has gone: since 0.2.0-preview.3 felixd-core asks for
version ranges instead of exact pins, so it resolves without a yanked crate,
and `fx at` has linked it since it was built. felixd-core also reads what
every earlier release wrote, which fx's decoders were copies of.

The connection, the decoding and the `why` walk move to a crate of their own,
[`tools/reader`](../../tools/reader/). Mission control's desktop app will read
through it ([0012](0012-mission-control-is-a-dioxus-client.md),
[#481](https://github.com/GetFelix/ninelives/issues/481)), so the app and the
command line cannot disagree about a record. The crate only reads. The client
under it can write, and leaves the crate only with a feature `fx run` needs.

What stays: a version or kind the linked release does not know is refused,
never guessed; the bytes each release wrote are kept and read in the tests;
and a felixd bump that is not on the list of releases read fails CI. fx links
the felixd the images pin, or for the time of a bump the release after it,
since a pin moves in a pull request of its own (I12). Names in
a spec are checked again before a stream they name is asked for.

## Reopen when

- The name service lands (#11), to replace the fixed mapping.
- felixd grows `why` itself: fx should then use it.
- felixd adds a read-only role, or per-lease tokens
  ([felixd#74](https://github.com/GetFelix/felixd/issues/74)) change what a
  record's publisher proves.
- Someone needs fx on a machine. That would be a change to S1 and gets its own
  record.
