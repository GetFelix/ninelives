# The workload library

The part of NineLives that says what can be started: a list of entries, each
checked before it is offered, kept on the log and read live by `fx` and
Mission control. Decision: [0024](../decisions/0024-workload-library.md). What
an entry is for, and what people see, is in
[workload-library](../workload-library.md). This page is how it works.

**Status:** design. The first pieces need nothing else and are in `library/`:
reading and checking a manifest and the requests, making the request that starts
an entry, and the library's state, folded from the log (`state.rs`). `fx library
list`, `show` and `start` use them on the entries fx is built with
([fx.md](fx.md#fx-library)); `sync` is not built. The program
around it that runs on the log needs felixd's settings (GetFelix/felixd#459) and
typed requests ([#504](https://github.com/GetFelix/ninelives/issues/504)).

## What it does

A publisher writes manifests and signs an index of them. `fx library sync`
puts both on the stream `sys.library`. A system program, `library`, reads them
there, checks each against the rules below, and keeps one entry for each in a
felixd view. Clients draw the library from that view and nothing else.

## What it does not do

- Start, update or stop anything. A start is a request like any other, which
  admission decides.
- Fetch anything. It reads what is on the log.
- Hold modules or images. An entry names them by hash. A module is in felixd's
  `modules` cache and an image in S3
  ([#328](https://github.com/GetFelix/ninelives/issues/328)).
- Judge a workload. It checks what an entry says, not whether the program
  behind it is any good.

## Interfaces

### The manifest

TOML, at most 64 KiB, in the shape shown in
[What an entry holds](../workload-library.md#what-an-entry-holds). The crate
`nl-library` (`library/`) reads it into an `Entry`, or returns every problem in
it with its place, such as `program.alert.setting.above.min: is over max`. It
is a function of the bytes: no file, clock or network, so CI, the `library`
program and a replay of that program all give the same answer.

It refuses:

- a field it does not know, anywhere;
- a format or a `needs-client` above what it knows;
- a module, or later an image, that is not named by its full hash;
- text that is markup, holds a link, or holds characters that hide or reorder
  what is around them;
- an expression that is not one of the comparisons in [Rules](#rules);
- a program kind that nothing can start yet. For now only `stream` is read.

`category` is optional and up to 32 of `a-z`, `0-9` and `-`. It says what kind
of work the entry does, such as `alerts` or `routing`, and clients group by it.
No list of them is fixed here, so a new one needs no new reader.

A program's names are kept in the order of the names, not the order they are
written in, since TOML gives a table no order. That order is the order of the
streams in the workload's spec, and so the record of which name was bound to
which stream until a spec holds names itself (GetFelix/felixd#454).

### Rules

There are three forms, and no others:

| Where | Form | Example |
|---|---|---|
| `healthy` | comparisons of `behind` (records) and `last-input` (time), joined by ` and ` | `behind < 100 and last-input < 5m` |
| A figure's `bad` | a comparison with a number | `> 0` |
| An alert's `when` | a figure, compared | `over > 0` |

Clients get them taken apart, as `{"op": ">", "limit": 0}`, so none of them
parses a rule.

### Records on `sys.library`

A program doesn't see the key a record was published under, so each record says
what it is in its first line.

| First line | After it |
|---|---|
| `manifest` | The manifest's bytes, which its sha256 names |
| `index ed25519:<128 hex digits>` | The index, as JSON. The digits are an Ed25519 signature over exactly these bytes |

An index is a publisher's whole list:

```json
{"format": 1, "publisher": "getfelix", "number": 12,
 "signed": "2026-12-25T00:00:00Z", "expires": "2027-01-25T00:00:00Z",
 "entries": [
   {"id": "getfelix/threshold-alert", "version": "1.0.0", "manifest": "sha256:…", "state": "offered"},
   {"id": "getfelix/old", "version": "1.0.0", "manifest": "sha256:…", "state": "withdrawn",
    "why": "It loses alerts", "replaced-by": "getfelix/threshold-alert"}]}
```

`state` is `offered`, `withdrawn` or `blocked`. An index holds every version the
publisher ever offered, at most 1,024. One that leaves any out is refused, so an
entry can't disappear by a slip.

Manifests that nothing names yet are kept, up to 1,024 of them; past that, the
oldest goes.

A tenant's own entries have no index. Someone with the grant `library.offer`
sends the request `ninelives:library/offer@1`, and admission's decision takes
the index's place.

### Requests

What a person asks about the library and about apps
([0025](../decisions/0025-apps-are-directories.md)) is decided by [admission](admission.md)
([#504](https://github.com/GetFelix/ninelives/issues/504)). The checks of the
bodies are in `nl-library` (`request.rs`), as functions of the body and of what
admission already accepted.

| Request | Key | Body | Refused, beside a body that does not read |
|---|---|---|---|
| `ninelives:library/offer@1` | `publisher.entry` | `version`, `manifest` (its sha256) | `signed_publisher`: the publisher's entries come from an index it signs. `another_manifest`: the version already stands for another one |
| `ninelives:library/withdraw@1` | `publisher.entry` | the same | `no_such`: it was never offered |
| `ninelives:app/start@1` | the app's name | `entry`, `version`, `manifest`, and 1 to 32 `items`, each a felixd workload or a VM to create | `unknown_type`: an item that starts nothing. `not_its_own`: an item whose name does not begin with the app's name and a `-` |
| `ninelives:app/update@1` | the app's name | as a start, whole | What an update may not change: [apps.md](apps.md) |
| `ninelives:app/stop@1` | the app's name | nothing | |

The client makes the start's body from the entry and the filled-in form
(`start.rs`), so `fx` and Mission control start the same thing, and admission
needs no copy of the library to decide. Until a cluster runs that admission,
`ninelives-start` (`tools/start/`) sends the felixd request of an entry's one
program by itself. A stream the entry asks for is one the
person names, or a new one, `wl.<id>.in`, made with the program. Each spec has
the entry, its version and the program as labels. What is wrong with a form is
said all at once, each by its place in the entry.

Each item is then checked by the rule and the grant of its own type, and one
refusal refuses the app. An app's name is at most 48 characters, so that its
programs' names fit in felixd's 64. The name alone does not say whose a program
is: `web-db-x` can be `db-x` of the app `web` or `x` of the app `web-db`. So
admission keeps the app with each program it accepts, and a name another app
holds is refused.

### The view

The program `library` writes its output `entry`, and felixd keeps the newest
for each key in the cache `views`:

| Key | Holds |
|---|---|
| `library/entry/index/<publisher>` | The index's number, its dates, why the newest one was refused, if it was, and which versions it lists whose manifest isn't here |
| `library/entry/<publisher>/<name>` | The newest version offered, as JSON. If none is offered any more, the newest there was |
| `library/entry/<publisher>/<name>@<version>` | Each version |

`index` is not a publisher's name: an id has exactly one `/`, and a manifest
under a publisher called `index` is refused.

## Invariants

- **L1.** Every entry in the view came from a manifest whose sha256 a signed
  index, or an accepted offer, names.
- **L2.** An index whose number is not above the last accepted one from the
  same publisher changes nothing. Neither does one whose signature does not
  verify with a key listed for that publisher.
- **L3.** An entry's id is under its publisher's own name. A publisher with a
  key in the list offers by its index only: an accepted offer under its name
  changes nothing.
- **L4.** A version, once offered, always means the same manifest. Another
  hash for it is refused.
- **L5.** An entry never leaves the view. Withdrawing one changes its state.
- **L6.** No bytes on `sys.library` stop the program. What it cannot read it
  rejects, with a reason on the log, and goes on.
- **L7.** The check of a manifest gives the same answer wherever it runs.

## Failure modes

| What fails | What happens |
|---|---|
| The program's machine dies | It resumes on another core machine, as any workload does. Clients keep the entries they have |
| A sync stops halfway | Manifests go up before the index. An index that names a manifest the log does not hold offers the rest and says which is missing |
| An index expires | The entries stay, marked out of date. Nothing that runs is touched |
| A newer entry format | Refused with its reason. The entries before it stay |
| A signing key is stolen | See [Security](#security). A new key list and a new index that blocks what the thief offered |

## Security

It runs as a system program on core machines
([0019](../decisions/0019-system-programs-namespace.md)), with no effects, so it
reaches nothing but its two streams.

- **Who may publish to `sys.library`** is a Felix grant, held by operators.
  That grant alone offers nothing: the index has to be signed.
- **The keys** are the program's settings, by publisher. They change at a
  recorded input, by an operator, and every replay sees the list each index was
  checked with. The private keys never touch a cluster.
- **An entry gives no right.** A start is checked against the person's own
  grants, and the program gets only the names its spec holds.
- **What an entry can still do** is ask for a bad thing in good words. So the
  page shows what it may see in the client's own words, never the entry's, and
  shows the publisher beside the name.

The threat model gets rows for a bad entry, a stolen publisher key and an old
index played back, with the program.

## Test plan

| What | Where |
|---|---|
| Each rule on a manifest, one change at a time, and every byte changed or cut | `library/tests/manifest.rs` |
| Every entry kept in the repository, with the settings felixd's own README shows for it | `library/tests/entries.rs`, and `nl-library check` in CI |
| What a person gave, against what the module would refuse | `library/tests/entries.rs` |
| What a form becomes: felixd's own fields, a program that reads another, names too long, streams nobody may read | `library/tests/start.rs` |
| L1 to L6 | `library/tests/state.rs`, over recorded inputs. One run of the program on a broker, once it exists |
| Each stream entry started, watched, killed and stopped | felixd's three-node test cluster, once the program exists |

## Open questions

- **Who holds the signing key, and where.** Needed before the first index.
  Until then the eight entries are files in `library/entries/`, with zeros for
  the module's hash in the four whose programs no felixd release ships yet.
  The other four have theirs from the signed `SHA256SUMS` of felixd
  0.2.0-preview.4.
- **Keeping an offered module.** `fx library sync` puts each entry's module in
  felixd's `modules` cache, so a start uploads nothing. `felixd gc --modules`
  (GetFelix/felixd#460) deletes a module that no spec and no waiting request
  names, and an entry is neither. Either gc also reads the hashes the
  library's view names, or `sync` puts back what is missing and a start says
  so when it is not there. The first is better, and is a change to felixd.
- **When the entries move to a repository of their own** (0024). They are kept
  so that `library/entries/` can move as it is.
