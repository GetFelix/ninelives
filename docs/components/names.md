# Name service

Status: implemented ([#11](https://github.com/GetFelix/ninelives/issues/11)); three of its open questions were decided on 2026-12-23. Slice 1, the program ([`system/names/`](../../system/names/)), is built, packaged in `programs.tar.gz` and the dev kit, deployed by default through `fx cluster init` (`--names` and `--programs`) and `scripts/dev_cluster.py`, and exercised with bind/failover/resolve in `scripts/smoke_cluster.py` and fuzz targets in [`system/names/fuzz/`](../../system/names/fuzz/). Slice 2, `fx ls`, which resolves and lists names read only, and slice 3, `fx bind`, `fx unbind` and `fx cat`, are built ([fx ls](fx.md#fx-ls), [fx bind and fx unbind](fx.md#fx-bind-and-fx-unbind), [fx cat](fx.md#fx-cat)). #505's computed paths `/vm`, `/vol` and `/node` are built too ([Computed paths](#computed-paths)).

## What it does

The name service keeps the cluster's namespace: a tree of paths, such as
`/svc/orders` or `/u/alice/today`, each naming one stream, one cache entry
or one workload. It is a system program on the log, a felixd workload
called `names` that runs in each namespace beside admission. Its only input
is a stream of bind and unbind requests, its state is the tree, and each
change it accepts is a keyed output that felixd folds into a cache.
fx and mission control resolve a path with a cache read or two, so a name can move to another
stream without anyone changing how they write it. Every name has a view: the
root view, which every principal sees, and one view per principal, which
that principal can add to and shadow, as a Plan 9 process can bind over its
namespace. Because every bind is a request on the log, `fx why` on a name
shows who bound it, when and under which decision, and replaying the
program gives the tree at any past offset.

## What it does not do

- **It grants nothing.** A name points at a stream. Whether a principal can
  read or write that stream is still Felix's grants, checked on every call.
  Resolving a name to a stream someone cannot read gets them nothing more
  than the stream's name.
- **It does not rename Felix streams.** Felix and felixd keep their flat
  stream names (`wl.<id>.out`, `sys.specs`). Names live only in the tree,
  and only clients resolve them. Nothing in Felix or felixd reads the tree.
- **It does not move the built-in paths.** `/proc/<id>`, `/stream/<name>` and
  `/sys/<name>` keep the meaning fx gives them today
  ([fx paths](fx.md#paths)), and `/vm`, `/vol`, `/net`, `/node`, `/app` and
  `/lib` are kept for the computed paths
  [#505](https://github.com/GetFelix/ninelives/issues/505) adds. They are
  computed, not stored, and no bind can shadow them, in the root view or any
  other. So a path that works with fx now works the same once the name
  service runs.
- **It is not a file system.** No file contents, no 9P, no mount of a remote
  server. A name's target is a Felix stream, a cache entry or a workload.
- **No per-process views here.** A view belongs to a principal, as Felix
  authenticates it. A program's own view is the list of names in its spec,
  bound when the spec is written
  ([0026](../decisions/0026-a-program-sees-its-names.md)).
- **No union directories.** A path names one target. A directory is the set
  of paths under it. Plan 9's `bind -a` and `-b`, which merge directories,
  are left out until someone needs them.
- **It does not resolve inside workloads.** A workload's spec names its
  input streams by their Felix names, as admission checks them. A name in a
  spec would make a workload's inputs depend on the tree's state, which
  replay would then need too.

## Interfaces

### Paths

A path is `/` followed by 1 to 16 segments joined by `/`. A segment is 1 to
64 bytes of `a-z`, `0-9`, `-`, `_` and `.`, and is not `.` or `..`. A whole
path is at most 255 bytes. A trailing `/` names the directory itself.

The top-level segments `proc`, `stream` and `sys` are the built-ins, and so
are `vm`, `vol`, `net`, `node`, `app` and `lib`, which
[#505](https://github.com/GetFelix/ninelives/issues/505) reserves for
computed paths before the first name is stored, so that none is ever
shadowed. `u` is for principals' own subtrees: `/u/<principal>/<name>...`
can be bound only in that principal's view and by that principal. Every
other top-level segment, such as `svc`, is open to the root view, by an
operator.

A Felix principal is a string with no rule on its characters: `p:alice`, or
the hex of `sha256(iss + "|" + sub)` (0009). In a path and in a key it is
written as one segment: each byte of `a-z`, `0-9`, `-` and `.` as itself, and
every other byte, `_` included, as `_` and two lowercase hex digits. So
`p:alice` is `p_3aalice`, and the 64-character hex id is itself. The encoding
is one-to-one and is read back the same way; a segment that does not decode
(a `_` not followed by two lowercase hex digits) is `bad_path`. A principal
whose encoding is longer than 64 bytes has no `/u/` subtree: a request for
one is `bad_path`, and its own view holds no names.

### Targets

| Target | Means | JSON |
|---|---|---|
| Stream | A stream in the workload namespace, by its Felix name | `{"stream": "orders"}` |
| Workload | A workload by id; where a stream is meant, its output stream | `{"workload": "stats"}` |
| Cache entry | One key of one cache in the workload namespace | `{"cache": "prices", "key": "eur"}` |

A target is checked for its form (felixd's id rule; fx's stream name rule,
1 to 255 bytes of `A-Z`, `a-z`, `0-9`, `.`, `_` and `-`, not `sys.`; a cache
name by the stream name rule and a key of 1 to 255 bytes), not for
existing: a name can be bound before its stream is created, and a stream can
be deleted under a name. A client that resolves a name to a missing stream
says so.

### Requests

On `sys.names.in`, in the system namespace, as JSON:

```json
{"format": 1, "op": "bind", "view": "own", "path": "/svc/orders", "target": {"stream": "orders"}}
{"format": 1, "op": "unbind", "view": "root", "path": "/svc/orders"}
```

`view` is `own` (the requester's view) or `root`. A client writes these bytes
with the program's crate (`nl_names::Ask`), with no space and in this field
order, and checks them first with the program's own checks that need
neither the requester nor the tree (`Ask::check`: `bad_path`, `built_in`,
`not_yours` for `/u/` in the root view, `bad_target`), so it never publishes
what the program rejects from anyone. `fx bind` takes a target as
`stream:<name>`, `workload:<id>` or `cache:<cache>/<key>`. The requester is the
principal the broker recorded as the record's publisher, never a field of
the request, as admission does with intake. A bind to a path already bound in
that view replaces it; an unbind of a path not bound is rejected as
`not_bound`. A request's path names a name, never a directory, so a trailing
`/` is `bad_path`; so is `/u/<principal>` with no name under it. Fields not
listed here make a request `unreadable`.

### Decisions

Every request gets one output on `wl.names.out` named `decision`, keyed by
its `sys.names.in` offset in decimal, in the shape of admission's decisions:

```json
{"format": 1, "request": 41, "requester": "alice", "outcome": "accepted"}
{"format": 1, "request": 42, "requester": "bob", "outcome": "rejected", "reason": "not_operator", "detail": "the root view takes binds from operators only"}
```

Reasons: `unreadable`, `no_requester`, `bad_path`, `bad_target`, `built_in`
(a path under a built-in top-level segment), `not_yours` (`/u/<p>` from
anyone but `p`, or in the root view), `not_operator` (the root view from
anyone but an operator), `not_bound`, `over_limit`. A request wrong in
several ways gets the first that applies, in the order `unreadable`,
`no_requester`, `bad_path`, `built_in`, `not_yours`, `not_operator`,
`bad_target`, `not_bound`, `over_limit`.

### The tree, as outputs and a cache

An accepted request writes a second output, `entry`, with the change: the
new entry or, for an unbind, a tombstone. A rejected request writes the
`decision` alone.

| Output | Written for | Key | Payload |
|---|---|---|---|
| `decision` | Every request | Its `sys.names.in` offset, such as `41` | The decision above |
| `entry` | An accepted request | `<view>:<path>` | `{"target": ..., "bound_by": "alice", "request": 41}`, or for an unbind an empty payload |

`<view>` is `root` or `u:<segment>`, the principal written as a segment as
[Paths](#paths) says. Neither a segment nor a path holds `:`, so a key splits
one way only: `root:` and the path, or `u:`, the segment up to the next `:`,
and the path. An unbind's `entry` has an empty payload, which is how felixd's
views mark a key deleted; the request offset that unbound it is in its
`decision`.

The spec sets `view = "entry"` (felixd's `felixd run --view`, [felixd
PR 422](https://github.com/GetFelix/felixd/pull/422), in review, the
materialized view [#274](https://github.com/GetFelix/ninelives/issues/274)
asked for). The workload's holder then folds its `entry` outputs, after they
land, into felixd's cache `views` in the workload namespace: key
`names/entry/<view>:<path>`, the latest output winning, an empty payload marking
the key deleted. A client reads that key and decodes the value with
felixd-core's `views::Entry`: a payload, deleted, or a payload too large for
a cache value, read from the output record at the entry's offset, which an
entry of at most 1 KiB never is. The entry names the output record it came
from, so a client that must be sure checks it on `wl.names.out`, which only
the holder writes, for as long as the stream keeps the record. A `view` spec needs record level 8, so every node must
run a felixd that has it, and `felixd init` must be run again on a namespace
made before it, which creates `views` and gives nodes write on it.

Until NineLives ships that felixd, the spec sets `render` (record level 3), so each snapshot of `names`
carries the tree as text (its `inspect` is the tree as JSON), and a client
resolves from the latest snapshot's rendering plus the `entry` outputs after
it, as `fx at` reads a workload's state. felixd leaves a rendering over 4 MiB
out of a snapshot with only a warning, so the tree is bounded to fit (N8):
at most 3,072 names in all views together, each entry, its key and payload
together, at most 1 KiB, which renders in about 3 MiB. A client that still
finds a snapshot with no rendering folds the `entry` outputs from the start of `wl.names.out`, which
the program keeps untrimmed for that reason. That costs a read of the snapshot
stream and of the outputs since it, bounded by the snapshot cadence, instead
of one cache read.

### Resolution

A client resolving path `P` for principal `U`:

1. `P` under a built-in top-level segment: the built-in rule, with no read.
2. Otherwise read `u:<U>:P`, with `U` written as a segment, then `root:P`. The first found is the target.
3. Neither: the name is not bound. The client says so and stops.

`U` is the principal the client connects as. fx takes it from the `sub` claim
of its Felix token, which is the principal the broker records for what that
token publishes; it does not verify the token, since the principal only picks
which view to read and every view is readable by the tenant. A client that
cannot tell its principal, or whose principal has no view of its own, reads
the root view alone and says so.

With the cache, that is at most two reads. A directory lists the names in
both views under it, the principal's shadowing the root's, with the
built-ins at `/`; a cache has no prefix read, so a directory listing comes
from the rendering, or from a `<view>:<dir>/` listing entry the program
writes as an `entry` output too, at most 1,024 names, once the cache exists.

### Computed paths

Built for `/vm`, `/vol`, `/node`, `/net`, `/lib` and `/app`
([#505](https://github.com/GetFelix/ninelives/issues/505), [fx's computed
paths](fx.md#computed-paths)). `/net` reads the address controller's records
on `wl.ipam.out` in `system` (guest-leases.md), as `/vol` reads
`vm-placement`'s. `/net`, `/lib` and `/app` are built against the formats
their designs give, and nothing on main writes those records yet, so on a
cluster today they are empty.

**A kind's directory.** A resource kind gets a top-level directory from its
plugin's declaration ([plugins.md](../plugins.md#what-a-declaration-says)):
the new field `path`, a top-level segment such as `vm`. The declaration's
`noun` is not enough, since the directories #505 names differ from the nouns
for volumes (`volume`, `/vol`) and networks (`network`, `/net`). A resource's
claim key, its key in felixd's `observed` cache, on its drivers' event
stream and among its controller's `desired` outputs, is
`<plugin>.<noun>.<name>`, which felixd's driver workloads already fix, so
`noun` and the plugin's name say where its records are and no other field
is added for that. The declaration also names, in `desired_by`, the control
workload whose `desired` outputs felixd keeps as its view `desired` in the
`views` cache, under `<desired_by>/desired/<key>`, where its drivers read
them, and whose output stream is where `fx at` and `fx why` read a
resource's history. `path` must be one of the reserved
segments (N1): reserving another is a change to `BUILT_IN` made before the
plugin's install is accepted, so no stored name is ever shadowed by a new
kind. Until the `plugins` cache exists, fx and the shared reader
(`ninelives-reader`'s `resources`) hold the first-party declarations as
values; reading them from the cache is the next step, and then a new kind
gets a path with no change to fx.

Machines are felixd's own, not a plugin's: `/node` is fixed, read from the
`nodes` cache, as mission control lists machines.

#### Where a kind's records are

A resource's records are read in two namespaces of the cluster tenant, each
where its writers run.

- **What is wanted:** the controller's (`desired_by`) view `desired` in
  `views` and its output stream, in that workload's namespace. For VMs and
  volumes that is `vm-placement`, which runs in `system`
  ([0019](../decisions/0019-system-programs-namespace.md),
  [vm-placement.md](vm-placement.md)), so `/vm/<name>/spec`, `/vol/<name>`,
  `/vol/<name>/spec` and their history (`fx at`, `fx why`) are read there:
  `views` and `wl.vm-placement.out` in `system`, and the walk from an output
  on through admission's decisions and the requests in `system` and
  `system.sys`.
- **What the drivers say:** their event stream, `obs.<plugin>`, one for
  every machine, is in the controller's namespace too, since it is the
  controller's input ([vm-placement.md](vm-placement.md#a-machines-drivers)),
  so `/vm/<name>/log` and `/vol/<name>/log` are read in `system`.
- **What is seen:** the `observed` cache, in the namespace the client
  connects to, where the machines' felixd agents are nodes and `/node` is
  read.

Each kind names its control namespace (`Kind::control` in the reader's
`resources`), and fx and mission control open a second reader of it over
the same connection, as the same principal, reading only.

*Why.* 0019 lets only core machines' `system` agents write in `system`, and
gives a driver on any machine nothing there but to read the outputs it acts on
and to report to its plugin's stream. A driver therefore cannot hold claims or write
`observed` in `system`; it does both where its machine's felixd agent is a
node, which is the namespace connected to (`driver-host`'s `namespace`
setting; `control` is the other). What is wanted is the other way round: only
`vm-placement` writes it, and 0019 places it in `system` because its inputs,
admission's decisions and `obs.<plugin>`, are only written there. Reading a
spec in the namespace connected to would show what any machine's felixd
agent, a node there, can write as if `vm-placement` had decided it (0019's
T84), so a `desired` entry put in that namespace has no path.
plugins.md's example manifest still lists `vm-placement` among vm-qemu's
controllers in `plg.vm`; 0019, accepted with vm-placement.md following it,
places it in `system`, and this follows 0019. A plugin's own controllers,
which 0015 and 0019 run in `plugin.<id>`, name that namespace when their
kinds are declared.

**What a resource's names point at.** Each resource is a directory holding
the same few names where they make sense. None takes a command.

| Path | Points at | On the log? |
|---|---|---|
| `/vm/<name>/state` | `observed`, key `vm-qemu.vm.<name>`: what vm-qemu's driver last saw (felixd-driver's entry: status, desired version acted on, epoch, host) | No: a driver's cache entry, not replayed, no history |
| `/vm/<name>/spec` | `views`, key `vm-placement/desired/vm-qemu.vm.<name>`, in `system`: power and spec, what `vm-placement` wants, as the drivers read it | Yes: `vm-placement`'s `desired` outputs keyed `vm-qemu.vm.<name>`, on `wl.vm-placement.out`; the view's entry names the one it holds |
| `/vm/<name>/log` | `obs.vm-qemu`, in `system`, the events about that key (felixd-driver's events name the resource, which is also the record's key) | A stream: read, not replayed |
| `/node/<id>/state` | `nodes`, key `<id>`, with its mark in `drains` and the leases that name it | No: a cache with a TTL |
| `/node/<id>/log` | `sys.facts`, the facts node `<id>` wrote | Yes, while a scheduler runs, and trimmed below its oldest snapshot |

A node has no `spec`: what operators want of a machine (0014's requests)
is not a record per machine yet.

**A resource exists while its view entry has a value.** `/vm/<name>` is a
path only while vm-placement's view holds a value for `vm-qemu.vm.<name>`;
an empty output leaves the key there, marked deleted. A deleted VM has no
path, even while its driver still reports tearing it down, and `fx at`
before the delete still shows it from `wl.vm-placement.out`. A VM wanted
and not observed is listed, with no `state` yet and nothing in its `log`.
An output too large for a cache value is kept only on the stream, and the
view's entry names it: the reader reads it there. A volume
exists while vm-placement's record of it does, below.

**A volume is named by its name, and read from vm-placement's record.**
`/vol/pgdata`, as [volumes-and-networks.md](volumes-and-networks.md)
(accepted, 0032) has it: a volume is a thing of its own, made by name, kept
when its VM is gone. vm-placement keeps one record per volume, the `out`
output keyed `volume/<name>` on `wl.vm-placement.out` in `system`
([vm-placement.md](vm-placement.md#outputs)): its id, length, owner, the
decision that made it, its image, its machine, its VM, and whether it is
being deleted; empty once it is gone. That record is the volume, so `/vol`
is not a plugin's kind and not in the reader's `KINDS`: a volume made by
itself is on no machine and has no `desired` key until a VM uses it, and a
VM's firmware variable store has a key and no name. The reader's `volumes`
folds the record, since vm-placement's one view is `desired`.

A name can be used again once its volume is gone, so `fx at` reads a
name's history by the record and shows the volume that had it then. The
record names the volume's id, which is never used again, and a volume's
`state`, `spec` and `log` are its file's, by that id:

| Path | Points at | On the log? |
|---|---|---|
| `/vol/<name>` | `wl.vm-placement.out`, the latest `out` output keyed `volume/<name>`, in `system` | Yes: that record, and those before it |
| `/vol/<name>/state` | `observed`, key `storage-local.volume.<id>`: what storage-local's driver last saw (present, absent or deleted, its length, owner and machine) | No, as a VM's |
| `/vol/<name>/spec` | `views`, key `vm-placement/desired/storage-local.volume.<id>`, in `system`: the machine, owning VM, length and image `vm-placement` asks for, once the volume is on a machine | Yes: `vm-placement`'s `desired` outputs keyed `storage-local.volume.<id>` |
| `/vol/<name>/log` | `obs.storage-local`, in `system`, the events about that key | A stream, as a VM's |
| The three, of a volume of two copies | `state` and `log` as above, by `storage-replicated.volume.<id>.<machine>` on `obs.storage-replicated`, of the machine that uses it; `spec` is `volume-copies`' record of the copies, `volume-copies/desired/storage-replicated.volume.<id>` | Not yet |

vm-placement takes names of 1 to 64 of `a-z`, `0-9` and `-`, which are path
segments. A record under any other name is left out of `/vol` and counted.

#### The library and apps

Neither is a plugin's kind, so neither is in the reader's `KINDS`. Each has a
module of its own in the reader, `library` and `apps`, which fx reads
through and mission control can too.

| Path | Points at | On the log? |
|---|---|---|
| `/lib/` | the publishers with an entry in the library program's view | |
| `/lib/<publisher>/` | that publisher's entries, the newest version of each, with its name, version and state | |
| `/lib/<publisher>/<entry>` | `views`, key `library/entry/<publisher>/<entry>`, in `system`: the entry's JSON ([library.md](library.md#the-view)) | Yes: the program's `entry` output keyed `<publisher>/<entry>` on `wl.library.out`, which the view entry names |
| `/app/` | every app an accepted `ninelives:app/start@1` made | |
| `/app/<name>/spec` | admission's accepted start or update for the app, a record on `wl.admission.out` | Yes: `fx at` reads admission's decisions about the app, start, update and stop |
| `/app/<name>/<program>` | the workload `/proc/<name>-<program>` or the VM `/vm/<name>-<program>` the decision started | That path's own |

**The library** runs in `system` (0019), so `/lib` is read there: the
`views` cache, and its output stream for `fx at` and `fx why`. An entry is
one name, not a directory: it is the newest version, and the older versions
the view keeps (`@<version>` keys) are counted in its line, not given paths,
since `@` already means a position in fx's paths. An entry never leaves the
view (library.md's L5), so a withdrawn one keeps its path and says
`withdrawn`. One too large for the cache is read from the output record the
view names.

**An app** is what admission accepted for it (0025): a start makes it, an
update replaces what it holds, a stop marks it stopped. Stopping deletes no
stream and no volume, so a stopped app keeps its path, and its line says when
it was stopped. An app's names are its items' names with `<name>-` taken off,
as `/app/receipts/reader` is `receipts-reader`; an item whose name is not the
app's own (admission refuses one, `not_its_own`) is not shown. fx reads a
program's path in its place, so `fx cat /app/receipts/db/state` is
`fx cat /vm/receipts-db/state`, and says so on stderr. An item named `spec`
is reached by its own path, since `spec` is the decision.
All of it is read in `system`, where NineLives' admission decides apps (0019);
the path a program is read as is read where that path is.

The reader takes felixd's decision about a typed request (#504; felixd's
records.md): `request`, `outcome` (`granted`, felixd's word for a typed
request it let through, where a workload spec is `accepted`), and the
request's `type`, `key` and `body` quoted beside them, the body being what `nl-library`'s `request.rs` checks. That is
one function, `apps::decided`, to check against admission's format when it
lands. There is no view of apps yet, so the reader folds admission's last
65,536 records, and a listing says when the stream holds more than that, or
Felix has trimmed it, and an app started before may be missing. The `apps`
program 0025 describes, which carries out an update's steps, is the place
for a view of apps; once it keeps one, `/app` reads that.

#### Not yet

The rest of #505, and why each waits:

- **Mission control's tree** ([#507](https://github.com/GetFelix/ninelives/issues/507))
  lists machines from the same `nodes` read as `/node`, and VMs through the
  reader's `follow`, which reads each kind with
  `resources::list(control, drivers, kind)` in the same two namespaces as
  `fx ls /vm`. Volumes, library entries and apps are not in its tree yet.
  `follow` already folds the volumes at each look, on from the last
  (`News::Volumes`), and the others it can list through
  `library::catalog(system)` and `apps::read(connected)`.
- **Nothing writes vm-placement's view yet.** `vm-placement`'s workload is
  built and not deployed (vm-placement.md, "Not yet"), so on a cluster
  today `/vm` and `/vol` are empty. The reader reads where the drivers on
  felixd's driver runtime read and write: the view in `system`, and their
  events on `obs.<plugin>` there. It does not read the `desired` cache or
  the per-machine `obs.<host>.<plugin>` streams of the drivers before them,
  which no cluster ran with vm-placement.
- **storage-replicated's volumes** (0022) join `/vol` through vm-placement's
  record of each volume, which would then name the plugin that holds its
  copies; `state`, `spec` and `log` would follow that plugin's keys.
- **`/net`'s records** are written by the address controller's workload
  ([#331](https://github.com/GetFelix/ninelives/issues/331)), which is in
  review: `network/<name>` and `lease/<vm>/<card>` outputs on `wl.ipam.out`
  in `system`. A network is not a driver resource: no `desired` key, no
  driver. `fx at` is not built for `/net`.
- **Nothing writes `/lib`'s or `/app`'s records yet.** The `library`
  program that keeps the view needs felixd's settings and typed requests
  (library.md), and admission decides no app requests until #504. Both are
  built and tested on fixtures in the formats their designs give.
- **An app's own streams.** 0025 puts the streams an app makes under its
  directory. Today an entry's programs read `wl.<id>.in` and write
  `wl.<id>.out`, which are under each program's `/proc/<id>`; a stream
  between programs, or one 0026's names bind, gets a name under
  `/app/<name>/` when the spec holds names (felixd #454).
- **The `plugins` cache.** The first-party kinds are held as values in the
  reader until it exists; then a kind gets a path from its declaration with
  no change to fx.

### Programs and grants

| Who | Grants |
|---|---|
| `names` (the workload) | Read `sys.names.in`; write `wl.names.out` (felixd's node grants, as for any workload) |
| `names`'s holder, folding its view | Write felixd's `views` cache (felixd's node grants, as `felixd init` sets them) |
| A principal who binds | Publish on `sys.names.in`; read on `wl.names.out` and `workloads`, for `fx bind` to see the decision and that `names` runs |
| A client that resolves | `cache.read` on the `names/entry/` prefix of `views`, which reads this view and no other |
| An operator | As a principal; the program's policy lists operators by principal, as admission's does |

`names` runs as a system program, in the system tenant on control machines
once [#273](https://github.com/GetFelix/ninelives/issues/273) lands, and
as a system workload of the namespace, like admission, until then.

### Slices

1. The program (`system/names/`), its decisions and `entry` outputs, with
   replay tests and fuzz targets (`system/names/fuzz/`); packaged in
   `programs.tar.gz` and the development kit (`scripts/dev_kit.sh`), deployed
   beside admission by `fx cluster init` (`--names` in any namespace, and
   automatically from `--programs` in `system`) and `scripts/dev_cluster.py`
   (in both `default` and `system`), and exercised with bind/failover/resolve
   in `scripts/smoke_cluster.py`, with `--render` and `--view entry`. In the
   felixd the image ships, `names` is one of the system workloads, which may
   read its own `sys.names.in`. Mission control's live check runs it that way.
2. fx resolves any path, read only, from the rendering and the outputs after
   it, and `fx ls <dir>` lists a directory. fx's paths keep working with no
   name service running. Built as `fx ls <path>`
   ([fx ls](fx.md#fx-ls)): a directory, or what one path names. fx links this
   crate natively for the path rules, the principal's segment, the keys
   (`own_view`, `entry_key`, `split_key`) and the fold of `entry` outputs
   (`Tree::apply`), so a client reads the tree by the rules the program
   writes it by.
3. `fx bind` and `fx unbind`, which publish requests the way `fx run` does,
   through the same writer, extended by one call (I13 is widened, in that
   slice's design change). Built
   ([fx bind and fx unbind](fx.md#fx-bind-and-fx-unbind)): the writer has a
   third method, a conditional publish on `sys.names.in`, and fx.md's I13
   says so. The request is built and checked by the program's crate
   (`Ask`, `Ask::check`, `Ask::encode`), and fx waits for the `decision`
   keyed by the request's offset as `fx run` waits for admission's. The
   same slice adds `fx cat <path>` ([fx cat](fx.md#fx-cat)), which resolves
   a path as `fx ls` does and shows the target: a stream's last records, a
   workload's last outputs, decoded, or a cache entry's value.
4. Mission control shows the tree in its resource tree, and each path on a
   page. Built, for the tree as it is now; a past moment is not.
5. Once NineLives ships a felixd with views (felixd PR 422), the spec sets
   `view = "entry"` and clients read `views` instead.

The computed paths are #505's, beside these slices: `/vm`, `/vol` and
`/node` are built ([Computed paths](#computed-paths)).

## Invariants

- **N1.** No path under a built-in top-level segment (`proc`, `stream`,
  `sys`, and #505's `vm`, `vol`, `net`, `node`, `app` and `lib`) is ever in
  the tree, and a request for one is rejected as `built_in`.
- **N2.** The root view changes only on requests from a principal the policy
  lists as an operator.
- **N3.** `/u/<p>/...` changes only on requests published by `p`, where
  `<p>` is `p` written as a segment; decoding the segment gives `p` back,
  and no two principals write as the same segment.
- **N4.** The tree is a function of `sys.names.in` up to an offset: replaying
  the program over the same requests gives the same tree, the same decisions
  and the same cache writes.
- **N5.** Every request gets exactly one decision, accepted or rejected with
  a reason from the list above.
- **N6.** The tree as of request `n` is the `entry` outputs up to `n`'s
  decision folded by key, and equals the snapshot rendering after `n`.
- **N7.** A name's target is never read, written or checked by the program;
  with the cache, resolution reads at most two keys.
- **N8.** No view holds more than 1,024 names, the tree no more than 3,072,
  no entry is over 1 KiB with its key, and no request above 4 KiB is read.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| `names` is not running, or behind | Clients resolve the built-ins as now and say that other names are unavailable, or answer from the cache as it stands | The built-ins are the paths people use today; a stale name is a cache read behind the log, as any felixd cache |
| The `names` view in `views` is lost or behind | The holder folds `wl.names.out` into it again from its cursor; a new holder folding again from an older cursor ends with the same entries; until then clients resolve from the rendering | The tree is on the log; the cache is a view of it |
| A bind to a stream that does not exist, or is deleted later | Accepted; resolution says the target is missing | Binding ahead of creating is useful, and checking existence would make the tree depend on state outside its inputs (N4) |
| A principal floods requests | Each is decided; past its view's limit or the tree's, `over_limit` | Publishing at all needs the grant. A view's limit keeps one principal to a third of the tree; three full views fill it, and the operators then see `over_limit` on their own binds, which the root view's names already bound keep working through |
| A malformed or oversized request | Rejected as `unreadable`, without being parsed past 4 KiB | The request stream takes any publisher's bytes |
| The program panics on a request | felixd's handling of a failed step applies: the workload stops at that input and an operator skips it | The same as every workload; the tree up to that request stands |
| A hostile name points at a stream someone should not read | They get the stream's name and nothing else; Felix still refuses the read | Names grant nothing |

## Security

**Runs as** a felixd workload: deterministic Wasm, no imports, under the
limits its spec sets. It reaches only what its token's grants allow: its
input and its output.

**Trusts** the broker's record of who published each request, as admission
does. It trusts nothing in a request's body about who sent it.

**Answers**: a name is not a capability, so spoofing a name (binding
`/svc/billing` to an attacker's stream in one's own view) changes only what
that principal sees. Binding in the root view, which everyone sees, needs an
operator. A client should show where a resolved name came from (`own` or
`root`, and who bound it), so a person can tell a name someone else chose for
them.

**Reveals**: whoever can read the `names/entry/` keys of `views`, or `wl.names.out`, can read every view's names,
including other principals' `/u/` subtrees. Names are not secrets, but they
can say what someone works on. That is the open question below.

**Requirements and threats**: it adds no listener and no credential. It
answers the confusion of a client reading the wrong stream under a familiar
name (the built-ins cannot be shadowed, N1). The system-tenant placement
is [#273](https://github.com/GetFelix/ninelives/issues/273)'s.

## Test plan

| What | Proves | Where |
|---|---|---|
| Built-in paths, the root view from a non-operator, another's `/u/` | N1 to N3, each reason | Unit, on the program's decision function |
| Principals with `:`, `_`, upper case and non-ASCII bytes, written as a segment and read back; one too long; a segment that does not decode; keys split back into view and path | N3, the key rule | Unit, and `principal` fuzz target in [`system/names/fuzz/`](../../system/names/fuzz/) |
| The same requests replayed from 0 and from a snapshot; the fold of `entry` outputs against the rendering | N4, N6 | Unit, under felixd-runtime |
| One decision per request, including unreadable and oversized ones; a full tree's rendering under 4 MiB | N5, N8 | Unit, and `request` fuzz target in [`system/names/fuzz/`](../../system/names/fuzz/) |
| Resolution order, shadowing, missing targets | N7 and the failure rows | Unit, in fx against an in-memory log |
| A client's request bytes and its check: every request `Ask::check` refuses, the program rejects with the same reason and words, from any requester; `fx bind` and `fx unbind` against the program's own `decide` | N1 to N3 seen from a client, N5 | Unit, in the program and in fx |
| The program beside admission in the smoke cluster, a bind, a failover, a resolve | Failover of the program and the cache | qemu, the smoke job (`scripts/smoke_cluster.py --names`) |

## Open questions

Decided on 2026-12-23:

- **Views are readable by the tenant.** Anyone who can read `wl.names.out`
  or the `names/entry/` keys of `views` sees every principal's names, since names grant
  nothing. Revisited with mission control's sign-in (decision 0016).
- **No directory binds.** Binding `/svc/` to a prefix of stream names does
  not map every name under it, until a real use needs it.
- **`names` runs as a system workload of each namespace**, like admission,
  until the `system` namespace of
  [0019](../decisions/0019-system-programs-namespace.md) is built, and then
  there.

| Question | Who decides | By when |
|---|---|---|
| A felixd release with views (felixd PR 422) for the image to pin. Until then clients resolve from renderings, at the cost of a snapshot read per resolution | felixd, then the image's pin | Before slice 5 |
