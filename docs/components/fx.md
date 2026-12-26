# fx

`fx` is the command people use to work with a NineLives cluster: start a
program on the log, look at a program's state at a past moment, and ask which
inputs produced a record. It is a client on the user's own computer
([0011](../decisions/0011-fx-is-a-client.md)), tracked in
[#12](https://github.com/GetFelix/ninelives/issues/12).

Status: `fx why` and `fx at` are built, in [`tools/fx/`](../../tools/fx/),
and `fx issuer`'s commands but Log. `fx ls` and `fx cat`, which read the name
service's tree, and `fx bind` and `fx unbind`, which change it, are built
([`fx ls`](#fx-ls), [`fx cat`](#fx-cat),
[`fx bind` and `fx unbind`](#fx-bind-and-fx-unbind)). The computed paths
`/vm`, `/vol`, `/node`, `/net`, `/lib` and `/app` ([#505](https://github.com/GetFelix/ninelives/issues/505)),
which `fx ls`, `fx cat`, `fx at` and `fx why` take (`/net` all but `fx at`), are built
too ([Computed paths](#computed-paths)), and so is `fx vm import --dry-run`,
which reads a Proxmox backup or an export from ESXi or VirtualBox
([vm-import.md](vm-import.md)). So are
`fx library list`, `show` and `start` ([`fx library`](#fx-library)). felixd's
releases ship the modules of all nine entries. `fx volume` and `fx network`
([below](#fx-volume-and-fx-network)), and `fx vm create`, `start`, `stop`,
`delete`, `reconfigure` and `describe` ([`fx vm`](#fx-vm)), are built against
a log in memory: a cluster decides and carries out their requests once it
runs a felixd with typed requests, NineLives' admission
([admission.md](admission.md)) and the controllers' workloads. `fx credential`
([below](#fx-credential)) is built and was run against three `nl-credentials`.
`fx what-if` and `fx run` are designed below ([`fx what-if`](#fx-what-if),
[`fx run`](#fx-run)). `fx cluster token` and `fx cluster init`, an operator's
own Felix tokens and `felixd init` after formation, are built
([`fx cluster`](#fx-cluster)), with the operator's client certificate from
`nl-people` ([sign-in](sign-in.md#operators-certificates)), which is not in
the issuer image yet.

## What it does

fx connects to the cluster's Felix brokers as the person running it and
answers three questions from the log. `fx why <path>@<offset>` walks from a
record back through the step that wrote it, the claim and spec it ran under,
and the input that step consumed, upstream through every workload in the
pipeline, until it reaches a record no workload produced. `fx at <time> <path>
inspect` prints a workload's state at a past offset or time. `fx run` submits
a workload through felixd's intake and waits for admission's decision. Names
in all three are paths in one tree, so a later name service changes where
names point, not how people write them.

## What it does not do

- **It is not an interactive shell, and it is not on cluster machines.** A
  production image has no interactive shell (S1). fx runs where its user is.
  Each command is one process that exits; there is no prompt, no session and
  no scripting language. A prompt that reads commands is not planned.
- **It never uses a machine's credentials.** Not the node token, not the
  admission token, not the control plane token. Operator commands that need
  them (`felixd drain`, `felixd run --upgrade-at`, system workloads) stay
  with `felixd`, run by an operator. `felixd init` is still felixd's, run by
  `fx cluster init` with the operator's own tokens ([`fx cluster`](#fx-cluster)).
- **It writes nothing but requests.** `fx why`, `fx ls`, `fx cat`, `fx at`
  and `fx what-if` make no write call at all. `fx run` publishes one request
  on `sys.intake` and uploads its module, which is what felixd's submitter
  role allows. `fx library start` does the same, and uploads only when given
  a module the cluster does not have. `fx bind` and `fx unbind` publish one request on
  `sys.names.in`, which the name service decides. None writes a spec, a
  lease, a workload's streams or the tree.
- **It does not rebuild state by itself in `why`.** `why` reports the records
  that are on the log. Rebuilding state is `fx at`, which replays the module.
- **`fx at` only replays what ran.** It runs the module and inputs the
  workload's output stream was written under, as felixd would. Another
  module runs only in `fx what-if`, which compares and writes nothing.
- **`fx what-if` performs no effect.** A request the module makes is
  compared with the one recorded and answered only by a response already on
  the log. Nothing reaches an executor, and no request history never made is
  sent anywhere.
- **It keeps no state.** No cache, no history file, no config it writes.
- **It is not the name service.** fx's own paths map to felixd's names by a
  fixed rule (below), with no read. Any other path is a name in the name
  service's tree ([#11](https://github.com/GetFelix/ninelives/issues/11),
  [design](names.md)), which `fx ls` and `fx cat` read; the tree keeps fx's
  paths as built-ins that no name shadows. fx never writes the tree: `fx bind`
  and `fx unbind` ask the name service, which decides and writes it.
- **No `ps`, `kill` or `check`.** felixd's `ps` and `check` cover them; fx
  adds only what felixd does not have.

## Interfaces

### Paths

| Path | Means |
|---|---|
| `/proc/<id>` | Workload `<id>`. Where a stream is meant, its output stream `wl.<id>.out`. `<id>` follows felixd's id rule: 1 to 64 bytes of `a-z`, `0-9` and `-`. |
| `/stream/<name>` | Stream `<name>` in the workload namespace. `<name>` is 1 to 255 bytes of `A-Z`, `a-z`, `0-9`, `.`, `_` and `-`, and does not start with `sys.`. |
| `/sys/<name>` | System stream `sys.<name>`, in the system namespace (`<namespace>.sys`), such as `/sys/specs` or `/sys/intake`. |
| `/vm/<name>`, `/vol/<name>`, `/node/<id>` and the names under them | Computed: a VM in vm-placement's view of what is wanted, a volume in vm-placement's records, a machine in felixd's `nodes` cache, each a directory of `state`, `spec` (VMs and volumes only) and `log` ([Computed paths](#computed-paths)). |
| `/lib/<publisher>/<entry>`, `/app/<name>` and the names under them | Computed: a library entry from the library program's view, and an app from admission's accepted decisions ([Computed paths](#computed-paths)). |
| `/net/<name>` and the names under it | Computed: a network in the address controller's records, and its `leases` ([Computed paths](#computed-paths)). |
| Any other path, such as `/svc/orders` or `/u/<you>/today` | A name in the name service's tree, in your view and then the root view ([names.md](names.md#resolution)). `fx ls` and `fx cat` resolve names, and `fx bind` and `fx unbind` change them; `why`, `at`, `what-if` and `run` take fx's own paths. |

A position follows a path after `@`: `@<offset>`, a decimal offset on the
stream. `fx at` takes its position as its own argument instead, an offset or a
time in RFC 3339 (`2026-10-24T14:02:00Z`). Anything else, including a
trailing `/`, a second `@` or an empty part, is
refused. A path names exactly one stream.

### Commands

| Command | What it reads | What it writes | Slice |
|---|---|---|---|
| `fx ls <path>` | For a name: `workloads` (whether `names` runs), the `names` workload's latest snapshot and its rendering, and the `entry` outputs after it. Nothing for fx's own paths | Nothing | names.md, slice 2 |
| `fx cat <path>` | What `fx ls` reads to resolve a name, then the target: a stream's or a workload's output stream's last records, or one cache key | Nothing | names.md, slice 3 |
| `fx bind <path> <target>`, `fx unbind <path>` | `workloads` (whether `names` runs); the name service's decision on `wl.names.out` | One request on `sys.names.in` | names.md, slice 3 |
| `fx ls`, `fx cat`, `fx at`, `fx why` on `/vm`, `/vol` and `/node` | `views` (vm-placement's view `desired`), the drivers' `obs.vm-qemu` and `obs.storage-local` and, for `/vol` and a spec too large for the cache, `wl.vm-placement.out`, all in `system`; `observed`, `nodes`, `drains` and `leases`; `sys.facts`; for `at` and `why`, `wl.vm-placement.out` in `system` or `sys.facts` back from a point | Nothing | #505 ([Computed paths](#computed-paths)) |
| `fx ls`, `fx cat`, `fx why` on `/net` | `wl.ipam.out` in `system`, its last 1,048,576 records | Nothing | #582 ([Computed paths](#computed-paths)) |
| The same on `/lib` and `/app` | `views` and `wl.library.out` in `system`; `wl.admission.out` in `system`, its last 65,536 records | Nothing | #505 |
| `fx why <path>@<offset>` | The record, the claim of its epoch, the spec record that claim names, the merge log entry for a step with several inputs or bound effects, and the same for each upstream workload | Nothing | 1 |
| `fx at <offset\|time> /proc/<id> inspect` | The workload's spec, its first claim, the nearest snapshot, the modules and the inputs after the snapshot, as `felixd replay --to` does | Nothing | 2 |
| `fx run <module> --in <path>... --as /proc/<id> [--set <name>=<value>]...` | Admission's decision on `wl.admission.out` | The module to `modules`, one request on `sys.intake` | 3 |
| `fx library list`, `fx library show <publisher>/<name>` | `views` in `system`, and `wl.library.out` there for an entry too large for the cache; with no connection, nothing | Nothing | [`fx library`](#fx-library) |
| `fx library start <publisher>/<name> --as <app>` | The entry, as `show`; `workloads`, `modules`, `nodes`, `drains`, `leases`, the streams it is given, and admission's decision on `wl.admission.out` | One request on `sys.intake`, and with `--module` the module to `modules` if it is not there | [`fx library`](#fx-library) |
| `fx volume create\|grow\|delete <name>`, `fx network create\|delete <name>`, `fx vm create\|start\|stop\|delete <name>` | `wl.admission.out` and the controller's output stream, `wl.vm-placement.out` or `wl.ipam.out`, in `system` | One typed request on `sys.intake` in `system` | [`fx volume` and `fx network`](#fx-volume-and-fx-network) |
| `fx volume attach\|detach <volume> <vm>`, `fx network attach\|detach <network> <vm>`, `fx vm reconfigure <name>` | The same, and first admission's last 65,536 records for the VM's description and `wl.vm-placement.out` for its volumes | One `ninelives:vm/reconfigure@1` on `sys.intake` in `system` | [`fx volume` and `fx network`](#fx-volume-and-fx-network), [`fx vm`](#fx-vm) |
| `fx network change <name>` | The same, and first `wl.ipam.out` for the network's record and admission's last 65,536 records for the latest request about it | One `ninelives:network/change@1` on `sys.intake` in `system` | [`fx volume` and `fx network`](#fx-volume-and-fx-network) |
| `fx vm describe <name>` | Admission's last 65,536 records for the VM's description and `wl.vm-placement.out` for its volumes, in `system` | Nothing | [`fx vm`](#fx-vm) |
| `fx app start <app> <publisher>/<name>`, `fx app update <app> <version>` | The entry, as `fx library show`; `modules` for each program's module; `workloads`, `nodes`, `drains` and `leases`; for an update, admission's last 65,536 records for the app and the record that set it; then admission's decision on `wl.admission.out`, and for an update `apps`' view `apps/update/<app>` in `views`, all in `system` | One `ninelives:app/start@1` or `app/update@1` on `sys.intake` in `system` | [`fx app`](#fx-app) |
| `fx app update <app> -f <file>`, `fx app stop <app>` | Admission's decision, and for an update `apps/update/<app>`, in `system` | One `ninelives:app/update@1` or `app/stop@1` on `sys.intake` in `system` | [`fx app`](#fx-app) |
| `fx app describe <app>` | Admission's last 65,536 records and `apps/update/<app>` in `views`, in `system` | Nothing | [`fx app`](#fx-app) |
| `fx credential set\|make\|end\|rm <name>` | The cache `credentials` in `system`: the core machines' sealing keys and what they tell of the credential; admission's decision, then the core machines' answers on `plg.credentials.out` | One `ninelives:credential/…@1` on `sys.intake` in `system`; for `set`, first the sealed value and its keys in `credentials` | [`fx credential`](#fx-credential) |
| `fx credential ls` | The cache `credentials` in `system` | Nothing | [`fx credential`](#fx-credential) |
| `fx credential recovery-key` | Nothing | With `--yes`, one rule at the control plane | [`fx credential`](#fx-credential) |
| `fx what-if <module> <path> [--from <time\|offset>] [--to <time\|offset>] [--calls]` | What `fx at` reads, plus the workload's held output records | Nothing | 4 |
| `fx issuer list\|alerts\|keys` | The issuer's registry, through Admin | Nothing; the issuer logs each command with the operator | below |
| `fx issuer revoke-node\|revoke-token\|approve\|make-token\|form` | The issuer's answer | One Admin command, only with `--yes`; Make token's config to a new file | below |
| `fx issuer remove-operator <name>` | The issuer's answer | With `--yes`, Remove operator at the issuer, then `refresh-tokens/revoke` for `op/<name>` at the control plane | [`fx cluster`](#fx-cluster) |
| `fx cluster token --audience controlplane\|broker` | An assertion from the issuer, Felix's exchange or refresh | The operator's own token files, on their computer | [`fx cluster`](#fx-cluster) |
| `fx cluster init` | What `fx cluster token` reads, for both audiences | Nothing itself: with `--yes`, it runs `felixd init`, which creates the namespace, its caches and grants and admission's spec | [`fx cluster`](#fx-cluster) |
| `fx node replace <id> --role <role> --reason <text>` | The steps of [replacing a compromised machine](replace-compromised.md) for that role; with `--yes`, the machine's record at the issuer | Nothing; with `--yes --cut-off`, Revoke node at the issuer, and with `--control-plane` `refresh-tokens/revoke` for each of the machine's principals, for a worker or storage machine | replace-compromised.md, slices 2 and 3 |
| `fx vm import <backup or export> --dry-run` | A Proxmox backup, or an `.ova` or `.ovf`, on this computer, and no cluster | Nothing | [vm-import.md](vm-import.md) |

How `fx at`, `fx what-if` and `fx run` reuse felixd's code is below.

`fx what-if <module> /proc/<id>` answers "what would this change have decided
over that history" ([#263](https://github.com/GetFelix/ninelives/issues/263)).
How it reuses felixd's `replay --what-if` is below, after `fx at`.

### `fx ls`

`fx ls <path> [--json]` shows a directory of the name service's tree, or what
one path names. It reads only, and answers fx's own paths and the computed
ones with no read at all, so they work with no name service running
([names.md](names.md#resolution), step 1).

- `/`, or a path ending in `/`, is a directory: the names bound directly in
  it and the directories under it, in your view and in the root view, yours
  shadowing the root's for the same path. At `/` the built-ins are listed
  too: `proc/`, `stream/` and `sys/` as fx's own paths, and #505's six as
  computed, all built.
- A path with no trailing `/` lists the names under it, if there are any,
  and otherwise shows what that one name is bound to: your view first, then
  the root view.
- `/proc/<id>`, `/stream/<name>` and `/sys/<name>` show the stream fx maps
  them to. `/proc/`, `/stream/` and `/sys/` themselves are not listed yet
  (they would be felixd's workloads and Felix's streams). `/vm`, `/vol`,
  `/node`, `/net`, `/lib` and `/app` are computed ([Computed paths](#computed-paths)).

Every name shows its target, the view it came from and who bound it at which
`sys.names.in` offset, and says when it shadows the root view's name, so a
person can tell a name someone else chose for them ([names.md,
Security](names.md#security)). The last line says where the tree was read
from.

**Whose view.** fx reads the view of the principal it connects as: the `sub`
claim of the Felix token in `--token-file`, which is the principal the broker
records for what that token publishes. fx does not verify the token, the
broker does; the claim only picks which view to read, and every view is
readable by the tenant anyway. A token fx cannot read a `sub` from, or a
principal too long to have a view of its own, reads the root view alone, and
the output says so.

**Reading the tree**, until NineLives ships a felixd with views (names.md,
slice 5): `workloads` must hold `names`, or the name service is not running.
fx reads `wl.names.snap` back from its tail to the latest snapshot and the
rendering felixd wrote right after it, by the same owner for the same input,
as `felixd at` matches them. It starts from that rendering's tree and folds
the `entry` outputs on `wl.names.out` from the snapshot's output tail on,
passing over those of requests the snapshot already holds. With no snapshot,
or a latest snapshot with no rendering, it folds every `entry` output from
offset 0. The paths, the principal's segment, the keys and the fold are the
program's own code, from its crate `nl-names`, which fx links natively.

**Output.** Text: a first line with the path and whose view, a line per
entry, and a last line naming the snapshot (or the start of the stream) and
how many outputs were folded after it. `--json`: one object with `path`,
`directory`, `principal`, `view`, `names` (`running`, `snapshot`,
`unrendered`, `folded`, `through`; `null` when nothing was read) and
`entries`, each with `name`, `path` and `kind` (`name`, `directory`,
`built-in` or `computed`), and for a name its `view` (`own` or `root`),
`target`, `bound_by`, `request` and `shadows_root`. Every string from the log
is escaped (I2). Exit status: 0 when it showed the path; 1 when nothing is
bound there, the name service is not running (except at `/`, which lists the
built-ins and says so), the path is computed and not built, or the tree
could not be read; 2 for a usage, settings or connection error.

### `fx cat`

`fx cat <path> [--last n] [--json]` shows what one path names. It resolves
the path as `fx ls` does: fx's own paths with no read, so `fx cat
/stream/orders` and `fx cat /proc/stats` work with no name service running,
and any other path in your view and then the root view. A directory, `/`,
`/proc/`, `/stream/` or `/sys/` is refused (that is `fx ls`), and so are the
computed paths not built yet; `/vm`, `/vol` and `/node` are below ([Computed
paths](#computed-paths)). Then, by target:

- **A stream**: its last `n` records, 10 by default and at most 1,000, each
  with its offset, append time, the publisher Felix recorded and its bytes.
  Records Felix has trimmed are left out, and the output says where the
  records it shows start.
- **A workload**: its output stream's last `n` records, decoded with
  felixd-core's decoder, as `fx why` shows a step's: an output's index, name,
  key and payload with its step and epoch; a rejection's code and detail; an
  effect request's kind and body; a record felixd wrote itself (a claim, a
  failure, a trim and so on) by its kind. The last line names the `fx why`
  path that explains one.
- **A cache entry**: the value of that key in that cache, in the workload
  namespace, with its length.

A name whose stream Felix does not know, or whose key the cache does not
hold, is not an empty answer: fx says the target is missing (names.md:
a name can be bound before its target exists) and exits 1.

**Output.** Text: a first line with the path, what it names and how it was
resolved (fx's own path, or the view, target and who bound it at which
`sys.names.in` offset, and whether it shadows the root view's), then a line
per record with its append time and publisher, or the value, and a last line
with the offsets shown. Payloads and values are shown as I2 says: 64 bytes
in text and 4096 in JSON, with their full length. `--json`: one object with
`path`, `through` (`kind` `built-in` or `name`, and for a name its `view`,
`target`, `bound_by`, `request` and `shadows_root`), and either `stream`,
`space`, `workload`, `from`, `tail` and `records` (each with `offset`,
`appended`, `timestamp_micros`, `publisher` and `kind`: `record`, `output`,
`rejection`, `request`, `undecoded` or felixd's kind, with its fields), or
`cache`, `key` and `value`. Bytes are shown as `fx why` shows them: escaped
text, hex and full length. Exit status: 0 when it showed the target; 1 when
the path is not bound, the name service is not running (for a name), the
target is missing, or a read failed; 2 for a usage, settings or connection
error, including a directory or a computed path, refused before connecting.

`fx cat` does not follow a stream as it grows, and does not show a record
at an offset (`fx why <path>@<offset>` does); both can come when someone
needs them.

### Computed paths

`/vm`, `/vol`, `/node`, `/net`, `/lib` and `/app`, the part of
[#505](https://github.com/GetFelix/ninelives/issues/505) built so far (names.md,
[Computed paths](names.md#computed-paths)). They are computed from felixd's
caches and streams, need no name service, and no bind can shadow them.

| Path | What it is |
|---|---|
| `/vm/` | Every VM: each key `vm-placement/desired/vm-qemu.vm.<name>` of `views` in `system`, vm-placement's view of its `desired` outputs, with its `observed` entry. A line says what is wanted (power) and what vm-qemu's driver last saw, on which host |
| `/vm/<name>/` | Its `state` (`observed`), `spec` (that `views` key) and `log` (`obs.vm-qemu` in `system`, the events about it of every machine's vm-qemu driver), each with what it points at |
| `/vol/` | Every volume, by its name: vm-placement's latest `out` output keyed `volume/<name>` on `wl.vm-placement.out` in `system` ([vm-placement.md](vm-placement.md#outputs)). A line says whether it is attached, detached or being deleted, its size, whose it is, the VM that has it and its machine, the decision that made it, its image and its id |
| `/vol/<name>` | That record: `fx cat` shows it, `fx at` its last record below a point, `fx why` walks back from it |
| `/vol/<name>/` | Its file's `state`, `spec` and `log` (`obs.storage-local` in `system`), by the id the record names: claim key `storage-local.volume.<id>`, `views` key `vm-placement/desired/storage-local.volume.<id>` |
| `/net/` | Every network, by its name: the address controller's latest `out` output keyed `network/<name>` on `wl.ipam.out` in `system` ([guest-leases.md](guest-leases.md)). A line says its kind, VLAN or tunnel, range, pool and gateway, how many cards are on it, and the decision that made it |
| `/net/<name>` | That record: `fx cat` shows it, `fx why` walks back from it to the request. `fx at` is not built for `/net` |
| `/net/<name>/leases` | Each card on it, from the outputs keyed `lease/<vm>/<card>`: by its address, with the VM, the card, its MAC and the record of `vm-placement`'s that asked for it; or as `<vm>:<card>` with the word and reason it has none |
| `/node/` | Every machine in felixd's `nodes` cache, with its build, what it holds, its live leases and whether it is drained: what mission control lists as machines, read by the same code (`ninelives-reader`'s `cluster::machines`) |
| `/node/<id>/` | Its `state` (`nodes`, with `drains`) and `log` (`sys.facts`, its facts) |
| `/lib/` and `/lib/<publisher>/` | The publishers, then each one's entries, from `views` keys `library/entry/*` in `system`: a line gives the entry's name, newest version and state |
| `/lib/<publisher>/<entry>` | One entry: `fx cat` shows its JSON, `fx at` its last `entry` output on `wl.library.out` in `system` below a point, `fx why` walks back from the output the view names |
| `/app/` | Every app an accepted `app/start@1` made, from the last 65,536 records of admission's in `system`: its entry, version, how many programs, and when it was stopped |
| `/app/<name>/` | Its `spec`, the decision on `wl.admission.out` in `system` that set it (`fx cat`, `fx at`, `fx why`), and each program as a link to `/proc/<name>-<program>` or `/vm/<name>-<program>` |
| `/app/<name>/<program>[/…]` | Read as the path it links to, by every command, with a line on stderr that says so |

The VM listing reads vm-placement's view and `observed` through
`ninelives-reader`'s `resources::list`, which mission control's resource
tree reads through too. `fx ls` does that listing; on one resource or
machine it reads its keys only. The view is where the drivers read what is
wanted (felixd-driver's `Place::View`): felixd folds each `desired` output
of vm-placement into `views`, under `vm-placement/desired/<key>`, with the
offset of the output it came from, which is the desired version a driver
acts on. An output too large for a cache value is kept on the stream, and
the entry names it; fx reads it from `wl.vm-placement.out` then, and says so
if Felix no longer holds it. The view, `wl.vm-placement.out` and the
drivers' event streams are read in the `system` namespace, everything else
in the namespace fx connects to (names.md, [Where a kind's records
are](names.md#where-a-kinds-records-are)): fx opens a second reader of
`system` over the same connection, as the same principal, and reads only.
A resource whose view entry has no value has no path: never made, or
deleted. One wanted and not observed is listed, and has no `state` yet; its
`log` is there and shows nothing about it until its driver reports. A key or node id that is no path segment is left out and counted. A
machine that stopped renewing its `nodes` entry is not listed; mission
control keeps such a machine as lost for an hour, and fx keeps no state.

**Volumes** are what vm-placement keeps of each, not storage-local's keys
([vm-placement.md](vm-placement.md#outputs),
[volumes-and-networks.md](volumes-and-networks.md)): a volume made by itself
is on no machine and has no `desired` entry until a VM uses it, and a VM's
firmware variable store has one and is no volume anyone names. vm-placement's
view is `desired`, so its `out` outputs are not in the `views` cache: `fx ls
/vol` folds `wl.vm-placement.out` through `ninelives-reader`'s `volumes`, from
its first record or its last 1,048,576, and says so when it read less than
all of it (trimmed, or further back than that), since a volume last written
before is then not listed. The reader's `follow` folds the same records on
from where its last look stopped, for mission control. One volume is read back
from the end for its latest record, as far. A volume whose record is empty
is gone and has no path; one whose record does not read is listed with why,
and `fx cat` still shows the record. A name that is no
path segment, which vm-placement doesn't take, is left out and counted. As for
a VM, the machine is the one the record names, whether or not it still has a
`nodes` entry. Its `state`, `spec` and `log` are its file's, read by the id
its record names; one on no machine has no `spec`, no `state` and nothing in
its `log` until storage-local's driver has reported it. fx reads none of vm-placement's
`answers`: a refused request made no volume, so it changes no record.

**`fx cat`** on `state` shows the cache entry's value, as for a name bound
to a cache entry, and on `spec` the output the view holds, with the offset
it was folded from; on `log`, the last `n` records about the VM, volume or
machine among the stream's last 4,096 records (`--last`, as for a stream).
A driver's event is about the resource its `resource` field names, which is
also the record's key on the stream (felixd-driver's `observed::Event`). fx
shows each record's publisher and does not check it the way vm-placement
does, which counts an event only from the principal of the driver on the
machine it speaks for. A directory is refused.

**`fx at <offset|time> <path>`** shows what the log held as of a point, by
reading back from it, with no replay and no export (it takes no `inspect`):

- `/vm/<name>` or `/vm/<name>/spec`: the last `desired` output keyed
  `vm-qemu.vm.<name>` on `wl.vm-placement.out` in `system` below the point,
  an offset on that stream (the state after the record at it) or a time,
  placed as for a workload. An empty output is the VM's delete. So a deleted
  VM, which has no path now, shows as it was before its delete, and as
  deleted after it; one with no such output down to offset 0 did not exist
  yet. `/vol/<name>/spec` is the same, keyed `storage-local.volume.<id>`
  for the id its record named as of that point.
- `/vol/<name>`: the last `out` output keyed `volume/<name>` on
  `wl.vm-placement.out` in `system` below the point. An empty one is the
  volume gone, so a name used again shows the volume that had it then.
- `/node/<id>` or `/node/<id>/log`: the last fact node `<id>` wrote on
  `sys.facts` below the point.
- `state` of a VM, a volume or a machine is refused, saying why: a driver's
  `observed` entry and the `nodes` cache keep no history. So is a VM's or a
  volume's `log`, which is a stream to `fx cat`.

fx reads back at most 65,536 records, and says so rather than guess, as it
does when Felix has trimmed the records it would need.

**`fx why /vm/<name>`** (or `/spec`, or `/vol/<name>/spec`) walks back from the
`desired` output that set the spec now, the one on `wl.vm-placement.out` the
view's entry names: through `vm-placement`'s step to the admission decision
and the request, all read in `system`. It takes no `@<offset>`, since a computed path names what is there
now; `fx why /proc/vm-placement@<offset> --namespace system` walks from an
older one, and `fx at` prints that command. A resource's `state` and `log`
and a machine's paths are refused: a driver or the machine wrote them,
not a workload, so there is no step to walk back through. **`fx why /vol/<name>`** walks back from the volume's
latest record, the `out` output keyed `volume/<name>`, the same way.

**Output.** `fx ls --json` has `fx ls`'s shape: `path`, `directory`,
`entries` with `name`, `path` and `kind` (`resource`, with `says`, and for a
volume `record`: `state`, `id`, `length`, `owner`, `made`, `image`, `host`,
`vm`, `deleting`, `stream` and `offset`, or `error`, `stream` and `offset`
for a record that does not read; `computed` with
`points`: a `cache` and `key`, a `stream` and its `namespace` (`null` for
the namespace connected to), or a `stream` and `offset`;
`entry` with `says`, for a library entry; `link` with `to`, for an app's
program), and `from`. `fx cat --json` is
`fx cat`'s, with `through` of kind `computed`. `fx at --json` has `path`,
`stream`, `namespace` (`system` for a spec, `null` for the namespace
connected to), `end`, `what` and `found` (`null`, or the record's `offset`,
`appended`, `publisher`, `step`, `epoch`, `deleted` and `value`). `fx why
--json` is the walk with `path` and `from`. Exit status as for the command on
any other path.

**Where the records are.** Settled in names.md, [Where a kind's records
are](names.md#where-a-kinds-records-are): what is wanted in the namespace of
the program that wants it, `system` for vm-placement; what is seen in the
namespace fx connects to. Nothing writes `wl.vm-placement.out` or its view
yet: its workload is built and not deployed (vm-placement.md, "Not yet"), so
on a cluster today `/vm` and `/vol` list nothing; entries put by hand in the namespace fx connects to are not listed.
Nothing writes the library's view or admission's app decisions yet either
(library.md; #504), so `/lib` and `/app` are empty too; both are read in
the formats their designs give (names.md, [The library and
apps](names.md#the-library-and-apps)).

### `fx bind` and `fx unbind`

`fx bind <path> <target> [--root] [--wait-secs n] [--json]` asks the name
service to bind `<path>` to `<target>`, and `fx unbind <path> [--root]
[--wait-secs n] [--json]` to unbind it, in your own view or, with `--root`,
the root view, which the name service changes only for the operators its
policy lists. They are the requester half of the name service, as `fx run`
is of admission ([names.md, Requests](names.md#requests)):

**Targets** are written `stream:<name>`, `workload:<id>` or
`cache:<cache>/<key>`, such as `stream:orders`, `workload:stats` or
`cache:prices/eur`. The kind ends at the first `:` and the cache's name at
the first `/`, which no kind or cache name holds, so a key may hold either.
Each becomes names.md's JSON target (`{"stream": "orders"}`,
`{"workload": "stats"}`, `{"cache": "prices", "key": "eur"}`), and its form
is checked by the program's rules.

By these steps:

1. Before connecting, build the request with the program's own crate
   (`nl_names::Ask`) and check it with the program's checks that need
   neither the requester nor the tree: the path (`bad_path`), a built-in
   path (`built_in`), `/u/` in the root view (`not_yours`) and the target
   (`bad_target`), in the program's order. What these refuse the program
   rejects from anyone, so fx refuses it with the same reason and words, and
   writes nothing. The program may still give an earlier reason that
   depends on who asks, and decides `not_operator`, another's `/u/`,
   `not_bound` and `over_limit`.
2. Check that the name service runs: `workloads` holds `names`. Without it
   a request would wait forever.
3. Read where `wl.names.out` ends, so the decision is after it.
4. Publish one request on `sys.names.in`, names.md's JSON with no space, in
   its field order, with a conditional publish at its tail, as `fx run`
   publishes on `sys.intake`: the tail comes from a write at an offset no
   stream reaches, which Felix refuses with the tail; a refused write is
   tried again at the new tail; a write whose answer is lost is not retried,
   and fx says the request may have been published at that offset. The
   requester is the principal the broker records as the publisher, never a
   field of the request.
5. Wait up to `--wait-secs` (60 by default) for the `decision` output keyed
   by the request's offset, in decimal, whose `request` names that offset.

**Output.** Text: what was asked, in which view; the request's offset and
the requester the name service recorded; then accepted, or rejected with
the program's reason and detail, escaped. `--json`: one object with `op`,
`view`, `path`, `target`, `request`, `decision`, `requester`, `outcome`, and
for a rejection `reason` and `detail`. Exit status: 0 when accepted; 1 when
rejected, not decided in time, when the publish's answer was lost (naming
the offset it asked at, in `--json` as `request`), or when the name service
does not run; 2 for a usage, settings or connection error, a request
refused before publishing, or a write Felix refused.

fx shows the decision and nothing more: `fx ls` or `fx cat` on the path
shows the tree once the change is folded.

### `fx at`

`fx at <offset|time> /proc/<id> inspect [--from-start]` prints what workload
`<id>`'s `inspect` export returns after the input at `<offset>`, or after
every input appended before `<time>` (RFC 3339). For a workload with several
inputs, offsets and times are those of its merge log, as for felixd. It gives
the same answer `felixd replay <id> --to <offset|time>` gives at the release
fx links, by the same steps:

1. Read the workload's spec from the `workloads` cache, and the spec its
   output stream was written under from the first claim it still holds (or
   the trim record that carries it). The module and inputs are the first
   claim's; the upgrades are the cached spec's, which say where each later
   module took over. This is felixd's lineage rule.
2. Find where to stop: offset `+ 1`, or the first input at or after `<time>`.
   An offset at or past the input's end is refused. So is a time fx cannot
   place: the last input before it must still be on Felix and have been
   appended before it. Without that input, a time before the oldest record
   Felix holds would look like the time just before that record.
3. Find the nearest snapshot of an input below that point on `wl.<id>.snap`,
   or on the archive `wl.<id>.arch` of a workload that has one, that Felix
   still holds whole, and restore it into a fresh instance of the
   module that took it. With none, or with `--from-start`, start from the
   initial state. The chunks of an archived snapshot can be in the `chunks`
   cache (0.2.0-preview.6), and each is checked against the hash its manifest
   names. A snapshot is written by whichever node held the lease, so
   `--from-start` is for a person who does not want to trust one; it needs
   every input still on Felix.
4. Run each input from there to the stopping point, switching modules where
   the spec's upgrades say, then call `inspect`. An alarm's firing is an input
   only while that alarm is the one in force, as on a node: fx keeps the alarm
   the steps set, or the snapshot says, and passes over the firing of one
   replaced since.

**What runs.** fx loads each module from the `modules` cache and checks it
against its hash before compiling it. The chunks of a module over 8 MiB are
where its manifest says: in `modules`, or from felixd 0.2.0-preview.4 in the
`chunks` cache under addresses made with the namespace's secret. The manifest
names those, so fx needs `cache.read` on `chunks` and not the secret, and
without that grant it says so rather than that the module is missing. It runs it in felixd-runtime, felixd's
own Wasm host: no imports, NaN canonicalization, the fuel and memory limits in
the workload's spec. A replay that would run more than 1,000,000 inputs stops
with exit 1 and says how many it would need (`--max-inputs` raises it).

**Read only.** felixd 0.1's `replay` asks where a stream ends with a
conditional write that is refused, which needs publish grants (Felix #1621).
fx asks with a read past the end instead, as felixd's own `read_tail` does
elsewhere, so `fx at` needs read grants only and I1 holds.

**Never a guess.** A stream's end counts records Felix has not committed yet,
and a read stops before them, so one read can give fewer records than asked,
or none. fx reads on until it has the whole range, and stops with an error
after 20 seconds without progress. `fx why` reads the same way. When `fx at`
looks up a stream's end or a time, and Felix does not know the stream or no
broker serves it, fx asks again for as long, then stops with an error. It never
takes such a stream for an empty one, except the archive of a workload whose
spec keeps none. Any other read that fails this way is an error at once.

**A stream that does not exist.** Felix 0.8.1 answers a read of one with
`shard_unavailable` and the reason `not_assigned`: no broker was ever given the
stream. For a moment it says the same of a stream just made, and a broker that
just came up may say it of one that has records. So where a missing stream has
a meaning, as for a new workload's name or a mistyped input, fx asks twice, and
felix-client itself tries for about two seconds each time. A cache that is
answered so is an error, and never an empty cache. Neither is an input that a
workload has read from taken for one that does not exist: how far behind that
workload is is then not known.

**A time relies on append times.** Felix finds the place of a time by a search
that expects append times to rise along the stream. They can fall where a
leader's clock stepped back. fx refuses the time when the last input before
that place, or any input it replays, was appended at or after it. Two cases it
does not see, and felixd's replay does not either: such an input already
covered by the snapshot it starts from, and an input after that place that was
appended before the time, which is left out. An input offset has neither
problem.

**What it links.** The formats, the snapshot and module rules and the Wasm
host are felixd's code, not copies, because a replay that differs from
felixd's in any detail gives a wrong state that looks right. fx depends on
`felixd-core` and `felixd-runtime` from felixd's repository at the commit of
a release tag. felixd-agent, which holds `replay` itself, is not linked: its Felix client writes to find stream ends, and it
brings felixd's command line and control plane client. fx carries its own
port of the agent's replay steps above, about 800 lines, kept next to
felixd's tests (below).

fx links felixd 0.2.0-preview.6. Earlier releases pin a wasmtime or
serde_json with advisories that fx's dependency check refuses (0.1.1
excepted), and fx runs modules read from the log on a person's computer.
`fx version` names the linked release. A test fails when
[`images/components.toml`](../../images/components.toml) pins neither that
release nor the one before it, or when fx does not read the records of the
release it links. A pin moves in a pull request of its own (I12), so fx moves
first. Until the images follow, `fx run` and `fx what-if` accept a module that
needs the newer felixd, and nodes still on the older one refuse to run it.

The replay follows that release's `felixd replay`:

- A workload that binds effects steps its response stream after its inputs,
  in merge log order. A response is given to the step as an answer; an
  executor's claim or start is no step. fx performs no effect.
- A skipped input is not run.
- Upgrades that are due together are applied one after another, each
  restoring the state of the one before it.
- An instance is made with the settings and names in force at the input it
  starts from: the spec's own, or those of the last upgrade at or before it
  that gives any. An upgrade that keeps the module and changes only these makes
  a new instance too. Under others the state would be wrong and look right.
- An upgrade from the start builds the new module's state over every step
  before its input. Those steps count against `--max-inputs`.
- A provisional upgrade replays like any other. No node steps its input until
  it is confirmed or dropped, so fx notes that no node has held the state.
- Inputs that ran under another determinism ABI than fx's build are noted, as
  felixd does: the replay is not the exact one their owner ran.
- Every input runs under the limits of the spec the output stream was written
  under. If the limits were raised later, an input that needs the higher ones
  fails here though it ran on the cluster.

**Output.** Text: the workload, where the replay stopped (input offset and
append time), where it started (a snapshot of input `n`, or the initial state
and why), how many inputs ran, the modules that ran them, the settings they
ran under and what their names were bound to, each from which input, when the
workload has any, the notes above
that apply, then the state.
`--json`: one object with the same fields. The state is escaped as I2 says
and shown whole up to 1 MiB, with its full length. Exit status: 0 when the
state was rebuilt, 1 when the replay stopped (an input fails the workload, a
module does not restore a snapshot, history is trimmed, the input cap), 2 for
a usage, configuration or connection error before it started.

### `fx what-if`

`fx what-if <module> /proc/<id> [--from <offset|time>] [--to <offset|time>]
[--calls] [--max-inputs n]` runs `<module>`, a changed scheduler, policy or workload,
over workload `<id>`'s recorded inputs and lists every decision it makes
otherwise: outputs, rejections and effect requests, decoded both ways and
counted by output name. `<module>` is the path of a component file on the
user's computer, read before fx connects and at most 64 MiB, or the sha256 of
a module in the `modules` cache. A file needs no upload, so trying a change
writes nothing anywhere.

It is `felixd replay --what-if` at the release fx links (0.2.0-preview.6,
[felixd#370](https://github.com/GetFelix/felixd/pull/370)), by the same
steps:

1. Read the workload's spec as `fx at` does, then its output stream: the
   decisions on it, and the spec records its claims name. Those give the
   spec the stream was written under and the limits and effects each input
   ran under (felixd-core's `check::judged_from`). If Felix trimmed the
   stream's head, the comparison starts after the step of its last trim
   record.
2. Find the first input compared, `--from` (0 by default), and where to
   stop: `--to`, or the last input with a recorded decision, since the
   workload may not have reached later ones. A `--to` past that input is
   shortened to it, and the output says so. A range with no input that has
   a recorded decision is an error, not an empty comparison.
3. Restore the nearest snapshot of an input below the first one, found as
   `fx at` finds it, into a fresh
   instance of `<module>`, with its outstanding effect requests and its
   alarm, when the
   module declares it can read the recorded module's snapshot layout
   (`module::can_restore`). Otherwise start from the initial state and say
   why. The spec's upgrades to other modules do not apply: `<module>` runs
   every input.
4. Run each input from there, under the limits, settings and names its spec set,
   so that only the module differs. Where those changed, `<module>` is started
   again with the new ones and its own state. A module that takes no settings
   or no names is refused when the workload has some. Skip the
   inputs an operator skipped. A recorded response is stepped only when the
   module asked the same request (kind, credential, body and held) at the same
   input and index; otherwise it is withheld. A request the stream does not
   record is unanswered. Changed decisions after the first unanswered request
   or withheld response are marked, since the module may be acting on
   answers the history cannot give.
5. Compare each input's decisions with the recorded ones from `--from` on.

The comparison, the record-only answering and the report are felixd-core's
(`whatif::Decisions`, `Tracker`, `WhatIf`), so fx and felixd find the same
changes. fx ports only the reading, as `fx at` does: felixd-agent's
`what_if` finds stream ends with a write.

**By call.** `--calls` puts the inputs together into the calls they belong to
([trying-updates.md](trying-updates.md#from-inputs-to-calls)), for a workload that
takes felixd's calls (felixd#457). In place of the changed inputs it tells how many
calls the module decides the same, differently, can't be told or fails, and for each
that isn't the same its inputs and its answer both ways. `--json` has both.

**Output.** Text: the workload, the module's hash and the name given, where
the state began and how many inputs ran, then felixd's summary (inputs
compared, inputs with a changed decision, counts by kind and by output name),
the number of unanswered requests and withheld responses, each changed
decision both ways, and each withheld response. `--json`: felixd-core's
report as one object, with the same fields beside it. Every string is escaped
as I2 says, and at most 1,000 changed inputs and withheld responses are
listed; the rest are counted. Exit status: 0 when the comparison ran,
whatever it found; 1 when it stopped (an input fails the module, history is
trimmed, the input cap); 2 for a usage, configuration or connection error, or
a module file that cannot be read.

### `fx run`

`fx run <module> --in <path>... --as /proc/<id> [--set <name>=<value>]... [--wait-secs n]` asks the
cluster to run `<module>`, a component file on the user's computer, as
workload `<id>`, reading the streams the `--in` paths name, and waits for
admission's decision. It is the submitter half of `felixd run`
([submitting work in felixd's design](https://github.com/GetFelix/felixd/blob/v0.2.0-preview.4/docs/design.md#submitting-work)):
the request goes through intake, so admission decides it under the cluster's
policy, and the requester admission records is the principal the broker
authenticated, never a name in the request. The requester of a workload's
first accepted request owns it, and admission rejects a change or stop from
anyone else unless its policy lists them as an operator (felixd #380), so
`fx run` on an existing workload's id is a request only its owner can make.
From felixd 0.2.0-preview.3, admission also rejects a workload that reads
another owner's output, as `not_reader`, unless the policy shares that
stream. Earlier releases accept it.

Admission does not compare a request with the workload's history, so `fx run`
does, before writing anything, the way `felixd run` does. On a workload that
has output or a snapshot, another module or other inputs would be accepted
and then parked by the node as a spec conflict, so `fx run` refuses them
(felixd-core's `conflicts_with_history`) and says to run the change under a
new id. It compares the settings too, and says which differ and how. And it
refuses a workload whose spec sets anything it would send as
felixd's default, such as limits, upgrades, skips or effects, naming them,
rather than reset them without a word. What `fx run` can do to an existing
workload is ask for it again as it is, which restarts it, or give a workload
that has never run another module, inputs or settings. A setting such a
workload has and the command leaves out is refused, since it is more likely
forgotten.

`--set <name>=<value>` gives the module a setting (felixd's workload contract
0.5), with felixd's bounds: a name of 1 to 64 characters of `a-z`, `0-9` and
`-`, a value of at most 4 KiB, and 64 settings of 32 KiB together. The value is
what is after the first `=`, and may be empty. Settings are in the workload's
spec, which anyone who may read `sys.specs` can read, so they never hold a
secret.

Each `--in` path names one stream (`/proc/<id>` names that workload's output
stream), and it has to exist. Admission does not check that, and the workload
would wait for a mistyped name without a word, so `fx run` looks for each before
writing anything. The workload's own input stream, `wl.<id>.in`, is made with
it and need not be there. A stream the user may not read is left to
admission.

Several inputs are merged through a merge log, as felixd does. The spec is
felixd's defaults for everything else: snapshot cadence, limits, no effects,
no group, no labels. What is beyond the module, its inputs and its settings,
and upgrades, skips and stops, stay with `felixd run`, an operator tool; a later slice can
add the ones users need.

By the same steps as felixd-agent's `admission::request`, ported onto a
separate writing adapter:

1. Before connecting, read the file (at most 64 MiB), and compile it with
   felixd-runtime: a module that imports anything, or is not a component of
   a contract felixd runs, is refused before anything is written. Then run it
   once on its settings, as each node will. Admission does not do that, so a
   module that refuses them would be accepted and then fail on every node.
   A module on contract 0.6 goes by names, which `fx run` has none of to give,
   so it is refused: run it with `felixd run`.
2. Check that admission runs: `workloads` holds its entry. Without it a
   request would wait forever. If `workloads` holds an entry for `<id>`,
   check the request against it as above. Check that the inputs exist.
3. Read where `wl.admission.out` and `sys.specs` end, past their tails, so
   the decision and the record are after them.
4. felixd checks that admission's module reads the record level a spec
   needs (felixd #65). A spec with settings, or a module on contract 0.5,
   needs level 12, and an older admission or node would drop the settings and
   go on. So `fx run` checks admission's module, the node that runs it, and
   that a node which is up can take the workload, as a library start does. It
   refuses when one is too old, and prints what it could not check. Without
   either, the spec needs no level, every felixd reads it whole, and nothing is
   checked; a test fails if felixd's defaults change that.
5. Upload the module to `modules` under its sha256, chunked as
   felixd-core's `module::split` cuts it, chunks first. The keys are the
   content's hashes, so an upload changes nothing a reader trusts: a wrong
   value under a hash is refused on read.
6. Publish one request (felixd-core's `admission::Request`, replication
   factor 3) on `sys.intake` with a conditional publish at its tail, as
   felixd does; a refused write carries the new tail and is tried again
   there. A submitter may publish to `sys.intake` but not read it, so its
   tail comes from a conditional publish at an offset no stream reaches,
   which Felix refuses with the tail and writes nothing for (Felix
   0.8.0-preview.4 and later, which fx's client needs anyway). A write whose answer is lost is not retried, and fx says the
   request may have been published.
7. Wait up to `--wait-secs` (60 by default) for the decision naming the
   request's offset. On acceptance, check that the accepted spec is the one
   asked for (an older admission module drops what it does not know), then
   wait for the spec record admission's projector writes for it.

**Output.** Text: the module's hash and size, the request's offset, then the
decision: accepted with its spec record's offset, or rejected with admission's
reason and detail, escaped, then what could not be checked before asking.
`--json`: one object with the same fields, the last as `unchecked`. Exit
status: 0 when the workload was accepted and its spec recorded; 1 when it was
rejected, not decided or recorded in time, accepted as another spec, or
skipped by the projector, when the publish's answer was lost (naming the
intake offset it asked at, in `--json` as `request`), or when admission does
not run; 2 for a usage, configuration or connection error, a module refused
before writing, or a write Felix refused.

### `fx library`

The workload library is a list of ready-made workloads that need settings and
no code ([workload-library.md](../workload-library.md)).

`fx library list [--json]` prints each entry's name, category and what it
does, and says which can't be started yet, or not any more and why.
`fx library show <publisher>/<name> [--json]` prints what one reads and its
settings: what each takes, what it is when left out, and which are needed.

**Whose entries.** The cluster's own: the view that the program `library` keeps
in `system` ([library.md](library.md)), so one that was added since this fx was
built is there. Reading it needs `cache.read` on `views` in `system`. An entry is
taken from its manifest, whose sha256 fx checks, and not from the fields beside
it. One that this fx can't use, such as one of a newer format, is listed with the
reason, and is not replaced by fx's own.

fx also carries the entries it was built with. It uses those, and says so and
why, when the cluster keeps no library yet, when it can't be read, and for an
entry that the cluster does not have. `start` doesn't when the library can't be
read, since the entry may be withdrawn or blocked there. `--built-in` asks for them, and so do
`list` and `show` with no connection given, which then connect to nothing. In
JSON `from` is `cluster`, `fx` or `file`, and `not-cluster` is the reason.

```sh
fx library start getfelix/threshold-alert --as boiler \
    --in in=readings --set above=80 --set for=3m
```

starts one as an app, here workload `boiler-alert`: the app's name, a `-` and
the program's name in the entry.

| Flag | |
|---|---|
| `--as <app>` | The new app's name, 1 to 48 of `a-z`, `0-9` and `-`. Needed |
| `--set <id>=<value>` | A setting, by the id `show` gives. Repeat it for more. What is after the first `=` is the value |
| `--in <name>=<stream>` | The stream to read for one of the entry's names, as `readings`, `/stream/readings` or `/proc/<id>`. A name with no `--in` gets a new, empty stream, `wl.<workload>.in`, made with the workload. Only one can: an entry with two names needs `--in` for the other |
| `--entry <file>` | Reads the entry from a manifest on this computer. It has to be the one named |
| `--built-in` | Takes the entry this fx was built with, whatever the cluster has |
| `--module <file>` | Uploads the module from a file when the cluster does not have it. Its sha256 has to be the one the entry names, and it has to compile |
| `--copies <n>` | How many machines keep each stream. 3 unless set |
| `--wait-secs <n>` | How long to wait for admission. 60 unless set |

**It only starts new things.** It refuses a name the cluster already has a
workload under, or had one under whose records are still there. Changing one
that was started is an update, which is not built. Two people who ask for one
name at the same moment both pass that check, and admission then decides: the
first owns the name, and the second is refused. When both are the same person
the second counts as a change to the first.

**Checks before anything is written.** First what needs no cluster, before
connecting when the entry is from a file or from fx, and right after its entry
was read from the cluster otherwise: the entry was not withdrawn, its module is
published, it has one program and needs no plugin, and the form is right. A module given with `--module` is also
run on the settings, as every machine will run it, so one that takes no
settings, or refuses these together, stops the start here. Then on the cluster:

- admission runs, and its module knows the record level this start needs: the
  entry's, or 12 when it is lower and a setting is given or a stream is new,
  since a felixd before 12 drops the one and does not make the other. Level 12
  is also asked of admission for any entry above 7, because an older one
  writes a lower level than was asked into the spec. A module the cluster
  keeps in the `chunks` cache needs level 13, and the start asks for that;
- the cluster has the module, or it was given with `--module`. Of one in
  chunks, fx reads every chunk against its hash, since the machine that runs
  admission does so after the decision and passes over the request for good
  when one is missing or wrong. With `--module`, a module that lacks a chunk
  is uploaded again, which repairs it. Without `cache.read` on the chunks,
  `--module` uploads it, and a start without it goes ahead and prints them as
  `not checked`. Mission control's page asks often and looks at the last chunk
  only, until the start itself. Without `--module`, fx runs the cluster's copy
  on the settings too, before it asks. Mission control has no Wasm engine and
  relies on the form, which knows what the library's modules refuse;
- a machine that is up, and not full, drained or kept for other work, knows
  that level, and so does the machine admission runs on, which records what
  admission accepted;
- the name is free, and each stream that was named exists. A name is free when
  the cluster has no entry for its workload and Felix knows no output stream of
  it, or an empty one.

Everything that is missing is said at once. A check that the person may not
make, such as listing the machines, does not stop the start; fx prints it as
`not checked`. The same goes for an admission that no machine seems to run
just now: another may take it over, or the answer may not come. One check
cannot be left out: without `--module`, fx has to read the cluster's `modules`
cache for the module's length, and a person who may not is told which grant is
missing. felixd's submitter role has no read there, so with that role alone
only a start with `--module` works, and it uploads every time.

**One request.** The library's request type, `ninelives:app/start@1`, holds a
felixd request for each program, all accepted or none. Admission does not read
it yet ([#504](https://github.com/GetFelix/ninelives/issues/504)), so fx sends
the one felixd request in it. An entry with more programs waits for #504:
started one by one, it could stop halfway.

**Settings and older felixds.** An older admission accepts a spec with
settings and drops them, and the workload would run on its defaults. The
level check refuses that before asking. In case it could not tell, fx also
compares the accepted spec and the spec record with what it sent, field by
field, and says which settings are missing. The request is sent and compared
as JSON, so a field newer than the felixd-core fx links is not lost on the way.

**Output.** Text: the workload, its module, the request's offset and the
decision, then what it reads and writes. For a new stream it says that records
go there, and that an operator has to grant whoever sends them publish on it.
`--json`: one object with `app`, `entry`, `workload`, `module`, `bytes`,
`reads` (each with `name`, `stream` and `new`), `writes`, `request`,
`outcome`, `unchecked`, and the offsets or admission's reason as `fx run`
gives them. When the cluster is not ready it is `stopped`, `reasons` (each a
`reason`, one word for programs, and a `detail`) and `complete: false`. Exit
status: 0 when it was accepted and recorded; 1 when the cluster is not ready,
admission rejected it, or it was not settled, as for `fx run`; 2 for a usage,
settings or connection error, a wrong form, or an entry or a module that
cannot be started anywhere.

### `fx volume` and `fx network`

Volumes and networks are made by name and given to VMs
([volumes-and-networks.md](volumes-and-networks.md),
[0032](../decisions/0032-volumes-and-networks-stand-alone.md)). Each command
sends one typed request and waits for what came of it.

```
fx volume create pgdata --size 100GiB [--image lib/debian-13] [--machine node-2] [--label ssd]...
fx volume grow pgdata --size 200GiB
fx volume delete pgdata
fx volume attach pgdata db [--serial pg]
fx volume detach pgdata db
fx network create office --lan --subnet 192.168.1.0/24 --pool 192.168.1.200-192.168.1.239 \
    [--gateway 192.168.1.1] [--dns 192.168.1.1]...
fx network create lab [--private] --subnet 10.20.0.0/24 --pool 10.20.0.10-10.20.0.99 [--vlan 3001]
fx network change lab [--subnet ..] [--pool ..] [--gateway ..|--no-gateway] [--dns ..]...|--no-dns [--vlan 3002]
fx network delete lab
fx network attach lab db
fx network detach lab db
```

| Command | Type | Key | Body |
|---|---|---|---|
| `volume create` | `ninelives:volume/create@1` | the volume | `size_gib`; `image`?; `on`? with `machine` and `labels` |
| `volume grow` | `ninelives:volume/grow@1` | the volume | `size_gib` |
| `volume delete` | `ninelives:volume/delete@1` | the volume | nothing |
| `network create` | `ninelives:network/create@1` | the network | `kind` (`private`, or `lan` with `--lan`); `subnet`; `pool`; `gateway`?; `dns`?; `vlan`? |
| `network change` | `ninelives:network/change@1`, with `if` | the network | `subnet`; `pool`; `gateway`?; `dns`?; `vlan`?: the network whole, without `kind` |
| `network delete` | `ninelives:network/delete@1` | the network | nothing |
| `volume attach`, `detach`; `network attach`, `detach` | `ninelives:vm/reconfigure@1`, with `if` | the VM | its description whole, with one disk or card more or less |

**Where.** Admission, `vm-placement` and the address controller run in
`system` ([0019](../decisions/0019-system-programs-namespace.md)), and the
controllers read only that admission's decisions. So the request goes to
`sys.intake` in `system`, published at its tail as `fx run` publishes, and
every record after it is read there: admission's decision on
`wl.admission.out`, the first one whose `request` is the request's offset,
then, once it is `granted`, the controller's answer on its own output stream
under the name `answers`, keyed by the decision's offset. `vm-placement`
answers requests about volumes and VMs, the address controller (`ipam`) those
about networks. A controller that has written nothing has no stream yet; fx
waits for it.

**Attaching** has no request of its own: what a VM has is its description.
fx reads the latest granted `vm/create@1` or `vm/reconfigure@1` about the VM
from admission's last 65,536 records, and `vm-placement`'s records of the
volumes. A reconfigure names every disk the VM keeps by its volume, so a
disk the description made new is named as `vm-placement` named it: the
volume whose id is `v<hex>-d<i>`, from that decision's offset and the disk's
place. fx adds or takes out the one disk or card and sends the description
whole, with `if` the latest granted request about the VM. Someone who
changed the VM in between makes admission refuse it as `changed_since`, so
nothing they did is undone unseen. fx refuses before sending when the VM was
deleted or never made, a disk has no volume yet, the volume or the network is
attached already or isn't, or the disk is the VM's boot disk. A VM sees the
change at its next start in the first version, and the answer says so.

**Changing a network** sends it whole, as `network/change@1` takes it. fx
reads the network's record on `wl.ipam.out` and puts what is given in place
of what it says: the subnet, the pool, the gateway or none
(`--no-gateway`), the DNS servers or none (`--no-dns`). The address
controller's record holds the pool it hands out, which ends one address
before its DHCP responder's, the last of the pool that was asked for; so the
pool goes back as `[first, responder]`, and the network is not made one
address smaller. The VLAN is named only with `--vlan`: naming one takes the
`network.vlan` grant, and without it the controller keeps the one the network
has, a tunnel's number included. `if` is the latest granted request about the
network in admission's last 65,536 records, and left out when there is none
there (a network made further back and never changed since). fx refuses
before sending when there is no record of the network, it is an app's copy's,
it is the LAN and `--vlan` is given, the record has no responder and
`--pool` isn't given, or nothing would change. What the controller refuses,
such as a range that leaves a leased card out (`in_use`), it says.

**Refusals.** Admission's say felixd's `reason` and, where a type's rule
said no, its `word`, such as `changed_since` or `invalid_body`, with the
`detail`. A controller's say its `word` (`attached`, `apart`, `no_room_on`,
`exists`, `in_use`, `overlap`, `lan_taken`, …) and its `reason`, which names
what is in the way: `pgdata is attached to db`. fx prints both as they come,
escaped.

**Before sending,** fx checks what needs nothing from the cluster: names (a
volume's 1 to 80, a network's 1 to 32, a VM's 1 to 64 of `a-z`, `0-9` and
`-`), a size of 1 to 65,536 GiB, a serial, IPv4 addresses, a subnet of /8 to
/30, a VLAN of 1 to 4094 and none for the LAN, three DNS servers at most. The
rest is admission's and the controller's, which read the same bodies.

**Output.** Text: the command, the request's type, key and `if`; its offset
on `sys.intake`; the decision; then the controller's answer, with what it
means (`made, on no machine yet: the first VM that uses it decides`,
`changed, from db's next start`, `deleting, gone once its machine says so`)
and each machine it passed over, or the refusal. `--json`: one object with
`command`, `request` (`type`, `key`, `if`, `body`), `intake`, `namespace`,
`controller`, `outcome`, `decision`, and `by`, `word`, `reason` or `detail`
for a refusal, `answered_at` and the `answer` whole. Exit status: 0 when the
controller did it; 1 when admission or the controller refused it, the
controller did not answer within the wait (60 seconds, or `--wait-secs`), or
it was not settled, as for `fx run`; 2 for a usage or connection error, or a
change fx refuses before sending.

**Not yet.** A volume's snapshots, roll backs and copies: no request type
decides them yet (`volume/snapshot@1` and the rest are in
volumes-and-networks.md's table, not in admission's rules or
`vm-placement`), and a card's fixed address: `vm-placement`'s body has
`network` alone for a card, and refuses any other field. No `--dry-run`: none
of fx's requests has one, and `--json` shows the body that was sent.

### `fx vm`

A VM is made, turned on and off, changed and deleted by the requests
`vm-placement` carries out ([vm-placement.md](vm-placement.md)), sent and
waited for as [`fx volume`'s](#fx-volume-and-fx-network) are. `fx vm import`
is [vm-import.md](vm-import.md)'s.

```
fx vm create db --vcpus 2 --memory 2GiB --image public/debian-13 --disk new:20GiB --disk pgdata \
    --network office [--label ssd]... [--user ops --ssh-key ~/.ssh/id_ed25519.pub [--host-name db]]
fx vm create db -f db.json
fx vm start db
fx vm stop db
fx vm delete db --volumes keep|delete
fx vm reconfigure db [--vcpus 4] [--memory 8GiB]
fx vm describe db > db.json
fx vm reconfigure db -f db.json [--if 41]
```

| Command | Type | Body |
|---|---|---|
| `vm create` | `ninelives:vm/create@1` | `vcpus`; `memory_mib`; `disks`; `nics`?; `cloud_init`?; `on`? |
| `vm start` | `ninelives:vm/start@1` | nothing |
| `vm stop` | `ninelives:vm/stop@1` | `{"how": "clean"}` |
| `vm delete` | `ninelives:vm/delete@1` | `{"volumes": "keep"}` or `"delete"` |
| `vm reconfigure` | `ninelives:vm/reconfigure@1`, with `if` | the description whole |

The key is the VM's name, 1 to 64 of `a-z`, `0-9` and `-`.

**The description** is the body of `vm/create@1` (volumes-and-networks.md,
"Attaching"). Each `--disk` is one disk, in the order given: `new:<size>` for
a new volume, in GiB, with `,image=<namespace>/<id>` to fill it and
`,name=<volume>` to name it (else `vm-placement` names it `<vm>-disk<n>`), or
a volume that is there by its name; either takes `,serial=<serial>`, `,boot`
and `,ro`. The disk that says `boot` is the boot disk, else the first one, and
`--image` fills it, so it has to be new with no `image=` of its own. A boot
disk that names a volume is how a VM is made again around an old one's disk.
`--network` gives a card on each network named, `--label` a label its machine
must carry. `--user`, `--ssh-key` (a public key file, each line that isn't
empty or a comment) and `--host-name` are what cloud-init is told; a seed
takes one of the eight disks' places. `--memory` is MiB, or with `M`, `MiB`,
`G` or `GiB`.

`-f` gives the description whole, as JSON, in place of the flags, and never
beside them. fx checks it as `vm-placement`'s `body::vm` does: read strictly,
so a field it doesn't know is refused (a card's `vlan`, a `host`), and within
vm-qemu's limits: 1 to 64 vCPUs, 128 to 1,048,576 MiB and even, 1 to 8
disks counting the seed, exactly one boot disk, each disk a new one or a
volume and never both, no volume named twice, a size of 1 to 65,536 GiB,
images as `namespace/id`, serials of 1 to 20 of `A-Z`, `a-z`, `0-9` and `-`,
4 cards and 16 labels at most. Whether a volume, an image or a network is
there, and whether a machine has room, are the cluster's to say.

**Create** is answered `placed`, with the machine: `vm-placement` makes the
VM's new volumes there and starts the VM once they are. A machine passed over
is listed with why. **Start** and **stop** are answered `changed`: the VM's
desired state says on or off, and its machine's driver does it. A stop is
clean, the only one NineLives' admission takes; the driver powers the guest
down and ends it after its own limit (`--forced` and a limit of one's own are
refused there as `not_supported`, so fx has neither). **Delete** says what
becomes of the VM's volumes, with no default: `keep`, for another VM, or
`delete`. It is answered `deleting`; `vm-placement` answers `deleted` later.

**Reconfigure** changes `--vcpus` or `--memory` of the description admission
last granted, or sends one whole with `-f`. Like attaching, it names every
disk the VM keeps by its volume, and `if` is the latest granted request about
the VM, read just before sending, or `--if` as `fx vm describe` gave it, so a
change made after the description was read is refused as `changed_since`.
A disk the description no longer names is detached, not deleted, and a new
`size_gib` disk is made. The VM sees it from its next start. **Describe**
prints the description with every disk by its volume, as pretty JSON, and on
standard error where it was granted and the `--if` to send it back with;
`--json` gives `vm`, `decision`, `if` and `body` in one object. It reads only.

TOML for `-f` would need `toml` as fx's own dependency; JSON is what the
request carries and what `describe` prints.

### `fx app`

An app is one library entry's programs, started, updated and stopped together
under one name ([apps.md](apps.md), [0025](../decisions/0025-apps-are-directories.md)).
Admission decides each request about one whole ([admission.md](admission.md#an-app)),
and nobody answers it on a stream of its own: felixd and `vm-placement` act on the
decisions that follow the app's, one for each program, and the program `apps` takes an
update's steps.

```
fx app start boiler getfelix/threshold-alert --in in=readings --set above=80
fx app update boiler 1.1.0 [--set ..]... [--in ..]... [--follow-secs 1200]
fx app update boiler -f boiler-1.1.0.json
fx app stop boiler
fx app describe boiler
```

| Command | Type | Key | Body |
|---|---|---|---|
| `app start` | `ninelives:app/start@1` | the app | `entry`, `version`, `manifest`, `items`: one item for each program, a felixd workload request whole |
| `app update` | `ninelives:app/update@1` | the app | the same, for the new version |
| `app stop` | `ninelives:app/stop@1` | the app | nothing |

The app's name is 1 to 48 of `a-z`, `0-9` and `-`, so that each program's id,
`<app>-<program>`, fits in felixd's 64.

**Start** takes the entry as [`fx library start`](#fx-library) does, from the cluster's
library, a file (`--entry`) or this fx (`--built-in`), and makes the body with
`nl_library::start::body`, the same function Mission control and admission's own tests
use. It holds every program of the entry, so an entry of several programs starts whole or
not at all, which a workload request one by one can't. `--set` and `--in` take
`<program>.<id>` for such an entry; for an entry of one program the program can be left
out. An asked-for stream with no `--in` is a new one, `wl.<app>-<program>.in`. Before it
sends anything, fx reads each program's module in `modules` in `system`, where the
programs run, as `fx library start` does, and checks that admission and a machine read the
record level the start needs. A module that isn't there is said; `--module` uploads one
only for `fx library start`. `--copies` is how many machines keep each stream (3).

**Update** to `<version>` reads the app as admission last set it (its start or update
decision, from the last 65,536 records), takes that version of the entry from the
cluster's library (the newest under its own name, an older one under
`<name>@<version>`), or from `--entry` or `--built-in` if it is that version, and makes
the body as a start does with what each program has now carried over: its settings, its
streams by name, and the number of copies. A setting that the new version doesn't have is
left out, and said. A program whose spec lists its streams without their names reads them
in the order of its names; when the new version has another number of names, each asked
one needs `--in`. `--set` and `--in` change what is carried over. `-f` sends a body
given whole, as JSON, which fx doesn't check: admission does. A stopped app is
not updated; it is started again. The request has no `if`: the latest grant about the
app is often a step of `apps`, which nobody looked at, and admission refuses a second
update while one is under way (`update_running`, apps.md A5).

Once granted, `fx app update` reads `apps`' view `apps/update/<app>` in `system`
(apps.md, "How far an update is") every second, for up to 20 minutes or `--follow-secs`
(0 for not at all), and prints each state as it changes, with every program that isn't
healthy yet and why, and why it goes back. A value about an earlier update is passed
over, and one about a later one ends the read. It ends at `done` (exit 0), `went-back`,
`halfway` or `stopped` (exit 1). If nothing ends it in time it says the last state, or
that `apps` said nothing and may not run, and exits 1. An update that would change a
program that runs is refused as `not_supported` until felixd takes such a change (apps.md).

**Stop** stops every program. Streams and volumes stay, and starting the same entry
again under the app's name goes on from them. There is no `fx app delete`, and none is
planned: each stream, volume or VM is deleted by its own request, with
[`fx volume delete`](#fx-volume-and-fx-network), `fx network delete` or
[`fx vm delete`](#fx-vm).

**Describe** prints the app's entry, version and the decision that set it, when it was
stopped, each program and the path it is, and its latest update as `apps` told it; with
`--json` one object with `entry`, `version`, `decision`, `stopped`, `items` and
`update`. It reads only.

Each request is published and decided as [`fx volume`'s](#fx-volume-and-fx-network) are:
at the tail of `sys.intake` in `system`, waiting up to 60 seconds (`--wait-secs`) for the
first decision on `wl.admission.out` that names it; the programs' own decisions after it
are not its. A refusal prints the word a program compares and the reason, and exits 1;
what fx itself finds wrong sends nothing and exits 2, and a cluster that can't take it
exits 1. `/app` and `fx app` read in `system`, where NineLives' admission decides apps
(0019); a program's path, `/proc/<app>-<program>`, is read in the namespace connected
to, which is `system` for an app's workloads (admission.md, "Requests").

### `fx credential`

Stored passwords and keys ([credentials.md](credentials.md)). No command shows a value.

```
fx credential set nas-login --for iscsi=10.0.0.5:3260
fx credential set backups --for bucket=https://s3.example/backups < key.txt
fx credential make images --for cluster=images-key
fx credential ls
fx credential end nas-login --version 1
fx credential rm nas-login
fx credential recovery-key --yes
```

**Set** asks for the value on the terminal, twice, and shows nothing of it, or reads it from
standard input to its end. One end of line at the end of a text is left off, as `echo` and
editors add it; bytes that are no text are taken whole. `--value` is refused, since every
program on the computer can see arguments. `--for` says where the value may go, up to 8
times: `iscsi=<ip>:<port>`, `ceph=<ip>:<port>,…`, `web=https://…/` or
`bucket=https://…`. It becomes the next version.

The value is sealed on this computer, to each core machine whose key is signed under the
**credentials root**. That is `trust/credentials.pem` of any machine of the cluster, given with
`--credentials-root` or `FX_CREDENTIALS_ROOT`. There is no default and it is not read from
the cluster: a storage machine that was taken over could show its own (C6).

The request is signed with the key the person signs in with, from the session of `fx login`
or from `--key-file`. The root, the session and the key are checked before the value is
asked for.

**Make** has a core machine draw a value of 32 bytes, or `--bytes`, that nobody sees. A key of
the cluster's own, `cluster=<key>`, is only ever made. **End** stops one version, and **rm**
all of them. **ls** shows each version's state, where it may go, who set it and which core
machines have it.

Each waits for admission's decision and then for the core machines, up to 60 seconds
(`--wait-secs`) for each. A version is in use once more than half of them have it, and fx says
so only when it is the one of this request: of two people who set the same version, one
is told that it is somebody else's.

| Exit | When |
|---|---|
| 0 | It is in use, or ended everywhere |
| 1 | Admission or more than half of the core machines refused it, with each one's reason, or the version is somebody else's |
| 2 | It was not sent, or it is not known yet, or a core machine that is away may still give out what has ended |

**The recovery key** is made on this computer. Without `--yes`, fx says what it would do. With
it, the private half is printed once, as 18 groups of four hexadecimal digits of which the
last two find a mistake in copying, and then the public half is written as a rule at the
control plane. If it can't be shown it is not used, and if the rule is refused fx says to
throw it away. It takes the control plane settings with an operator's token, as
`fx cluster token --audience controlplane` keeps one.

### The `why` walk

For a record at offset `o` on workload `W`'s output stream:

1. Read the record at `o` on `wl.W.out` and decode it. An output or a
   rejection names its step's input offset `s` and the writer's epoch `e`.
   Any other record (a claim, a failure, a trim, a degraded, needs-operator or
   divergence record) was written by felixd itself, not by a step. The walk
   reports what it is and ends there.
2. Read back from `o` for the claim of epoch `e`, at most 65,536 records. The
   claim names the node that wrote the epoch and, since spec records exist,
   the `sys.specs` offset of the spec it ran.
3. Read that spec record. It gives the inputs, the module that ran input `s`
   (after upgrades) and, for a record admission's projector wrote, the
   `wl.admission.out` offset of the decision that admitted it. If the claim
   was not found or names no spec, the spec comes from the `workloads` cache
   instead, and the output says so, because the cache holds the current spec,
   not necessarily the one that ran.
4. With one input, the step consumed offset `s` of that input. With several,
   read entry `s` of `wl.W.merge`: it names which input and which offset.
5. If that input is another workload's output stream (`wl.<X>.out`), repeat
   from step 1 for `X` at that offset. Otherwise the input record is a source,
   published by someone outside felixd, and the walk ends there.

Each hop reports the stream, offset, append time and Felix's recorded
publisher of every record it read. The publisher is the principal the broker
authenticated, so it is worth more than the node id a claim states about
itself.

The walk ends early, with the reason, when a record is trimmed, a record's
version or kind is one fx does not know, a read fails, the claim is not found
within the bound, it has taken 64 hops, or it would visit a record twice.

### `fx issuer`

The operator's commands at the issuer ([issuer.md](issuer.md#admin-commands)),
which `fx node replace` also sends ([replace-compromised.md](replace-compromised.md)).
The read-only ones come first:

| Command | Admin command | Prints |
|---|---|---|
| `fx issuer list tokens\|nodes\|intermediates\|images` | List, page after page until the table ends | One row per line: a token's id, role, node, expiry and state; a node's id, role, incarnation, last `notAfter` and whether it was revoked; an intermediate's CA, SHA-256 and `notAfter`; an allowed image's name, UKI hash, kernel hash where it has one, and PCR 11 |
| `fx issuer alerts [--after <hash>]` | Alerts, one page | Each alert's entry hash, code, subject and time, then the cursor to give `--after` next |
| `fx issuer keys [--jwks]` | Export keys | Each assertion key's id, whether it is active and its SHA-256; with `--jwks`, the JWK set for Felix's inline `jwks` |

Each command is its own TLS 1.3 connection, as the issuer takes one request
per connection, through the join's own client (`ninelives-join`'s `wire` and
`tls`): the issuer is checked against the root's pin exactly as a joining
machine checks it, and fx presents the operator's self-signed certificate.
Decided:

- **Settings.** `--issuer` (`FX_ISSUER`, `ip:port` or `host:port`, comma
  separated, tried in order), `--issuer-name` (`FX_ISSUER_NAME`, the name on
  the issuer's certificate), `--issuer-root` (`FX_ISSUER_ROOT`, the SHA-256
  of the issuer root's SubjectPublicKeyInfo in 64 hex digits, the pin a join
  config carries), and `--operator-cert` and `--operator-key`
  (`FX_OPERATOR_CERT`, `FX_OPERATOR_KEY`), the operator's certificate and its
  PKCS#8 P-256 key in PEM. All are required; the key file must be the user's
  own and private (I7). None reaches the Felix settings, and the Felix
  settings are not read.
- **Bounds.** `list` stops after 1000 pages (100,000 rows) and says so,
  since a table that large is not something to page through on a terminal.
  A page whose rows are not the table asked for, or whose cursor does not
  move forward, ends the command as a protocol error.
- **Output.** Every string from the issuer is escaped as the log's are (I2):
  an alert's subject is whatever the alert names. Times are RFC 3339 in UTC.
  `--json` prints one object.
- **Exit status.** 0 when the issuer answered done; 1 when it answered
  refused or not found (an Alerts cursor it does not hold is not found); 2
  for a usage, settings or connection error, or an answer that breaks the
  protocol.
- **Commands that change the registry.** `fx issuer revoke-node <id>`,
  `fx issuer revoke-token <token>`, `fx issuer approve <token>
  <fingerprint>`, `fx issuer make-token <role> <node> --out <path>
  [--address <ip>] [--lifetime-mins <n>] [--from <prefix>]`,
  `fx issuer form <node>...` and `fx issuer remove-operator <name>`, which
  also revokes the operator in Felix ([`fx cluster`](#fx-cluster)). A core or storage token takes the machine's
  fixed address with `--address`, which fx requires for both and refuses
  for a worker's ([A broker's own address](formation.md#a-brokers-own-address)); `form` sends 1, 3 or 5 core nodes, member 1 first (both
  follow the [formation design](formation.md)). Without `--yes`
  each prints the issuer it would ask, what it would ask and as which
  operator, sends nothing and exits 0. With `--yes` it sends the command
  once: a connection that fails after sending is not retried, since the
  issuer may have acted. Revocations are idempotent at the issuer, so
  running one again is how to settle that.
- **Make token's config** goes to `--out`, which is created new with mode
  0600 before anything is sent, so a path already taken stops the command
  with no token made. The answer is padded to the partition's 1 MiB and
  read back with the join's own parser before it is written and synced.
  It holds the token's secret, so fx prints only the token's id. If the
  command fails after the file was made, the file is removed; if the answer
  was lost, a token may exist with its config gone, and it runs out within
  its lifetime.
- **A storage or core token's grant.** Such a machine's broker manages its
  own node, through `node.manage` over `node:<id>` for `role:node-<id>`,
  a role of that node's alone, and that role's grouping for
  `group:<iss>#node-<id>`, which the operator's tool writes and the issuer
  does not (issuer.md, Make token): the same rule and grouping the seed
  writes for a founder, and nothing else. `fx issuer make-token
  core|storage` writes them at the control plane before it asks for the
  token, the rule first, since Felix assigns only a role that has rules,
  with `--control-plane host:port` and the tenant, token file and CA it
  already takes for Felix. It does not read the tenant first: an
  operator's `rbac.view` is over the tenant, and Felix lists a rule over a
  node only to a caller who can view a scope holding it. So a second run
  writes both again; Felix keeps every copy, a copy grants nothing more,
  and removing a rule or grouping removes every copy. A grant that fails
  stops the command with no token made: a grant without a token is of use
  to no one, and a token without its grant joins a machine whose broker
  cannot manage its node. Without the control plane settings, the preview
  names the grant and a run refuses. The operator needs
  `rbac.policy.manage` and `rbac.assignment.manage` over a scope holding
  the node, which the seed gives the operator role over `cluster:*`
  ([formation](formation.md#a-storage-machine-joined-after-formation)).
- **A worker token's grant.** The same, for the two drivers a worker may run:
  `cache.read` and `cache.write` over the claim on that machine, `<id>.<plugin>`
  in felixd's `driver-hosts` and `driver-host-epochs`, for
  `role:<plugin>-node-<id>`, and that role's grouping for
  `group:<iss>#<plugin>-node-<id>`. felixd takes a driver's word for the machine
  whose claim it holds, so this is what keeps one machine from speaking for
  another. Every worker's token has it, also where the image runs no VMs: the
  issuer doesn't know the image, and there the grant gives nobody anything.
- **Approve** takes the fingerprint exactly as the held machine's console
  shows it, eight groups of four hex digits, as eight words or one quoted
  line, either case: the first 16 bytes of the key set's SHA-256, which the
  issuer compares with the first 16 of the held keys' fingerprint. The
  preview prints it back in the console's own form, so the operator
  compares the two lines by eye before `--yes`. fx never fills it in from
  the issuer's own records, since the check is that the console vouches for
  the keys and not the issuer.
- **Not yet.** Log (#269).

### `fx cluster`

An operator's own Felix access, which formation leaves to them
([formation](formation.md#operators-felix-access)): the cluster tenant
trusts one identity provider, the issuer, and makes `group:<iss>#operators`
tenant admin. So an operator's Felix token starts as an assertion the
issuer signs for their operator certificate (`sub` `op/<name>`, issuer.md,
Assertions), exchanged at the control plane
(`POST /v1/tenants/{t}/token/exchange`) over TLS with their client
certificate, which `nl-people` signs for their listed key
([sign-in, Operators' certificates](sign-in.md#operators-certificates)).

| Command | What it does |
|---|---|
| `fx cluster token --audience controlplane\|broker` | Makes the operator's client certificate and their token for that audience good for 10 more minutes and prints the token's file, to give as `--token-file`; the certificate's file and the key to give as `--cert-file` and `--key-file` go to standard error, or into `--json`'s object |
| `fx cluster init` | Gets both tokens, then runs `felixd init` once with them; without `--yes` it prints what it would run and the SHA-256 of felixd and of the admission module, and sends nothing |
| `fx issuer remove-operator <name>` | Remove operator at the issuer, then at `nl-people`, then revokes `op/<name>`'s Felix principal, so their refresh chains end too |

Settings: the issuer settings, which carry the operator certificate the
assertion and the client certificate are for, and `--people` (`FX_PEOPLE`,
`host:port`, comma separated), by default each issuer address's host at
7444; the control plane settings less `--token-file`, `--cert-file` and
`--key-file`, which are refused, and `FX_CERT_FILE` and `FX_KEY_FILE` are
not read; and `--token-dir` (`FX_TOKEN_DIR`). `fx cluster init` adds `--felixd`,
`--admission`, `--brokers`, `--server-name`, `--namespace` (default
`default`, the namespace the seed groups felixd's machines into) and
`--replication-factor`.

Decided:

- **One chain per audience, refreshed by fx.** A machine's helper leaves
  refreshing to its service ([felix-tokens.md](felix-tokens.md)); on a
  person's computer nothing else would, so fx refreshes, and only fx touches
  the files. A token with less than 10 minutes left is refreshed; a refresh
  Felix refuses (401 or 403: ended, revoked or run out) starts a new chain
  from a new assertion. An exchange's access token lives no longer than its
  assertion, 60 seconds, so fx refreshes it at once into a full one.
  Without the refresh token every command would cost an assertion, and the
  issuer alerts at six a day.
- **Where.** `<token-dir>/<tenant>/`: `controlplane.jwt`,
  `controlplane.refresh`, `broker.jwt`, `broker.refresh`. The default
  `<token-dir>` is `$XDG_STATE_HOME/ninelives-fx`, else
  `~/.local/state/ninelives-fx`. Both directories are made 0700 and must be
  the user's and closed to others; each file is 0600, read only after the
  same check as a key file (I7), and replaced whole: written to a new name,
  synced, renamed, the directory synced, the refresh token before the
  access token, as Felix asks.
- **One fx at a time.** A lock file in the tenant's directory is held while
  a token is checked, refreshed or exchanged. Two fx refreshing at once
  would send one spent refresh token, and Felix ends the whole chain on that.
- **A refresh whose answer is lost is not sent again.** Once the request has
  gone out, the refresh token is set aside unless a replacement came: it may
  be spent, and presenting it again would end the chain. The next run
  starts a new chain. A request that never left keeps it.
- **`felixd init`'s arguments.** Every connection setting goes as a flag,
  and felixd starts with an empty environment, so no `FELIX_*` variable of
  the person's changes where it connects or what it trusts. Tokens go as
  files, never on the command line. Of the grant flags only
  `--grant-driver` is passed, for vm-qemu and storage-local, whose drivers run on
  every worker with VMs: never `--grant-trim` (threat model T28), and not `--grant-wide-publish`, which
  waits on the lease key (threat model, worker). Its exit is fx's: 0, or
  exit 1 naming felixd's status.
- **Which felixd and admission.** The operator gives both files, whose whole
  paths fx works out first, so a bare name is never looked for on `PATH`. fx prints
  their SHA-256 in the preview, to compare with felixd's release at the
  version the image pins, since admission's module decides what runs on
  every machine.
- **Removing an operator.** Issuer first, so no new assertion is signed, then
  `nl-people`, so no new client certificate is, then Felix, whose revocation
  cutoff also refuses an assertion signed before it (as [replacing a
  machine](replace-compromised.md) orders a machine's). An operator the
  issuer's list no longer holds is still removed at `nl-people` and revoked
  in Felix, so a run that failed part way is repeated as it was. A failure
  at `nl-people` does not hold back the revocation, and exits 2. `--yes`
  needs the control plane settings, with a token that has `tenant.manage`.
- **The client certificate.** The control plane and the brokers take only
  a certificate issued to the token's principal (S10). fx gets it from
  `nl-people` with Certify, presenting the operator's self-signed
  certificate, the one Admin takes, and checks that the answer is for the
  operator's own key and good for 10 minutes; it keeps it as
  `operator.pem` in the tenant's token directory, 0600, the leaf then the
  People intermediate, and asks for a new one when it has less than 10
  minutes left. It presents that certificate with the operator's own key
  for the exchange, every refresh, and `felixd init`. Never a certificate
  from the settings: one issued to another principal would only be
  refused, and one in a person's environment is not an operator's.

### `fx idp` and `fx login`

A tenant's identity providers, and a person's sign-in through one
([sign-in](sign-in.md#registering-an-idp)).

| Command | What it does |
|---|---|
| `fx idp add --idp URL --client-id ID --two-factor RULE [--groups-claim NAME]` | Reads the provider's discovery document and key set over HTTPS, shows each signing key's `kid` and SHA-256 (RFC 7638), and with `--yes` writes Felix's `idp-issuers` for the control plane's `--tenant`, then Trust IdP at `nl-people` |
| `fx idp keys --idp URL [--groups-claim NAME]` | Reads the keys again, shows which `nl-people` holds that would go, and with `--yes` replaces them in Felix, then at `nl-people` (Keys) |
| `fx idp remove --idp URL` | With `--yes`, Untrust at `nl-people`, then Felix's delete |
| `fx idp list` | `nl-people`'s registry: each provider, its keys, and the `fx login` line its people use |
| `fx login --idp URL --client-id ID --tenant T` | Signs the person in at the provider and gets a People certificate from `nl-people` (Person) |

Settings: `fx idp` takes the issuer settings and the control plane's, less
`--token-file`, `--cert-file` and `--key-file`, as `fx cluster` does, and
writes to Felix with the operator's own control-plane token and client
certificate, which it keeps as `fx cluster token` does; `list` takes the
issuer settings alone. `fx login` takes `--idp` (`FX_IDP`), `--client-id`
(`FX_IDP_CLIENT_ID`), `--tenant`, `--issuer-name`, `--issuer-root`,
`--people` (by default each `--issuer` address's host at 7444),
`--control-plane` and `--ca-file`, for the exchange, and `--token-dir`, and
no operator certificate.

Decided:

- **`--idp`, not `--issuer`.** The design's command line spells the
  provider `--issuer`, which fx already uses for the cluster issuer's
  addresses; the provider is `--idp` in both commands, its `iss` exactly.
- **One key set, both sides.** fx keeps the provider's signing keys that
  `nl-people` checks (EC P-256, RSA of 2048 bits or more, not marked for
  another use), each with only its required members, `kid` and `use`, and
  sends that same JSON to Felix and to `nl-people`, so the two never hold
  different keys. Felix gets the client id as its one audience, the keys
  inline, `max_token_lifetime_seconds` 3600, `refresh_ttl_seconds` 43200,
  and `sub` and the groups claim.
- **Order.** `add` and `keys` write Felix first: if the operator's token
  may not, nothing changes at `nl-people`. `remove` sends Untrust first, so
  no new certificate is signed while Felix's delete revokes the tenant. A
  run that stopped between the two says which side has it and is run
  again: Trust IdP repeated as it is answers done.
- **`keys` reads the client id and bound from `nl-people`**, so a rotation
  cannot change them. Felix holds the groups claim and `nl-people` does
  not, so `keys` takes `--groups-claim` as `add` was given it; another one
  makes Felix end every session in the tenant.
- **The browser.** `fx login` prints the address to open and starts no
  program (I13); it takes the browser's return on
  `http://127.0.0.1:<port>/cb`, a request for its own `state` only, and
  waits five minutes. PKCE S256, the nonce over the salt and the new key,
  and `max_age` 43200 are in the address. The token endpoint's answer is
  read for its ID token alone, which goes to `nl-people` in Person and is
  then dropped: no ID or IdP refresh token reaches a file (I6).
- **Where the key is.** A fresh P-256 key per sign-in, kept in the Linux
  kernel's user keyring, readable by this user alone and removed when the
  certificate ends (sign-in.md, I2: never in a file). On a system without
  one, there is no sign-in: on macOS and elsewhere `fx login --idp` refuses
  before it opens the browser, saying sign-in isn't supported there yet.
  The macOS store is built and not yet turned on, until it has run on a
  Mac (CI's `fx-macos` job): generic password items in the login keychain,
  of service `ninelives-fx`, each item's account the name the keyring
  would give it. The Keychain has no expiry, so each item holds its end
  time ahead of its bytes (`nlfx`, version 1, the end in big-endian
  seconds), and a read at or past the end deletes the item and finds
  nothing, as the keyring's timeout would; an item that does not read as
  one fx made is deleted the same way. A put replaces the item. Keys in
  the Secure Enclave are for later. The certificate is `person.pem` in the
  tenant's token directory, 0600, the leaf then the People intermediate;
  a run while it has more than 10 minutes left, its key is still in
  the keyring and its session holds a refresh token signs in again only
  with `--again`.
- **The exchange (step 4).** Once `nl-people` has certified the key, `fx
  login` presents the ID token at the control plane's
  `token/exchange` over TLS with the new certificate and its key, then drops
  it. One audience: `felix-broker`. No fx command calls the control plane's
  API as a person, so fx asks for no control-plane token; the first command
  that does adds that exchange. The request carries no `permissions`: fx is
  not a set of pages with a fixed list of pairs, its commands use any broker
  grant a person may hold, and Felix matches a pair's action exactly, so a
  list would drop grants such as `stream.manage` that brokers read more
  widely. The token holds what RBAC gives the principal and its groups at
  the brokers (I4), less what Felix keeps off every broker token. A 403 "no
  permissions" is a sign-in with no session: fx keeps no token, prints the
  principal for an operator to grant to (choice 5) and exits 1.
- **The session (step 5).** The access token and the refresh token are kept
  in the kernel's user keyring beside the key, as
  `<key name>:broker.jwt` and `<key name>:broker.refresh`, never in a file
  (I6); the kernel removes each when it ends, and no later than the
  certificate. The tenant directory holds `person.pem` and the lock alone.
  An access token from the exchange lives no longer than the ID token, so
  one with less than 10 minutes left is refreshed at once.
- **The other commands.** A command that reaches the brokers (`why`, `at`,
  `what-if`, `ls`, `cat`, `bind`, `unbind`, `run`, `library start`) with no
  `--token-file` or `FX_TOKEN_FILE` presents the session of the person
  signed in for `--tenant`: the certificate from `person.pem` and its key
  from the keyring, and the token from the keyring, refreshed first, under
  the tenant's lock, when it has less than 10 minutes left. It then needs
  `--control-plane` (`FX_CONTROL_PLANE`), where the refresh goes, over the
  same certificate (felix#2827), and takes `--token-dir`; `--cert-file` and
  `--key-file` are refused and `FX_CERT_FILE` and `FX_KEY_FILE` are not
  read, so a certificate from the settings is never presented with a
  person's token. With a token file, nothing changes, and the session's
  flags are refused. The certificate goes to the control plane and the
  brokers alone, the two that trust the People root (sign-in.md, I7).
- **When it ends.** A refresh Felix refuses (401 or 403: 12 hours passed, End
  sessions, or no grants left) ends the session: its tokens leave the
  keyring and fx says to run `fx login --idp` again, since fx holds no ID
  token to exchange. A refresh whose answer is lost is set aside, as for an
  operator's. A certificate with less than 10 minutes left, or a key gone
  from the keyring, is a sign-in to do again; `fx login` signs in again too
  when the certificate is held but its session is not.

### Output

Text by default, one line per fact, for people. `--json` prints one JSON
object with the hops and how the walk ended, for programs. In both, every
string and byte that came from the log is escaped (below). Exit status: 0 when
the walk reached a source record or a record felixd wrote, 1 when it ended
early, 2 for a usage, configuration or connection error before the walk.
`fx at` and `fx what-if` give their own output, above.

### Configuration

Flags, or the environment variables beside them. None has a default that
reaches a network.

| Flag | Variable | Required | |
|---|---|---|---|
| `--brokers` | `FX_BROKERS` | yes | `host:port` or `ip:port`, comma separated |
| `--server-name` | `FX_SERVER_NAME` | yes | The name on the brokers' certificate. No default: felixd's `localhost` default would accept Felix's self-signed development certificate (T2). |
| `--tenant` | `FX_TENANT` | yes | |
| `--namespace` | `FX_NAMESPACE` | no, `default` | The workload namespace; system streams are in `<namespace>.sys` |
| `--token-file` | `FX_TOKEN_FILE` | yes, or a session | The user's Felix token. Read again each time a stream opens, so a refreshed file is used. Without one, fx presents the session of the person signed in with `fx login --idp` ([above](#fx-idp-and-fx-login)) |
| `--ca-file` | `FX_CA_FILE` | yes | The cluster CA. fx never falls back to the platform's trust store. |
| `--cert-file`, `--key-file` | `FX_CERT_FILE`, `FX_KEY_FILE` | both or neither, with `--token-file` | The user's client certificate, issued to the token's subject (S10) |
| `--control-plane` | `FX_CONTROL_PLANE` | with a session | Where a signed-in person's token is refreshed |
| `--token-dir` | `FX_TOKEN_DIR` | no, with a session | As `fx login` takes it |
| `--timeout-secs` | `FX_TIMEOUT_SECS` | no, 30 | For connecting and for each read |
| `--credentials-root` | `FX_CREDENTIALS_ROOT` | for `fx credential set` | `trust/credentials.pem` of any machine: whose keys a value may be sealed to |

A token is never taken on the command line or as an environment variable's
value, where other users and logs can see it.

### Felix calls

fx uses `felix-client` at the version the newest felixd it reads uses
(0.8.1, for felixd 0.2.0-preview.6), with TLS 1.3 and the CA file
as the only trust root. A 0.8 broker refuses a 0.7 client, so fx moves
just before the Felix the images pin. The connection, the records and the
`why` walk are in [`tools/reader`](../../tools/reader/), a crate mission control will read
through too, so both show the same thing for the same record. The `why` walk calls only
`read` (a range of one stream) and `cache_get` (`workloads`). `fx at` also
calls `offset_for_time`, reads past a stream's end to learn where it ends,
and calls `cache_get` on `modules` and `chunks`. `fx what-if` makes the same calls as
`fx at`. The type that holds the connection exposes
nothing else.

What `fx run` and `fx library start` check, ask and wait for is in
[`tools/start`](../../tools/start/), which mission control uses too, so
both start the same thing.

### Records read

fx reads records with felixd-core's own decoders, at the release it links
([0011](../decisions/0011-fx-is-a-client.md#amended-2026-12-24)). It reads
what felixd 0.1.0, 0.1.1 and 0.2.0-preview.1 to preview.6 write
([records.md at 0.1.0](https://github.com/GetFelix/felixd/blob/v0.1.0/docs/records.md),
[at 0.2.0-preview.6](https://github.com/GetFelix/felixd/blob/v0.2.0-preview.6/docs/records.md)).
0.1.1 writes what 0.1.0 does, and each 0.2.0 preview adds kinds or fields
without changing any, so a cluster upgraded in place holds records fx reads
either way:

- Output stream records, versions 2, 3 and 4: an output's header (input
  offset, index, epoch), name, key and payload; a rejection's code and
  detail; a claim's epoch, node and spec record; an effect request's header,
  kind, credential name and body, with what it acts on and its key when the
  workload names them (kinds 10 and 13, and 12 and 14 for one held at the
  spec's bound). A record felixd wrote itself, such as a failure or a host
  trap, ends the walk and is shown with its reason.
- Merge log records, version 1: entries and claims.
- Response stream records (`wl.<id>.resp`), version 1: a response's request
  id, outcome and its result or error, an executor's claim, and a start, with
  the service it was sent to when it names one. An alarm's firing
  (0.2.0-preview.6) reads as `ok` with the time, as the workload reads it.
- Spec records (JSON, format 1) and `workloads` values (format 1): `id`,
  `module`, `input` or `inputs`, `output`, `upgrades`, `admitted`, and
  whether `effects` binds a kind or credential. A spec that binds effects
  steps its response stream after its inputs, numbered on its merge log, so
  a step at a response is a step like any other. An upgrade from the start
  (0.2.0-preview.2) runs the earlier steps again only to build state, so the
  outputs below its offset are still the old module's. A spec and an upgrade
  can hold settings (0.2.0-preview.4) and names (0.2.0-preview.5), and an
  upgrade can change either alone.
  The names in a spec are checked again before fx asks Felix for the streams they name.
- Snapshot stream records (`wl.<id>.snap`), versions 1 to 3: whole snapshots,
  manifests, chunks, upgrade marks and renderings. The archive
  (`wl.<id>.arch`, 0.2.0-preview.4) holds the same, and time stamps that fx
  passes over.

An unknown version or kind is refused, never guessed. A spec can also be newer
without looking it: it says the felixd record level it needs, and the decoder
drops fields it does not know. fx reads up to level 16. `fx at` and
`fx what-if` refuse a spec above that before they run anything, name both
levels and ask for a newer fx, because a dropped field may change how an input
runs. That goes for the spec in the `workloads` cache and for each spec record
they use. Commands that only show a record, such as `fx why`, still show it,
without the fields this fx does not know.

## Invariants

- **I1.** `fx why`, `fx ls`, `fx cat`, `fx at` and `fx what-if` make no Felix call that writes. The interface
  they read through has no write method, and the Felix adapter calls only
  `read`, `offset_for_time`, `cache_get` and, for mission control,
  `cache_get_versioned` and `watch_cache_retained`.
- **I2.** Text output is printable ASCII and line feeds. Every byte that came
  from the log is escaped: printable ASCII other than `\` as itself, anything
  else as `\xNN`. A payload is shown up to 64 bytes in text and 4096 bytes in
  JSON, with its full length.
- **I3.** A walk takes at most 64 hops, reads at most 65,536 records looking
  for one claim, and never visits the same stream and offset twice.
- **I4.** Each hop's spec says where it came from: the claim of the record's
  epoch, or the `workloads` cache when that claim was not found.
- **I5.** For a workload with one input and no effects, the hop upstream is
  that input at the output's input offset. For several inputs, or effects,
  it is the input and offset that merge log entry names, and nothing else;
  the response stream is numbered after the inputs. A step at a response
  ends the walk there: the answer came from outside the log, through
  felixd's executor, and the hop names the request it answers.
- **I6.** A record of a version or kind fx does not know ends the walk with
  that reason; it is never decoded as something else.
- **I7.** fx refuses to start without a CA file, a server name and a token
  file or a signed-in person's session, and when the token or key file can
  be read by its group or by others, or belongs to another user. It checks
  this before it connects. A session's key and tokens are in the kernel
  keyring, never in a file.
- **I8.** A path maps to exactly one stream, and `/proc/<id>` maps to the same
  output stream name felixd builds for `<id>`.
- **I9.** fx reads the bytes felixd-core wrote at each release it
  lists, and the felixd
  [`images/components.toml`](../../images/components.toml) pins is one of
  them; `fx at` links that release or the next one.
- **I10.** `fx at` rebuilds the state `felixd replay --to` rebuilds at that
  release: the same lineage, snapshot, modules, upgrades, inputs and stopping
  point, in felixd's own host.
- **I11.** `fx at` and `fx what-if` run only modules whose bytes match their
  hash, or the user's own file, under the spec's limits, with no imports, and
  at most `--max-inputs` inputs.
- **I12.** `fx what-if` finds the changes `felixd replay --what-if` finds at
  that release, and performs no effect: a request is answered only by a
  response already on the log, and only when the module asked the same
  request.
- **I13.** fx writes only through two adapters, which have five write
  methods between them and no other. `ninelives-start` has a cache put on
  `modules`, a conditional publish on `sys.intake`, a conditional publish
  on `sys.intake` in `system` for a typed request, and a cache put on
  `credentials` in `system` for a value that is sealed, which `fx credential set`
  alone uses, before its typed request. fx's own `intake.rs`
  has a conditional publish on `sys.names.in`. Tests fail if either's source
  calls anything else. `fx volume`, `fx network`, `fx vm` and `fx app` use the third,
  and only through `ninelives-start`'s `typed.rs`: one request, written only
  after its names, sizes and addresses pass fx's checks, a VM's description
  passes `vm-placement`'s checks of a body, and, for `attach`, `detach`,
  `reconfigure` and `network change`, after what is there is read and changed. `fx run` and `fx library start` use the first two: the
  module's values in `modules`, under keys named by its own hash, and one
  request on `sys.intake`, written only after the module compiles in
  felixd-runtime with no imports, or when the cluster already has the module
  a library entry names. A start that is refused has written nothing. `fx
  bind` and `fx unbind` use the third: one request on `sys.names.in`, written
  only after the request passes the name service's own checks that need
  neither the requester nor the tree. No command writes a spec, a lease, a
  workload's streams, the tree or any other cache, and the read-only commands
  cannot reach either adapter. `fx cluster init` writes nothing itself: it
  runs `felixd init`, the one program fx starts, only from `cluster.rs`, with
  the operator's own tokens, and `fx cluster token` writes only the
  operator's token files on their own computer.

## Failure modes

| What fails | What happens | Why that is acceptable |
|---|---|---|
| A broker is unreachable or the handshake fails | Exit 2 with the error, before any output | Nothing was read, so there is nothing partial to show |
| The token is refused | felix-client reads the token file again and retries once; then exit 2 | A refreshed file works without restarting fx |
| A read hangs | It times out after `--timeout-secs`; the walk ends early with the hops found so far | People see what was found and why it stopped, rather than a hang (a Plan 9 lesson) |
| History was trimmed | The walk ends at that hop: "trimmed below offset n" | Retention is a policy; fx reports where it cut the answer short |
| A record from a newer felixd | The walk ends: "record version v kind k, which this fx does not know" | Guessing a format would give wrong answers that look right |
| The claim is beyond the bound, or older than spec records | The spec comes from the `workloads` cache, labelled as such | The cache is right unless the workload was changed since; the label says so |
| A record holds escape sequences or huge payloads | Escaped and cut as I2 says | Records are written by workloads that may be hostile (X2); a terminal must not run what they hold |
| A pipeline loops, or is very deep | The walk stops at the repeat or at 64 hops | felixd does not let a workload read its own output, but fx does not rely on that |
| `fx at`'s input fails the workload | Exit 1: "input n fails the workload" with the guest's reason, escaped | `felixd replay --to` stops there too. The cluster may have got past it if the workload's limits were raised after its first claim, which neither replay follows |
| Felix does not commit or serve what `fx why` or `fx at` needs | Exit 1 after 20 seconds, naming the stream and offset | Leaving records out would give a wrong answer that looks right |
| `fx at`'s time is before the inputs Felix holds, or an input it checks below that place was appended at or after the time | Exit 1, saying to give an offset | fx cannot tell which inputs came before that time |
| The nearest snapshot is trimmed, or its chunks are | The next older whole snapshot is used, as felixd does; with none, the initial state, which needs every input | felixd's rule, so the answer matches felixd's |
| Inputs before the target are trimmed and no snapshot covers them | Exit 1, naming the oldest offset `fx at` can reach | Retention is a policy |
| A module in the `modules` cache does not match its hash | Exit 1 before compiling it | A changed module would give a state that looks right and is not |
| A hostile module | It runs with no imports under fuel and memory limits; the worst it can do is fail its own step or return a large state, cut as I2 says | The same sandbox runs it on every node; fx adds the input cap |
| `fx what-if`'s module cannot read the workload's snapshots | It starts from the initial state and says why, as felixd does | A state the module cannot read would make every comparison wrong |
| `fx what-if`'s module fails an input | Exit 1: "input n fails the module" with the guest's reason, escaped | The comparison has no decision there to show; the reason is the finding |
| The output stream's head is trimmed and no trim record says where its decisions start | Exit 1, naming the stream | Comparing against decisions that are gone would count them as removed |
| `fx what-if` has no input with a recorded decision to compare: `--from` past the stream or past the last decision, `--to` before `--from`, or a workload that has decided nothing | Exit 1, saying which | A report that every decision matches, over no decisions, reads as a pass |
| `fx what-if`'s `--to` is past the last recorded decision | It compares to that decision and the output names both inputs (`to_asked` in JSON) | Outputs the new module adds after that point are not compared, and the reader should know |
| A what-if changes many inputs | The summary counts all; the first 1,000 are listed | A history of a million inputs must not flood a terminal |
| The name service is not running (`workloads` has no `names`) | `fx ls` answers fx's own paths as ever, lists only the built-ins at `/`, and for any other path exits 1 saying the name service isn't running | The built-ins are the paths people use today (names.md, "Failure modes") |
| `fx ls` finds the `entry` outputs it needs trimmed, with no rendered snapshot after them | Exit 1, naming the stream and offset | The program keeps its outputs untrimmed for that; a tree missing changes would look right and not be |
| `fx cat`'s name points at a stream Felix does not know, or a cache key not there | Exit 1, saying the target is missing | A name can be bound before its target exists (names.md); an empty answer would read as an empty stream |
| `fx bind` or `fx unbind` asks what the name service rejects from anyone (a built-in path, a target of the wrong form) | Exit 2 before connecting, with the program's reason; nothing is published | The program's own checks; publishing would only earn the same rejection on the log |
| The name service is not running when `fx bind` or `fx unbind` asks | Exit 1 before writing anything | Nothing would decide the request |
| The name service does not decide within `--wait-secs` | Exit 1, naming the request's `sys.names.in` offset; it may be decided later | The program is a workload; fx reports what it saw and leaves the request on the log |
| The answer to `fx bind`'s publish is lost | Exit 1, saying the request may have been published at that offset | Retrying could ask twice; the program decides whatever is on the log |
| `fx run`'s module imports something or is not a component | Exit 2 before connecting | Nothing was written, and felixd would refuse it on every node |
| `fx run`'s module refuses its settings | Exit 2 before connecting, with the module's reason | Admission would accept the request, and the workload would fail on every node |
| `fx run`'s settings or module need a newer felixd than admission or every node has | Exit 2 before writing anything, naming the level | The settings would be dropped, and the workload would run without them |
| Admission does not run (`workloads` has no entry for it) | Exit 1 before writing anything | Nothing would decide the request |
| The workload has output and the request changes its module, inputs or settings, or leaves out a setting it has, or its spec sets what `fx run` would send as the default | Exit 2 before writing anything, naming what differs | Admission would accept it and the node would park it, or the settings would be reset without a word |
| An `--in` of `fx run` names a stream that does not exist | Exit 2 before writing anything, naming it | Admission would accept it, and the workload would wait for records nobody writes |
| Admission does not decide within `--wait-secs` | Exit 1, naming the request's intake offset; the request may be decided later | Admission is a workload; fx reports what it saw and leaves the request on the log |
| The answer to `fx run`'s publish is lost | Exit 1, saying the request may have been published and naming the intake offset it was asked at | Retrying could ask twice; admission decides whatever is on the log |
| Admission accepts another spec than was sent (module included) | Exit 1, saying admission's module is older and the workload runs without the missing settings | felixd says the same; the user decides |
| The cluster is not ready for `fx library start`'s entry: no admission, one or a machine too old for the entry's settings, no module, no machine free, a name that is taken, a stream that is not there | Exit 1 before writing anything, naming all of it | Admission would accept some of these, and the workload would then wait, or run without its settings |
| Nobody holds admission's lease, or its holder is not among the machines that are up | It goes on, and prints `not checked`: the answer may not come | Admission may be moving to another machine; if not, the wait ends as for `fx run` |
| `fx library start` may not read `modules` and was given no module | Exit 1 before writing anything, naming the grant | The request has to say how long the module is |
| `fx library start` may not list the machines | It goes on, and prints `not checked` with the reason | Someone may start things without the right to see the machines; admission still decides |
| Admission or the machine it runs on drops settings after the check passed | Exit 1, naming the settings and the record that lacks them | It happens when admission changed since its last decision; the person has to know that the workload runs without them |
| A broker's leader moves while fx waits | The read is waited out, as `fx at` does | A leader move is not an answer from admission |
| fx itself panics | The process ends; it wrote nothing, so nothing needs repair | It runs on a person's computer and holds no state |

## Security

**Runs as** the person who starts it, on their computer, with no privilege.
It is not in the image, so it adds nothing to any machine's surface (S1).

**Authenticates** to the brokers with the user's Felix token and, where the
listener asks for one, their client certificate, issued to the token's subject
(S10). It verifies the brokers against the cluster CA file and the configured
server name only, so a fake broker without a certificate from that CA gets no
token (T2). It never reads a machine's credentials, and a production machine
has no fx to run them with.

**Reaches** the brokers listed, and only them. **Can touch** what the user's
grants allow, and through `why`, `ls`, `cat`, `at` and `what-if` only by
reading. `fx run` goes through intake, so admission decides it, and the
request carries the user's principal as publisher, and `fx library start`
does the same (T14's mitigation, an
admission policy that lists requesters, applies to it unchanged). `fx bind`
and `fx unbind` go through `sys.names.in`, so the name service decides them
under its policy, with the principal the broker recorded; a name grants
nothing (names.md, Security).

**Runs untrusted code** in `fx at` and `fx what-if`: workload modules, which
anyone with submit rights can write, and in `fx what-if` the module file the
user names. They run in felixd-runtime with no imports, so they
reach nothing on the computer, under the spec's fuel and memory limits and
fx's input cap. fx's CI refuses any dependency with a RustSec advisory, which
is what keeps the Wasm engine patched.

**Trusts** the CA file and the broker it verifies. **Does not trust** anything
it reads: records are written by workloads and nodes that may be compromised
(X2, X4, T27). Decoders check every length against the record, refuse unknown
versions, and fx escapes every byte it prints, so a record cannot inject
terminal control sequences. The walk reports what records say and who Felix
says published them; it does not vouch that an output is correct, which is
`felixd check --complete`'s job.

**Secrets:** the token stays in memory, is never printed, logged or written,
and is never accepted on the command line (S8). Token and key files that other
users can read are refused (I7). A signed-in person's key, access token and
refresh token are in the kernel's user keyring, readable by that user alone
and gone at their end or a restart; the ID token is in memory until the
exchange (sign-in.md, I2, I6).

### Grants

felixd 0.1 has no read-only role. `fx why` needs these rules for the user's
principal in tenant `t` and namespace `n`:

| Action | Object | For |
|---|---|---|
| `stream.subscribe` | `stream:t/n/*` | Output streams, merge logs and source inputs |
| `stream.subscribe` | `stream:t/n.sys/sys.specs` | Spec records |
| `cache.read` | `cache:t/n/workloads` | The fallback when a claim is not found |

A user with fewer gets a walk that ends at the first record they cannot read.
`fx at` and `fx what-if` need the same read on `stream:t/n/*`, which covers
the workload's inputs, merge log, response stream, output stream,
`wl.<id>.snap` and `wl.<id>.arch`, and `cache.read` on `cache:t/n/modules`, and on
`cache:t/n/chunks` for a module over 8 MiB that felixd 0.2.0-preview.4 or
later stored and for an archive that 0.2.0-preview.6 or later wrote. Unlike `felixd replay`, they need no publish grant.
`fx run` needs felixd's submitter role: publish on `sys.intake`, read on
`sys.specs` and `wl.admission.out`, write on `cache:t/n/modules`, read on
`workloads`. No control plane right: fx never creates a stream.
`fx library start` needs the same, and read on each stream it is given. With
`cache.read` on `modules`, which the submitter role does not have, it uses the
module the cluster has and needs no write there; without it, it needs
`--module` and uploads. It checks the machines only with `cache.read` on
`nodes`, `drains` and `leases`. The new
stream it may ask for is made by the cluster, and publishing to it takes a
grant that only an operator gives.
`fx volume`, `fx network` and `fx vm` need publish on `stream:t/system.sys/sys.intake`
and read on `wl.admission.out`, `wl.vm-placement.out` and `wl.ipam.out` in
`system`, and admission's grant for each request on its key: `volume.create`,
`network.attach` and so on ([admission.md](admission.md#requests)). A VM's
description also asks for `volume.attach` on each volume it names,
`volume.create` on each new disk's name, `network.attach` on each network
and `image.read` on each image. `fx vm describe` needs only the reads.
`fx ls` and `fx cat` need what `fx at` reads for the `names` workload
(`workloads`, `wl.names.snap`, `wl.names.out`), and `fx cat` read on the
target's stream or `cache.read` on its cache. `fx bind` and `fx unbind` need
publish on `stream:t/n.sys/sys.names.in`, read on `wl.names.out` and
`cache.read` on `workloads`.
`fx credential` needs publish on `stream:t/system.sys/sys.intake`, read on
`wl.admission.out` and `plg.credentials.out` in `system` and `cache.read` on
`cache:t/system/credentials`, and `set` needs `cache.write` there. Nothing in that cache is
believed for being there, so that write lets nobody set or read a value. Admission and each
core machine ask for `credential.set` or `credential.delete` on the name. `recovery-key`
needs `rbac.policy.manage`.

### Requirements and threats

S1 (not in the image), S8 (the token stays in memory), S10 (client
certificate, CA-pinned TLS 1.3), S19 (each person their own credentials). T2
(fake broker), T14 (submissions go through admission), T27 (forged outputs:
`why` shows Felix's recorded publisher beside the claimed node, and does not
vouch for content). A record crafted to attack the reader's terminal is
answered by I2.

## Test plan

| Invariant or failure | Test | Where |
|---|---|---|
| I1 | The walk's log interface has only reads; a test fails if the Felix adapter's source calls a write method | unit |
| I2 | Every byte value 0 to 255 through the escaper; a payload holding escape sequences and one over the limits; stream, workload, module and ABI names holding control and bidirectional characters, in text and JSON | unit |
| I3 | A loop, a pipeline 70 deep, and a claim past the read-back bound, on an in-memory log | unit |
| I4 | A record whose epoch's claim is missing gets its spec from the cache, labelled | unit |
| I5 | One-input and several-input walks, the latter through a merge log; a workload that binds effects, walked to its request's input and to the response it stepped | unit |
| I6 | Unknown versions and kinds end the walk; truncated records are refused | unit |
| I7 | Configuration with each required setting missing; token and key files with group or other read bits | unit |
| I8 | The path grammar, its refusals, and `/proc/<id>` against felixd's name | unit |
| `fx ls` | Against an in-memory log of snapshot, rendering and `entry` records felixd-core's encoders write: resolution order and shadowing; a rendering plus the outputs after it, with an unbind of a name the snapshot holds; no snapshot, a snapshot with no rendering, a rendering of another writer; trimmed snapshots and outputs; no `names` workload; built-ins with no read; `/` and nested directories; text and JSON, escaped | unit |
| I9 | Decoding the records felixd-core wrote at v0.1.0 and v0.2.0-preview.1 to preview.6, the records they share being byte for byte the same; the pinned felixd against fx's list, which a version it does not list fails, and against the release fx links, which is the same one or the next | unit, CI |
| I10 | Components built from felixd's example workloads by felixd's testkit (kept, with the program that builds them, in `tools/fx/tests/fixtures`) run against an in-memory log whose records felixd-core's own encoders write: one input, a merge, another workload's output, effects, upgrades alone and due together, settings from the start, changed at an upgrade and at a snapshot after one, whole, chunked and archived snapshots, an archive in the `chunks` cache, trimmed input, snapshot and output streams, short and empty reads. At every target, fx's state must equal the state felixd-runtime reaches stepping every input from the initial state, which is the state any correct replay reaches. For a merge and for effects, a component whose state is everything each step was given must hold the timestamps, keys, publishers and answers a node gives | unit |
| I11 | A module whose bytes, or one chunk's, do not match their hash is refused before compiling; chunks under keyed addresses are read without the secret, and a cache the person may not read is named as that. A spec above the record level fx reads is refused, in the cache and in a record; a replay over the input cap runs nothing. A module with imports is refused by felixd-runtime's own load check, which felixd tests | unit |
| I12 | Recorded decisions written with felixd-core's encoders from what the recorded module stepped: the same module changes nothing, also where the settings changed on the way; another changes exactly the inputs it decides otherwise; `--from`, `--to` and times bound the comparison, which stops at the last recorded decision; a snapshot the module can read is restored with its outstanding requests and its alarm, one it cannot is not; effects: the recorded module steps its answer and an alarm's firing, but not one that crossed the alarm's replacement, one that never asks has it withheld; escaped and cut output | unit |
| `fx cat` | Against an in-memory log: a name for a stream, a workload and a cache entry, each showing what it holds; `--last`; the own view shadowing the root's; fx's own paths with no name service; a missing stream, cache key, name and service; directories and computed paths refused; trimmed records; text and JSON, escaped | unit |
| Computed paths, `/vol` | vm-placement's records of volumes on `wl.vm-placement.out` in `system`, with storage-local's entries and events: every volume's latest record, the same as the reader's `volumes` folds; attached, detached, on no machine, deleting, gone and made again by name; a record that does not read listed with why and still shown by `cat`; fields this build doesn't know passed over; answers passed over; each name's `state`, `spec` and `log` by the record's id; `at` of the record and of the spec as of a point; `why` from the record and from the spec; a trimmed stream said; read in `system` only; text and JSON, escaped. The reader decodes the bytes vm-placement's own `VolumeOut::write` writes | unit |
| Computed paths, `/lib` and `/app` | The library's view and output stream, and admission's decisions about apps, in memory: publishers and entries, a withdrawn entry, one too large for the cache read from its record, `at` and `why` from the view's record; apps started, updated and stopped, a program read as the path it links to, `at` before an update and before a start, a trimmed stream said | unit |
| Computed paths | Against two in-memory logs, the namespace connected to and `system`: `/vm` and `/node` listed from the records vm-placement, the drivers and felixd write, in the shapes the drivers on felixd's driver runtime write them (the reader's `testing::drivers`: vm-placement's view in `views`, events on `obs.<plugin>` in `system`), and the same resources from the reader's `resources::list`; what each name points at; `cat` of a value, of a spec too large for the cache and of the records about one resource, which leave out the machine's own word and other resources'; `at` before and after a delete, by offset and time, and trimmed history; `why` from the output the view names; a view entry in the namespace connected to, the old `desired` cache, or no `system`, lists nothing; every kind in a reserved directory; text and JSON, escaped | unit |
| `fx bind`, `fx unbind` | Against an in-memory log whose name service is the program's own `decide`: the request bytes exact for each target and view; accepted, rejected (`not_operator`, `not_bound`) and not decided before the wait; a built-in path and the program's other caller-free rejections refused before publishing, with its reason; no name service; a refused write retried at the new tail; a lost answer not retried; target parsing; text and JSON, escaped. In the program's crate: every request the client check refuses, the program rejects with the same reason and words, from any requester | unit |
| `fx library` | The entries fx carries are those in `library/entries/`; those of a cluster's view are listed and started instead, a withdrawn one is not, one of another format is said, and without a library, or without the grant, fx's own are used and it says why; flags; every problem at once by its flag; an entry and a module from files; text and JSON, escaped. In `ninelives-start`, against an in-memory cluster with an admission stand-in: each reason a cluster is not ready, with nothing written; the request is the library's own item; accepted, rejected, not decided and passed over; a lost answer not retried; a leader move waited out; settings dropped by an older admission and by an older machine | unit |
| I13, `fx cluster` | No module but `cluster.rs` starts a process, and it starts one; `felixd init` gets files and flags only, an empty environment, no grant flag but the drivers'; a token run exchanges, then refreshes at once; a token with 10 minutes left is used as it is; a refused refresh starts a new chain; a refresh whose answer was lost is set aside and never sent again; one never sent is kept; a refused exchange writes nothing; token directories open to others and shared token files are refused; removing an operator removes them at `nl-people` and revokes `op/<name>` after the issuer, also when a list holds them no more, revokes when `nl-people` cannot be reached, and asks neither when the issuer refused; the client certificate is asked for, held while it has 10 minutes left, refused and not kept when it is for another key or too short, and `--cert-file` and `FX_CERT_FILE` are never used | unit |
| The login keychain | Against a fake Keychain and clock: an item is its end time, then its secret; bytes fx did not seal do not open; a key is there until its end, then gone and its item deleted; a put replaces the item and its end; nothing is kept without an end; an item that does not read, or ends later than fx ever keeps one, is deleted and not presented; the Keychain's errors are the store's. On macOS, against the real login keychain under a service of the test's own: put, get, replace, expiry and delete (CI's `fx-macos` job, where it must reach the keychain) | unit |
| A person's session | Against a fake control plane and a fake keyring: the exchange presents the ID token for the brokers over the person's certificate and key, keeps both tokens in the keyring (the refresh token until the certificate ends) and nothing in a file; a token ending with the ID token is refreshed at once; 403 "no permissions" keeps nothing and says whom to grant; a refused exchange, or a token for another principal, keeps nothing; a held token is used as it is and one near its end refreshed over the same certificate; a refused refresh ends the session; a lost answer is set aside and never sent again, one never sent is kept; a certificate ending, or its key gone, is a sign-in to do again; the person's certificate reaches only the control plane and the brokers; every connection is readied first; the settings with and without a token file | unit |
| I13 | The two writing adapters' sources have only the five writes. In fx, only `run.rs` and `library.rs` reach `ninelives-start`'s asking, only `typed.rs`, `app.rs` and `credential.rs` its typed requests and only `bind.rs` the names request; in `ninelives-start`, only `ask.rs` calls the first two writes and only `typed.rs` the typed request and only `credential.rs` the sealed value, and the check before a start cannot; a module that imports or is not a component is refused with nothing written; against an in-memory log with an admission stand-in: an accepted request records its spec, a rejected one prints the reason escaped, a decision that never comes ends at the wait, a lost publish answer is not retried, a refused conditional write is retried at the new tail, an accepted spec that differs is reported | unit |
| `fx volume`, `fx network` | Each command's type, key and body; what nobody would take refused before connecting; against `system` in memory with admission and a controller stand-in: a granted request waits for the controller's answer keyed by its decision, past another's; a controller's refusal and admission's show their word and reason; a controller with no stream yet is waited for; one that never answers leaves the grant and exits 1; a decision that never comes is unsettled at its offset; a lost publish answer is not retried; attaching sends the description whole with the new disk named by its volume and `if`; what is attached already, isn't, or is the boot disk sends nothing. A network change sends the network whole from its record, the pool to its responder, a VLAN only when given, `if` the latest grant; a copy's, the LAN with a VLAN, a record with no responder and no change send nothing. `/net` from the address controller's records: networks and leases by key, gone ones left out, trimmed history said, text and JSON escaped | unit |
| `fx app` | Words and flags, and those a command doesn't take, `delete` said to be none; against `system` in memory with admission granting or refusing as felixd's `Decision` serializes: a start's body equal to `nl_library::start::body`'s for one program and for two, filled in by `<program>.<id>`, and a cluster without the module said with nothing sent; an update to the newest and to an older version carrying settings, streams by name and copies, a setting the version lacks left out and said, `--set` and `--in` in their place, `-f` sent as it is; an app that isn't there, is stopped or has no such version sends nothing; the update's progress as `nl_library::drive` tells it, read until `done` with each state and `ill` program once, and until `went-back`, `halfway` and `stopped`, a later update, a format it can't read, a state that doesn't end and no word at all; `not_supported` shown and not followed; a stop; describe with and without an update, escaped. In `ninelives-reader`, the view read whole and from its output; in `ninelives-start`, a decision with no answer to wait for, a module's length, and an entry's version under its own key | unit |
| `fx vm` | Each command's type, key and body; a description by flags equal to the fixtures of admission's rule tests and `vm-placement`'s body tests, and one from `-f`; each body those tests refuse refused before connecting; flags a word doesn't take, a missing `--volumes`, sizes and names refused; against `system` in memory: create answered `placed` with its machine; start and stop; reconfigure by size with every disk by its volume and `if`, whole with the latest `if` or `--if`; describe | unit |
| `fx credential` | Words and flags, those a word doesn't take and each target's form; no value as an argument and no default root; a value from standard input with and without its end of line, and typed with corrections and stopped; a list, and every way a request can end, with its exit status; the recovery key named in the rule that the core machines read, not used when it couldn't be shown. In `ninelives-start`, against three core machines' own code over a log and a cache in memory: a value set, changed, ended and deleted, and in the clear nowhere; one drawn; a key under another root, under another machine's name or a day old not sealed to; a refusal by admission and by the core machines; two people who set the same version; one and two of three machines away. By hand on 2026-12-26 with three `nl-credentials` and a Felix 0.8.1 broker and control plane | unit |
| A walk against a real cluster | A dev cluster runs a two-stage pipeline and `fx why` walks it back to the source | with M2's cluster in CI (#7), not in slice 1 |

## Open questions

| Question | Who decides | By when |
|---|---|---|
| Who issues users' tokens and client certificates | Decided in [sign-in](sign-in.md): `nl-people` under the People CA, for a person's device key after an ID token, and for an operator's listed key for `op/<name>` ([Operators' certificates](sign-in.md#operators-certificates)) | Done for the design; built with `nl-people` |
| A read-only role in felixd for the grants above | felixd | Slice 2 |
| Which spec settings `fx run` offers beyond the module and inputs | This page, from what users ask for | After slice 3 |
| Whether fx is published as a release binary, and how | NineLives maintainers | First published image (S12) |
