# Name service

Status: design, in review ([#11](https://github.com/GetFelix/ninelives/issues/11)). Nothing here is built.

## What it does

The name service keeps the cluster's namespace: a tree of paths, such as
`/svc/orders` or `/u/alice/today`, each naming one stream, one cache entry
or one workload. It is a system program on the log, a felixd workload
called `names` that runs in each namespace beside admission. Its only input
is a stream of bind and unbind requests, its state is the tree, and each
change it accepts is a keyed output that a projector folds into a cache.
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
  ([fx paths](fx.md#paths)). They are computed, not stored, and no bind can
  shadow them, in the root view or any other. So a path that works with fx
  now works the same once the name service runs.
- **It is not a file system.** No file contents, no 9P, no mount of a remote
  server. A name's target is a Felix stream, a cache entry or a workload.
- **No per-process views.** A view belongs to a principal, as Felix
  authenticates it. A workload sees the names its token's principal sees.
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

The top-level segments `proc`, `stream` and `sys` are the built-ins. `u` is
for principals' own subtrees: `/u/<principal>/...` can be bound only in that
principal's view and by that principal. Every other top-level segment, such
as `svc` or `net`, is open to the root view, by an operator.

### Targets

| Target | Means | JSON |
|---|---|---|
| Stream | A stream in the workload namespace, by its Felix name | `{"stream": "orders"}` |
| Workload | A workload by id; where a stream is meant, its output stream | `{"workload": "stats"}` |
| Cache entry | One key of one cache in the workload namespace | `{"cache": "prices", "key": "eur"}` |

A target is checked for its form (felixd's id and stream name rules), not for
existing: a name can be bound before its stream is created, and a stream can
be deleted under a name. A client that resolves a name to a missing stream
says so.

### Requests

On `sys.names.in`, in the system namespace, as JSON:

```json
{"format": 1, "op": "bind", "view": "own", "path": "/svc/orders", "target": {"stream": "orders"}}
{"format": 1, "op": "unbind", "view": "root", "path": "/svc/orders"}
```

`view` is `own` (the requester's view) or `root`. The requester is the
principal the broker recorded as the record's publisher, never a field of
the request, as admission does with intake. A bind to a path already bound in
that view replaces it; an unbind of a path not bound is rejected as
`not_bound`.

### Decisions

On `wl.names.out`, one output per request, keyed by its `sys.names.in`
offset, in the shape of admission's decisions:

```json
{"format": 1, "request": 41, "requester": "alice", "outcome": "accepted"}
{"format": 1, "request": 42, "requester": "bob", "outcome": "rejected", "reason": "not_operator", "detail": "the root view takes binds from operators only"}
```

Reasons: `unreadable`, `no_requester`, `bad_path`, `bad_target`, `built_in`
(a path under `/proc`, `/stream` or `/sys`), `not_yours` (`/u/<p>` from
anyone but `p`, or `root` view from anyone but an operator), `not_operator`,
`not_bound`, `over_limit`.

### The tree, as outputs and a cache

Each accepted request also writes the change as an output on `wl.names.out`,
named `entry` and keyed `<view>:<path>`, whose payload is the new entry or,
for an unbind, a tombstone:

| Output | Key | Payload |
|---|---|---|
| `decision` | none | The decision above |
| `entry` | `<view>:<path>` | `{"target": ..., "bound_by": "alice", "request": 41}`, or `{"unbound": 42}` |

`<view>` is `root` or `u:<principal>`. The `names` cache in the workload
namespace is those `entry` outputs folded by key, the latest winning and a
tombstone deleting the key. A workload cannot write a cache itself: felixd
0.2 has a projector for admission's decisions only. So the cache needs one
thing from felixd, a projector that folds a workload's keyed outputs into a
cache, which is the materialized view
[#274](https://github.com/GetFelix/ninelives/issues/274) asks felixd for.

Until felixd has it, the spec sets `render` (record level 3), so each snapshot of `names`
carries the tree as text (its `inspect` is the tree as JSON), and a client
resolves from the latest snapshot's rendering plus the `entry` outputs after
it, as `fx at` reads a workload's state. That costs a read of the snapshot
stream and of the outputs since it, bounded by the snapshot cadence, instead
of one cache read.

### Resolution

A client resolving path `P` for principal `U`:

1. `P` under `/proc`, `/stream` or `/sys`: the built-in rule, with no read.
2. Otherwise read `u:<U>:P`, then `root:P`. The first found is the target.
3. Neither: the name is not bound. The client says so and stops.

With the cache, that is at most two reads. A directory lists the names in
both views under it, the principal's shadowing the root's, with the
built-ins at `/`; a cache has no prefix read, so a directory listing comes
from the rendering, or from a `<view>:<dir>/` listing entry the program
writes as an `entry` output too, at most 1,024 names, once the cache exists.

### Programs and grants

| Who | Grants |
|---|---|
| `names` (the workload) | Read `sys.names.in`; write `wl.names.out` (felixd's node grants, as for any workload) |
| The projector | Read `wl.names.out`; write the `names` cache |
| A principal who binds | Publish on `sys.names.in` |
| A client that resolves | Read the `names` cache |
| An operator | As a principal; the program's policy lists operators by principal, as admission's does |

`names` runs as a system program, in the system tenant on control machines
once [#273](https://github.com/GetFelix/ninelives/issues/273) lands, and
as a system workload of the namespace, like admission, until then.

### Slices

1. The program (`system/names/`), its decisions and `entry` outputs, with
   replay tests; deployed beside admission in the test image's smoke cluster,
   with `render`.
2. fx resolves any path, read only, from the rendering and the outputs after
   it, and `fx ls <dir>` lists a directory. fx's paths keep working with no
   name service running.
3. `fx bind` and `fx unbind`, which publish requests the way `fx run` does,
   through the same writer, extended by one call (I13 is widened, in that
   slice's design change).
4. Mission control shows the tree in its resource tree.
5. Once felixd projects keyed outputs into a cache, clients read the `names`
   cache instead.

## Invariants

- **N1.** No path under `/proc`, `/stream` or `/sys` is ever in the `names`
  cache, and a request for one is rejected as `built_in`.
- **N2.** The root view changes only on requests from a principal the policy
  lists as an operator.
- **N3.** `/u/<p>/...` changes only on requests published by `p`.
- **N4.** The tree is a function of `sys.names.in` up to an offset: replaying
  the program over the same requests gives the same tree, the same decisions
  and the same cache writes.
- **N5.** Every request gets exactly one decision, accepted or rejected with
  a reason from the list above.
- **N6.** The tree as of request `n` is the `entry` outputs up to `n`'s
  decision folded by key, and equals the snapshot rendering after `n`.
- **N7.** A name's target is never read, written or checked by the program;
  with the cache, resolution reads at most two keys.
- **N8.** No view holds more than 4,096 names, and no request above 4 KiB is
  read.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| `names` is not running, or behind | Clients resolve the built-ins as now and say that other names are unavailable, or answer from the cache as it stands | The built-ins are the paths people use today; a stale name is a cache read behind the log, as any felixd cache |
| The `names` cache is lost or behind | The projector folds `wl.names.out` into it again; until then clients resolve from the rendering | The tree is on the log; the cache is a view of it |
| A bind to a stream that does not exist, or is deleted later | Accepted; resolution says the target is missing | Binding ahead of creating is useful, and checking existence would make the tree depend on state outside its inputs (N4) |
| A principal floods requests | Each is decided; past the view's limit, `over_limit` | Publishing at all needs the grant, and the limit bounds each view's size |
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

**Reveals**: whoever can read the `names` cache, or `wl.names.out`, can read every view's names,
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
| The same requests replayed from 0 and from a snapshot; the fold of `entry` outputs against the rendering | N4, N6 | Unit, under felixd-runtime |
| One decision per request, including unreadable and oversized ones | N5, N8 | Unit and a fuzz target on request parsing |
| Resolution order, shadowing, missing targets | N7 and the failure rows | Unit, in fx against an in-memory log |
| The program beside admission in the smoke cluster, a bind, a failover, a resolve | Failover of the program and the cache | qemu, the smoke job |

## Open questions

| Question | Who decides | By when |
|---|---|---|
| Are views private? As designed, anyone who can read `wl.names.out` or the `names` cache sees every principal's names. Keeping `/u/<p>` private would need its own output stream and cache per principal, each with its own read grant, unless Felix's grants can limit a read to a key prefix, which this design has not checked. Recommended: readable by the tenant for now, since names grant nothing; revisit with mission control's sign-in (decision 0016) | Gabriel | Before slice 1 |
| Directory binds: should binding `/svc/` to a prefix of stream names map every name under it? Recommended: no, until a real use needs it | Gabriel | Before slice 2 |
| felixd: a projector of a workload's keyed outputs into a cache (the materialized views of #274). The design works without it, from renderings, at the cost of a snapshot read per resolution | felixd | Before slice 5 |
| Where `names` runs before [#273](https://github.com/GetFelix/ninelives/issues/273): as a system workload of each namespace, like admission (as designed), or not at all until system programs have their own tenant | Gabriel | Before slice 1 is deployed |
