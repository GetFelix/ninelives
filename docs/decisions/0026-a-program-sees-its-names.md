# 0026: What a program may touch is the list of names in its spec

**Status:** Accepted, 2026-12-25. The felixd side is
[felixd #454](https://github.com/GetFelix/felixd/issues/454). Nothing in it is
built.

## Context

A program needs streams to read, other programs to ask, web hosts to call and
secrets to use. Something has to say which, and something has to stop the rest.

The two designs give different answers. felixd's takes from Plan 9 that each
program has [its own view of the
namespace](https://github.com/GetFelix/felixd/blob/main/docs/design.md#lessons-from-plan-9),
and that isolation comes from what a program can see. The
[name service](../components/names.md) gives views to people and says that no
workload resolves a name, because a name looked up while a program runs makes
its input depend on the tree, and replay would need the tree too.

Meanwhile a spec holds three separate lists: input streams, effect kinds and
credential names. A program that is given two hosts and two secrets can send
either secret to either host, and no reader of the spec can tell which pairing
was meant.

Web calls (felixd #455), questions to a VM
([#508](https://github.com/GetFelix/ninelives/issues/508)) and library entries
with settings are all about to add to these lists.

## Decision

**A program's permissions are a list of names in its spec. Each line has a
local name, what it is bound to, and what the program may do with it: read,
write or ask. The binding is resolved once, when the spec is written, and
recorded in the spec. The program uses local names only. Whatever has no name
in the list does not exist for it, and every other permission list goes away.**

```toml
[names]
in     = { read = "/app/receipts/in" }
reader = { ask = "/app/receipts/reader" }
model  = { ask = "https://models.example", secret = "model-key" }
```

- **The list starts empty.** Nothing is granted by default, and admission
  refuses an entry that asks for a pattern such as every host.
- **A secret belongs to a name.** It is used for that name's target and no
  other, and the program is told neither its value nor its name.
- **Admission decides on the list.** It checks that the requester may read
  what is bound to be read, and may use the targets and secrets.
- **The list is fixed for a version of the spec.** Changing a binding is a new
  version that takes effect at a stated input, so every past input is replayed
  under the names it had.
- **Moving a name in the tree moves no program.** `/svc/orders` can point
  somewhere new, and a program bound to it earlier keeps what it was bound to
  until its spec is written again. `fx` shows both, and says when they differ.
- **People keep their views** in the name service, as designed.

## Options considered

- **A program opens names as it runs**, as in Plan 9. Turned down: a rebind
  would silently change what a program reads, and replay would need the tree's
  history. felixd's design rejected it for inputs for the same reason.
- **Permissions as tokens that programs hold and pass on**, as Golem Cloud's
  cards. They allow a program to lend a part of what it may do. Turned down
  for now: they need revocation that reaches every copy, and Barrelfish's
  authors called their distributed capability system their biggest
  distraction. A program that wants another to do something can ask it.
- **Keep the three lists.** No work. Turned down: they cannot say which secret
  belongs to which host.
- **Let Felix's grants do all of it.** They stay the outer wall. Turned down
  as the only one: a program has no connection to Felix, and its machine's
  token can read more than one program's streams.

## Consequences

- felixd's spec and workload contract change, and the old fields stay readable
  for the workloads that have them.
- The host enforces the list, inside the sandbox's boundary. A machine that is
  broken into is held only by its token's grants, as today.
- Library entries say what they need as names, and a person binds the open
  ones when starting it. The first entries should already record both the local
  name and what it was bound to.
- The name service's design keeps its rule that nothing resolves inside a
  workload, and gains a sentence on where a program's own view is.
- A name whose stream was deleted and made again cannot be told apart from the
  old one until Felix shows clients a stream's incarnation
  ([felixd #133](https://github.com/GetFelix/felixd/issues/133)).
- One screen can show everything a program can reach, in a few lines.

## Reopen when

- A program has to lend a permission to another for a limited time.
- Lists get too long to read, or need patterns to be written at all.
- Something has to follow a name as it moves, without a new version.
