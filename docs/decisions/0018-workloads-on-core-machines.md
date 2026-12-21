# 0018: Whether core machines run user workloads is cluster policy, and production defaults to no

**Status:** Accepted. It answers the threat model's open question about
workloads on core machines
([#72](https://github.com/GetFelix/ninelives/issues/72)). Not built: it needs
felixd's system-only agent
([felixd#395](https://github.com/GetFelix/felixd/issues/395)) and the setting
described below, both by M2.

## Context

A core machine runs the control plane, an internal broker and felixd. It
holds every tenant's signing-key seeds and the Raft peer token (T24, T25), so
a workload that escapes there reaches the whole cluster. felixd claims any
workload it has room for, on every machine it runs on, so today a core
machine runs workloads like any other.

Keeping workloads off core machines costs machines. A small cluster, a lab or
an edge site whose workloads all belong to its operator may reasonably choose
to use them.

## Decision

**A cluster has a policy, `core_workloads`, with two values. `deny`: its core
machines run no user workloads. `allow`: they do. The default is `deny`, and
`deny` is what we recommend for every production cluster. `allow` is something
an operator writes down; no image, role or cluster size turns it on by
itself, except the single-machine `core-dev` role.**

- **System programs are not user workloads.** Admission and the scheduler run
  on core machines under either value (T33,
  [#273](https://github.com/GetFelix/ninelives/issues/273)). The policy does
  not change where they may run.
- **The core machine enforces it.** With `deny`, the init starts felixd on a
  core machine in the mode that claims system programs only. The agent
  refuses to claim anything else, whatever the scheduler assigned and also
  when no scheduler runs. Placement avoids core machines too, but it is not
  the check.
- **It is set for the cluster, not per machine.** The operator sets it when
  the cluster is created, and a core machine receives it with the rest of its
  signed join config. A machine that finds no value, or one it does not know,
  uses `deny`.
- **Changing it is an operator action.** It reaches a core machine the way
  its other join config does. Going from `allow` to `deny` moves the user
  workloads off through a drain.
- **It can be seen.** A core machine logs the value at boot, and operator
  tools show `allow` as a warning on a production cluster.

`core-dev` is the whole cluster on one development machine, so it always
allows workloads. Production issuers and images already refuse that role.

## Options considered

**Never, enforced by the image.** The simplest rule and the safest. Turned
down: it takes a choice about risk and cost away from the operator who
carries both, and a small site whose workloads are all its own gains little
from the extra machine.

**Always allowed, with a note in the docs.** Turned down: the unsafe setup
would be the one people get without choosing it.

**Scheduler placement alone** (node labels). Turned down as the check: a
label only binds a workload whose spec asks for it, and a free workload is
claimed by any agent with room when no scheduler runs. Placement still uses
the policy, to avoid assignments that would be refused.

**No felixd on core machines.** Turned down: admission and the scheduler need
a home, and a worker is a worse one (T33).

## Consequences

- With `deny`, a cluster of only core machines runs no user workloads. That
  costs nothing new: such a cluster serves no clients either, and the
  smallest production cluster already has a storage machine
  ([topology.md](../topology.md#cluster-sizes)).
- User workloads then run on storage machines and workers. Storage machines
  hold tenants' data, so keeping untrusted tenants off them is a separate
  rule ([#348](https://github.com/GetFelix/ninelives/issues/348)).
- With `allow`, T24 and T25 are reachable from any workload that escapes its
  sandbox. The operator accepts that risk for the cluster.
- The policy does not protect against a compromised core machine, which can
  run what it likes.

## Reopen when

- Core machines stop holding secrets that reach the whole cluster
  ([felix#2801](https://github.com/GetFelix/felix/issues/2801),
  [felix#2802](https://github.com/GetFelix/felix/issues/2802)), which
  weakens the reason for the default.
- Clusters need something finer than one value, such as one tenant allowed on
  core machines.
