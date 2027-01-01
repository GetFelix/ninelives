# 0019: System programs run in a namespace only core machines are nodes of

**Status:** Accepted, 2026-12-23; built in the issuer, join, bootstrap seed
and production image. Answers the design and NineLives enforcement halves of
[#273](https://github.com/GetFelix/ninelives/issues/273), the entry gate for
M5: core machines run `felixd-system` under `group:<iss>#felixd-core`
(`role:felixd.system.node`) and `role:felixd.system.admission`, non-core
principals hold only the scoped read/input grants below (never `leases`,
`epochs`, `nodes` or `wl.*.out` writes in `system`), and core machines default
to `core_workloads = deny` (`FELIXD_CLAIMS=system`,
[0018](0018-workloads-on-core-machines.md)). Scheduler-granted leases and
signed-replay verification in #273 remain future/upstream work.

**Amended 2026-12-26:** machines write their facts and events straight to streams
in `system`. The text of 2026-12-23 had each write to streams of its own outside
`system`, `reports.<node>.facts` and `reports.<node>.<plugin>`, and a core
service, `nl-gather`, copy every record in with the name of the machine, taken
from the stream it read. Felix now records who published each record, and a
workload sees it, so the copy adds nothing and `nl-gather` is not built. **What it
costs:** a machine that is broken into still can't speak for another, but it can
flood a stream that every machine's reports go to, where `nl-gather` could have
taken less from it. Under Consequences is what that does.

**Changed by [0036](0036-one-admission-for-every-namespace.md), 2026-12-25:**
`system`'s admission decides every request in the cluster, for the programs of the
other namespaces too, and those have no admission of their own. So whoever may ask
for anything publishes on `system`'s intake, and admission's rules say what each may
have. The text below says so where it didn't.

## Context

NineLives is moving its control programs onto the log: the name service
([names.md](../components/names.md)), VM placement and failover, guest
address leases, alert rules and every plugin's controllers
([0015](0015-plugins.md)). Drivers and executors then act on what those
programs decide: a VM driver starts the VM that `vm-placement` placed. A
forged decision becomes a real action (T84).

Who can write a program's decisions is who can hold its lease. In felixd that
is any node of the program's namespace. Per-lease tokens
([felixd#74](https://github.com/GetFelix/felixd/issues/74)) stop a node
writing a stream whose lease it does not hold, but a node still writes the
`leases` and `epochs` caches, so a hostile node takes the lease and then gets
its token (felixd docs/design.md, Credentials). Today every machine's felixd
is a node of the one namespace: a compromised worker can therefore take the
lease of any control program and write its decisions.

[0018](0018-workloads-on-core-machines.md) keeps user workloads off core
machines (with `deny`, the default). This is the other direction: control
programs off every machine that is not core.

## Decision

**NineLives' system programs run as felixd workloads in their own felixd
namespace, `system`, in the cluster tenant (0009's, the only tenant that
trusts the issuer). Only core machines' system agents are nodes of it. Every other machine, and every tenant's workloads, may read the programs'
decisions where their work needs them and write none of them.**

- **The namespace.** `felixd init` creates `system` and `system.sys` in the
  cluster tenant at cluster creation, with felixd's three roles. Its
  admission decides for every namespace of the cluster tenant (0036), and its
  scheduler places its own workloads, which are the system programs and nothing
  else. A plugin's controllers run in a
  namespace of their own under the same rule (`plugin.<id>`, 0015), so a
  plugin's program cannot write the name service's decisions either.
- **Nodes.** The node role of `system` (and of every `plugin.*` namespace) is
  granted to `group:<iss>#felixd-core` only. Its only members are the
  principals of core machines' `system` agents: each is a Felix-facing
  service with a subject of its own, as 0009 has for every service
  (`felixd-system` on the machine), and the issuer puts that subject, and no
  other, in the group when it issues the machine's assertions, from the role
  the join token names. The tenant agent on the same core machine keeps its
  own principal in `group:<iss>#felixd` and is not in `felixd-core`, so with
  `core_workloads = allow` a Wasm escape in the tenant agent still holds no
  node role in `system`. No other role gets it, and `core-dev` gets it
  because its one machine is core. A worker's felixd has no grant in these
  namespaces beyond the reads and inputs below, so it cannot write `leases`,
  `epochs` or `nodes` there and cannot claim.
- **A second agent.** Each core machine runs a felixd agent for `system`
  beside the one for the tenant namespace, as its own service with its own
  uid and token (S6). With `core_workloads = deny` the tenant agent claims
  only felixd's own system workloads (0018); the `system` agent claims
  anything in its namespace, since everything there is a system program.
- **Submitting.** Only an operator starts a program in `system`. Its intake takes
  everybody's requests, for the other namespaces too, and admission refuses this one
  from anyone else (0036). A system program is installed by an operator, or by
  admission on a plugin's enable (0015), never by a tenant.
- **Inputs.** A program's inputs are streams of its own namespace, so
  everything it folds has to be written there, and each kind of writer gets
  publish on its own streams only:
  - *Requests* (`ninelives:vm/create@1` and the rest) go to the namespace's
    `requests` stream. A person or workload publishes there with the grant
    its role holds for that request's kind (`vm.create` on `vm:<name>`);
    `system`'s admission decides each one, and a program folds only the
    accepted ones from admission's decisions, never the raw stream.
  - *Machine facts and observed events* go straight to one stream per kind of
    writer, for every machine together, since a program's inputs can't grow
    when a machine joins (see the table below). Felix puts the publisher's
    principal on each record, and the program takes a record only if that is the
    principal of `nl/<machine>/<incarnation>/<service>` of the machine that the
    record speaks for ([0009](0009-node-tokens-from-felix-exchange.md)). So the
    broker says whose it is, not the record.

  | What | Written by | Stream in `system` |
  |---|---|---|
  | What VMs may have of a machine: vCPUs, memory, labels | vm-qemu's driver | `obs.vm-qemu` |
  | How much of its disk volumes may have | storage-local's driver | `obs.storage-local` |
  | A VM started or exited, a volume made, grown or gone | the same two drivers | the same two streams |
  | What any other plugin's driver has and sees | that driver | `obs.<plugin>` |
  | Figures for graphs and alerts | `nl-figures` | `inputs.figures` |
  | Each machine's key for the tunnel between machines | `nl-tunnel` | `inputs.tunnel` |
  | The image a machine runs | nobody yet | None: no system program reads it. One that needs it gets a stream of this kind |

  A hostile worker can therefore lie about its own machine: claim free room
  to attract placements, or report its VMs healthy when they are not. It
  cannot write another machine's facts, a request admission did not accept,
  or any decision. A program treats a machine's facts and events as that
  machine's claims, and failover of a VM away from a machine that lies rests
  on its lease lapsing, not on its reports.
- **Reads.** Drivers and executors need a program's decisions: the VM driver
  on a worker reads `vm-placement`'s desired state. Each such service gets
  `stream.subscribe` on the outputs it acts on, by name, and `cache.read` on its
  part of the view that felixd keeps of them. These are named in a new manifest
  field, `[acts_on]`, not in
  0015's `[reads]`, which lists what a plugin's controllers read outside
  their own namespace; keeping the two apart means a driver's read of its
  own program's output never widens what the controllers may read. A client
  resolving a name reads the name service's outputs or renderings with read
  on those streams only. Reads cannot forge a decision.
- **Acting.** A driver acts only on desired state from a record on the
  program's output stream at the program's current epoch, which the lease
  token makes the holder's alone. It checks the epoch the target already
  carries (0013), so a decision from a lease that has since moved is refused
  at the target as well.

| Principal | In `system` and `plugin.*` |
|---|---|
| Core machine's `system` agent, its own subject (`group:<iss>#felixd-core`) | felixd's node role: read everything, write `leases`, `epochs`, `nodes`, lease tokens for the programs' streams |
| Any machine's tenant felixd agent, core machines' included | Nothing |
| A driver or executor service on any machine | `stream.subscribe` on the outputs its manifest's `[acts_on]` names, and `cache.read` on its plugin's keys in that program's view; `stream.publish` on `obs.<plugin>`. No claim: it holds those where its machine's agent is a node |
| `nl-figures` and `nl-tunnel`, on every machine | `stream.publish` on `inputs.figures` and on `inputs.tunnel`; `nl-tunnel` also reads the list of machines that its program writes |
| Operator | felixd's submitter role on `system`'s intake; `felixd init` once; to admission, the grant to run a program in `system` (0036) |
| A person or workload making a request | `stream.publish` on `requests` with the request kind's grant (`vm.create` on `vm:<name>`) |
| Tenants and their workloads otherwise | Nothing; a client resolves names with read on the name service's outputs only |

## Options considered

**Leases granted by a principal the scheduler holds, not taken by nodes.**
Stronger: even a core machine could not take a lease it was not given.
It is a felixd change to the lease protocol (claims become grants), and it
does not help until the scheduler itself is out of a hostile node's reach,
which this decision is what provides. Kept as the next step, below.

**One namespace, with node labels keeping system programs on core
machines.** Turned down: a label binds only a workload whose spec asks for it,
and the check is the agent's own (0018's reasoning). A worker that ignores the
label still holds the node role and still takes the lease.

**System programs in the tenant namespace, executors check a replay before
acting.** An executor would act only on a proposal whose program replays to
the same output from signed inputs. That is the end state #273 names, and it
needs signed inputs and responses (T76) first. It is additive to this.

**Dedicated control machines.** A new machine role for system programs only,
so core machines keep only the control plane. Not now: it costs machines that
small clusters do not have, and the core machines already run felixd for
admission and the scheduler. A `control` role can take `felixd-core`'s place
later with no change to the namespaces.

## Consequences

- T84 narrows to a compromised core machine, which already holds every
  tenant's signing-key seeds (T24).
- An issuer compromise reaches further. 0009 and join.md bound it to
  felixd's node role and `node.manage`; with this, an issuer that puts a
  subject of its choosing in `felixd-core` also gets the node role of
  `system` and every `plugin.*` namespace, so it can take a program's lease
  and write decisions that drivers act on. It already mints every machine
  principal, so this adds actions to what it can reach rather than a new
  way in, but the issuer's own protection (its machines, the offline root's
  operator list) now guards the system programs too.
- A compromised worker still steers placement by lying about its own
  machine, as Inputs says; it cannot write a decision.
- A compromised worker can flood the streams it may write to. It can't stop a
  program by that: a record is 64 KiB at most, and one that isn't the machine's
  own is refused before anything of it is kept. But the program falls behind.
  The others' reports are in the same stream after the flood, and people's
  requests can wait as well, so nothing new is placed meanwhile. VMs that run go
  on: their drivers act on what was decided and hold their claims elsewhere.
  - *What ends it:* every record names its publisher, so it is known which
    machine it is, and it stops when its grant is taken away.
  - *What would prevent it:* a rate for each publisher at the broker
    ([felix#4184](https://github.com/GetFelix/felix/issues/4184)). Felix has
    one for a whole tenant, which would hold back all machines together. Fifty
    records a second, with a burst of 10,000, is enough for a driver with 4,096
    volumes.
  - *Until then* `obs.*` streams have no size limit, since a program whose
    records were trimmed before it read them stops until an operator acts, and
    operators need an alert when a program is behind.
- Core machines run a second felixd agent. With few system programs it is
  small; its fuel and memory limits come from the same config.
- The issuer gains a role group, `felixd-core`, in its assertions, and the
  join gains the second agent's service entry and token. The init's service
  list gains one entry for core machines.
- A system program's failover is among core machines only: with three, it
  survives one loss, as the control plane does.
- fx and mission control read system programs in the cluster tenant; a
  tenant's person sees what the name service resolves for them, not its
  streams.
- The name service's open question on where `names` runs before #273 is
  answered by this once accepted: in `system`.

## Reopen when

- felixd grants leases instead of letting nodes take them: then `system` may
  admit nodes beyond core machines, since a node could hold only the leases
  it was given.
- Executors can check a program's decision by replay from signed inputs.
- A cluster needs more system program capacity than its core machines have:
  that is the dedicated control role above.
