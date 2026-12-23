# 0019: System programs run in a namespace only core machines are nodes of

**Status:** Accepted, 2026-12-23. Answers the design half of
[#273](https://github.com/GetFelix/ninelives/issues/273), the entry gate for
M5. Not built: it needs a role group from the issuer, a second felixd agent
on core machines, and the read grants below.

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
  cluster tenant at cluster creation, with felixd's three roles. Its own
  admission and scheduler run there like in any namespace; its workloads are
  the system programs and nothing else. A plugin's controllers run in a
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
- **Submitting.** Only the operator role submits to `system`'s intake. A
  system program is installed by an operator, or by admission on a plugin's
  enable (0015), never by a tenant.
- **Inputs.** A program's inputs are streams of its own namespace, so
  everything it folds has to be written there, and each kind of writer gets
  publish on its own streams only:
  - *Requests* (`ninelives:vm/create@1` and the rest) go to the namespace's
    `requests` stream. A person or workload publishes there with the grant
    its role holds for that request's kind (`vm.create` on `vm:<name>`);
    `system`'s admission decides each one, and a program folds only the
    accepted ones from admission's decisions, never the raw stream.
  - *Machine facts* (a worker's vCPUs, memory, pool space, image) and
    *observed events* from drivers (a VM started, exited, its disk filled)
    are first written by each machine to streams of its own, outside
    `system`: `reports.<node>.facts` and `reports.<node>.<plugin>`. Only
    that machine's reporter or driver, each a service with its own subject,
    holds publish on its own streams, so the grant, not the record, says
    whose they are.
  - A program cannot read those streams directly. A felixd workload takes at
    most 64 inputs (`MAX_INPUTS`, crates/core/src/merge.rs), and a spec whose
    inputs change is refused once its streams hold output
    (`conflicts_with_history`, crates/core/src/spec.rs), so a program could
    not take in a machine that joins later. Instead a core service,
    `nl-gather`, with its own subject and only these grants, subscribes to
    every machine's report streams and copies each record into one stream
    in `system`, `inputs.facts` or `inputs.<plugin>`, stamped with the node
    id taken from the stream it read, never from the record. Programs read
    those streams, so their inputs never change as machines come and go.
    `nl-gather` adds no judgement of its own: it only names the writer.
  A hostile worker can therefore lie about its own machine: claim free room
  to attract placements, or report its VMs healthy when they are not. It
  cannot write another machine's facts, a request admission did not accept,
  or any decision. A program treats a machine's facts and events as that
  machine's claims, and failover of a VM away from a machine that lies rests
  on its lease lapsing, not on its reports.
- **Reads.** Drivers and executors need a program's decisions: the VM driver
  on a worker reads `vm-placement`'s desired state. Each such service gets
  `stream.subscribe` on the outputs it acts on, by name, and nothing else
  in `system`. These are named in a new manifest field, `[acts_on]`, not in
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
| A machine's facts reporter | `stream.publish` on `reports.<node>.facts` for its own node only, outside `system` |
| A driver or executor service on any machine | `stream.subscribe` on the outputs its manifest's `[acts_on]` names; `stream.publish` on `reports.<node>.<plugin>` for its own node only, outside `system` |
| `nl-gather`, on core machines | `stream.subscribe` on every `reports.*` stream; `stream.publish` on `system`'s `inputs.*` streams; nothing else |
| Operator | felixd's submitter role on `system`'s intake; `felixd init` once |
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
- `nl-gather` is one more core service that can write programs' inputs. A
  core machine already holds more than that (T24); on a worker it does not
  run.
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
