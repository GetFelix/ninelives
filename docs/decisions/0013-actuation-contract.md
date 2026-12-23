# 0013: Every actuation carries a fencing token its target checks

**Status:** Accepted, 2026-12-23. The first fenced executor path in felixd depends on it,
in its own pull request. Needed before felixd serves a second effect kind,
and before any hypervisor, storage, network or BMC integration is written.

## Context

The design says hypervisor, storage, network and BMC operations are effects
([design](../design.md#what-runs-on-a-machine)). Three different actuation
models are written down, and none of them is the contract a target can be
built against:

- **Built:** felixd's executor runs in the lease holder's process, beside its
  steps ([felixd design](https://github.com/GetFelix/felixd/blob/main/docs/design.md#effects)).
- **Accepted for NineLives:** an executor is a service on a machine with the
  hardware, which picks requests up
  ([inference as an effect](../inference-as-effect.md#executors)).
- **Proposed for VMs:** driver workloads that reconcile desired state on one
  host and are not replayed, because effects cover a workload that asks and
  "nothing covers the process that carries it out"
  ([felixd driver workloads](https://github.com/GetFelix/felixd/blob/main/docs/driver-workloads.md)).

felixd serves one kind today, `felixd:time/now@0.1.0`, which changes nothing
outside. Everything about actuation is extrapolated from a clock read.

The epoch fence protects the log, not the world. The executor appends a
fenced start record for a request and then performs it, and nothing it passes
to the target says which holder is asking. A holder that is frozen between
those two steps (a GC or VM pause, a `SIGSTOP`, a slow disk) loses its lease;
the next holder claims the response stream and answers the request `unknown`,
as it should, since the first holder may have acted. When the first holder
wakes, it performs the request anyway. Its response is refused at the log,
but the action already happened. For a BMC power-off or a VM create that is
double actuation, and the `unknown` answer does not tell the workload that
the action happened after the next holder took over. No test covers it.

Four smaller gaps come with it:

- The request record names a kind and a body, not the resource it acts on, so
  neither an executor nor a target can tell two requests for the same disk
  from requests for two disks.
- The effect id (input offset, index, epoch) is stable across failover, but a
  workload that reissues after `unknown` writes a new request with a new id.
  [Inference as an effect](../inference-as-effect.md) assumes "a reissue names
  the original id", which the record cannot express.
- No request has a deadline. `timeout` is a defined outcome that nothing
  writes.
- Nothing says what a target may trust. A forged or replayed request from a
  compromised node is the cheapest way to act on hardware.

The NineLives architecture review (December 18) ranks this the second
opportunity: low effort now, very expensive once hypervisor executors exist.
The milestone that needs it is resources on the log: one controller, one
hypervisor, and a non-idempotent action that survives a frozen lease holder.

## Decision

**NineLives acts on the world in two shapes under one contract. An effect is
a single call with no lifecycle: a query, or a one-shot call its target can
fence or deduplicate (the time, inference, a BMC sensor read). A driver
reconciles anything with a lifecycle that the cluster must keep in a state:
a VM, a volume, a network port, a machine's power state. Nothing that
creates, destroys or powers a resource is an effect kind; controllers that
decide what should exist stay deterministic Wasm workloads that write desired
state and fold observed events. Every actuation, whether an executor performs
an effect or a driver takes a step, sends its target five things: the
resource it acts on, a fencing token, an idempotency key, a deadline, and the
effect or action id for the audit trail. The fencing token is a fence domain
and an epoch. For an effect the domain is the workload and the epoch is the
holder's felixd lease epoch; for a driver the domain is the resource and the
epoch comes from a lease on that resource. A target keeps the highest epoch
it has seen per domain, and in one atomic step refuses any call with a lower
one and raises the stored epoch to a higher one. A new holder fences every
target its spec binds, raising each to its epoch, before it answers any
request `unknown` and before it performs anything. A target authenticates the
executor or driver that calls it and does not trust a token for being
high.**

The rules below make that checkable.

### Effects and drivers

| | Effect | Driver |
|---|---|---|
| For | A query or a one-shot call | A resource with a lifecycle |
| Examples | `felixd:time/now`, inference, a BMC sensor read, a DNS lookup | VM, volume, port, power state |
| Who decides | The workload, in `step` | A controller, as desired state |
| Who acts | The executor beside the lease holder | A driver on the host that owns the resource |
| After a lost actor | `unknown`, and the workload decides | Reconcile: compare desired with observed |
| Replay | Reads the recorded response | Reads the recorded actions and observations; does not recompute |
| Fence domain | The workload | The resource |

The test for which shape: if losing track of the call would leave something
running, allocated or powered that nobody is responsible for, it is a driver.
A power-off is a driver step even though it is one call, because the
question after a lost actor is "what state is the machine in", which only a
probe answers, not "what did this call return".

A per-machine executor service, as inference describes, is a target from the
executor's point of view: the in-process executor beside the holder calls it,
passes the token, and the service checks it. There is one executor model, not
two.

### What every actuation carries

| Field | What it is | Who chooses it |
|---|---|---|
| Target | The resource the call acts on, by a stable id (`vm/7f3c…`, `bmc/rack3-u12`), never a host-local handle | The workload in the request body, or the driver from desired state |
| Fencing token | (fence domain, epoch) | The executor or driver, from its lease |
| Idempotency key | Bytes the target deduplicates on. For an effect, chosen by the workload and derived from the resource and its intent, so a reissue after `unknown` names the same key; when the workload gives none it is the effect id. For a driver, the action key from the driver design. | The workload or the driver, never a clock or a random number |
| Deadline | The latest time the target may start the call | The executor: start time plus the kind's limit, recorded in the start record |
| Effect or action id | (workload, input offset, index, epoch), or the driver's intent offset | felixd or the driver |

A target that is past the deadline does not start the call and says so.
`timeout` is written only when the target confirms it never started; a call
whose fate is not known is `unknown`, as today.

### The fencing token

- **Epoch, not the lease cache version.** felixd's epoch is already on every
  record the holder writes, is checked by `felixd check`, and stays above
  every epoch on the output stream even if the `leases` or `epochs` cache is
  recreated. The lease version needs no extra write but repeats when the
  cache is recreated, and appears on no record. This settles the open
  question in felixd's driver design.
- **The domain names what the epoch counts.** Epochs from different leases
  are not comparable, so a target keys its counter by domain: the namespace
  and workload id for an effect, the resource id for a driver. A lease per
  host cannot fence a VM that moves between hosts.
- **The domain is not reused.** A workload id that has bound a fenced kind is
  not reused after its streams are deleted, until stream incarnations
  ([felixd#133](https://github.com/GetFelix/felixd/issues/133)) can go in the
  domain.
- **Equal is allowed, lower is refused, higher raises.** The holder's own
  later calls carry the same epoch. The check and the raise are one atomic
  step at the target. A read followed by a write lets two holders pass.

### Fence before acting

On a claim, before anything else on the response stream:

1. The new holder's executor raises every fenced target the spec binds to its
   epoch.
2. It answers `unknown` each request started under an older epoch and not
   answered.
3. Only then does it perform anything.

A frozen holder that wakes after step 1 is refused at the target. One that
acted before step 1 acted while the new holder had not yet acted, and its
request is answered `unknown` in step 2, which is the truth. If a bound
target cannot be reached, the holder does not perform requests for it and
retries; it does not answer them, since an answer is history every replay
keeps.

### What a target is

Each effect kind declares in its WIT type which of these its target is, and
admission refuses to bind a mutating kind whose target is neither fenced nor
keyed:

- **Fenced:** keeps the highest epoch per domain and checks it atomically.
  Required for any kind that changes something.
- **Keyed:** deduplicates on the idempotency key but cannot compare epochs.
  Allowed only for calls whose repeat is harmless, such as an absolute
  set-point.
- **Read-only:** changes nothing outside. Needs no fence.

A target that is none of these gets the at-most-once guarantee only: its
kind is read-only or it is not bound.

### What a target trusts

The token is authority, so a target treats it as such:

- **The caller is authenticated.** A target accepts calls only over mutual
  TLS from a machine certificate issued at the join (S10, S19), and only from
  a machine whose role may run that kind's executor or driver. A request on
  the log is not evidence that a legitimate workload made it.
- **The request is a closed, typed call.** A target takes the kind's typed
  body, never a command line or a free-form string, and checks the body
  against the resource the token's domain may touch.
- **A high epoch is not trusted for being high.** In this version a target
  accepts a raise from any authenticated caller of the kind. The worst a
  compromised caller can do with a forged high epoch is fence out the real
  holder: a stall that is visible and bounded, not a rollback and not a
  double action. A later version checks the raise against Felix: a lease
  token minted for that workload's lease, verified with the lease key's
  public half, so a target can tell the epoch was claimed and not invented.
  That needs the lease token to carry felixd's epoch, which today it does
  not (its `lease` claim names the cache version, for logs only).
- **No secrets on the log.** A request names a credential; the executor
  resolves it. Disk keys, BMC passwords and tenant tokens never appear in a
  request or a response.
- **Least privilege per kind.** Each effect kind's executor holds only that
  kind's credentials, so a BMC executor cannot reach storage.

Signing responses with the executor's machine identity, so a compromised
holder cannot record "powered off: ok", is a separate decision; it needs the
issuer keys ([#16](https://github.com/GetFelix/ninelives/issues/16)) and
per-lease tokens ([felixd#74](https://github.com/GetFelix/felixd/issues/74)).

## Options considered

**Fence the log only, as today.** The response stream is fenced, so a stale
holder's answer never lands. Turned down: the answer is not the action. The
frozen-holder trace above acts after the next holder answered `unknown`.

**Wait out the clock.** Have a holder act only while its lease has a safe
margin left, as Felix's lease check does before a commit. Turned down: a
frozen process has no bound on how long it was frozen, so any margin can be
overrun between the check and the call. Clocks decide who should act; only
the target can stop who does.

**The lease cache version as the token.** Needs no write beyond the claim.
Turned down for the reasons above: it repeats when the cache is recreated
and appears on no record, so `felixd check` cannot hold actions to it.

**Every actuation as an effect**, hypervisor and storage operations included.
Simple, one shape. Turned down: an effect has no lifecycle. A VM whose
creator was lost needs someone who keeps comparing what should exist with
what does; a response stream cannot do that.

**Every actuation as a driver.** Turned down: inference and other queries
need their answers recorded and replayed, which drivers give up.

**Power off the old holder first (STONITH) instead of fencing targets.**
Pacemaker's answer. Turned down as the general rule: it needs a BMC or
hypervisor API for every machine, it is slow, and the power-off is itself an
actuation that needs a fence. It stays available as evidence a scheduler may
require before moving a VM off a silent host, which the driver design leaves
open.

**Signed requests instead of a token.** Have the holder sign each request
with its machine key and the target check the signature. Turned down as a
replacement: a frozen holder's signature is still valid when it wakes.
Signatures answer who asked; the fence answers whether they still may. Both
are wanted, and authentication comes first.

## Consequences

- felixd's executor passes the token to every target it calls, and fences
  the bound targets on its claim before it answers or performs anything. The
  first path is a test target, under a fault flag, with a frozen-holder test;
  `now` is read-only and needs neither.
- felixd's request record gains a target, an idempotency key and a deadline
  limit, at a new record level, and the start record gains the deadline. Old
  builds refuse the new level, so every node is upgraded before a spec binds
  a kind that uses it.
- A holder change costs one round trip per bound fenced target before the
  new holder performs anything. That is the price of the guarantee, and it is
  paid only by workloads that bind fenced kinds.
- Every hypervisor, storage, network and BMC integration has to implement an
  atomic compare-and-raise per domain or be classed keyed or read-only.
  Ceph's exclusive lock with blocklisting and a LINSTOR resource property can.
  Whether OVN's southbound database can is open; until it is, a port binding
  is not moved on a lapsed lease alone.
- A new security requirement, S26, says every actuation is fenced at its
  target, checked by the frozen-holder fault test. The threat model gains
  effect and executor threats.
- [Inference as an effect](../inference-as-effect.md) keeps its design; its
  reissue rule now names the idempotency key, not the effect id.
- A model of the frozen-holder trace lives beside felixd's other TLA modules,
  with a configuration that turns the target fence off and finds the double
  action.

## Reopen when

- A target NineLives must drive can neither hold a counter per domain nor
  deduplicate on a key.
- Felix offers a fencing primitive a target can check directly, such as a
  lease token that carries felixd's epoch, or a verifiable lease read.
- Per-resource leases prove too many for one cluster. felixd plans for about
  a thousand workloads per cluster today.
- The driver design is written and its fence domain differs from the
  resource.
