# 0039: Actuation executors, target fencing, and signed responses

**Status:** Accepted, 2027-01-01. Extends [0013](0013-actuation-contract.md) and
closes the open actuation, per-kind executor isolation, and signed-response
design questions in [#260](https://github.com/GetFelix/ninelives/issues/260) and
[#262](https://github.com/GetFelix/ninelives/issues/262). Formally modeled in
[`specs/ActuationFence.tla`](../../specs/ActuationFence.tla) and exercised by
the frozen-holder fault tests in
[`plugins/driver-host/tests/fenced_actuation.rs`](../../plugins/driver-host/tests/fenced_actuation.rs).

## Context

[0013](0013-actuation-contract.md) established the core actuation split — effects
for queries and one-shot calls, drivers for lifecycle-managed resources — and
required every actuation to carry a target, fencing token, idempotency key,
deadline, and effect or action id. Two pieces were left for a follow-up decision
once machine certificates ([0008](0008-ca-keys-and-machine-certificates.md),
[#16](https://github.com/GetFelix/ninelives/issues/16)), the `system` namespace
([0019](0019-system-programs-namespace.md)), core workload isolation
([0018](0018-workloads-on-core-machines.md)), and sealed credentials
([0034](0034-credentials-are-sealed-to-the-core-machines.md)) landed:

1. **Executor placement and per-kind isolation.** `felixd` can run an in-process
   executor beside a lease holder (serving `felixd:time/now`), while NineLives
   designs such as [inference as an effect](../inference-as-effect.md) and
   [`felixd-http`](../components/credentials.md#on-the-machine) place isolated
   executor services per effect kind on machines. Without one explicit rule for
   how these compose and how credentials are isolated per kind, a compromise of
   one executor risks every hardware or external credential on the machine
   (T82, T83).
2. **Signed executor responses.** Responses on `wl.<id>.resp` are unsigned. A
   compromised lease holder can write a forged `"ok"` outcome (such as a fake
   power-off confirmation or fabricated model output), and deterministic replay
   (`fx at`, `felixd replay`) reproduces the forgery faithfully because replay
   reads recorded responses rather than re-executing side effects (T76, T121).
3. **Formal verification and fault testing of the frozen-holder trace.** The
   frozen-holder hazard — a lease holder pausing between writing `start` and
   calling `perform`, then waking after failover answered `unknown` — needs both
   a TLA+ specification in this repository (covering target epoch fencing and
   idempotency-key deduplication on reissue after `unknown`) and an automated
   fault test proving that an unfenced target double-acts while a fenced target
   never does ([#261](https://github.com/GetFelix/ninelives/issues/261)).

Milestone M3 (resources on the log) and any second effect kind beyond `time/now`
depend on settling these rules before new executors ship.

## Decision

**NineLives executes all external actions through one fenced contract: effects
for queries and one-shot idempotent calls, and host drivers (`felixd-driver` +
`nl-driver-host`) for lifecycle-managed resources. Each effect kind with
external reach or credentials runs in its own isolated per-machine executor
service under a dedicated uid, cgroup, Landlock ruleset, and seccomp filter; the
lease holder's in-process executor calls that service as a fenced target over
mutual TLS, passing the target resource, `(fence_domain, epoch)` fencing token,
workload-derived idempotency key, and deadline. Credentials are named only in
the workload's accepted spec and resolved per kind through `nl-credentials`
([0034](0034-credentials-are-sealed-to-the-core-machines.md)). Every mutating or
attested executor response carries an ECDSA P-256 signature under the executing
machine's node identity binding the request, outcome, response digest, node
image measurement, engine version, and (for inference) model hash. Deterministic
controllers and effect-issuing workloads replay decisions from recorded inputs
and verified responses; host drivers are audited through their fenced action
logs and `obs.<plugin>` streams, never replayed.**

### 1. Effects vs. driver reconcile split

| Dimension | Effect (`wl.<id>.resp`) | Driver (`felixd-driver` / `nl-driver-host`) |
|---|---|---|
| Scope | Queries & one-shot idempotent calls (`time/now`, web calls, inference, BMC sensor reads) | Any resource with a lifecycle (VMs, volumes, network ports, machine power state) |
| Decision maker | Deterministic Wasm workload in `step` | Deterministic Wasm controller in `system` ([0019](0019-system-programs-namespace.md)), writing desired views and folding `obs.<plugin>` |
| Actor | Lease holder's executor calling an isolated per-kind executor service | Per-machine host driver (`vm-qemu`, `storage-local`, `storage-replicated`, `storage-box`, `net-bridge`) |
| Fence domain | `(tenant, namespace, workload_id)` with felixd lease epoch | `(resource_id)` with per-resource claim epoch |
| Failover | New holder raises target fence to `e+1`, answers interrupted `start` as `unknown`; workload decides whether to reissue with the same idempotency key | New holder claims at `e+1`, probes actual host/target state, reconciles desired vs. observed; stale host drains when target reports `fenced` |
| Replay vs. audit | Replayed from recorded inputs and signed responses (`fx at`, `felixd replay`) | Audited from fenced action logs and `obs.<plugin>` events; never replayed |

No operation that creates, destroys, attaches, or powers a stateful resource is
modeled as an effect kind. Controllers stay pure deterministic Wasm programs in
the `system` namespace, where only core machines hold `role:felixd.system.node`
and `core_workloads = deny` (`FELIXD_CLAIMS=system`) prevents user workloads
from running on core machines ([0018](0018-workloads-on-core-machines.md),
[0019](0019-system-programs-namespace.md)).

### 2. Target addressing, deadlines, idempotency keys, and target fencing

Every actuation — effect call or driver step — carries five fields on the wire:

1. **Target resource:** stable cluster identifier (e.g. `vm/<id>`,
   `volume/<id>`, `bmc/<node>`, or an HTTPS prefix bound in the spec), never a
   host-local path or pid.
2. **Fencing token `(domain, epoch)`:** the monotonically increasing felixd
   lease epoch (for effects) or resource claim epoch (for drivers), scoped by
   domain. The target stores `highest_epoch[domain]` and executes an **atomic
   compare-and-raise**:
   - `epoch < highest_epoch[domain]` → reject (`StaleEpoch`), perform no side effect.
   - `epoch >= highest_epoch[domain]` → raise `highest_epoch[domain] = epoch` and proceed.
   Before answering any interrupted `start` as `unknown` and before performing
   any new request, a new holder calls `fence(domain, epoch)` on every bound
   fenced target (`FenceAtClaim`).
3. **Workload-chosen idempotency key:** opaque bytes derived deterministically
   by the workload from the resource identity and intent (never a clock or
   random value), defaulting to the effect id only when omitted. If a holder
   completed `perform` *before* losing its lease and froze before writing `ok`,
   the failover holder truthfully records `unknown`. When the workload reissues
   the intent under a new effect id and epoch `e+1` with the **same**
   idempotency key, the target deduplicates on `(domain, idempotency_key)` and
   returns the prior outcome without executing a second side effect
   (`DedupeKey`).
4. **Deadline:** absolute timestamp (`start_time + kind_limit`) recorded in the
   `start` record. A target receiving a request past its deadline refuses to
   start it and returns `PastDeadline`, which the executor records as
   `Outcome::Timeout`. `Outcome::Timeout` is written *only* when the target
   confirms the action never started; any call whose fate is uncertain is
   recorded as `unknown`.
5. **Effect or action id:** `(workload, input_offset, index, epoch)` for effects
   or `ActionKey` for drivers, tying the external action back to the log for
   audit (`fx why`).

This protocol is formally specified in
[`specs/ActuationFence.tla`](../../specs/ActuationFence.tla) with three TLC
configurations:

- `specs/ActuationFence.cfg` (`FenceAtClaim=TRUE, PassToken=TRUE, DedupeKey=TRUE`):
  all safety invariants (`AtMostOncePerKey`, `NoActAfterAnswer`, `NoStaleAct`,
  `AnsweredOncePerAttempt`, `OkMeansExecuted`) hold.
- `specs/ActuationFenceUnfenced.cfg` (`FenceAtClaim=FALSE, PassToken=FALSE, DedupeKey=FALSE`):
  reproduces the frozen-holder double-action counterexample.
- `specs/ActuationFenceNoDedupe.cfg` (`FenceAtClaim=TRUE, PassToken=TRUE, DedupeKey=FALSE`):
  shows that fencing prevents late frozen-holder execution (`NoActAfterAnswer`
  holds) while workload-chosen idempotency keys remain required to prevent
  double execution when a workload reissues after a pre-fence `unknown`.

### 3. Executor placement and per-kind credential isolation

- **One isolated service per effect kind.** Any effect kind beyond pure local
  clock reads (`felixd:time/now`) runs in a dedicated per-machine service under
  its own uid, cgroup, Landlock ruleset, and seccomp filter (e.g. `nl-guest`
  for guest channels, `felixd-http` for outbound web calls, and future
  per-kind services for inference or BMC reads). The lease holder's in-process
  executor calls that service over mutual TLS using the machine's certificate
  ([0008](0008-ca-keys-and-machine-certificates.md)) and passes the five fields
  above; from the holder's viewpoint the per-kind executor *is* a fenced target.
- **Spec-bound credential resolution.** Requests never carry plaintext secrets
  (S8, T79). A request names a credential (`1..=64` bytes of `[a-z0-9-]`); the
  executor checks that the workload's accepted spec binds that credential name
  to the request's effect kind and target before asking `nl-credentials`
  ([0034](0034-credentials-are-sealed-to-the-core-machines.md)). Any unbound
  name is refused immediately and recorded as the outcome (T83, T123). Each
  executor service holds an identity for its own `Service` kind alone, so
  `nl-credentials` rejects cross-kind asks (`Why::Service`) and a compromised
  HTTP or guest executor cannot obtain storage, backup, or BMC secrets (T82).
  For services that read a secret from a file (such as `felixd-http`),
  `nl-credential-file` materializes the credential only on `tmpfs`/`ramfs`
  (`0600`, atomic rename, zeroized buffers, removed on end or stop).

### 4. Signed executor responses

To close response forgery by a compromised lease holder (T76, T121,
[#262](https://github.com/GetFelix/ninelives/issues/262)), every executor
service signs each response it produces with its machine's ECDSA P-256 identity
key (chaining to the cluster's trust root) over a canonical, length-prefixed
envelope with a domain-separation prefix (`ninelives executor response v1\0`):

| Field | Purpose |
|---|---|
| `workload` | Full workload name (`tenant/namespace/id`) |
| `effect_id` | `(input_offset, index, epoch)` of the request |
| `idempotency_key` | Workload-chosen key (empty if omitted) |
| `epoch` | Lease epoch checked by the target |
| `target` | Stable target identifier acted upon |
| `outcome` | `ok`, `error(code)`, `fenced`, or `timeout` |
| `response_sha256` | SHA-256 digest of the canonical response payload bytes |
| `executed_at_s` | Executor timestamp (seconds since Unix epoch) |
| `node` | Executing machine id (must match certificate SAN) |
| `image_measurement` | SHA-256 root hash / image version running on the executing machine |
| `engine_version` | Executor / runtime version string (e.g. `felixd-http 0.2.0`, inference engine build) |
| `model_hash` | Optional SHA-256 digest of the loaded model weights (required for inference kinds, omitted otherwise; [inference-as-effect.md](../inference-as-effect.md#how-model-identity-is-attested)) |

Verification rules:

- `fx check`, `fx why`, and audit readers verify the signature chain against the
  cluster's trust root, check that `node` matches the certificate SAN and is an
  authorized node for that effect kind, and check that `response_sha256` matches
  the recorded payload.
- A lease holder cannot forge a response claiming execution by a remote or
  isolated executor whose signing key it does not hold, nor can it substitute a
  different model hash or payload without invalidating the signature.
- **Residual limit:** signing proves *which* executor machine and image attested
  to the outcome; it does not prevent a compromised executor from signing a
  false outcome of its own, which is bounded by per-kind isolation (T82),
  verified boot / image measurements (M4), and post-compromise rotation (S25).

### 5. Replay vs. audit boundary

- **Replayed:** deterministic Wasm controllers (`vm-placement`, `ipam`,
  `vm-ha`, `volume-copies`, `vm-backup`, `apps`) and effect-issuing workloads.
  `fx at` and `felixd replay` re-run their Wasm steps against recorded inputs
  and recorded (signature-verified) effect responses to reproduce every decision
  bit-for-bit.
- **Audited, never replayed:** host drivers (`nl-driver-host`, `vm-qemu`,
  `storage-local`, `storage-replicated`, `storage-box`, `net-bridge`,
  `guest-dhcp`) and executor services. Their side effects interact with real
  kernels, hypervisors, disks, and networks; their accountability comes from
  fenced action logs, `obs.<plugin>` event streams, `credential.given` records,
  and signed executor responses.

## Options considered

- **Run all executors in-process inside `felixd`.** Simpler deployment and no
  local IPC. Turned down: every effect kind would share `felixd`'s uid, cgroup,
  seccomp filter, and credential surface, violating per-kind least privilege
  (T82) and letting a lease holder forge any kind's responses with the same key.
- **Leave responses unsigned and rely solely on per-lease stream tokens
  ([felixd#74](https://github.com/GetFelix/felixd/issues/74)).** Per-lease
  tokens stop *other* nodes from writing to `wl.<id>.resp`, not a compromised
  current lease holder. Turned down: once a holder is compromised, unsigned
  responses allow silent, replay-persistent fabrication of outcomes (T121).
- **Use effect id alone for deduplication without a workload-chosen idempotency
  key.** Turned down: a workload reissuing an intent after `unknown` generates a
  new `(input_offset, index, epoch)`, so the target cannot tell it from a fresh
  request (`specs/ActuationFenceNoDedupe.cfg` proves this causes double action).
- **Try to replay host drivers deterministically.** Turned down: real
  hypervisors, block devices, and networks are inherently non-deterministic;
  reconciling desired against observed state and auditing fenced action logs is
  the right contract.

## Consequences

- `specs/ActuationFence.tla` and its three `.cfg` files live in this repository
  as the formal reference alongside `felixd`'s `specs/FelixdActuation.tla`.
- `plugins/driver-host/tests/fenced_actuation.rs` enforces the frozen-holder
  contract in CI: proving unfenced targets double-act, fenced targets reject
  late frozen holders with zero double actions, workload idempotency keys
  deduplicate reissues after `unknown`, expired deadlines return `timeout`
  without mutating state, and `nl-driver-host` drains when a target reports
  `fenced`.
- `docs/threat-model.md` updates `T13`, `T75`, `T76`, `T80`, `T82`, `T83`,
  `T84`, and S26, and adds explicit rows `T121`–`T124` for signed executor
  responses, frozen/partitioned holders, unbound credential lookups, and worker
  control-output forgery.
- Upstream `felixd` wire integration for carrying signed response envelopes and
  per-lease epoch-bearing tokens continues under
  [felixd#71](https://github.com/GetFelix/felixd/issues/71) and
  [felixd#74](https://github.com/GetFelix/felixd/issues/74).

## Reopen when

- Felix gains native signed records and lease tokens carrying felixd's epoch
  directly, allowing targets to verify lease authority without trusting any
  authenticated caller's raise.
- Hardware attestation (TPM quotes / SEV-SNP / TDX) is required to bind
  `image_measurement` in signed executor responses to hardware roots rather than
  software machine certificates alone (M4 / M6).
- A required external target cannot implement either atomic epoch fencing or
  idempotency-key deduplication.
