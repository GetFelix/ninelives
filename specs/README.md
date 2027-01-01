# Formal specifications (`specs/`)

TLA+ models for NineLives' actuation and safety contracts, written in the same
style as `felixd`'s `specs/` suite.

## Modules

| Module | Design / Issue | What it models |
|---|---|---|
| [`ActuationFence.tla`](ActuationFence.tla) | [0013](../docs/decisions/0013-actuation-contract.md), [0039](../docs/decisions/0039-actuation-and-signed-responses.md), [#260](https://github.com/GetFelix/ninelives/issues/260), [#261](https://github.com/GetFelix/ninelives/issues/261) | Lease holders executing against an external target with epoch fencing (`FenceAtClaim`, `PassToken`) and workload-chosen idempotency keys (`DedupeKey`) across frozen holders and reissues after `unknown`. |

## Configurations & running TLC

Download `tla2tools.jar` (TLA+ Tools 1.8+) and run TLC from the repository root:

```sh
# 1. Full fenced + deduplicated contract — expected: PASS (0 violations)
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC \
  -config specs/ActuationFence.cfg specs/ActuationFence.tla

# 2. Unfenced target — expected: FAIL (frozen-holder double action counterexample)
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC \
  -config specs/ActuationFenceUnfenced.cfg specs/ActuationFence.tla

# 3. Fenced target without idempotency deduplication — expected: FAIL on AtMostOncePerKey
#    (NoActAfterAnswer and NoStaleAct hold, proving both fencing and idempotency keys are needed)
java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC \
  -config specs/ActuationFenceNoDedupe.cfg specs/ActuationFence.tla
```
