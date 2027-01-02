# sensor-correlate

The program of the library entry [Sensor correlation](../../entries/getfelix/sensor-correlate.toml): correlates multiple fields on each asset's telemetry to distinguish genuine process faults from probe drift or expected operating states.

- **`divergence` mode**: alerts when `|primary - secondary| > max-diff`, catching drifting or failing redundant probes.
- **`guarded` mode**: alerts when `primary` exceeds `above` (or falls below `below`) while `guard` matches `guard-value` (for example, freezer temperature above `-15` while `door == "closed"`, or motor amps above `5` while `flow == 0`).

Emits enriched status on `"out"` and fault/recovery alerts with a plain-English `reason` on `"alert"`.

```
cargo test
../../../scripts/library_modules.sh
```
