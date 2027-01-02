# calibrate-scale

The program of the library entry [Calibrate and scale](../../entries/getfelix/calibrate-scale.toml): applies linear calibration (`y = scale * x + offset`), optional unit conversion presets (`none`, `c-to-f`, `f-to-c`, `bar-to-psi`, `psi-to-bar`, `w-to-kw`), clamping (`clamp-min`, `clamp-max`), decimal rounding (`decimals`), and unit tagging (`unit`) to sensor telemetry records.

All other fields on the input JSON object are preserved, with `"raw_value"` and `"unit"` added on the `"out"` output so downstream workloads in Mission Control's Connections graph chain cleanly.

```
cargo test
../../../scripts/library_modules.sh
```
