# machine-state

The program of the library entry [Machine state tracker](../../entries/getfelix/machine-state.toml): tracks debounced equipment operating states (`off`, `idle`, `running`, `faulted`) per asset from continuous analog readings (motor amps, vibration, spindle RPM).

- Emits state transitions (`state`, `previous_state`, `runtime_secs`, `hours`, `cycle_count`, `state_since`) on `"out"`.
- Emits completed run-cycle summaries (`cycle_secs`, `avg_value`, `peak_value`, `total_runtime_hours`) on `"cycle"` whenever a machine leaves `running`.

```
cargo test
../../../scripts/library_modules.sh
```
