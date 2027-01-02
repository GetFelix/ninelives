# counter-totalizer

The program of the library entry [Counter and totalizer](../../entries/getfelix/counter-totalizer.toml): maintains crash-proof cumulative totals (`total`, `delta`, `bucket_total`) per device across node failovers.

- **`integrate` mode**: trapezoidal integration of instantaneous rates over time (`kW -> kWh`, `L/min -> L`, `W -> J`) with configurable `rate-unit` (`per-sec`, `per-min`, `per-hour`).
- **`counter` mode**: monotonic pulse/meter counter with automatic rollover and reset detection — when a reading drops below the previous reading, it treats the new reading as a post-reset delta instead of emitting a negative spike.

```
cargo test
../../../scripts/library_modules.sh
```
