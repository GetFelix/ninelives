# excursion-budget

The program of the library entry [Excursion budget](../../entries/getfelix/excursion-budget.toml): tracks cumulative duration (`excursion_secs`) and thermal/SLA severity (`degree_minutes`) spent past `above` or `below` limits inside a rolling `window` (for example `24h`).

- Emits live compliance status (`state`, `excursion_secs`, `budget_pct`, `degree_minutes`, `breached`) on `"out"` for every reading.
- Emits auditable breach and recovery records with a plain-English `reason` on `"alert"` when cumulative exposure crosses `budget` or `max-degree-minutes`.

```
cargo test
../../../scripts/library_modules.sh
```
