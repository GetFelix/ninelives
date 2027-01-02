# mqtt-normalize

The program of the library entry [MQTT normalize](../../entries/getfelix/mqtt-normalize.toml): it reads incoming MQTT bridge envelopes, nested JSON payloads, and Sparkplug B metric arrays, and emits flat, normalized keyed sensor records on `out` for downstream sensor stages.

## Layout

- `src/rules.rs` — reads and checks the settings (`topic-field`, `payload-field`, `pattern`, `device-field`, `value-field`).
- `src/state.rs` — parses MQTT topics and payloads, flattens multi-metric records, and handles deterministic snapshot/restore.
- `src/text.rs` — JSON pointer validation and RFC 3339 UTC timestamp formatting.
- `src/sys.rs` — felixd workload contract 0.5 component wrapper (the crate's only `unsafe`).

## Checking

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --target wasm32-unknown-unknown --lib -- -D warnings
cargo test --locked
../../../scripts/library_modules.sh
```
