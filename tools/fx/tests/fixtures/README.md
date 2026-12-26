# fx test fixtures

The records each felixd release wrote are with the crate that reads them, in
[`tools/reader/tests/fixtures`](../../../reader/tests/fixtures/README.md).

## Components

`components/` holds the components `fx at` and `fx what-if` are tested with (`src/at/tests.rs`, `src/whatif/tests.rs`),
built by felixd-testkit. They run only in tests, under felixd-runtime's
sandbox. `components/SHA256SUMS` lists them, and a test checks each against it.

| Component | Source | Built at |
|---|---|---|
| `counter.wasm` | felixd's `workloads/counter` | felixd v0.1.1 |
| `counter-changed.wasm` | the same with its `changed` feature: counts by two from ten on | felixd v0.1.1 |
| `window.wasm` | felixd's `workloads/window` | felixd v0.1.1 |
| `faulty.wasm` | felixd's `workloads/faulty`: asks for effects, keeps counters | felixd v0.2.0-preview.2 |
| `threshold.wasm` | felixd's `workloads/threshold`: its limits are settings | felixd v0.2.0-preview.4 |
| `join.wasm` | felixd's `workloads/join`: it goes by the names of its two streams | felixd v0.2.0-preview.5 |
| `witness.wasm` | `witness.rs` here: its state is everything each step was given | felixd v0.2.0-preview.2 |

`fx_components.rs` is the program that builds them, as a felixd-testkit
example. Each build needs the `wasm32-unknown-unknown` target. For the first
three:

```sh
cd felixd
git checkout v0.1.1
rustup target add wasm32-unknown-unknown
fixtures=../ninelives/tools/fx/tests/fixtures
mkdir -p crates/testkit/examples
cp $fixtures/fx_components.rs crates/testkit/examples/
cargo run --locked -q -p felixd-testkit --example fx_components -- \
  $fixtures/components counter.wasm counter-changed.wasm window.wasm
```

For `faulty.wasm` and `witness.wasm`, `witness` joins felixd's workloads first:

```sh
git checkout v0.2.0-preview.2
mkdir -p workloads/witness/src
cp $fixtures/witness.rs workloads/witness/src/lib.rs
sed -e 's/"faulty"/"witness"/' -e '/^readme/d' workloads/faulty/Cargo.toml \
  > workloads/witness/Cargo.toml
sed -i.bak 's/"numeric"\]/"numeric", "witness"]/' workloads/Cargo.toml
cargo run --locked -q -p felixd-testkit --example fx_components -- \
  $fixtures/components faulty.wasm witness.wasm
```

`threshold.wasm` and `join.wasm` are the files of those names in felixd's releases:

```sh
gh release download v0.2.0-preview.4 -R GetFelix/felixd -p threshold.wasm \
  -D $fixtures/components
gh release download v0.2.0-preview.5 -R GetFelix/felixd -p join.wasm \
  -D $fixtures/components
```

The others were built on x86_64 Linux, where the commands above give the same
bytes. A Mac gives components that do the same with other bytes. Then update
the sums:

```sh
cd $fixtures/components && sha256sum *.wasm > SHA256SUMS
```

## Backups

`vm-import/` holds one Proxmox backup, compressed with zstd and with gzip by
those tools and not by the libraries that read it. No Proxmox made it: a test
in `plugins/vm-import` writes it.

```sh
cd plugins/vm-import
VM_IMPORT_FIXTURE=/tmp/shop.vma cargo test fixture -- --ignored
```
