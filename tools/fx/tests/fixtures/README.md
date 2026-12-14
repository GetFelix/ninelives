# fx test fixtures

`felixd-0.1.0.txt` holds records written by felixd-core at felixd v0.1.0,
the release `images/components.toml` pins: one `name hex` pair a line. fx's
decoders (`src/records.rs`) are tested against them, so fx reads the bytes
felixd writes rather than bytes fx wrote itself (decision 0011).

`fx_vectors.rs` is the program that wrote them. It is not built here: it
needs felixd-core, which fx does not depend on. To regenerate, for this
release or after a felixd bump:

```sh
git clone https://github.com/GetFelix/felixd && cd felixd
git checkout v0.1.0            # the version images/components.toml pins
cp ../ninelives/tools/fx/tests/fixtures/fx_vectors.rs crates/core/examples/
cargo run --locked -q -p felixd-core --example fx_vectors \
  > ../ninelives/tools/fx/tests/fixtures/felixd-0.1.0.txt
```

`--locked` matters: felixd v0.1.0 pins `serde = "=1.0.229"`, which has since
been yanked, so it builds only from its own lockfile.

After a bump, rename the file for the new version, check felixd's
`docs/records.md` for format changes, update `src/records.rs` and its
`FELIXD`, and keep the old file only if fx still reads that version's records.

## Components

`components/` holds the components `fx at` is tested with (`src/at/tests.rs`),
built from felixd's own example workloads by felixd-testkit: `counter`,
`counter` with its `changed` feature (an upgrade that counts by two from ten
on), and `window`. `components/SHA256SUMS` lists them. They run only in
tests, under felixd-runtime's sandbox.

`fx_components.rs` is the program that built them, as a felixd-runtime
example, since felixd-testkit is its dev-dependency. It needs the
`wasm32-unknown-unknown` target:

```sh
cd felixd                       # at the release fx links
rustup target add wasm32-unknown-unknown
cp ../ninelives/tools/fx/tests/fixtures/fx_components.rs crates/runtime/examples/
cargo run --locked -q -p felixd-runtime --example fx_components -- \
  ../ninelives/tools/fx/tests/fixtures/components
cd ../ninelives/tools/fx/tests/fixtures/components && sha256sum *.wasm > SHA256SUMS
```
