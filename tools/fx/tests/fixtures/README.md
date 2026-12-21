# fx test fixtures

Each `felixd-<version>.txt` holds records written by felixd-core at that
felixd release: one `name hex` pair a line. fx's decoders (`src/records.rs`)
are tested against them, so fx reads the bytes felixd writes rather than
bytes fx wrote itself (decision 0011).

| File | Written by | Program |
|---|---|---|
| `felixd-0.1.0.txt` | felixd v0.1.0 (v0.1.1 writes the same records) | `fx_vectors-0.1.0.rs` |
| `felixd-0.2.0-preview.1.txt` | felixd v0.2.0-preview.1 | `fx_vectors-0.2.0-preview.1.rs` |
| `felixd-0.2.0-preview.2.txt` | felixd v0.2.0-preview.2 | `fx_vectors.rs` |

The 0.2.0-preview.1 file holds every record the 0.1.0 one does, byte for
byte, and the kinds that release added: effect requests (kinds 10 and 12),
host traps (kind 11), the response stream's records, and a spec that binds
effects. The 0.2.0-preview.2 file adds a spec with an owner and an upgrade
from the start. A test checks that the records the files share are the same.

The programs are not built here: they need felixd-core, which fx does not
depend on. To regenerate, for a release or after a felixd bump:

```sh
git clone https://github.com/GetFelix/felixd && cd felixd
git checkout v0.2.0-preview.2   # the release the program is for
mkdir -p crates/core/examples
cp ../ninelives/tools/fx/tests/fixtures/fx_vectors.rs crates/core/examples/
cargo run --locked -q -p felixd-core --example fx_vectors \
  > ../ninelives/tools/fx/tests/fixtures/felixd-0.2.0-preview.2.txt
```

For v0.1.0, check out that tag and copy `fx_vectors-0.1.0.rs` in as
`crates/core/examples/fx_vectors.rs`. For v0.2.0-preview.1, do the same with
`fx_vectors-0.2.0-preview.1.rs`. `--locked` matters for v0.1.0: felixd v0.1.0
pins `serde = "=1.0.229"`, which has since been yanked, so it builds only from
its own lockfile.

For a new felixd release, check its `docs/records.md` for format changes,
teach `src/records.rs` the new kinds and fields, add the release to `FELIXD`,
and add a fixture file and program for it. Keep the older files while a
cluster upgraded in place can still hold their records.
