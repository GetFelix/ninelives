# Records each felixd release wrote

Each `felixd-<version>.txt` holds records written by felixd-core at that
felixd release: one `name hex` pair a line. The tests read all of them with
the felixd-core this crate links, so a cluster upgraded in place, which holds
records of several releases, is read whole
([decision 0011](../../../../docs/decisions/0011-fx-is-a-client.md)).

| File | Written by | Program |
|---|---|---|
| `felixd-0.1.0.txt` | felixd v0.1.0 (v0.1.1 writes the same records) | `fx_vectors-0.1.0.rs` |
| `felixd-0.2.0-preview.1.txt` | felixd v0.2.0-preview.1 | `fx_vectors-0.2.0-preview.1.rs` |
| `felixd-0.2.0-preview.2.txt` | felixd v0.2.0-preview.2 | `fx_vectors-0.2.0-preview.2.rs` |
| `felixd-0.2.0-preview.3.txt` | felixd v0.2.0-preview.3 | `fx_vectors-0.2.0-preview.3.rs` |
| `felixd-0.2.0-preview.4.txt` | felixd v0.2.0-preview.4 | `fx_vectors-0.2.0-preview.4.rs` |
| `felixd-0.2.0-preview.5.txt` | felixd v0.2.0-preview.5 | `fx_vectors-0.2.0-preview.5.rs` |
| `felixd-0.2.0-preview.6.txt` | felixd v0.2.0-preview.6 | `fx_vectors-0.2.0-preview.6.rs` |
| `felixd-0.2.0-preview.7.txt` | felixd v0.2.0-preview.7 | `fx_vectors.rs` |
| `felixd-0.2.0-preview.8.txt` | felixd v0.2.0-preview.8 | `fx_vectors.rs` |

The 0.2.0-preview.1 file holds every record the 0.1.0 one does, byte for
byte, and the kinds that release added: effect requests (kinds 10 and 12),
host traps (kind 11), the response stream's records, and a spec that binds
effects. The 0.2.0-preview.2 file adds a spec with an owner and an upgrade
from the start, and the 0.2.0-preview.3 one effect requests that name what they
act on (kinds 13 and 14), a start at an executor service, and a spec with a
view. The 0.2.0-preview.4 file adds a spec with settings that an upgrade
changes, a spec that archives its snapshots, the stamp on an archived snapshot
and the manifest of a module whose chunks have keyed addresses. The
0.2.0-preview.5 file adds a spec whose module goes by names, which an upgrade
binds to something else. The 0.2.0-preview.6 file adds what an alarm writes (the
request that sets one, its firing, a spec that may ask for one and a snapshot
taken with one set), a snapshot whose chunks are in the `chunks` cache, and a
typed request with the decisions on one. A test checks that the records the files share are the
same.

The programs are not built here: each needs its own release of felixd-core.
To regenerate, for a release or after a felixd bump:

```sh
git clone https://github.com/GetFelix/felixd && cd felixd
git checkout v0.2.0-preview.6   # the release the program is for
mkdir -p crates/core/examples
cp ../ninelives/tools/reader/tests/fixtures/fx_vectors.rs crates/core/examples/
cargo run --locked -q -p felixd-core --example fx_vectors \
  > ../ninelives/tools/reader/tests/fixtures/felixd-0.2.0-preview.6.txt
```

For v0.1.0, check out that tag and copy `fx_vectors-0.1.0.rs` in as
`crates/core/examples/fx_vectors.rs`. The other releases' programs work the
same way. `--locked` matters for v0.1.0: felixd v0.1.0
pins `serde = "=1.0.229"`, which has since been yanked, so it builds only from
its own lockfile.

For a new felixd release, bump felixd-core and felixd-runtime with it, add the
release to `FELIXD` in `src/formats.rs`, and add a fixture file and program for
it, with any new kinds. Keep the older files: a cluster upgraded in place can
still hold their records.
