# fx

The `fx` command: asks a NineLives cluster's log why a record exists, and
what a workload's state was after an input. It is a
client a person runs on their own computer, with their own Felix credentials
([decision 0011](../../docs/decisions/0011-fx-is-a-client.md)); it is never
in the image. The design is [docs/components/fx.md](../../docs/components/fx.md)
([#12](https://github.com/GetFelix/ninelives/issues/12)).

`fx why` and `fx at` are built. `fx run` is not.

## What it does

```sh
fx why /proc/alerts@41
```

walks back from record 41 on workload `alerts`'s output stream: the step that
wrote it, the claim of the epoch that ran the step, the spec that claim names
(with the module that ran that step and the admission decision), the merge
log entry if the workload has several inputs or binds effects, then the input
record the step consumed, and on upstream through each workload until a record
no workload wrote, or the answer to an effect request. Each record is shown
with its append time and the publisher Felix recorded. `--json` prints the same as one JSON object.

```sh
fx at 41 /proc/stats inspect
fx at 2026-10-24T14:02:00Z /proc/stats inspect
```

rebuilds workload `stats`'s state after input 41, or after every input
appended before that time, the way `felixd replay --to` does: from the
nearest snapshot Felix holds (or the initial state with `--from-start`), it
runs the workload's module, with any upgrades, over the recorded inputs on
this computer and prints what the workload's `inspect` returns. The replay
is felixd's own code: fx links felixd-core and felixd-runtime. `--max-inputs`
caps the inputs it will run (1,000,000 unless set).

It prints a note when the replay went past a provisional upgrade, so no node
has held the state, or when some inputs ran under another determinism ABI
than this build's. It stops with exit 1 when it cannot be sure: Felix does
not serve every record it needs, or a time is before the inputs Felix still
holds.

Paths are `/proc/<id>`, `/stream/<name>` and `/sys/<name>` (see the design).
Settings are flags or `FX_*` variables; `fx help` lists them. There are no
defaults that reach a network: the brokers, server name, tenant, token file
and CA file are required.

## What it promises

- It never writes to Felix (I1): `src/felix.rs` calls only `read`,
  `cache_get` and `offset_for_time`, and a test fails if it names anything
  else. A stream's tail is read by asking for a record past its end.
- Everything printed from the log is escaped to printable ASCII (I2).
- A walk is bounded: 64 hops, 65,536 records searched for a claim, no
  record visited twice (I3).
- It says where each spec came from: the record the claim names, or the
  `workloads` cache, labelled as the current spec (I4).
- It refuses token and key files others can read, and starts only with a CA
  file (I7).
- It decodes the records of felixd 0.1.0, 0.1.1, 0.2.0-preview.1 and
  0.2.0-preview.2, tested
  against bytes felixd-core wrote ([tests/fixtures](tests/fixtures/)), and a
  test fails if `images/components.toml` pins a felixd it does not list (I9).
  `fx version` names them.

- `fx at` gives the state `felixd replay --to` gives (I10), tested on
  components built from felixd's example workloads
  ([tests/fixtures/components](tests/fixtures/components/)).
- `fx at` runs a module only after checking it against its hash, under the
  limits in its spec, with no imports, and runs no more inputs than
  `--max-inputs` (I11).

Exit status: 0 when the walk reached a source record, a record felixd wrote
itself or the answer to an effect request, or the state was rebuilt; 1 when
either stopped early (the reason is printed); 2 for a usage, settings or
connection error.

## Building and testing

```sh
cargo build --locked --release    # target/release/fx
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo deny --locked check
```

The toolchain is the one `rust-toolchain.toml` pins, as for the init. The
tests run on an in-memory log; a walk against a real cluster comes with the
M2 cluster in CI.
