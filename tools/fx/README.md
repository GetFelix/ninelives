# fx

The `fx` command: asks a NineLives cluster's log why a record exists. It is a
client a person runs on their own computer, with their own Felix credentials
([decision 0011](../../docs/decisions/0011-fx-is-a-client.md)); it is never
in the image. The design is [docs/components/fx.md](../../docs/components/fx.md)
([#12](https://github.com/GetFelix/ninelives/issues/12)).

This is the first slice: `fx why`. `fx at` and `fx run` are not built.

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

Paths are `/proc/<id>`, `/stream/<name>` and `/sys/<name>` (see the design).
Settings are flags or `FX_*` variables; `fx help` lists them. There are no
defaults that reach a network: the brokers, server name, tenant, token file
and CA file are required.

## What it promises

- It never writes to Felix (I1): `src/felix.rs` calls only `read` and
  `cache_get`, and a test fails if it names anything else.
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

Exit status: 0 when the walk reached a source record, a record felixd wrote
itself or the answer to an effect request, 1 when it stopped early (the reason is printed), 2 for a usage,
settings or connection error.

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
