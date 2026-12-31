# names

The name service's program ([names.md](../../docs/components/names.md), [#11](https://github.com/GetFelix/ninelives/issues/11)), slice 1: a felixd workload on [contract 0.3](wit/0.3/workload.wit), which hands each step its record's publisher. It reads bind and unbind requests on `sys.names.in` and writes, on `wl.names.out`, one `decision` per request, keyed by the request's offset in decimal, and for an accepted one an `entry`, keyed `<view>:<path>`. Its state is the tree; its `inspect` renders it as JSON, which felixd writes beside each snapshot of a spec with `render`.

| Call | Does |
|---|---|
| `decide(policy, tree, offset, publisher, payload)` | The whole program: the request's outputs, and the tree changed if it was accepted. Reads nothing else, so a replay decides the same (N4) |
| `segment_of`, `principal_of` | A principal written as a path segment and back: `a-z`, `0-9`, `-` and `.` as themselves, any other byte as `_` and two lowercase hex digits. An escape of a byte written as itself does not decode, so the encoding is one-to-one (N3) |
| `Target` | `{"stream": ...}` (felixd's and fx's stream name rule, not `sys.`), `{"workload": ...}` (felixd's id rule) or `{"cache": ..., "key": ...}` (the stream name rule, and a key of 1 to 255 bytes). Checked for form only (N7) |
| `Ask`, `Ask::check`, `Ask::encode`, `REQUESTS` | A request as a client writes it on `sys.names.in`: names.md's JSON with no space, in its field order, and the program's own checks that need neither the requester nor the tree (`bad_path`, `built_in`, `not_yours` for `/u/` in the root view, `bad_target`), in its order and with its words. What `check` refuses the program rejects from anyone, so `fx bind` and `fx unbind` refuse it before publishing |
| `check_name`, `check_dir` | A name's path (`/` and 1 to 16 segments, no trailing `/`), and a directory (`/`, or a name's path and `/`) |
| `ROOT_VIEW`, `own_view`, `entry_key`, `split_key` | Keys of the tree, `<view>:<path>`, where the view is `root` or `u:<segment>`, built and split back |
| `Tree::apply`, `Tree::entries` | Folds one `entry` output into a tree, an empty payload deleting its key, as felixd's views fold them; and the names in key order. fx links this crate natively and resolves names with them ([fx ls](../../docs/components/fx.md#fx-ls)), so a client reads the tree by the rules the program writes it by |
| `Tree::encode`, `Tree::decode` | The rendering, `{"format":1,"entries":{"<view>:<path>": <entry>}}`, which is also the snapshot (layout `ninelives.names.tree/1`, in 1 MiB chunks). Each value is the latest `entry` payload under its key, so the outputs folded by key give it back (N6) |

**Built-in top-level segments** (`built_in`, in every view, N1): `proc`, `stream` and `sys`, and the six [#505](https://github.com/GetFelix/ninelives/issues/505) adds for computed paths, `vm`, `vol`, `net`, `node`, `app` and `lib`.

**Limits** (N8): a request over 4 KiB is `unreadable` without being parsed; a view holds at most 1,024 names and all views 3,072; an entry, its key and payload together, is at most 1 KiB. Past any of them a bind is `over_limit`; a rebind of a bound name adds none. A full tree renders in about 3 MiB, under felixd's 4 MiB for a rendering.

**Operators** are listed in `src/lib.rs` (`OPERATORS`, empty: nobody binds in the root view), as admission lists its policy in its module. A change is a new module: replay it over the recorded requests with `felixd replay --id names --diff --all --module <hash>` before switching.

The order of checks, so one request gets one reason: `unreadable`, `no_requester`, `bad_path` (a trailing `/`, as no directory is bound; `/u/<p>` with no name under it; a `/u/` segment that does not decode; `own` from a principal with no segment), `built_in`, `not_yours` (another's `/u/`, or `/u/` in the root view), `not_operator`, `bad_target` (a bind with none, an unbind with one, or the wrong form), `not_bound`, `over_limit`.

`unsafe` is only in `src/sys.rs`, the component (decision 0005): wit-bindgen's bindings and the snapshot layout's link section.

## Build

```
cargo build --release --target wasm32-unknown-unknown --lib
wasm-tools component new target/wasm32-unknown-unknown/release/nl_names.wasm -o names.wasm
```

The toolchain is felixd's (1.97.1, with `wasm32-unknown-unknown`), which builds felixd's own workloads.

## Test

```
cargo test
```

The unit tests run the logic natively. `tests/replay.rs` builds the module with the `test-operators` feature (one operator, `p:operator`), wraps it as a component and runs it in felixd's runtime at the commit of felixd's tag v0.2.0-preview.7, as fx pins it: it decides as the native logic does, the same on every run, the same after a restore, and its rendering is its `entry` outputs folded by key.

## Fuzzing

[`fuzz/`](fuzz/) holds two `cargo-fuzz` targets — `principal` (principal segment encoding, decoding, key splitting and path rules, N3) and `request` (request parsing, policy enforcement, tree folding and snapshot decoding, N1 to N8) — with seed corpora under `fuzz/seeds/`. Run `cargo test` inside `fuzz/` to replay every seed and mutated variants natively, or `cargo fuzz run` for libFuzzer runs.

## Deployment

`names.wasm` is packaged in `programs.tar.gz` and the development kit (`scripts/dev_kit.sh`), started beside admission by `fx cluster init` (`--names` in any namespace, or automatically from `--programs` in `system`) and `scripts/dev_cluster.py` (in both `default` and `system`), and tested across bind, failover and resolve in `scripts/smoke_cluster.py`. Its clients, `fx ls` and `fx cat` (slices 2 and 3) and `fx bind` and `fx unbind` (slice 3), are in [`tools/fx`](../../tools/fx/).
