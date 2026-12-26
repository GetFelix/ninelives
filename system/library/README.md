# library

The felixd workload that keeps the cluster's own list of what can be started
([library.md](../../docs/components/library.md),
[0024](../../docs/decisions/0024-workload-library.md)). What it does is in
[`library/`](../../library/), as functions over its state. Here is what makes a workload of
it: which stream is what, the bindings and the snapshots. `sys` has the only `unsafe` (0005).

The entries in [`library/entries/`](../../library/entries/) are built in. It offers them at the
first record it reads, so a new cluster has them once admission has accepted this program, and
new ones show up in fx and Mission control after an image that has them.

## Running it

It isn't deployed yet. Its spec, in the namespace `system`, under the id `library`:

| | |
|---|---|
| Inputs | `inputs.library`, `wl.admission.out` |
| Settings | none, until a publisher has a key |
| Effects | none |
| View | `entry` |

felixd's own admission lets no workload read its decisions, so this one is refused there. With
NineLives' own admission (#504), whose policy shares them, it runs.

## Build and test

```sh
cargo test
cargo build --release --target wasm32-unknown-unknown --lib
```

The tests run the built module in felixd's runtime. It writes what the library's functions
give, also when it starts again from a snapshot after every record.
