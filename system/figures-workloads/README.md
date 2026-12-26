# figures and alerts

Two felixd workloads over the reports of `nl-figures`
([figures.md](../../docs/components/figures.md),
[#339](https://github.com/GetFelix/ninelives/issues/339)). `figures` keeps the history that
graphs are drawn from. `alerts` says when a figure is over its limit, or a machine is quiet.
What they do is in [`figures/`](../figures/), as functions over their state. Here is what
makes a workload of each.

| Crate | What it is |
|---|---|
| `shell` | felixd's workload contract 0.5 around a state: the bindings, the setting `issuer` and the snapshots. Its `sys` module has the only `unsafe` but for the link section in each workload's own (0005) |
| `figures`, `alerts` | The two modules: which stream is what, and which output |
| `replay` | The tests, which run both in felixd's runtime |

## Running them

Neither is deployed yet. Their specs, in the namespace `system`:

| | `figures` | `alerts` |
|---|---|---|
| Inputs | `inputs.figures`, `wl.vm-placement.out` | the same, and `wl.admission.out` |
| Settings | `issuer`, as the issuer's assertions name it | the same |
| Effects | none | `felixd:time/alarm@0.1.0` |
| View | `out` | `firing` |

The brokers have to record publishers, as for admission. Without that no report is taken. On
a felixd without the alarm, `alerts` stops at its first.

## Build and test

```sh
cargo test --workspace
cargo build --release --target wasm32-unknown-unknown -p nl-figures-workload -p nl-alerts-workload
```

The tests play two hours of two machines and a VM that moves, with felixd's part of the
alarm. They compare what comes out with the library's, and again with a new instance from a
snapshot after every 37 inputs. Another has 1,000 VMs on 20 machines, within the default
limit on fuel.

Both were also run by hand on a Felix 0.8.1 broker, on a build of felixd with the alarm, with
the reports of two running `nl-figures`. The node that held them was killed 8 seconds after
one of the two stopped. Another took over, and the alert came 30 seconds after the last
report, as its rule said. `felixd check` found nothing.
