# controllers

The felixd workloads around the cluster's controllers. A controller turns requests that
admission accepted into what machines should do. What it decides is in its own crate under
[`plugins/`](../../plugins/), as a function over its state. Here is what makes a workload of it.

| Crate | What it is |
|---|---|
| `shell` | felixd's workload contract 0.5 around a state: the bindings, the settings and the snapshots. Its `sys` module has the only `unsafe` but for the link section in each workload's own (0005) |
| `ipam` | Networks, and an address for each VM's card ([guest-leases.md](../../docs/components/guest-leases.md)). It is `nl_ipam::controller` |
| `replay` | The tests, which run the modules in felixd's runtime |

## Running it

It isn't deployed yet. Its spec, in the namespace `system`, under the id `ipam`:

| | |
|---|---|
| Inputs | `wl.admission.out`, `wl.vm-placement.out` |
| Settings | `lease-seconds`, the responders' lease time, and `vlans`, such as `3000-3999`, which is that without it |
| Effects | none |
| View | `out` |

felixd's own admission lets no workload read its decisions, so this one is refused there. With
NineLives' own ([#504](https://github.com/GetFelix/ninelives/issues/504)), whose policy
shares them, it runs. Nothing writes the VMs' cards yet: that is vm-placement's workload.

## Build and test

```sh
cargo test --workspace
cargo build --release --target wasm32-unknown-unknown -p nl-ipam-workload
```

The tests play two hours of requests and VMs, and compare what comes out with the controller's
own functions, also with a new instance from a snapshot after every record. Another has 5,000
VMs with two cards each on 1,000 networks, half of them waiting for one network that comes
last, and no step takes a third of felixd's limit.
