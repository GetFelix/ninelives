# admission

NineLives' admission ([admission.md](../../docs/components/admission.md), [#504](https://github.com/GetFelix/ninelives/issues/504)): felixd's, with a rule for each request about VMs, volumes, networks, machines, library entries, apps and alert rules. A cluster runs it in `system`, in place of felixd's own module, and it decides for `default` too ([0036](../../docs/decisions/0036-one-admission-for-every-namespace.md)).

| File | Holds |
|---|---|
| `src/lib.rs` | `TYPES`, the table: each request type, its grant, the further grants it may ask for, its rule |
| `src/vms.rs`, `volumes.rs`, `networks.rs`, `machines.rs`, `library.rs`, `apps.rs`, `alerts.rs` | The rules |
| `src/sys.rs` | The component: felixd's workload contract 0.5 around `felixd_core::admission::step`, and the snapshots, whose layout is that of felixd's module |

To add a type, write its rule beside the others and add it to `TYPES`. A test holds the table to one rule a type and to grants that a pattern can tell apart, and another asks for a body it takes.

```
cargo test
```

builds the module for `wasm32-unknown-unknown` and runs it in felixd's runtime.

**Not yet:** an app's update that changes a program that runs, quotas, a place in the image. It pins felixd at a commit that decides for several namespaces, and moves to the release that has it.
