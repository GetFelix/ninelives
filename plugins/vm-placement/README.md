# vm-placement

ninelives:vm-qemu's placement controller ([vm-placement.md](../../docs/components/vm-placement.md), [#506](https://github.com/GetFelix/ninelives/issues/506)): admitted VM requests, machines' facts, networks and what the drivers observed in; desired state for storage-local and vm-qemu, the NICs IPAM leases addresses for, and an answer to each request out. A pure step, so a replay places the same.

| Call | Does |
|---|---|
| `body::vm`, `stop`, `delete`, `start` | A request's body, read strictly (an unknown field is an error) and checked against vm-qemu's limits. Nothing the controller picks may be in it |
| `placement::action(type, body)` | The action of an accepted `ninelives:vm/*@1` decision; `None` for any other type |
| `pick::choose` | The machine for a VM: runs vm-qemu and storage-local, carries its labels, has room beside what is promised; the most memory left, then fewest VMs, then the first name. Every machine passed over, with why |
| `Placement::step(input)` | One input in (a decision, a machine's facts, a network, an observed volume or VM), the records it causes out: `desired` entries (`storage-local.volume.<id>`, `vm-qemu.vm.<name>`, `vm-qemu.host.<host>`, `storage-local.host.<host>`), NICs for IPAM, and answers. A VM's entry waits for its volumes; a delete waits for vm-qemu, then storage-local, to report it gone |

**Not yet:** the workload around the step (reading its inputs, writing its outputs and snapshot), which needs felixd's Rust SDK; and something that copies a controller's `desired` records into the `desired` cache, which is felixd's.

```
cargo test
```
