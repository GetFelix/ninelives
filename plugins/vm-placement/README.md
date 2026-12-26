# vm-placement

ninelives:vm-qemu's placement controller ([vm-placement.md](../../docs/components/vm-placement.md), [#506](https://github.com/GetFelix/ninelives/issues/506), [#582](https://github.com/GetFelix/ninelives/issues/582)): admitted VM and volume requests, machines' facts, networks and what the drivers observed in; desired state for storage-local and vm-qemu, the NICs IPAM leases addresses for, and an answer to each request out. A pure step, so a replay places the same.

| Call | Does |
|---|---|
| `body::vm`, `stop`, `delete`, `start`, `volume`, `grow`, `empty` | A request's body, read strictly (an unknown field is an error) and checked against vm-qemu's limits. Nothing the controller picks may be in it |
| `placement::action(type, body)` | The action of an accepted `ninelives:vm/*@1` or `ninelives:volume/{create,grow,delete}@1` decision; `None` for any other type |
| `pick::choose` | The machine for a VM: runs vm-qemu and storage-local, carries its labels, has room beside what is promised; the most memory left, then fewest VMs, then the first name. Every machine passed over, with why |
| `Placement::step(input)` | One input in (a decision, a machine's facts, a network, an observed volume or VM), the records it causes out: `desired` entries (`storage-local.volume.<id>`, `vm-qemu.vm.<name>`, `vm-qemu.host.<host>`, `storage-local.host.<host>`), where each VM is and whose, what each volume is, NICs for IPAM, and answers. It looks only at the VMs and volumes that the input touches, since felixd gives each step a limit. Volumes are known by name: made alone or with a VM, placed with the first VM that uses them, attached and detached by a VM's reconfigure, and handed to the VM they are attached to. A VM's entry waits for its volumes, handed to it; a delete waits for vm-qemu, then storage-local, to report it gone |
| `undo(then, now, vm)` | The controller at two moments in, the request that puts the VM's description back out ([copies-and-undo.md](../../docs/components/copies-and-undo.md), "Putting back"): what it changes, what isn't as it was after it, and whether it would be refused now. It sends nothing |
| `controller::Controller` | The same over records, as the felixd workload in [`system/controllers/vm-placement`](../../system/controllers/) runs it: admission's decisions, ipam's networks and the drivers' events in, `desired`, `out` and `answers` out. A driver's event counts only from the machine it speaks for |

```
cargo test
```
