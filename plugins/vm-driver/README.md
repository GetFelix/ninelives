# vm-driver

`ninelives:vm-qemu`'s driver ([#264](https://github.com/GetFelix/ninelives/issues/264)): the process on each compute machine that runs the VMs placed there. It is a plugin of felixd's reconcile loop (`felixd_driver::reconcile`; felixd's [driver-workloads.md](https://github.com/GetFelix/felixd/blob/main/docs/driver-workloads.md)). That loop holds each VM's claim, settles the steps a stopped driver left open, reports the VM's observed entry and takes one step a round. This crate says what a VM is, what to report and what to do next, with `nl_vm_qemu::next`'s rules ([vm-qemu](../vm-qemu/)).

So far:

| Module | Does |
|---|---|
| `wire` | Reads the two desired entries the driver follows: `vm-qemu.host.<host>`, the VMs placed on the host, and `vm-qemu.vm.<id>`, a VM's power and spec, strictly (unknown fields and other formats refused, the spec checked). Writes a VM's status for its observed entry |
| `plugin` | `VmPlugin`, felixd-driver's `Plugin` for VMs: sees a VM through a `Hypervisor`, reports its status, decides the next step (a step, a wait, a timed wait for a power-down, a start or a crash backoff, or releasing the claim once the VM is off the host's index and stopped), and takes it on the `Hypervisor` with the step's key and the claim's epoch. A start runs the spec of the entry `next` saw, at the intent's version. A power-down or kill is marked destructive, so the loop reads the desired entry again first and takes it only if both reads agree |

**Which VMs a host runs.** The placement controller writes one desired entry per host listing the VMs placed there, and the driver follows that one key with felixd-driver's tracker, then claims `vm-qemu.vm.<id>` for each VM it lists. The driver never needs to list the cache.

**Not yet:** the host loop, which follows the host's index, claims each VM, holds its claim and runs felixd-driver's `Resource::run` for it; the `Hypervisor` over storage-local, the pool's launcher and QMP; and the service in the image. felixd-driver is pinned to the commit at the tip of its unmerged stack (felixd PRs 424 to 431, at e259c1b), and moves to felixd's main once that stack merges.

```
cargo test
```
