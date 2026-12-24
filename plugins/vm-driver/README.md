# vm-driver

`ninelives:vm-qemu`'s driver ([#264](https://github.com/GetFelix/ninelives/issues/264)): the process on each compute machine that runs the VMs placed there. It is a plugin of felixd's reconcile loop (`felixd_driver::reconcile`; felixd's [driver-workloads.md](https://github.com/GetFelix/felixd/blob/main/docs/driver-workloads.md)). That loop holds each VM's claim, settles the steps a stopped driver left open, reports the VM's observed entry and takes one step a round. This crate says what a VM is, what to report and what to do next, with `nl_vm_qemu::next`'s rules ([vm-qemu](../vm-qemu/)).

So far:

| Module | Does |
|---|---|
| `wire` | Reads the two desired entries the driver follows: `vm-qemu.host.<host>`, the VMs placed on the host, and `vm-qemu.vm.<id>`, a VM's power and spec, strictly (unknown fields and other formats refused, the spec checked). Writes a VM's status for its observed entry |
| `plugin` | `VmPlugin`, felixd-driver's `Plugin` for VMs: sees a VM through a `Hypervisor`, reports its status, decides the next step (a step, a wait, a timed wait for a power-down, a start or a crash backoff, or releasing the claim once the VM is off the host's index and stopped), and takes it on the `Hypervisor` with the step's key and the claim's epoch. A start runs the spec of the entry `next` saw, at the intent's version. A power-down or kill is marked destructive, so the loop reads the desired entry again first and takes it only if both reads agree |
| `host` | The host loop: claims the host for the plugin (`<host>.vm-qemu`, whose lease token writes the host's action log and events) and holds it from that moment, opens the log, and follows `vm-qemu.host.<host>`. Each VM listed gets a task that claims `vm-qemu.vm.<id>`, holds the claim and runs felixd-driver's `Resource::run`; a VM taken off the list is stopped by its own task, then its claim released. After each list and every minute, a VM that still runs here and is not listed (taken off while the driver was down) gets a task too, not placed. A task ends only once its VM is gone from the host and not listed: a loop that fails is claimed and run again. A VM that runs here while a driver on another host holds its claim, or that its storage or port fenced, is drained without the claim. A claim an earlier run of this driver left is waited out instead, so restarting the driver stops no VM. Losing the host claim stops every VM's loop and no VM. The action log is checkpointed every 10 minutes |
| `pool` | The service's side of its child pool (0017): one task owns the pool socket (stdin); `Pool::start` picks a free slot, sends the start with its fds and waits for `started` (with the child's pidfd) or `refused`; each child's exit comes on its own channel; `Pool::adopt` waits for a child an earlier instance started, as the launcher's `slots` lists it. Requests wait for that first `slots`. A socket that ends or breaks the layout fails everything waiting, and the driver ends with it |

**Which VMs a host runs.** The placement controller writes one desired entry per host listing the VMs placed there, and the driver follows that one key with felixd-driver's tracker, then claims `vm-qemu.vm.<id>` for each VM it lists. The driver never needs to list the cache.

**Not yet:** the `Hypervisor` over storage-local, the pool and QMP; the service in the image; a test of the host loop against a broker (felixd's broker tests need `FELIX_BROKERS`); and settling open intents of VMs no longer running here, which only a VM's own loop does today. felixd-driver is pinned to the commit at the tip of its unmerged stack (felixd PRs 424 to 431, at e259c1b), and moves to felixd's main once that stack merges.

```
cargo test
```
