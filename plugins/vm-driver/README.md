# vm-driver

`ninelives:vm-qemu`'s driver ([#264](https://github.com/GetFelix/ninelives/issues/264)): the process on each compute machine that runs the VMs placed there. It reads desired state, decides each VM's next step with `nl_vm_qemu::next` ([vm-qemu](../vm-qemu/)), and takes it through felixd's driver runtime, `felixd-driver` (claims, the action log, observed entries; felixd's [driver-workloads.md](https://github.com/GetFelix/felixd/blob/main/docs/driver-workloads.md)).

So far:

| Module | Does |
|---|---|
| `wire` | Reads the two desired entries the driver follows: `vm-qemu.host.<host>`, the VMs placed on the host, and `vm-qemu.vm.<id>`, a VM's power and spec, strictly (unknown fields and other formats refused, the spec checked). Writes a VM's status for its observed entry |
| `act` | Takes one step: an intent on the action log, the call on the host with the intent's key, the outcome. Settles the intents a stopped driver left open by probing each by its key |

**Which VMs a host runs.** The placement controller writes one desired entry per host listing the VMs placed there, and the driver follows that one key with felixd-driver's tracker, then claims `vm-qemu.vm.<id>` for each VM it lists. The driver never needs to list the cache.

**Not yet:** the loop that holds the claims, follows the entries and calls `next`; the host's side of each step (storage-local's volumes, the pool's launcher, QMP); and the service in the image. felixd-driver is pinned to the commit at the tip of its unmerged stack (felixd PRs 424 to 429), and moves to felixd's main once that stack merges.

```
cargo test
```
