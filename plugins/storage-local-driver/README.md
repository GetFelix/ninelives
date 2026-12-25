# storage-local-driver

`ninelives:storage-local`'s driver ([storage-local.md](../../docs/components/storage-local.md), [#327](https://github.com/GetFelix/ninelives/issues/327)): a machine's volumes from the placement controller's desired state ([vm-placement.md](../../docs/components/vm-placement.md)), through felixd-driver's reconcile loop, each step taken by the volume store in [`storage-local`](../storage-local/).

| Module | Does |
|---|---|
| `wire` | The entries it reads, strictly: `storage-local.host.<host>`, the volumes on the machine, and `storage-local.volume.<id>`, a volume's host, owner, length and image. The status it reports: `present` with length, owner, attached epoch and host; `absent`; or `deleted` |
| `host` | Its side of the host loop ([`driver-host`](../driver-host/)), which it runs on as the VM driver does: the volumes `storage-local.host.<host>` names. Nothing of a volume counts as here for the loop, so a volume is never drained or acted on without its claim: one off the list is only let go of, and one whose claim another driver holds is waited for |
| `plugin` | The volume plugin. A volume with no record is created; one shorter than wanted, or whose file a crash left longer than its record, is grown (never shrunk); a deleted entry deletes it, once, and the loop reads the entry again first. A volume whose entry names another VM is handed to it, which the store refuses while a QEMU has the file, so the loop tries again later. Another machine's entry, a deleted id and an entry naming an image (#328, not read by this build) are left as they are. A volume taken off the list is let go of, never deleted. Each step carries the claim's epoch and a 17-byte key from the log (desired version, intent, step), which the probe looks for in the volume's record; a step whose system call failed is an error, so its intent stays open and is probed |

**Not yet:** the service that runs the loop beside the attach socket, sharing one store, and its place in the compute image.

```
cargo test
```
