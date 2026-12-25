# storage-local-driver

`ninelives:storage-local`'s driver ([storage-local.md](../../docs/components/storage-local.md), [#327](https://github.com/GetFelix/ninelives/issues/327)): a machine's volumes from the placement controller's desired state ([vm-placement.md](../../docs/components/vm-placement.md)), through felixd-driver's reconcile loop, each step taken by the volume store in [`storage-local`](../storage-local/).

| Module | Does |
|---|---|
| `wire` | The entries it reads, strictly: `storage-local.host.<host>`, the volumes on the machine, and `storage-local.volume.<id>`, a volume's host, owner, length and image. The status it reports: `present` with length, owner, attached epoch and host; `absent`; or `deleted` |
| `plugin` | The volume plugin. A volume with no record is created; one shorter than wanted, or whose file a crash left longer than its record, is grown (never shrunk); a deleted entry deletes it, once, and the loop reads the entry again first. Another VM's volume, another machine's entry, a deleted id and an entry naming an image (#328, not read by this build) are left as they are. A volume taken off the list is let go of, never deleted. Each step carries the claim's epoch and a 17-byte key from the log (desired version, intent, step), which the probe looks for in the volume's record; a step whose system call failed is an error, so its intent stays open and is probed |

**Not yet:** the host loop (claim the machine, follow its list, a task per volume) and the service that runs it beside the attach socket, sharing one store. The host loop is the VM driver's, minus what is VM-only, and moves into a crate both drivers use.

```
cargo test
```
