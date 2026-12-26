# storage-local-driver

`ninelives:storage-local`'s driver ([storage-local.md](../../docs/components/storage-local.md), [#327](https://github.com/GetFelix/ninelives/issues/327)): a machine's volumes from the placement controller's desired state ([vm-placement.md](../../docs/components/vm-placement.md)), through felixd-driver's reconcile loop, each step taken by the volume store in [`storage-local`](../storage-local/).

| Module | Does |
|---|---|
| `wire` | The entries it reads, strictly: `storage-local.host.<host>`, the volumes on the machine, and `storage-local.volume.<id>`, a volume's host, owner, length and image. The status it reports: `present` with length, owner, attached epoch and host; `absent`; or `deleted` |
| `host` | Its side of the host loop ([`driver-host`](../driver-host/)), which it runs on as the VM driver does: the volumes `storage-local.host.<host>` names. Nothing of a volume counts as here for the loop, so a volume is never drained or acted on without its claim: one off the list is only let go of, and one whose claim another driver holds is waited for. What the machine has is `pool_bytes`, what the store may promise to volumes |
| `fetch` | An image onto this machine (vm-images.md, "Fetching onto a machine"): its record, a read link from `nl-links` sealed to a key made for that request, an empty file in the cache, `nl-backup image-fetch` into it, and the cache's own check of the bytes. One fetch of an image at a time. The record, the link and the step are an `ImageSource`'s |
| `plugin` | The volume plugin. A volume with no record is created; one shorter than wanted, or whose file a crash left longer than its record, is grown (never shrunk); a deleted entry deletes it, once, and the loop reads the entry again first. A volume from an image (`image`: the namespace and the image's id) is made with `create-from-image`; if the cache lacks the image for that namespace, the driver fetches it first and takes the step again. A volume whose entry names another VM is handed to it, which the store refuses while a QEMU has the file, so the loop tries again later. Another machine's entry, a deleted id and an image that does not read are left as they are. A volume taken off the list is let go of, never deleted. Each step carries the claim's epoch and a 17-byte key from the log (desired version, intent, step), which the probe looks for in the volume's record; a step whose system call failed is an error, so its intent stays open and is probed |

**Not yet:** the service that runs the loop beside the attach socket, sharing one store, and its place in the compute image. The `ImageSource` the service gives the fetch: the record from the image's desired entry and the read over Felix (`plg.vm.images.links` and its reply stream), and `image-fetch` run in a slot of the service's child pool with its three descriptors. An ISO the attach socket's `open-image` lacks, which the service fetches the same way.

```
cargo test
```
