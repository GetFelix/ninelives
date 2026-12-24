# storage-local

`ninelives:storage-local`'s volume store ([0021](../../docs/decisions/0021-vm-disks-are-files.md), [#327](https://github.com/GetFelix/ninelives/issues/327)): a VM's disks are sparse raw files under the plugin's state directory on the data partition, made with no capability and handed to the VM's QEMU as open files.

What is here is the target side of the plugin's driver (0013): the store that checks each step's fence epoch, acts, and records the step and its idempotency key, plus the probe and the node facts. The service that receives steps from felixd's driver runtime and passes descriptors to the VM driver comes with that runtime ([#264](https://github.com/GetFelix/ninelives/issues/264)); nothing in an image runs this yet.

| Call | Does |
|---|---|
| `Store::open(dir, capacity)` | Locks the state directory (one process at a time) and makes `volumes/` and `state/` in it, mode 0700 |
| `step(Create { length, owner })` | A sparse file of `length` bytes (a multiple of 4096) for the VM `owner`, if the capacity has room for all of it; nothing is overcommitted. A create for a volume another VM owns is refused |
| `step(Grow { length })` | Grows the file; shrinking is refused, and so is a file shorter than its record |
| `step(Delete)` | Records the volume deleted, then removes its file and snapshots; the id is never reused |
| `step(Snapshot { name })` | Copies the volume to `snapshots/<id>@<name>.raw`, holes kept as holes, if the capacity has room for its whole length; at most 16 per volume ([#336](https://github.com/GetFelix/ninelives/issues/336)) |
| `step(RollBack { name })` | Replaces the volume's file with a copy of the snapshot, renamed over it, and sets its length to the snapshot's; the VM is stopped first |
| `step(DeleteSnapshot { name })` | Records the snapshot gone, then removes its file |
| `open_volume(id, direct)` | The file opened read-write (with `O_DIRECT` for QEMU's `cache=none`), only if its length is the record's |
| `attach(id, vm, epoch, read_only, direct)` | The file for `vm`'s QEMU ([storage-local.md](../../docs/components/storage-local.md)): only for the VM that owns it, never below the highest epoch an attach carried (recorded before the file is opened), only at its record's length and not while rolling back, read-only for a read-only disk. Returns the file and its length |
| `detach(vm, epoch)` | Records `vm`'s volumes attached at `epoch` or below as no longer attached; closes nothing, since QEMU holds the only descriptors |
| `probe()`, `facts()` | Every volume's record and file, and `capacity`, `allocated`, `written` and `volumes` for `facts.plg.storage-local.pool` |
| `sweep()` | Removes volume and snapshot files no live record keeps, and temporary files |

Each step is checked, acted on and recorded with no other step between, because the store holds the directory's `flock` and takes `&mut self`. A step with an epoch older than one the volume has seen is refused (`Fenced`), and a newer one is kept even if the step is then refused or replayed; a key seen in the volume's last 64 steps is `Replayed`. A crash between acting and recording leaves something the next step or the probe sees: a file with no record (reused empty by its create, removed by a sweep), a file longer than its record (not opened until a grow, to its old length or a new one, sets it), a record that says a roll back was replacing the file (`RollingBack`: not opened, and only a roll back or a delete is taken), or a deleted record with its file (removed by replaying the delete or a sweep). Nothing follows a symlink.

```
cargo test
```

The tests run on whatever filesystem holds the temporary directory; `O_DIRECT` is checked where it has it.
