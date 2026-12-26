# storage-local

`ninelives:storage-local`'s volume store ([0021](../../docs/decisions/0021-vm-disks-are-files.md), [#327](https://github.com/GetFelix/ninelives/issues/327)): a VM's disks are sparse raw files under the plugin's state directory on the data partition, made with no capability and handed to the VM's QEMU as open files.

What is here is the target side of the plugin's driver (0013): the store that checks each step's fence epoch, acts, and records the step and its idempotency key, plus the probe and the node facts. The attach socket that passes descriptors to the VM driver is here too (`attach`); the service that receives steps from felixd's driver runtime comes with that runtime ([#264](https://github.com/GetFelix/ninelives/issues/264)), and nothing in an image runs either yet.

| Call | Does |
|---|---|
| `Store::open(dir, capacity)` | Locks the state directory (one process at a time) and makes `volumes/` and `state/` in it, mode 0700 |
| `step(Create { length, owner })` | A sparse file of `length` bytes (a multiple of 4096) for the VM `owner`, if the capacity has room for all of it; nothing is overcommitted. A create for a volume another VM owns is refused |
| `step(CreateFromImage { length, owner, image, namespace })` | As `Create`, the file a copy of a cached image (holes kept) grown to `length`; refused while the image is not in the cache for `namespace`, or is longer than `length`. A repeat does not copy again |
| `step(Grow { length })` | Grows the file; shrinking is refused, and so is a file shorter than its record |
| `step(Hand { owner })` | Makes the volume `owner`'s, the VM it is attached to now (0032): from then on it is opened only for that VM. Refused while a QEMU has the file. The attach fence starts again at 0, since the new VM's claim counts its own epochs and the old owner is refused outright. Handing it to its owner is not an error |
| `step(Keep)` | Makes a try's volume an ordinary one, promised its whole length, if there is room for that |
| `step(Delete)` | Records the volume deleted, then removes its file and snapshots; the id is never reused. Refused while a QEMU has the file |
| `step(Snapshot { name })` | Copies the volume to `snapshots/<id>@<name>.raw`, holes kept as holes, if the capacity has room for its whole length; at most 16 per volume ([#336](https://github.com/GetFelix/ninelives/issues/336)) |
| `step(RollBack { name })` | Replaces the volume's file with a copy of the snapshot, renamed over it, and sets its length to the snapshot's; the VM is stopped first, and it is refused while a QEMU has the file |
| `step(DeleteSnapshot { name })` | Records the snapshot gone, then removes its file |
| `attach(id, vm, epoch, version, read_only, direct)` | The file for `vm`'s QEMU ([storage-local.md](../../docs/components/storage-local.md)): only for the VM that owns it, never below the highest epoch an attach or detach carried (recorded first, also when the attach is then refused), only at its record's length and not while rolling back, read-only for a read-only disk, with `O_DIRECT` for QEMU's `cache=none`. The open file carries a `flock` that lasts until its last descriptor is closed, so a file a QEMU can still write is handed to nobody else (`InUse`). Returns the file and its length |
| `detach(vm, epoch)` | Records `vm`'s volumes as no longer attached and fences what is below `epoch`; closes nothing, since QEMU holds the only descriptors, and is refused while one is open |
| `images()`, `images_mut()` | The machine's image cache under `images/` ([vm-images.md](../../docs/components/vm-images.md), "Fetching onto a machine"), at most `open_with_images`'s limit on disk (64 GiB by default): `begin(record)` makes room, least recently opened first and never an image a VM has open, and an empty file for `nl-backup`'s `image-fetch` to fill; `finish(pending, namespace)` reads it back and keeps it, read-only, only if its SHA-256 is the image's id; `open(namespace, id)` hands it out under a shared `flock`, for a namespace it was fetched for; `evict`, `list` |
| `ready(part)`, `clone_ready(part)` | One VM's part of a copy made for a try (0035): `ready` does all that takes long, with the VM running, and `clone_ready` the clones, with it standing still. They need a file system that clones, which is XFS (0033) |
| `look(now)`, `low()` | One look at the room while there is a try: ends those whose time is over, and the first to go when little is free, and says which have to stand still; `standing()` names their VMs |
| `probe()`, `facts()` | Every volume's record and file, and `capacity`, `allocated`, `written` and `volumes` for `facts.plg.storage-local.pool` |
| `sweep()` | Removes volume and snapshot files no live record keeps, and temporary files |
| `attach::listen(path)`, `Service::new(listener, uid)`, `wait()`, `turn()` / `run()` | The attach socket ([storage-local.md](../../docs/components/storage-local.md), "The attach socket"): a `SOCK_SEQPACKET` listener, mode 0666 in a directory only the VM driver's group enters, whose connections are dropped unless `SO_PEERCRED` gives the VM driver's uid (L1), answering `open` with the file as `SCM_RIGHTS` (from `attach`), `close` (from `detach`), `list` (what is attached here, 16 a page) and `open-image` (a cached image, read-only). A request that does not parse, is too long, or carries a descriptor is refused `layout`; the store's errors are sent as their refusal (`attach::reason`). The messages are in `attach::wire`, for both sides |

Each step is checked, acted on and recorded with no other step between, because the store holds the directory's `flock` and takes `&mut self`. A step with an epoch older than one the volume has seen is refused (`Fenced`), and a newer one is kept even if the step is then refused or replayed; a key seen in the volume's last 64 steps is `Replayed`. A crash between acting and recording leaves something the next step or the probe sees: a file with no record (reused empty by its create, removed by a sweep), a file longer than its record (not opened until a grow, to its old length or a new one, sets it), a record that says a roll back was replacing the file (`RollingBack`: not opened, and only a roll back or a delete is taken), or a deleted record with its file (removed by replaying the delete or a sweep). Nothing follows a symlink. `unsafe` is in `sys` alone, for one `ioctl` that rustix lacks: how many pieces a file is in.

```
cargo test
```

The tests run on whatever filesystem holds the temporary directory; `O_DIRECT` is checked where it has it. Those of copies (`tests/copies.rs`) mount a small XFS of their own, which takes root and `mkfs.xfs`; without them they say so and pass.
