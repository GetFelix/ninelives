# Local VM volumes (`storage-local`)

Status: design, in review ([#327](https://github.com/GetFelix/ninelives/issues/327)). The volume store is built in [`plugins/storage-local/`](../../plugins/storage-local/); the service around it, and how the VM driver gets a volume's descriptor, are what this page decides. Nothing in an image runs it yet.

## What it does

`nl-storage-local` keeps a machine's VM volumes as sparse raw files under its
state directory on the data partition ([0021](../decisions/0021-vm-disks-are-files.md)).
It takes the `volume` driver's steps (create, grow, delete, snapshot, roll
back) from felixd's driver runtime, fenced by the claim's epoch, and reports
each volume on its observed entry. It tells the placement controller first how
many bytes it may promise to volumes
([vm-placement.md](vm-placement.md#a-machines-drivers)). When the VM driver on the same machine
starts a VM, it asks `nl-storage-local` for each of the VM's volumes on a
local socket, and gets the open file back as a descriptor, which the pool
hands to QEMU. QEMU opens no path, and the VM driver never sees the state
directory.

## What it does not do

- Serve another machine: a local volume is attached only on its own
  machine (`shared = none`). Replicated volumes are
  [storage-replicated](storage-replicated.md)'s.
- Hand a descriptor to anything but the VM driver, or to the driver for a
  VM other than the one the volume belongs to, as the driver names them.
- Keep a volume open itself between starts. It opens the file for each
  request and keeps nothing; QEMU's descriptor is the only one held.
- Make taps or anything network: net-bridge's (#330, #349).

## Interfaces

### A VM's disks name their volumes

A disk in the VM's desired entry names the volume behind it:

```json
"vars": "web-1-vars",
"disks": [{"serial": "root", "volume": "web-1-root", "boot": true},
          {"serial": "data", "volume": "web-1-data", "read_only": true}]
```

`volume` is the volume's id in `ninelives:volume/provider@1`, which on this
provider is storage-local's `VolumeId` (1 to 64 of `a-z`, `0-9`, `-`). `vars`
names the VM's **variable-store volume**, of OVMF's variable store's size
(540672 bytes for `OVMF_VARS_4M.fd`; 64 MiB for AAVMF's on an Arm machine, nearly
all of it a hole), made with the VM. It is named, not
derived from the VM's id, which may itself be 64 long. A VM's UEFI variables
then live with its other volumes, are backed up with them (#336), and survive
a restart on another machine.

The VM driver fills it from the firmware's template before a start, if its
first 4096 bytes are zero: it writes everything after them, syncs, then
writes them and syncs. A driver that stops in between leaves them zero, so
the next start fills it again, and a half-written store is never booted.

Every volume records the VM it belongs to (`owner`), which is the VM it is
attached to ([0032](../decisions/0032-volumes-and-networks-stand-alone.md)). It is
set when the volume is made, and changed by the `hand` step when the volume's
entry names another VM, which is refused while a QEMU has the file. A request for
a volume names the VM, and a volume whose owner is another VM is refused. Handing
a volume starts its attach fence (L3) again at 0: the new VM's claim counts its
own epochs, and the old owner's requests are refused by L2 whatever their epoch.
If the volume later comes back to a VM it was with before, an attach of an older
claim of that VM's is no longer refused by the fence. It still can't write beside
another one (L6).
On the XFS partition of [0033](../decisions/0033-vm-volumes-on-xfs.md) a snapshot, a roll
back, and a volume from an image or a snapshot share blocks, so each takes a moment.

A volume of a **copy made for a try** ([0035](../decisions/0035-a-copy-is-promised-no-room.md))
has a mark in its record: `try <copy> <ends> runs`. It isn't counted in what is
promised, and it can't be grown or snapshotted. `tries::look` is the rule on room: from
the free room, the time and the pieces each file is in, it says which tries to pause and
which to end. `Store::end_try` ends one volume and is the only place where the store
takes data away with no step that asks for it. It refuses a volume without the mark
(K4 in [copies-and-undo.md](copies-and-undo.md)). It writes `ended` to the record and
empties the file, which gives the room back while a QEMU still has it open. Then the
driver stops the VM and deletes the volume as always. `nl-storage-local` looks every
100 ms while there is such a volume, and prepares a new one only if the last look is less
than a second old: with nobody looking, it would take the room of the others. The store is
one's at a time, so nothing that takes seconds is done with it, such as reading a fetched
image back to check it.

### The attach socket

`nl-storage-local` listens on a `SOCK_SEQPACKET` socket at
`/run/ninelives/storage-local/attach`, in a directory of its own group that
only the VM driver's user is in. It reads the peer's uid with
`SO_PEERCRED` on every connection and drops any but the VM driver's.
Messages are one datagram each, fixed fields, little-endian, as the pool's
(`init/src/relay.rs`):

| Type | From | Body |
|---|---|---|
| `open` (1) | driver | VM id, volume id (each a `u8` length and bytes), epoch (`u64`), the VM's desired version (`u64`), mode (`u8`: 0 read-write, 1 read-only), direct (`u8`) |
| `close` (2) | driver | VM id, epoch |
| `opened` (3) | storage-local | length (`u64`); the file as `SCM_RIGHTS` |
| `refused` (4) | storage-local | reason (`u8`): no such volume, another VM's, fenced, in use, not ready (a roll back or a length mismatch), the request's layout, failed (storage-local's own state could not be read or written; tried again), no such image here (7), the image not fetched for that namespace (8), and for a copy: the clone is there already (9), too many pieces (10), too little free (11), a file system that can't clone (12), a try's own volume (13), nobody looks at the room (14) |
| `closed` (5) | storage-local | (empty) |
| `list` (6) | driver | A volume id to go on after, or empty for the start |
| `attached` (7) | storage-local | Up to 16 volumes attached here, by volume id: VM id, volume id, epoch, version each; and whether there are more (`u8`) |
| `open-image` (8) | driver | VM id, image id (32 bytes), the image's namespace; answered `opened` with the cached image read-only, or `refused` ([vm-images.md](vm-images.md)) |
| `ready` (9), `clone` (10) | driver | One VM's part of a copy made for a try: VM id, epoch, the clones' VM, the copy's name, when it ends (`u64`, seconds since 1970), then up to 9 volumes, each with its clone's id. Answered `done` (11, empty) or `refused` |
| `low` (12) | driver | (empty); answered `stand` (13): up to 60 VMs that have to stand still for want of room |
| `snapshot` (14) | driver | Snapshots of a running VM's volumes (0033), sent with the VM standing still: VM id, epoch, then up to 9 volumes, each with its snapshot's id. Every volume is checked first (its VM, the fence, its snapshots, and a file in at most 40,000 pieces, else `refused` too many pieces); then each is one `FICLONE` of the open file. One that has its snapshot already is passed over. Answered `done` or `refused` |

- **open** checks the epoch against the highest the volume has seen for
  attaching (its own counter, beside the step counter, in the volume's
  record) and refuses a lower one as `fenced`. A higher one is recorded
  before anything else is checked, so a newer holder fences the older ones
  even if it is then refused. Then the file is opened (`O_DIRECT` when
  asked, `O_RDONLY` for a read-only disk, as QEMU's fd sets need the access
  mode to match), recorded as attached for that version, and sent. The
  length goes with it so the driver checks what it was given.
- **The open file is locked.** Each file sent carries a `flock`, exclusive
  to write and shared to read. The lock belongs to the open file, not to a
  process: it goes with the descriptor to the driver, the pool and QEMU, and
  ends when the last copy is closed, which the kernel does when QEMU ends,
  however it ends. While one is held, an `open` to write, a `close`, a roll
  back and a delete are refused `in use`. So no mistake of a driver about
  what still runs puts two QEMUs on one disk. QEMU's own image locks are
  `fcntl` locks, which these do not touch.
- **close** records the VM's volumes as no longer attached and fences lower
  epochs from then on, those of this host's own older claims included: a VM
  that moved is closed here at its new holder's epoch. It closes nothing,
  since `nl-storage-local` holds no descriptor, and is refused `fenced`
  below the highest epoch, and `in use` while a file is still open.
- **open-image** hands over an image from the machine's cache, for an ISO
  the VM names: `O_RDONLY` under a shared `flock`, so the cache gives its
  room back only once no QEMU has it. Images are read-only and shared, so
  there is no epoch: a stale holder can read an ISO, never write it. An
  image the cache does not hold is refused `no such image`; the driver has
  it fetched and asks again.
- **ready** and **clone** copy a VM's volumes
  ([copies-and-undo.md](copies-and-undo.md#one-moment)). `ready` comes while the VM
  runs. It checks that the volumes are this VM's and not a try's themselves, that each is
  in 20,000 pieces at most and that the room is there (0035), brings their data to the
  disk, and writes each clone's record and an empty file. `clone` comes with the VM
  standing still and does one `FICLONE` for each. An empty file is a clone that was never
  made: it isn't as long as its record, so nobody opens it. A clone is never made twice,
  since the second would be of another moment. A VM that is off has no claim's epoch to
  give: its part says 0, and is refused `in use` if a volume is attached after all.
- **low** is asked every second by a driver that runs a try's VMs.
- **list** is what the driver's `opened()` and `open_vms()` read: what
  storage-local has recorded on this machine, never the observed entries in
  Felix, which may be old, and which a machine cut off cannot read.

The VM driver's `Volumes` (`plugins/vm-driver/src/qemu.rs`, NineLives PR 464)
maps onto this. Its open-disks step sends `open` for each of the VM's
volumes at the claim's epoch and drops the descriptors, which records the
epoch before anything starts. `fds` is the same `open`s for a start, kept
this time. `close` is `close`. A `fenced` refusal is the driver's `Fenced`;
`in use` is an ordinary failure, tried again. The open-disks step needs the
VM's volume ids, so `Volumes::open` takes the spec, as `fds` does. A VM
counts as open for a version when every volume of its entry is attached at
it. A volume the entry names no longer, a disk taken off the VM, would hold
it at the old version, so open-disks sends `close` first when one is still
attached, and then opens the rest. Volumes attached at two versions, after
an open that failed part way, count as the older.

### Steps and observed entries

The store's steps (`plugins/storage-local/README.md`), `hand` among them, with one more for
images: `create-from-image` makes the volume a copy of a cached image,
holes kept, grown to the volume's length (vm-images.md, "A VM names an
image"). It is refused while the image is not cached for its namespace,
which the driver answers by having it fetched. Each step
fenced by its claim's epoch and keyed, its outcome on the action log. The
observed entry of a volume adds `owner`, `attached` (the epoch it is
attached at, or none) and `hosts: [<this machine>]`. If the last step was refused, or
failed, it has `why`, the reason in at most 200 characters, until that step is taken or
nothing is left to do. vm-placement writes it into the records of the volume and its VM
([vm-placement.md](vm-placement.md#what-a-machine-refuses)), and the driver tries again.

**Snapshots.** A volume's desired entry lists the `snapshots` it is to have, by the ids
that vm-placement gives them, `snap-<hex>`
([vm-placement.md](vm-placement.md#a-volumes-snapshots)). The driver takes a missing one
(`snapshot`) before it hands the volume to another VM, never while it is attached, and
deletes one that is named so and isn't listed (`delete-snapshot`). Others, like those a
backup takes for as long as it reads them, are never touched, and an entry that
has no list touches none. `roll_back` names a snapshot and a number. The step `roll-back` is done if
the number is higher than the record's `rolled`, the last that was finished, so an entry that
still names an old one does nothing, also after the step's key has dropped out of the
record. The observed entry has the volume's `snapshots` and `rolled`. An entry with `from`, a
volume and a snapshot of it here, makes the volume a copy of that. It may have no `owner`: the
volume is made for no VM yet, and nobody is handed it until one has it.

A volume of a try has `try`, the copy's name, in its desired entry. It is never created
from that entry, because an empty disk would look like the real one. When the entry has
it no longer, the step `keep` takes the mark off, if there is room for the whole promise.
The observed entry says whose it is too, and its state can be `ended`, emptied for the
room or because its time was over, or `unmade`.

**A volume that is lost.** A machine that is installed again under its old name, or whose
volumes partition is new, has no file and no record of the volumes it had. To the store
that looks like a volume never made. The driver knows better: the observed entry holds the
desired version it last acted on, on the log, and a volume's first step is its create. So
with nothing on the disk and a step done before, the state is `lost` and no step is taken.
Its VM doesn't start. An empty disk would let the guest start on nothing, and the next
backup would replace the good ones. The same goes for a record without its file. A file
without its record is the other way round: it may be all that is left of somebody's disk,
so the store refuses a create with `Unrecorded`, and no sweep takes the file. The ways on
are a person's: delete the volume, or make another from a backup. A delete of one that
isn't here is written down all the same: its id is used up, and the controller waits for
that word, `deleted`, as it does for a whole volume.

One kind may be made anew, and its entry says so (`"anew": true`): the firmware settings of a
VM whose disks are all of two copies. vm-ha starts such a VM on another machine when its own is
lost, the settings' file was on the lost one, and the last step on it was that machine's.

## Invariants

- **L1.** No descriptor leaves `nl-storage-local` but over the attach
  socket, to the VM driver's uid.
- **L2.** A volume is handed only for the VM that owns it, the VM it is attached to.
- **L3.** An `open` with an epoch below the highest the volume has seen for
  attaching is refused, and nothing is opened.
- **L4.** A volume whose file is not at its record's length, or that is
  being rolled back, is never handed.
- **L5.** A read-only disk's descriptor is opened `O_RDONLY`.
- **L6.** While a descriptor that can write a volume is open anywhere on the
  machine, no other is handed for it, and the volume is neither rolled back
  nor deleted.
- **L7.** A volume that was made is never made again. Where its record, its file or
  both are gone, nothing takes their place, and it is reported `lost`.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| `nl-storage-local` is down | The driver's `open` fails; the start's outcome is a failure and the loop tries again | Nothing starts without its disks |
| The VM driver restarts while QEMU runs | QEMU keeps its descriptors; the new driver adopts QEMU (NineLives PR 464) and opens nothing | Attachment is QEMU's descriptors, not a session |
| The VM driver loses track of a QEMU that still runs | A second start's `open` is refused `in use`, and its start fails until that QEMU ends | L6 |
| An old driver claim tries to open after a new one did | Refused `fenced`; the driver drains | L3 |
| The machine's volumes partition is new, or a record or a file is gone | The volume is `lost`; its VM doesn't start | L7. Data that is gone is said to be gone |
| One volume's record can't be read | That volume is refused and its room stays taken; every other goes on | One bad file is one VM's trouble |
| Power fails in a create | The file is filled under a name of its own, and gets the volume's name after the record is written. What had no record goes at the next start | Nothing half made is ever a disk |
| `nl-storage-local` restarts mid-request | The driver's request fails and is tried again; an `open` recorded but not sent is harmless, since the next one is at the same epoch | Opens are idempotent per epoch |

## Security

`nl-storage-local` runs as its own user, no capabilities, with Landlock
read and write on its state directory and the attach socket's directory
only. The VM driver gets descriptors and nothing that names the state
directory. A compromised driver can read and write every VM's volumes on
its machine, since the VM a request names is the driver's word; it runs
their QEMUs, so it can do that anyway. It gets no other file. A compromised
QEMU holds only its own VM's descriptors (T90). `SO_PEERCRED` is checked
against the driver's uid from the machine's `users.toml`, not a name.

## Test plan

| Check | Where |
|---|---|
| The messages' layouts, and every refusal | Unit, both sides |
| L2 to L6 on a store in a temporary directory | Unit |
| L6 with QEMU holding the file through an fd set, killed and gone | The test image |
| A peer with another uid is dropped (L1) | Integration, two users in the test image |
| A VM started by the driver with a storage-local volume, its writes in the file | The test image, with QEMU in the pool |

## Open questions

- Whether the variable store should be a volume of its own or a second
  file of the root volume: a volume of its own here, so backups and
  replication handle it with no special case. Decided with this page.
