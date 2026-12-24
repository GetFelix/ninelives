# Local VM volumes (`storage-local`)

Status: design, in review ([#327](https://github.com/GetFelix/ninelives/issues/327)). The volume store is built in [`plugins/storage-local/`](../../plugins/storage-local/); the service around it, and how the VM driver gets a volume's descriptor, are what this page decides. Nothing in an image runs it yet.

## What it does

`nl-storage-local` keeps a machine's VM volumes as sparse raw files under its
state directory on the data partition ([0021](../decisions/0021-vm-disks-are-files.md)).
It takes the `volume` driver's steps (create, grow, delete, snapshot, roll
back) from felixd's driver runtime, fenced by the claim's epoch, and reports
each volume on its observed entry. When the VM driver on the same machine
starts a VM, it asks `nl-storage-local` for each of the VM's volumes on a
local socket, and gets the open file back as a descriptor, which the pool
hands to QEMU. QEMU opens no path, and the VM driver never sees the state
directory.

## What it does not do

- Serve another machine: a local volume is attached only on its own
  machine (`shared = none`). Replicated volumes are
  [storage-replicated](storage-replicated.md)'s.
- Hand a descriptor to anything but the VM driver, or to the driver for a
  VM other than the one the volume belongs to.
- Keep a volume open itself between starts. It opens the file for each
  request and keeps nothing; QEMU's descriptor is the only one held.
- Make taps or anything network: net-bridge's (#330, #349).

## Interfaces

### A VM's disks name their volumes

A disk in the VM's desired entry names the volume behind it:

```json
"disks": [{"serial": "root", "volume": "web-1-root", "boot": true},
          {"serial": "data", "volume": "web-1-data", "read_only": true}]
```

`volume` is the volume's id in `ninelives:volume/provider@1`, which on this
provider is storage-local's `VolumeId` (1 to 64 of `a-z`, `0-9`, `-`). Each
VM also has a **variable-store volume**, `<vm>-vars`, of OVMF's variable
store's size (540672 bytes for `OVMF_VARS_4M.fd`), made with the VM. The
first time it is opened while all zeros, the VM driver writes the
firmware's template into it before the start; a VM's UEFI variables then
live with its other volumes, are backed up with them (#336), and survive
a restart on another machine.

Every volume records the VM it belongs to (`owner`, set at create and never
changed). A request for a volume names the VM, and a volume whose owner is
another VM is refused.

### The attach socket

`nl-storage-local` listens on a `SOCK_SEQPACKET` socket at
`/run/ninelives/storage-local/attach`, in a directory of its own group that
only the VM driver's user is in. It reads the peer's uid with
`SO_PEERCRED` on every connection and drops any but the VM driver's.
Messages are one datagram each, fixed fields, little-endian, as the pool's
(`init/src/relay.rs`):

| Type | From | Body |
|---|---|---|
| `open` (1) | driver | VM id, volume id (each a `u8` length and bytes), epoch (`u64`), mode (`u8`: 0 read-write, 1 read-only), direct (`u8`) |
| `close` (2) | driver | VM id, epoch |
| `opened` (3) | storage-local | length (`u64`); the file as `SCM_RIGHTS` |
| `refused` (4) | storage-local | reason (`u8`): no such volume, another VM's, fenced, not ready (a roll back or a length mismatch), the request's layout |
| `closed` (5) | storage-local | (empty) |

- **open** checks the epoch against the highest the volume has seen for
  attaching (its own counter, beside the step counter, in the volume's
  record) and refuses a lower one as `fenced`. An equal or higher one is
  recorded, then the file is opened (`O_DIRECT` when asked, `O_RDONLY` for
  a read-only disk, as QEMU's fd sets need the access mode to match) and
  sent. The length goes with it so the driver checks what it was given.
- **close** records the VM's volumes as no longer attached at that epoch
  or above. It closes nothing, since `nl-storage-local` holds no descriptor;
  QEMU's go when QEMU ends. It is what `opened()` in the VM driver's
  `Volumes` reads, and what the probe reports.

The VM driver's `Volumes` (`plugins/vm-driver/src/qemu.rs`, NineLives PR 464)
maps onto this. Its open-disks step sends `open` for each of the VM's
volumes at the claim's epoch and drops the descriptors, which records the
epoch before anything starts. `fds` is the same `open`s for a start, kept
this time. `close` is `close`. `opened` and `open_vms` read storage-local's
observed entries for the machine. A `fenced` refusal is the driver's
`Fenced`. The open-disks step needs the VM's volume ids, so `Volumes::open`
takes the spec, as `fds` does.

### Steps and observed entries

Unchanged from the store (`plugins/storage-local/README.md`): each step
fenced by its claim's epoch and keyed, its outcome on the action log. The
observed entry of a volume adds `owner`, `attached` (the epoch it is
attached at, or none) and `hosts: [<this machine>]`.

## Invariants

- **L1.** No descriptor leaves `nl-storage-local` but over the attach
  socket, to the VM driver's uid.
- **L2.** A volume is handed only for the VM that owns it.
- **L3.** An `open` with an epoch below the highest the volume has seen for
  attaching is refused, and nothing is opened.
- **L4.** A volume whose file is not at its record's length, or that is
  being rolled back, is never handed.
- **L5.** A read-only disk's descriptor is opened `O_RDONLY`.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| `nl-storage-local` is down | The driver's `open` fails; the start's outcome is a failure and the loop tries again | Nothing starts without its disks |
| The VM driver restarts while QEMU runs | QEMU keeps its descriptors; the new driver adopts QEMU (NineLives PR 464) and opens nothing | Attachment is QEMU's descriptors, not a session |
| An old driver claim tries to open after a new one did | Refused `fenced`; the driver drains | L3 |
| `nl-storage-local` restarts mid-request | The driver's request fails and is tried again; an `open` recorded but not sent is harmless, since the next one is at the same epoch | Opens are idempotent per epoch |

## Security

`nl-storage-local` runs as its own user, no capabilities, with Landlock
read and write on its state directory and the attach socket's directory
only. The VM driver gets descriptors of its own VMs' volumes and nothing
that names the state directory; a compromised driver can read and write
the volumes of VMs it asks for, which it can do anyway through QEMU, and
no other file. A compromised QEMU holds only its own VM's descriptors
(T90). `SO_PEERCRED` is checked against the driver's uid from the
machine's `users.toml`, not a name.

## Test plan

| Check | Where |
|---|---|
| The messages' layouts, and every refusal | Unit, both sides |
| L2, L3, L4, L5 on a store in a temporary directory | Unit |
| A peer with another uid is dropped (L1) | Integration, two users in the test image |
| A VM started by the driver with a storage-local volume, its writes in the file | The test image, with QEMU in the pool |

## Open questions

- Whether the variable store should be a volume of its own or a second
  file of the root volume: a volume of its own here, so backups and
  replication handle it with no special case. Decided with this page.
