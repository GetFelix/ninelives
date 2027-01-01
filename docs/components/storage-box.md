# Volumes on a storage box

Status: design ([#586](https://github.com/GetFelix/ninelives/issues/586)), for
[volumes-and-networks.md](volumes-and-networks.md#storage-on-another-box). Built in
[`plugins/storage-box/`](../../plugins/storage-box/): both protocols, and a disk that waits
for a box that is away; and in
[`plugins/storage-box-driver/`](../../plugins/storage-box-driver/): the service on a machine.
The requests are `vm-placement`'s ([vm-placement.md](vm-placement.md#a-volume-on-a-storage-box)).
`fx storage`, and `--storage` on a volume or a new disk, are in [fx.md](fx.md#fx-volume-and-fx-network).
A target's password comes from the core machines ([credentials.md](credentials.md#the-first-user-a-storage-box)).
The VM driver opens such a disk through `nl-disk-relay`, and the compute image has the
service.

Many homes have a storage box, and many companies a SAN. A volume can live there instead
of on one of our machines. Every machine that reaches the box can use it, so its VM isn't
bound to one.

## What a person does

```
fx storage add nas --nfs 10.0.0.5:/volume1/vms
fx storage add san --iscsi 10.0.0.6 --target iqn.2005-10.org.freenas.ctl:vms --user nl --credential san-login
fx volume create photos --size 500GiB --storage nas
fx volume create db --size 200GiB --storage san --lun 3
```

| Kind | A volume is | Made by | Deleted by |
|---|---|---|---|
| `nfs` | One raw file on the share, `nl-<cluster>-<id>.raw`, where `<cluster>` is from the name of its issuer | Us, when a VM first has it | Us |
| `iscsi` | One disk (LUN) of the target | You, on the box, since the protocol can't | Nobody: we let go of it, and its data stays |

A second volume on the same LUN is refused.

## Requests

| Type (`ninelives:…@1`) | Key | Grant | Body |
|---|---|---|---|
| `storage/add` | The box's name | `storage.add`, and `credential.use` on what it names | `kind`; `address`; for `nfs` a `path` and maybe `user` and `group`, numbers; for `iscsi` a `target`, maybe a `port`, and `user` with `credential` where the box asks for a sign-in |
| `storage/remove` | the same | `storage.remove` | nothing. Refused while a volume is on it |
| `volume/create`, and a new disk in a VM's description | | also `storage.use` on the box | `storage`: `{"name": "nas"}`, or `{"name": "san", "lun": 3}` for `iscsi` |

An address is numbers, not a name: a name would let whoever answers for it choose which
box a machine talks to. NFS asks for no credential, since the box believes whatever number
we send. `storage/add` says so ([credentials.md](credentials.md#the-first-user-a-storage-box)).

## On a machine

One service, `nl-storage-box`, speaks both protocols itself and offers each open volume to
the VM's QEMU on a socket, as `nl-storage-replicated` does and in the same words, so that
`nl-disk-relay` and the VM driver need nothing new.

**Not a QEMU storage daemon for each volume,** as first planned. It should reach its one
box and nothing else, and our kernel has nothing left to hold it to that: user and network
namespaces are compiled out ([policy.toml](../../kernel/policy.toml)), and Landlock limits
ports, not addresses. The daemon would also bring libnfs and libiscsi, two parsers in C of
what a box sends. NFS version 3 for a raw file is a dozen calls, and iSCSI for one disk
three commands and a sign-in. Written in safe Rust, the service connects to the addresses
in its entries and knows no other way to connect. Ceph is another matter: its protocol is
too large to write again, so it runs in jailed `qemu-storage-daemon` and `nl-ceph-ctl`
slots confined by phase-0 cgroup-connect eBPF
([0040](../decisions/0040-ceph-rbd-storage.md), [storage-ceph.md](storage-ceph.md)).

### What it is told

`vm-placement` writes two kinds of entry, and the service reads both strictly:

| Entry | Holds |
|---|---|
| `storage-box.host.<machine>` | `volumes`, the ids of the volumes that the machine is to see to |
| `storage-box.volume.<id>` | `host`, `length`, `at`, `start`, the `vm` that has it, and `deleting` |

```json
{"format": 1, "host": "w1", "length": 536870912000,
 "at": {"kind": "nfs", "address": "10.0.0.5", "path": "/volume1/vms", "file": "nl-7f3a-v12.raw"},
 "start": 4, "vm": "web"}
```

For iSCSI, `at` has `kind`, `address` with its port, `target`, `lun`, and maybe `sign_in`:
a `user`, and the `credential` that holds the password.

A volume is made the first time that any machine acts on it. From then on it is only looked
for. One that isn't there any more is reported `lost`, and no empty disk takes its place. A
disk on a target is never made or deleted, and one that is too small is refused, with what
it has. A volume only grows. The service reports `present`, its length and whether its disk
is open, and beside it what the last step or the disk waits for.

### The box goes away

- **The VM waits.** A read or write that finds no box is asked again, after 200 ms at
  first and 10 s at most, on a new connection. The guest gets no error. Its page says what
  the disk waits for, and so does a sign-in that the box refuses.
- **Nothing that was answered is lost.** Until the guest flushes, a box may hold a write in
  memory only. The service keeps a copy of each such write, up to 32 MiB, and writes them
  again, in order, on every new connection and whenever the box says that it restarted.
  NFS says so with a number that it sends with every write, iSCSI with an attention.
- **Nothing old is written late.** A write that was in a broken connection may still be in
  the box. For iSCSI the disk's session has the same number each time, so a box ends the
  one before, with what it still had to do, when the next signs in. NFS has no such thing:
  a write that a box took 30 seconds to answer and does after all, over a newer one, is a
  hazard there as with any NFS client.
- **A no is an error.** Read-only, an error on the box's own disk, a file that is gone: the
  guest's QEMU stops the VM, as for a disk of two copies. No room is said as no room.

### One holder & fencing

Two machines must never both write to a volume on a storage box.

- The service serves a volume to one start of one VM, and only while its entry names
  this machine and that start.
- `start` is a monotonically increasing number for each VM start, detach, and HA failover.
  For planned moves, an entry without a `vm` lets nobody open it, and the volume moves once
  the previous machine reports `open: false` under that `start`.
- **Epoch fencing for HA failover:** when a volume is opened at `start > 0`, `nl-storage-box`
  acquires a monotonic fence on the storage box itself:
  - **iSCSI:** registers `start` as an 8-byte key via SCSI-3 `PERSISTENT RESERVE OUT`
    (`REGISTER AND IGNORE EXISTING KEY`), reads the current reservation (`PR IN`), refuses
    with `Fail::Fenced` if a strictly higher epoch holds the LUN, and otherwise `RESERVE`s or
    `PREEMPT`s (`Write Exclusive`) any older epoch. Any write from a fenced initiator receives
    `RESERVATION CONFLICT (0x18)` synchronously from the target.
  - **NFS:** atomically publishes `start` in a `<file>.epoch` sidecar via `FILE_SYNC` write
    plus `RENAME`, refusing any older epoch on open/reconnect and re-checking on every flush
    and periodically during writes.
- When `vm-ha` moves a VM whose disks live on storage boxes, `vm-placement` reassigns those
  volumes directly to the destination machine at a strictly higher `start` without waiting
  for the lost machine to report closed. If the old machine later wakes or reconnects, both
  its box fence (`Fail::Fenced`) and the reassigned desired entry drop its NBD handle
  immediately without flushing stale writes.
- A machine that is only cut off from the log goes on with what it has until another machine
  fences its volume on the box. Silence alone never stops a VM.

## Who it is

The service has a certificate and a Felix token of its own on each machine that runs VMs
([join.md](join.md#certificates-per-role)). It may read `vm-placement`'s entries for
volumes on boxes, say what is there on `obs.storage-box`, and ask for a password. It may
claim its own machine and no other, by the grant that `fx issuer make-token worker` writes.

It listens nowhere, not even on a Unix socket: a program that may call `listen` could open a
port of its own on a TCP socket. The relay makes both ends of a connection and sends it one
(`nl_storage_replicated::socket`).

## Ports

A machine reaches a box at these ports and no others:

| Port | For |
|---|---|
| 3260 | iSCSI |
| 111 | The port mapper, which says where the other two are |
| 2049 | NFS |
| 635, 892, 20048 | NFS' mount service |

Landlock and the packet filter hold the service to ports and not to addresses, so the list
is short on purpose: any port at all would leave a service that reads what boxes send free
to reach every machine near it. Some boxes give the mount service another port at each
start. Then the volume waits, and says which port the box has. Set it to one of the three
there (`mountd-port` or "mountd bind port" on many).

## What to know

- Everything goes in the clear. A network of its own between machines and box is worth it,
  and never the one that VMs are on.
- One user on a box opens all that the box gives that user (credentials.md).
- **Some NFS boxes refuse us at first,** because we ask from a port over 1024, which takes
  no special right on our side. The setting is called "allow connections from non-privileged
  ports" (Synology), "allow non-root mount" (TrueNAS) or `insecure` (Linux).
- NFS version 3 over TCP. A share that takes only Kerberos is refused by name.

## Test plan

| Check | Where |
|---|---|
| A disk under random reads, writes and flushes on a real NFS and a real iSCSI server that is killed every 0.7 s: every read is right, and the box's own disk at the end | CI, `tests/boxes.rs` |
| A box that restarts at every point of every call and loses what it hadn't flushed; short and reordered answers; garbage | Unit |
| A wrong password, no password, a target, disk or share that isn't there, a file that is gone or short | CI |
| A password set, changed on the box and here, ended; a volume that went to another machine, whose old one asks | By hand with three core machines on a real broker; which version is used, and who may have it, in unit tests |
| A volume made, written, moved to a VM on another machine and read there; the service killed; the box killed under a write | By hand on a real broker with two services; then qemu |
| Random requests with every word between controller and machines read late: no volume is ever open on two machines | Unit, vm-placement's `never_two_machines_at_once` |
| Two machines ask for one volume, also when the first is only cut off from the log | qemu |

## Order of building

1. The protocols and the waiting disk. Built.
2. The service: a volume made, grown and deleted by its entry, and offered to its VM. Built.
3. `vm-placement` and admission: the requests, and where a VM may run. Built.
4. The password from `nl-credentials`. Built.
5. The VM driver's part and the place in the compute image. Built.
6. Backups to a share, with the same NFS client. Its folders and whole files
   (`nfs::Share::folder`, `new_file`, `write_all`, `link`, `entries`, `clock`) are built:
   a backup repository's object is written under a name of its own, then given its real
   name by a hard link, which the box refuses if something has it, or by a rename over
   it; a folder's entries come with their times by the box's clock.

## Open questions

- **Several boxes for one volume** (a SAN with two heads). Pick: one address, and the box's
  own failover moves it.
- **An image on a box's volume.** A new disk from an image has to be copied there first.
  Pick: refused at first, and then filled by the service from storage-local's cache.
