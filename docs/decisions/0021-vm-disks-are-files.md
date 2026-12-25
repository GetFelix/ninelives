# 0021: A VM's disks are files on the data partition, made with no capability

**Status:** Accepted, 2026-12-23. It answers the storage half of
[#349](https://github.com/GetFelix/ninelives/issues/349) and settles the
first step of local volumes
([#327](https://github.com/GetFelix/ninelives/issues/327)) under
[0015](0015-plugins.md). [0022](0022-vm-disks-on-two-machines.md) adds a second
storage plugin that keeps a disk on two machines, and replaces what is said
here about HA restart with the disk staying with Ceph. Not built: it is `ninelives:storage-local`'s first
version, after the VM jail ([#345](https://github.com/GetFelix/ninelives/issues/345)).
The net-bridge helper in #349 is not decided here.
[0033](0033-vm-volumes-on-xfs.md) changes two things: volumes are on an XFS partition
of their own and not on the data partition, and a snapshot or roll back shares
blocks and is no longer a copy. [0035](0035-a-copy-is-promised-no-room.md) makes one
exception to the promise of room, for a copy made for a try.
[0032](0032-volumes-and-networks-stand-alone.md) lets a volume exist without a VM.

## Context

[plugins.md](../plugins.md) had `storage-local` keep one LVM thin pool per
machine through in-tree dm-thin, and #349 proposed the helper that would
need: a small service holding `CAP_SYS_ADMIN` for device-mapper ioctls on
its own pool, with seccomp allowing only those ioctls and Landlock limited
to the pool's devices.

Neither filter limits what those ioctls reach. A device-mapper table load
names its underlying devices by number and opens them inside the kernel,
with no file permission check and nothing Landlock sees. So a compromised
helper can map the data partition, the root, or another tenant's volume
into a device of its own, remove or resize every volume, and drive the
thin pool's metadata. That is every disk on the machine, with
device-mapper's own kernel code as attack surface on top. No NineLives
service holds `CAP_SYS_ADMIN` today ([init.md](../components/init.md)), and
T90 asks that a storage host part reach only its own targets.

## Decision

**A VM's volume is a sparse raw file under `storage-local`'s state directory
on the data partition. `nl-storage-local` makes, grows and deletes the files
as its own user with no capabilities. It opens each volume and hands the
open file to the VM's QEMU as a descriptor, so QEMU opens no path. Per
volume, the file's length bounds what its guest can write. Per machine, the
init's project quota on the state directory bounds them all, and the plugin
admits a volume only if its full length fits in the room left, so a guest
never sees `ENOSPC` from a promise the plugin could not keep. No
device-mapper, no LVM and no `CAP_SYS_ADMIN` for storage.**

What `storage-local` declares on `ninelives:volume/provider@1`:

- `thin = true`, meaning unwritten blocks cost nothing on disk. A guest's
  discard punches holes in the file. Volumes are not overcommitted.
- `snapshots = false` to start. A snapshot or roll back of a stopped volume
  is a copy, which the plugin can add without changing this record.
- `shared = false`. A file on one machine's data partition is not reachable
  from another; HA restart with the disk stays with shared storage (Ceph).
- `encrypted` follows the data partition: plaintext until S16 (M4), then
  inside its dm-crypt device, with no key of the plugin's own.

The format is raw. A qcow2 or other format is parsed on the host by the
QEMU that serves the guest, so it is surface an imported image can reach;
raw has none. A format is added only with a need for what it brings.

## Options considered

- **The device-mapper helper (#349 as proposed).** Thin volumes and
  snapshots made at run time, at block-device speed. Lost on reach: while it
  runs, it holds every disk on the machine, as above. Reopened only behind
  its own record and an adversarial review, as #69 gave the network
  helpers.
- **Volumes made ahead of time.** A `once` step in early boot, like the
  firewall, carves a fixed set of device-mapper volumes and drops the
  capability, so nothing holds it while guests run. Lost on sizing: a
  machine's volumes would be fixed at boot, and a VM created later waits
  for a reboot.
- **PID 1 makes the volumes.** Keeps the capability out of services but
  puts `CAP_SYS_ADMIN` in PID 1, which holds only `CAP_KILL` and
  `CAP_SYS_BOOT` after the drop, and grows the init against #272's scope.
- **qcow2 files.** Internal snapshots and backing chains at no capability.
  Lost on surface: QEMU parses the format on the host, from bytes a tenant
  may have supplied. Raw first.

## Consequences

- The compute kernel profile needs no device-mapper target beyond what the
  base already has, and the image carries no `thin-provisioning-tools`,
  `lvm2` or `dmsetup` for storage.
- A guest's disk I/O goes through ext4 on the data partition. Each volume
  is opened with `O_DIRECT` and served with native AIO, which leaves an extent lookup
  per request and the journal on metadata changes. Measured against a
  block device before the compute profile is called production-ready.
- Snapshots start as offline copies, which cost a volume's written size in
  room and time. Live snapshots wait for a format or for shared storage.
- Every volume on a machine shares one quota and one partition with the
  machine's other services. The init's quotas already keep a full plugin
  directory from starving Felix and the init's records. Nothing checks that
  the quotas together fit the partition, so a profile that carries
  `storage-local` has to size them so that they do, or a guest can still
  meet a full partition.
- A file's length holds the guest, not an escaped QEMU, which can write past
  the end of a file it has open for writing. What stops that is the
  plugin's quota, at the cost of the other volumes' room. The plugin compares
  each file's length with its spec and reports one that grew.
- A child pool ([0017](0017-jailed-child-pools.md)) passes a regular file
  only if its `fds` lists `file`, added to 0017 for this; the VM driver's
  pool lists it.
- T90's storage part closes without a helper: `nl-storage-local` holds no
  capability and reaches only its own directory. #349 is left with the
  net-bridge helper.

## Reopen when

- A measured workload needs more disk throughput or lower latency than
  files on ext4 give, and shared storage does not serve it.
- Live snapshots of local volumes become a requirement.
- The data partition can no longer hold a machine's volumes, for instance
  a separate disk the join config names for guests.
