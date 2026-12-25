# 0033: VM volumes are on an XFS partition of their own, so a snapshot is instant

**Status:** Accepted, 2026-12-25. Room for checksums was added the same day. It changes
two things in [0021](0021-vm-disks-are-files.md): where the files are, and that a
snapshot is a copy of a stopped volume. The rest of 0021 holds: raw files, no
device-mapper, no capability, descriptors for QEMU.

## Context

People take a snapshot before they touch something, and expect it to take a moment. In
Proxmox it does, on every local storage it offers by default, LVM-thin and ZFS. Ours
means stopping the VM and copying the whole disk: minutes for 100 GiB. 0021 says to
reopen it when live snapshots become a requirement, and replacing Proxmox makes them one.

The same missing piece shows in three more places. A VM from an image copies the
image. A backup of a running VM needs a quiet copy to read. And trying a change on a
copy of a whole app is only useful if the copy takes seconds.

It has to be settled before VMs hold data anyone keeps, because a file system can't be
changed under it.

## Decision

**On a machine with the compute profile, volumes and cached images are on a partition of
their own, formatted as XFS with shared blocks. `nl-storage-local` makes a snapshot, a
clone and a volume from an image with one call, `FICLONE`, on files it has open, as its own
user and still without a capability. The data partition stays ext4.**

- **A snapshot can be taken while the VM runs.** It is what the disk would hold after a
  power cut at that moment. A VM with several disks is paused for the time it takes to
  clone them all, so that they are of one moment.
- **The file format stays raw.** Nothing new parses bytes a guest wrote.
- **Room is still promised in full.** A snapshot or a copy is counted at its volume's
  whole size, as today, so a guest never meets a full disk. A snapshot of a 100 GiB
  volume needs 100 GiB free and takes next to none, and a copy of a whole app needs as
  much free as all its volumes are large. The page shows both numbers.
- **There is a limit to the pause.** `nl-storage-local` counts the pieces a file is in before
  it clones. Above a limit it says so and offers the snapshot with the VM stopped.
- **Live snapshots are offered once they have been measured** with real guests on real
  disks. Clones for new VMs and snapshots of stopped VMs don't wait for that.
- **Room is left for checksums (added 2026-12-25).** The XFS is made with 4,096 byte
  sectors, and an empty partition of 1% of its size, rounded up to a MiB, comes right
  after it. dm-integrity can then be put under the volumes later, with the data left
  where it is. It isn't switched on now: a guest may change a page while it is being
  written, and a good block then reads as damaged unless encryption sits above the
  checksums. So it comes with S16
  ([disk-checksums](../experiments/disk-checksums/README.md)).

## Options considered

- **ZFS.** What people like most in Proxmox: snapshots, checksums, two disks as one, sending
  changes to another machine. Still no. It is outside the kernel and under a licence that
  makes a kernel with it built in one we wouldn't hand out (0001, 0007, plugins.md). Proxmox
  ships it as a module and takes that risk. A module would also reopen the rule that our
  kernel loads none. ZFS on a storage box stays useful to us over the network.
- **LVM-thin.** Proxmox's default. Fast and in the kernel. Turned down in 0021, and that
  still holds: whoever makes a volume needs `CAP_SYS_ADMIN` and device-mapper, which
  reaches every disk of the machine.
- **qcow2 layers over a raw file.** What Proxmox now does on plain LVM. The pause is always
  short. Each snapshot is another file to read through, removing one means merging it
  while the VM runs, and every reader of a disk has to parse a format that a broken-out
  QEMU could have written. It is the way back if the pause turns out too long.
- **Btrfs.** The same call, and checksums and two disks as one besides. For VM disks people
  turn off its copy-on-write, and with it the checksums. Proxmox still calls its
  Btrfs support a technology preview.
- **ext4.** Can't share blocks between files.
- **The whole data partition as XFS.** One file system fewer. Every machine would change,
  and so would the init's rules on quotas and the build's checks on the file system,
  for a need only compute machines have.

## Consequences

- The compute kernel gets `XFS_FS`. The parser is large, and it reads a partition that only
  this machine writes. Someone who can write to the disk of a machine that is off reaches it,
  as they reach ext4's today, until the disk is encrypted (S16).
- A compute machine has one more partition, with a size set at install. In return the
  volumes no longer share room with Felix and the init's records, which 0021 lists as a
  weakness.
- No file system tool is in the image. The build has to write an empty XFS that the init
  can grow, as it does for ext4, and one grown from very small ends up in too many parts.
  So the build makes one for each of 14 sizes, and the init writes the largest that fits
  at first boot: [volumes-partition.md](../components/volumes-partition.md).
- A snapshot makes the disk's later writes land elsewhere, so a disk with many snapshots
  gets into more pieces. `nl-storage-local` reports the count, and what to do about it is
  to be found out.
- What ZFS does and this doesn't: no checksums of data at rest, no two disks as one, no
  sending of changes. Backups check their contents. Two disks in one machine and two
  copies on two machines ([0022](0022-vm-disks-on-two-machines.md)) are separate steps.

Measured in a sandbox ([instant-snapshots](../experiments/instant-snapshots/README.md)):
every one of 15 clones of a file under constant writes was exactly one moment. Writes waited 0.5 ms
for a file in one piece and up to 9.6 s for one in 320,000, which only 4 KiB writes at
random made.

## Open question

**A smaller promise for a copy that won't live long.** An app that is copied for an
hour to try an update writes little, and asking for its full size rules it out on a
machine that is more than half promised. It could be promised a part, such as a tenth,
with an end time, and be paused when it has used that up, before any other volume feels
it. What has to be found first is how to hold it to that part. XFS counts shared
blocks in full for each file that has them, so a quota can't, and a check from time to
time can be outrun by a fast writer. Until there is an answer, a copy needs its full
size.

## Reopen when

- Real guests on real disks wait longer than a second for a snapshot as a rule.
- A measured workload needs what 0021 names: more speed than files give.
- ZFS or something like it comes into the kernel under its licence.
