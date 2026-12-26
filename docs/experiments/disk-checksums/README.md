# Catching silent disk damage with dm-integrity

Measured 2026-12-25 for [0033](../../decisions/0033-vm-volumes-on-xfs.md). Read in Linux
6.18.64 (our pinned kernel): `dm-integrity.rst`, `dm-integrity.c`, `dm-init.c`,
`xfs_mount.c`. Tried in QEMU with that kernel, an emulated CPU and a disk limited to 60 MB/s
and 2,000 requests a second. Read the ratios, not the speeds: no real disk was used.

`mkinit.sh DIR` makes the initramfs from the host's tools, and `KERNEL=bzImage run.sh TEST
ARG DISK...` boots a kernel built from the pinned source with the tests on a last disk:
`detect` (damage, by mode), `raid`, `later` (checksums added under a full XFS), `sloppy` (a
buffer changed while it is written), `cost`, `wide` and `keyed`. `crash.sh MODE` runs
`crashw` and kills QEMU under load. Tools: Ubuntu 24.04's QEMU 8.2, cryptsetup 2.7, fio,
mdadm and xfsprogs.

## What it catches

| Damage | Plain disk | dm-integrity | Mirror (md RAID1) alone | Mirror over two dm-integrity |
|---|---|---|---|---|
| A sector with wrong bytes | Wrong bytes, no error | Read error | Wrong bytes, no error | Right bytes, bad copy repaired |
| A write that landed in the wrong place | not tried | Read error | not tried | not tried |
| A write the disk confirmed and lost | not tried | Read error | not tried | not tried |

The block's number is part of its checksum, which is why the last two are caught. It never
repairs by itself. Writing the block again clears the error. A mirror's own check counted
128 sectors that differ and can't say which copy is right. It doesn't catch what goes wrong
in memory before the write, or what a program writes wrongly.

How often it matters: in 1.53 million drives over 41 months, 0.86% of nearline and 0.065% of
enterprise drives had at least one mismatch (Bairavasundaram and others, FAST 2008). Old
drives, but the largest study found. A drive that reports its own read errors is the common
case and needs no checksum.

**With 0022's two copies.** Its design already reads from the other machine when a read
fails on this one. So dm-integrity under it turns silent damage into a case it handles. Two
gaps: it doesn't say that the bad block is written again from the good copy, and none of it
is built.

## Why not now: false alarms

vm-qemu opens disks with `cache.direct=on`, so a guest's memory goes to the disk with no
copy. A guest may change a page while it is being written, and ext4, XFS and NTFS guests do
(Btrfs commit 968f19c5 names all three). The checksum then doesn't match the data. In a test
made to provoke it:

| Mode | Blocks unreadable afterwards, of 1,500 |
|---|---|
| Journal (copies the data first) | 0 |
| Bitmap | 1,478 |
| No journal | 1,476 |
| Bitmap, with dm-crypt above (it copies too) | 0 |

The guest usually writes such a block again. A backup that reads the whole volume before
then fails on it. How often real guests do this wasn't measured. Proxmox's Software RAID
page warns of the same fault with mirrors.

## What it costs

Disk writes for each byte written, and speed against the plain disk:

| | Plain | Journal | Bitmap | No journal | AES-GCM, journal | AES-GCM, no journal | AES-XTS above keyed bitmap |
|---|---|---|---|---|---|---|---|
| 1 MiB in order | 1.0x | 2.05x, half the speed | 1.00x, same speed | 1.00x | 2.04x | 1.01x | 1.01x |
| 4 KiB at random, small area | 1.0x | 2.2x | 1.01x, same speed | 1.01x | 3.1x | 1.04x | 1.09x |
| 4 KiB, each synced | 1.0x, 811/s | 52x, 281/s | 2.0x, 468/s | 2.0x, 453/s | 36x, 276/s | 2.0x, 340/s | 2.0x, 288/s |
| 4 KiB at random over 180 GiB | not measured | 5.6x | 2.0x, plus 0.7x reads | not read | | | |

- The journal writes about 200 KiB for every sync. A database or Felix syncing each record
  would wear out an SSD.
- The last row needs `buffer_sectors:8`. With the default of 128, each write also read 11x.
- **After a power cut** (QEMU killed under load, 4 restarts for each mode): journal and
  bitmap left no unreadable block. Without a journal, 0 to 21 blocks couldn't be read. The
  bitmap makes the checksums of recently written areas again, so damage in those areas at
  that moment goes unseen.
- **Space:** 4 bytes for 4 KiB, 0.1%. Keyed checksums or authenticated encryption: 28 to 32
  bytes, 0.8%. So 1% fits every choice.
- **First run:** it has to read the whole disk once, in the background: about 17 minutes for
  1 TB at 1 GB/s, about 1.5 hours on a hard disk at 190 MB/s. Calculated, not measured.

## Encryption at rest (S16) has to choose

S16 asks that a block changed while the machine is off is refused. Three ways, each with a
price:

- **Authenticated encryption over dm-integrity's journal.** Refuses it. Writes everything
  twice, and 36x for small synced writes.
- **The same with no journal.** Fast, and leaves unreadable blocks after a power cut. The
  kernel doesn't allow the bitmap here.
- **Ordinary encryption over keyed checksums with the bitmap.** Fast and survives power
  cuts. Not proof against someone who marks an area as recently written: the kernel then
  made a valid checksum for the changed block (tried).

A fourth, drives formatted with room for a checksum in each sector (`I` mode), has none of
these costs and needs drives that offer it. Not tried.

**From plain to encrypted, every block is written once more.** The room set aside means it
stays where it is, but the VMs have to be off or elsewhere. The way round that is to encrypt
from the first install with a key stored beside the data, and seal that key at M4: then only
the key changes. The old key may survive in the drive's spare area. It brings part of M4
forward.

## Other ways

- **Checksums kept by `nl-storage-local`.** It isn't in the path of a running VM's writes,
  QEMU is. It could check what doesn't change: cached images, whose SHA-256 it has, and
  snapshots.
- **Checksums kept by the replication service.** It makes every write itself, so it could,
  without device-mapper, and after a crash it compares the copies anyway. Worth weighing
  when 0022 is built. It covers replicated volumes only.
- **Drives with protection information.** Few home drives have it. The kernel option it
  needs, `BLK_DEV_INTEGRITY`, comes on with dm-integrity.

## What it means for the design

- **Who sets it up:** the init, before it drops its rights, through the device-mapper
  control device. The kernel's `dm-mod.create` won't take this target (`dm-init.c` lists
  six, not this one). No service gets a capability.
- **Kernel:** `DM_INTEGRITY` (brings `BLK_DEV_INTEGRITY`, `DM_BUFIO`), `CRYPTO_CRC32C`, and
  `DM_CRYPT` with it, compute profile only until S16.
- **Felix's data partition: no.** Every Felix record has a CRC-32 and its Raft log refuses a
  damaged record, so damage is already seen there. Its share is S16's, not this.
- **Snapshots:** clones work on top. A snapshot shares its blocks, so one bad block is bad
  in the volume and in every snapshot of it, and a real copy is untouched (tried). A
  snapshot isn't a backup.
- **Mission Control:** the machine's page gets a count of bad blocks. A volume with one says
  which volume and which snapshots, since when, and what can be done: restore from the last
  good backup, or repaired from the other copy.
- **Guests** should be told of 4,096 byte physical blocks from the start, so that they line
  their writes up.
