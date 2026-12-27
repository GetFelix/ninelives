# The volumes partition: an empty XFS with no tool on the machine

Status: **Proposed.** Partly built: the templates' build (`scripts/volumes_templates.py`),
PID 1's side as decisions tested on a file (`init/src/volumes.rs`): what the first
block is, what to do, which template, and the writes in order; and the compute image
(`NL_PROFILE=compute`, [image.md](image.md#partition-layout)) with both partitions, the
templates in its root and the image check; and PID 1 doing it at boot, in step 5
([init.md](init.md)), with the partition table's growth to the disk, `made`, the mount at
`/var/lib/ninelives-volumes` and the grow. A service whose config says `volumes_dir = true` gets
`/var/lib/ninelives-volumes/<name>` there, its own, 0700, made by PID 1 right after the
grow: storage-local's store and its cache of images, which come with the VM services in
the compute image. It answers what
[0033](../decisions/0033-vm-volumes-on-xfs.md) left to the image's design, for
[#584](https://github.com/GetFelix/ninelives/issues/584). The probe is
[empty-xfs](../experiments/empty-xfs/README.md).

## What it does

A compute machine has two more partitions: `ninelives-volumes` with an XFS for VM disks
and cached images, and `ninelives-volumes-sums`, empty, for checksums later (0033). The
XFS has to fit a disk whose size the build doesn't know. The build therefore makes empty
file systems for 14 sizes and keeps what `mkfs.xfs` wrote. At first boot PID 1 grows the
two partitions to the end of the disk and writes the largest file system that fits, and
the kernel grows it to the partition.

## What it does not do

- **No file system tool on the machine**, as for the data partition ([data.md](data.md),
  D3). PID 1 writes known bytes to known places and reads one block.
- **No repair, and no second try at a disk that held data.** What isn't clearly new is
  left as it is, and the machine is `degraded`.
- **No growing of the partition after the first boot.** A disk that is made larger later
  keeps the size its volumes had. See [the partition table](#the-partition-table).

## How it goes

### In the build

`mkfs.xfs` runs from the tools set (`xfsprogs`, in the build container only), on a
sparse file on a tmpfs that the build mounts in a namespace of its own, for 512 MiB and
each doubling to 4 TiB:

- 4 allocation groups (5 at 4 TiB, since a group holds a block less than 1 TiB), a
  log of 256 MiB (64 MiB under 2 GiB), sectors and blocks of 4,096 bytes, no discard;
- every feature named in a file, as `data-mke2fs.conf` does, reflink among them;
- label `nl-volumes` (XFS takes 12 characters), and a UUID from the target's
  `disk_seed`.

Inode times come from `SOURCE_DATE_EPOCH` and generation numbers are 0, with each
inode's checksum made again, so two builds give the same bytes. Each size is a file on the root,
`/usr/lib/ninelives/volumes/<power>.tpl`, little-endian: `NLXFS1` and two zero bytes,
the size, the counts of zeroed ranges and of blocks, each range's first block and
length, each block's number, then the blocks. PID 1 reads it whole and refuses one whose
blocks aren't ascending from 0, inside the size and outside every zeroed range. The result is a list of
zeroed ranges and 49 blocks for each size, 2.7 MiB for all, on the root and so under
dm-verity.

In the image, the first 512 bytes of `ninelives-volumes` are a **marker**: a fixed line
of text that says it isn't formatted. The rest, and the partition behind it, are zeros.

### On the machine

PID 1, before the drop, reads the partition's first block. If that is the marker and
`$DATA` doesn't say `made`, it first grows [the partition table](#the-partition-table) to
the disk. Then:

| It finds | It does |
|---|---|
| The marker, and `$DATA` doesn't say `made` | Writes the file system, then mounts and grows |
| An XFS superblock with the right magic, checksum and sector size, and `inprogress` 0 | Writes `made` if it isn't there, mounts, and grows if the partition is larger |
| The marker, and `$DATA` says `made` | `degraded`. The disk confirmed the last write and lost it |
| The marker, and `$DATA` can't be read | `degraded`. Nothing is written |
| Anything else, zeros too | `degraded`. Nothing is written |

`made` is a file in the init's own directory on `$DATA`, where no service writes. It is
there before every mount, also when a power cut came between the superblock and `made`:
otherwise a disk that lost the superblock later would look new. Only a directory that was
read and doesn't have it means "not made".

**Writing** goes in this order: the zeroed ranges and every block but the first, sync;
bytes 512 to 4,095 of the first block, sync; the first 512 bytes, which replace the
marker with the superblock, sync. Then `made` goes to `$DATA`, synced, and only then is
it mounted. That one sector is the moment it becomes a file system.

**Growing** is `XFS_IOC_FSGROWFSDATA` on the mounted file system. The kernel's journal
covers it. 4 groups become 8 at most; above 4 TiB the groups are those of the 4 TiB
template, a fifth of 4 TiB each.

**Mounted** with `nosuid`, `nodev` and `noexec`.

### The partition table

In the image both partitions have the size that the target gives, as `data_mib` does, and
the image check holds them to it. On the machine PID 1 grows them to the disk, once,
before the marker is replaced (`init/src/volumes/table.rs`): the volumes to whole MiB,
and 1% of that, rounded up, behind them.

1. write the table's copy at the end of the disk, sync;
2. write the new entries at an unused place in the first MiB, sync;
3. write the header, one sector, which points to them, sync.

A cut at any point leaves a header whose entries are whole. The unused place is sectors 34
to 65, or 2 to 33 when a boot that was cut short used the others. Once the file system is
made, the partition behind it isn't moved again.

The kernel has read the table by then and keeps it while the root is mounted, so PID 1
tells it of the new sizes (`BLKPG`): it removes the partition behind, which nothing has
open, resizes the volumes, and adds the one behind at its new place. The kernel gives a
partition added so no name until the next boot, so sealing finds it by its number.
What it holds is whatever that part of the disk held, not the image's zeros.

A table whose checksums don't hold is `degraded` and nothing is written. When the two
aren't the last on the disk, or fill it, they stay as they are.

### Sealed (0037)

An image whose profile says `seal = true` has `/usr/lib/ninelives/volumes-sealed` in its
root, and PID 1 then seals the volumes partition at the first boot
([0037](../decisions/0037-encryption-at-rest.md); `init/src/sealed.rs`): AES-XTS
(dm-crypt) over keyed checksums, HMAC-SHA256 in bitmap mode (dm-integrity), whose
checksums live on `ninelives-volumes-sums`. The compute profile says `seal = false` until a
real disk's measurement shows what it costs. PID 1 does it all before the drop, through
`/dev/mapper/control`, and no service gets a capability.

| `$DATA` has a key | The volumes are new (the marker, no `made`) | It does |
|---|---|---|
| Either | Yes, and the image asks or there is a key | Seals: the key first, then the checksums formatted over whatever the partition behind holds, then the file system written through the encryption |
| No | Yes, and the image doesn't ask | Plain, as above |
| Yes | No | Opens with the key, whatever the image says now. Without dm-integrity's superblock behind it, `degraded`: nothing in the clear is mounted in a sealed disk's place |
| No | No | Plain, as above: a partition made plain stays plain |

The key decides and not what the partition behind holds. On a disk larger than the image that
one was moved, to where a disk used before may hold anything, an earlier machine's superblock
too. An unsealed machine doesn't look at it at all.

**The key** is 96 random bytes, 64 for XTS and 32 for the checksums, in
`$DATA/init/disk-keys`, 0400, written in one step and synced before anything is sealed with
it, and a boot cut short after that uses the same key. Until S13 seals it to the TPM, it sits beside
the data: a disk taken away still shows everything, but deleting that one file makes the
volumes unreadable, and the key never moves the data. The key is kept in the kernel's
tables once they are open, and no message prints it.

**The first boot** clears the superblock's room on the partition behind, loads the
checksums' table over 8 sectors, which formats it, reads from its status how many sectors it
offers, suspends it, loads that whole length, then the encryption over it, and writes the
template into the encrypted device as above. `recalculate`, in that whole table alone, makes the
checksums of what was there in the background, once; everything PID 1 writes goes through
them. A later boot takes the length from the superblock and never says `recalculate`: the
kernel would start over from the first block and take every block as the disk holds it, a
changed one too. One that a first boot left unfinished goes on from where the superblock says.

**After a power cut** the kernel makes the checksums again of the areas the bitmap marks. It
opens a disk whose keyed checksums are still being made only when the superblock, which says
how far it got, is keyed too (`journal_mac` and `fix_hmac`). Without that a first boot
wouldn't open at all, and later a second power cut soon after a first would leave the
volumes shut. It also means that nobody can set that mark back on a disk taken out. The room
the bitmap lives in is 1 MiB (`journal_sectors`): the default, up to 64 MiB, doesn't fit in
the 1% of a small disk.

**What the encryption shows** is read as the plain partition is, with one difference: a
first boot cut short leaves neither the marker nor a file system, and no `made`, so it is
written again. With `made`, it is `degraded`.

## Invariants

- **V1.** Only a partition whose first sector is exactly the marker, and that was never
  mounted by this install, is ever formatted.
- **V2.** It is never mounted before its first sector is the superblock, and everything
  else is on the disk before that.
- **V3.** Two builds of one commit and target give the same templates.
- **V4.** The root holds no program that creates, checks or repairs XFS.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| Power cut while writing | The marker is still there. The next boot starts again | Nothing was mounted yet |
| Power cut while growing the partition table | The old table or the new one, both whole. The next boot goes on from it | Nothing is on the partition yet |
| Power cut while growing the file system | The journal finishes it or leaves the old size. The next boot grows again | |
| Power cut while sealing | The key on `$DATA` is used again, the checksums formatted again and the file system written again | Nothing was mounted yet |
| The key file is gone or damaged on a sealed machine | `degraded`. Nothing is written | That is how a machine is wiped |
| A block changed on the disk under a sealed partition | Its read fails; XFS reports it | 0033's checksums, without false alarms |
| The superblock is damaged | `degraded`. The rest of the disk is as it was | XFS keeps copies of it in each group, so a person with the disk elsewhere can still get at the data |
| The partition is under 512 MiB | The build refuses the target | |
| A new xfsprogs with other defaults | Every option is named, and the image check compares the features | |

## Security

- PID 1 parses the partition table once more than the kernel did, to grow it. It takes only
  the layout that the build writes, with both checksums right.
- PID 1 parses 512 bytes and one block's checksum of a disk that someone may have
  written to, and compares. The kernel's XFS parser is 0033's cost and unchanged.
- Someone who can write the disk of a machine that is off can put the marker back.
  `$DATA` then says `made`, so nothing is formatted. If they change both, they could as
  well have overwritten the volumes.
- Writing the whole image to a disk again puts the marker there and empties `$DATA`, so
  the volumes on that disk are gone at the next boot. That is an install and not an
  update, and what does it has to say so.
- All machines of a release share the UUID, as with `ninelives-data`.
- Sealed: until S13, the key on `$DATA` opens the volumes for anyone with the disk. What
  sealing gives now is a machine wiped by deleting one file, and a changed block refused.
  PID 1 builds the device-mapper messages itself (`sealed::dm`), with the keys only in
  them.

## Test plan

| Check | Proves | Where |
|---|---|---|
| Two builds; the marker, names, order and sizes in the image; the second partition at least 1% | V3 | Image check |
| Over random bytes, at five sizes: `xfs_repair -n` before and after growing; a clone | The file system is good | CI, tools set |
| Stop after each write in turn, then run again | V1, V2 | Unit, on a file |
| Stop after each write of the partition table; each byte of its header changed; other layouts; disks from 2 GiB to 40 TiB | A whole table at any point | Unit |
| Each byte of the first block changed; zeros; an ext4; the marker with `made`; the marker with a `$DATA` that can't be read | V1 | Unit |
| A cut between the superblock and `made`, a boot, then the marker back | V1 | Unit |
| First boot, a power cut in it, a second boot | V2 | qemu |
| Sealing: the key, the switch, what the partition behind holds, each device-mapper call failing, a first boot cut short | The table under "Sealed" | Unit |
| Two loop disks sealed, written, opened again from the key; a byte changed under them | The messages and what the kernel does with them | Root, CI (`init probe seal`) |
| A real disk, sealed against plain | What it costs, before `seal = true` | Open: 0037 |

## Open questions

- **The same for `ninelives-data`.** data.md plans for a program that formats the
  encrypted partition at first boot (S16). `mkfs.xfs` on a device needs `CAP_SYS_ADMIN`,
  found while trying this. Templates written by PID 1 need no program there either.
- **Disks above 16 TiB or so** get many groups of a fifth of 4 TiB, as grown from the
  largest template. XFS's own limit for a group is a block under 1 TiB, so `mkfs.xfs` on
  such a disk would make groups only a little larger.
