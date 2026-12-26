# How long a running VM waits for a snapshot, on a real disk

What [0033](../../decisions/0033-vm-volumes-on-xfs.md) waits for before it offers snapshots
of running VMs: a measurement "with real guests on real disks". [instant-snapshots](../instant-snapshots/README.md)
showed in a sandbox that every clone is one moment and that the wait grows with the pieces
a file is in. This measures the wait a guest sees.

## The command

On a machine with KVM and a spare disk that may be written over:

```
sudo python3 docs/experiments/live-snapshots/measure.py --disk /dev/sdX --wipe-it
```

It takes about 70 minutes: a few to fetch a Debian 13 cloud image and boot it, then an hour
of snapshots. It prints a summary and `PASS` or `FAIL`, and writes every snapshot's numbers
to `live-snapshots.json` in the directory it was run from. That file is what goes back
into this directory, with the disk's model in its name.

**What it takes:**

- x86_64 Linux with KVM (`/dev/kvm`), 4 GiB of memory free, 2 cores.
- A whole spare disk of at least 64 GiB: an SSD, and if there is one, a hard disk too, run
  separately. It is made XFS as the compute image makes its volumes partition
  (`-m reflink=1 -s size=4096`) and everything on it is lost.
- `qemu-system-x86_64`, `qemu-img`, `mkfs.xfs` (xfsprogs), `filefrag` (e2fsprogs) and
  Python 3. On Debian or Ubuntu: `apt install qemu-system-x86 qemu-utils xfsprogs e2fsprogs`.
- The internet, once, for the image (cached in `~/.cache/nl-live-snapshots`).

## What it does

A Debian guest runs with two disks, its system and a 32 GiB data disk, both raw files on that
XFS, opened by QEMU as vm-qemu opens them (`cache.direct=on`, `aio=native`, virtio). The data
disk's room is allocated in full, as nl-storage-local promises it. In the guest, three writers
work on the data disk with `O_DIRECT`: 8 KiB at random places, each synced (a database);
4 KiB at random (a busy service); and 1 MiB in order (a log). Each write is timed, and the
longest of each second is reported on the guest's second serial port.

Every 60 s the VM is paused over QMP, both files are cloned with `FICLONE`, as
nl-storage-local does, and the VM goes on: one moment for both disks, as 0033 says a VM
with several disks gets. The three newest snapshots are kept, as a schedule would keep
them; older ones are deleted.

## The pass mark

0033 is reopened if "real guests on real disks wait longer than a second for a snapshot as a
rule". So it passes when, in at least 95 of 100 snapshots:

- the VM was paused for less than a second, and
- no guest write that was under way around the snapshot (from a second before the pause to
  a second after) waited a second or more.

It also reports the guest's longest waits away from snapshots, so that a slow disk isn't
counted against the snapshot, and how much each piece of a file adds to the pause
(`us_per_piece`), with the pieces at the end. That sets the limit above which
nl-storage-local refuses a snapshot of a running VM and offers one of the stopped VM
(0033, "There is a limit to the pause"). The sandbox's figure was about 25 us a piece.

## What it doesn't measure

Weeks of snapshots: an hour makes thousands of pieces, not hundreds of thousands. Run it
with `--minutes 1440` for a day where there's time. Other guests than Debian, and Windows
guests, which write differently.

## A trial without a real disk

`--dir` on an XFS with reflink, and `--tcg` without KVM, run the same steps and print the
same numbers, with no verdict:

```
sudo python3 measure.py --dir /mnt/xfs --tcg --minutes 3 --every 30 --data-gib 2
```

Run so on Dec 26, 2026, on a loop device in a cloud sandbox without KVM: the guest booted
and its writers ran; four pauses of both disks took 30 to 57 ms, the guest's longest write
around a snapshot waited 39 ms (35 ms away from them), and each of the data disk's 2,000
pieces added about 12 us. Those show the steps work, and say nothing about hardware.
