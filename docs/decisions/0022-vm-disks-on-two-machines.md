# 0022: A VM's disk can live on two machines, written by a service of our own

**Status:** Accepted, 2026-12-23. It adds a second storage plugin beside
`storage-local` ([0021](0021-vm-disks-are-files.md)), for the restart in
[#333](https://github.com/GetFelix/ninelives/issues/333). It replaces 0021's
statement that HA restart with the disk stays with Ceph; everything else in
0021 holds. Nothing is built, and it is built after local volumes and backups.
**The plugin is not offered to users until it has been measured on real disks
and a real network.** The design is
[storage-replicated](../components/storage-replicated.md), and the tests
behind this record are in
[experiments/replicated-disks](../experiments/replicated-disks/README.md).

## Context

0021 keeps a VM's disk as a file on one machine. When that machine dies the
VM cannot start anywhere else with its disk: it waits for the machine, or
goes back to its last backup and loses what came after. The other way out
today is Ceph, which is a storage cluster to run beside this one.

What is wanted is smaller: each disk on two machines, so that when either
dies the VM runs on with the other copy and everything the guest was told is
written. It has to fit what is decided already:

- Disks are plain files, and no storage service holds `CAP_SYS_ADMIN` (0021).
- Every change to a volume is fenced at its target
  ([0013](0013-actuation-contract.md), S26). Here a target is each copy.
- What should exist, and which copy counts, is decided on the log, so that
  it can be explained and replayed.

The hypothesis to test was that QEMU could do the mirroring itself, over NBD,
with a write answered only once both machines have it. That would have added
no data path of ours.

## Decision

**A new plugin, `ninelives:storage-replicated`, keeps each volume as a raw
file on two machines. One service per machine, `nl-storage-replicated`, owns
every write to the copies on its machine. It serves a local VM's disk to QEMU
as NBD on a Unix socket, and answers a write once its own file and the other
machine's have it, and a flush once both have flushed. Which copies are
current is a record per volume, decided on the log by a deterministic
controller. Only a current copy may be opened, and only for the newest start
of its VM. When the other machine stops
answering, the service holds the guest's writes until the record says that
one copy counts, then goes on alone; it never answers a write that a copy the
record calls current may lack. Each copy keeps the highest epoch it has seen
and refuses a write from any holder below it, its own machine's VM included.
The service runs as its own user with no capabilities, and talks to its peers
over mutual TLS on one port.**

What `storage-replicated` declares on `ninelives:volume/provider@1`:
`shared = "copies"` (new: attachable on the machines its observed entry
lists), `thin = true`, `snapshots = false` to start, and `encrypted` as the
data partition.

**No released profile carries it, and `fx` and mission control do not offer
it, until the measurements in the design's
[test plan](../components/storage-replicated.md#test-plan) have been made on
machines with NVMe disks and a 10 Gbit/s network, and their results are in this
repository.** Everything measured so far ran in a sandbox with neither.

`storage-local` stays. A volume names its provider, so a VM that does not
need a second copy does not pay for one.

## Options considered

**QEMU's `blockdev-mirror` in write-blocking mode.** The hypothesis. It lost
on what it promises. When the target fails, the job marks the block dirty and
the guest's write is still answered as done: 1,373 writes in the two seconds
after the peer was killed, in the test. If the first machine then dies before
anyone has recorded that the second is behind, the VM restarts without writes
it was told were safe. The job also never passes the guest's flush on: the
peer saw none of 50. It is built to move a disk, not to keep two.

**QEMU's `quorum` over the file and an NBD peer.** It fails the right way
round: it answers only when both have the write, passes flushes on, and with
a long `reconnect-delay` holds the guest while the peer is away. It lost on
three things:

- Overlapping writes in flight reach the two copies in either order. The
  copies differed at 687 of 866 checks under a load made to provoke it. A
  guest that reads its own disk never notices; the difference appears after a
  failover.
- Nothing can bring a peer back safely. Whatever copies the missing blocks
  has to know when QEMU's own write to the local file has finished, and only
  QEMU knows.
- QEMU holds the file open, so nothing stops a replaced VM's late write into
  a copy that its machine now keeps for the new holder.

All three go away when one process makes both writes. That is the decision
above, and what QEMU keeps is its NBD client, the best used part of this.

**DRBD.** What this design mostly is, in the kernel, with two decades of use.
Linux 6.18, our kernel, has 8.4.11: two nodes, no quorum and no transport
encryption. Version 9 adds more than two nodes and quorum. In December 2026 it
was [queued for Linux 7.5](https://www.phoronix.com/news/Linux-7.5-DRBD); until
our kernel has it, it is an out-of-tree module, which
[0001](0001-linux-kernel.md) and [0007](0007-kernel-from-upstream-source.md)
rule out. Either way it needs block devices under it, so loop devices or a
volume manager, and `CAP_NET_ADMIN` to configure. 0021 turned down that kind
of helper. Its rule for which copy counts lives in DRBD's own metadata
and its vote among nodes, not on our log. Reopened below for when our kernel
has version 9.

**LINSTOR.** Manages DRBD, so all of the above, plus a controller in Java with
a database of its own that would hold the truth about volumes beside the log.

**Ceph.** Still the answer for many machines, snapshots and volumes larger
than a machine, and still planned as `storage-ceph`. It is a cluster to run,
with its own daemons, placement and quorum, and a poor fit for three machines
that want one disk to survive.

**Replicating through Felix.** Each block write as a record. The order and
the fence come free. Turned down: every guest write would be stored three
times on the log's own disks and kept until trimmed, on the machines whose
latency the whole cluster waits on (N4).

**Copying periodically**, as Proxmox does with ZFS. Cheap, and loses up to an
interval of answered writes. Backups ([#336](https://github.com/GetFelix/ninelives/issues/336))
already give that.

## Consequences

- We own a data path, and a bug in it can lose data. With 0021 QEMU and ext4 are
  the only code between a guest and its file. The prototype is about 1,300
  lines of Rust; the product will be larger. The model and the failure test
  come with it and run in CI from its first change, and each rule has a test
  that fails without it.
- A volume takes its full length on two machines, so a cluster holds half as
  much. Moving a copy needs room for a third while it is made.
- Every guest write crosses the network once and waits for the slower machine.
  The network bounds write speed: 1 Gbit/s is about 110 MB/s for all the VMs
  on a machine together. Reads stay on the machine.
- Every request makes one more trip between processes, reads included. In a
  sandbox that added about 35 us to a 4 KiB read. What it costs on real disks
  is one of the measurements the plugin waits for.
- Losing the second machine pauses the guest's writes for the timeout, set to
  3 s for now. Losing the log pauses nothing while both machines are up. Losing
  both at once pauses the VM's writes until one is back.
- After a VM's machine crashes, its copy is compared with the current one
  block by block before it counts again. That reads the written part of both
  disks and sends only what differs. The VM runs meanwhile, on one copy.
- While one copy counts, losing that machine takes the VM down until it is
  back, or until an operator accepts the older copy or a backup.
- It is no backup. A deletion or a guest's corruption is on both machines at once.
- Live migration ([#337](https://github.com/GetFelix/ninelives/issues/337))
  between the two machines moves memory only. The prototype did it with a disk
  handover of 4 ms.
- The memory of a VM whose machine dies is still lost: it boots, as after a
  power cut.
- `ninelives:volume/provider@1` changes before anything is built on it:
  `shared` becomes `none`, `copies` or `any`, and a volume's observed entry
  lists the machines it may be attached on.
- It depends on control programs whose decisions a worker cannot forge
  ([#273](https://github.com/GetFelix/ninelives/issues/273)). Until then a compromised
  worker could call a stale copy current (T94).

## Reopen when

- Our kernel series has DRBD 9, and it can be configured without
  `CAP_SYS_ADMIN` and take its decision on which copy counts from outside.
- The trip through the service costs a measured workload more than it can
  give, and vhost-user-blk or splitting reads from writes does not fix it.
- Volumes need more than two copies as a rule, or outgrow one machine. That is
  Ceph's ground.
- QEMU's mirror gains a mode that fails the guest's write with the target's.
