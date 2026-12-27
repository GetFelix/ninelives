# 0037: Disks are encrypted from the first boot, with checksums under the encryption, and the key is sealed to the machine's TPM

**Status:** Accepted, 2026-12-26. Not built. A test on a real disk comes before it is the
default (see Consequences, on synced writes). It chooses what [S16](../requirements.md) and
[#60](https://github.com/GetFelix/ninelives/issues/60) leave open, using the measurements in
[disk-checksums](../experiments/disk-checksums/README.md). It changes one line of S16 (see
Consequences) and answers the open question in [data.md](../components/data.md) on who
formats the data partition.

## Context

S16 asks that a machine's disks show nothing to whoever takes them away, and that a block
changed while the machine is off is refused rather than read. It is planned for M4 with
verified boot (S13). Three things make it a choice now rather than at M4:

- **Turning it on later rewrites every block.** A machine that holds VMs' disks would have
  to stop them, or move them away, for hours. The room is already set aside: 0033 left 1%
  of the volumes partition free for checksums, and the data partition can grow into the
  same.
- **The measured ways to do it each cost something real**, so it can't be settled by
  picking the strictest.
- **A VM has to start after a power cut with nobody there** (0034's own words), so the key
  has to be found by the machine alone.

What has to be protected, and from whom: a disk taken out of a machine, a machine sold or
sent back, a cloud snapshot of a disk (T52), and a disk changed while the machine is off
so that the kernel parses what an attacker wrote (T68, X7). Not a machine that is running
and taken over: it has its key open, and encryption at rest does nothing there (T19, T24).

## The choices

**How the blocks are protected.** Measured in QEMU on the pinned kernel (ratios, not real
disks):

| | Shows nothing | Refuses a block changed offline | After a power cut | 4 KiB writes each synced | Large writes |
|---|---|---|---|---|---|
| A. Authenticated encryption (AES-GCM) over dm-integrity with its journal | yes | yes | every block reads | 36x the plain disk's work | twice the writes |
| B. The same without the journal | yes | yes | 0 to 21 unreadable blocks in each of 4 tries | 2x | same speed |
| C. Ordinary encryption (AES-XTS) over keyed checksums with the bitmap | yes | yes, except where someone marks the area as recently written: the kernel then makes a new checksum for it | every block reads | 2x | same speed |
| D. As A or C on drives that keep a checksum in each sector | yes | yes | every block reads | not tried | not tried |
| E. Ordinary encryption alone (dm-crypt, XTS) | yes | no: a changed block reads as noise | every block reads | about 1x | same speed |

A's journal writes about 200 KiB for every sync, so Felix, which syncs its log, would wear
out an SSD. B turns a power cut into read errors in Felix's log and in guests' disks. D
needs drives few home labs have. C's gap is narrow: someone with the disk in hand can
make the kernel accept an old copy of a block, or noise, in an area they mark; they can't
make it read what they choose, since they don't have the key. E is what every Linux
install does, and leaves the parser reachable by noise.

C also ends 0033's false alarms: with checksums alone, a guest that changes a page while
it is written leaves a block that reads as damaged; under dm-crypt the page is copied
first, and none was (disk-checksums, "Why not now").

**Where the key is when the machine starts with nobody there.**

| | A disk taken away shows nothing | A modified image gets nothing | A machine starts alone | Needs |
|---|---|---|---|---|
| 1. Sealed in the machine's TPM to verified boot's measurements (S13) | yes | yes | yes | A TPM 2.0, which most PCs of recent years and the large clouds' virtual machines have, and S13 for the second column |
| 2. Asked of the core machines at each boot, as 0034 gives credentials | yes | only with an attestation, so a TPM again | yes, once more than half of them run | Core machines that start first, so not for the core machines themselves |
| 3. A file beside the data | no | no | yes | nothing |
| 4. Typed at the console | yes | yes | no | a person |

A TPM refuses its key after a firmware update or a changed boot order unless the seal
follows signed measurements rather than exact ones. A machine whose TPM refuses has to be
opened another way, or its disks are lost: that is fine for Felix's data, which the other
brokers hold, and not for a VM's volume of one copy.

## Decision

**Every machine encrypts its data and volumes partitions from its first boot, with AES-XTS
over keyed dm-integrity checksums in bitmap mode (C). The key is made on the machine at
first boot. Once S13 is built it is sealed in the TPM to verified boot's signed
measurements (1), with a second copy sealed to the cluster's recovery key (0034) for a
machine whose TPM refuses. Until then, and on a machine without a TPM, it is a file beside
the data (3), and Mission Control says so on the machine's page.**

- **The init sets it up**, before it drops its rights, through the device-mapper control
  device, as disk-checksums says; no service gets a capability. The filesystems inside are
  written at first boot into the opened devices from the images the build makes, as the
  volumes partition already is (0033); data.md's open question is answered so.
- **This is when 0033's checksums come on**, in the 1% it left for them, under the
  encryption, which ends their false alarms. They aren't turned on before, alone.
- **One key per machine, for both partitions**, kept only in the kernel once they are open.
- **Taking a machine out of service destroys the key**, which makes its disks unreadable in
  a moment, without writing them over.
- **The recovery copy** is opened only by the core machines, on an operator's signed request
  that names the machine, and is logged. It doesn't open the disks of a machine that the
  cluster has forgotten.

## Options considered

- **A** (the strictest): the journal's writes are too many for Felix and for SSDs.
- **B**: unreadable blocks after every power cut, in a system that is meant to run with
  nobody there.
- **D**: depends on hardware few people have. It can be taken where the drive offers it,
  later, without changing anything else.
- **E**: as fast as C, and simpler, but the kernel's filesystem parsers read whatever a
  changed block decrypts to, which is what S16 is meant to stop.
- **Wait for M4 and S13**: every block of every machine written again then, with its VMs
  moved or stopped.
- **The key from the core machines (2) for every machine**: the core machines themselves
  can't use it, a whole cluster's power cut would need them up first, and without a TPM
  it still gives a modified image the key.
- **Ask a person (4)**: a VM couldn't start after a power cut.

## Consequences

- **S16's line changes** from "a block changed offline is refused" to "a block changed
  offline is refused, except one in an area marked as recently written, which reads as
  an older copy of itself or as noise". The threat model's T52 and T68 rows say the same.
- **Until S13, a stolen disk still shows everything**, because the key is beside it. What
  this record gains before M4 is that nothing has to be written again at M4, and that a
  machine taken out of service can be wiped in a moment.
- The kernel gets `DM_CRYPT`, `DM_INTEGRITY`, `CRYPTO_XTS`, `CRYPTO_HMAC` and `CRYPTO_SHA256`
  on every profile, and the TPM driver at S13. The init gains the device-mapper setup, its
  largest change since the drop.
- **Synced small writes take twice the disk's work** (C's bitmap): measured in QEMU only,
  to be measured on a real disk before it is the default. Felix's syncs every 250 ms are
  what it hits.
- **About 1% of each partition** holds the checksums, as 0033 set aside.
- **The first boot takes longer**: the checksums are made over the whole partition once, in
  the background. About 17 minutes for 1 TB at 1 GB/s, calculated, not measured.
- A machine whose TPM refuses after a firmware update needs an operator's request before
  its VMs' disks open again.
- **A bad block becomes a read error**, never wrong bytes. On a volume of two copies the
  read is served from the other copy (0022); writing the block again from it isn't
  designed yet. Mission Control's machine page counts bad blocks and names the volume
  and its snapshots (disk-checksums, "What it means for the design").

## Reopen when

- A real disk shows C's synced writes much slower than twice the plain disk's.
- The kernel offers a mode that refuses every offline change without a journal.
- Most machines that run NineLives have drives that keep a checksum per sector.
