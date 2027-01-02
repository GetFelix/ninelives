# Data partition

The machine's one writable disk: where Felix's data, the machine's identity
and credentials, and the init's records live
([#4](https://github.com/GetFelix/ninelives/issues/4)). This page decides
who makes its filesystem, which filesystem, with which features, and how
it is mounted. The [init design](init.md#boot-as-root) owns finding and
mounting it and the directories on it; the [image design](image.md#partition-layout)
owns the partition table; [#60](https://github.com/GetFelix/ninelives/issues/60)
owns encryption (S16, M4).

## What it does

The image build writes an empty ext4 filesystem onto the data partition,
with every feature and option fixed by `images/data-mke2fs.conf` and
`scripts/image_assemble.py`, and with its UUID, directory hash seed and
times derived from the target's seed and `SOURCE_DATE_EPOCH`, so two builds
of one commit write the same bytes. On the machine nothing creates, checks
or repairs the filesystem. Before it drops root PID 1 mounts it and
[grows it](#growing) to a larger disk ([init design](init.md#boot-as-root),
step 4), and from then on services write only inside their own directories.

The choice is where the filesystem is made. Making it on the machine at
first boot would put `mke2fs` and its libraries in the root, run them before
the drop while the machine is still root (T68), and leave a window in which
a power cut mid-format leaves a partition that is neither blank nor
mountable. Making it in the build costs nothing on the machine and is
checked by the same rebuild comparison as every other byte of the image.
What it gives up is listed under [Security](#security) and
[Open questions](#open-questions): every machine of a release shares the
filesystem UUID and directory hash seed, a grown filesystem keeps the small
journal it was made with, and encryption at M4 brings formatting onto the
machine anyway.

## What it does not do

- **No filesystem work on the machine.** No `mke2fs`, `e2fsck`,
  `resize2fs`, `tune2fs` or `debugfs` is in the root, and the executables
  allowlist keeps them out. The kernel's journal replay at mount is the only
  repair.
- **No repair or reformat of a broken partition.** A data partition the
  kernel will not mount leaves the machine `degraded`
  ([init design](init.md#failure-modes)), and the machine is replaced
  (S25), not fixed.
- **No growing where it isn't the last.** On the compute image the volumes
  partitions lie behind it, so it keeps the target's `data_mib` there. See
  [Growing](#growing).
- **No encryption before M4.** The partition is plaintext until S16, as the
  [threat model](../threat-model.md) says (T52).
- **No other filesystem.** ext4 is already in the kernel
  ([kernel design](kernel.md)), has the project quotas the init's
  per-service limits need, and is what Felix's storage durability tests
  run on ([0001](../decisions/0001-linux-kernel.md)).

## Interfaces

### The build

`image_assemble.py` makes a file of `data_mib` MiB and runs:

```
MKE2FS_CONFIG=images/data-mke2fs.conf SOURCE_DATE_EPOCH=<t> E2FSPROGS_FAKE_TIME=<t> \
mke2fs -q -F -t ext4 -T default -L ninelives-data -U <uuid> \
  -E hash_seed=<seed>,root_owner=0:0,nodiscard,quotatype=prjquota <file>
```

then `systemd-repart` copies the file into partition 7 with `CopyBlocks=`,
the partition fixed at the same size. `<uuid>` is
`uuid5(disk_seed, "<arch>/data")` and `<seed>` is
`uuid5(disk_seed, "<arch>/data/hash-seed")`. `mke2fs` comes from the tools
set in `images/tools.toml`, pinned in the lock like every tool. The profile
is ours, not Debian's `/etc/mke2fs.conf`, so a newer e2fsprogs cannot
change the result without a change in this repository; a changed default it
has no setting for shows up in the rebuild comparison and in the check
below.

### The filesystem

| Property | Value | Why |
|---|---|---|
| Features | `has_journal`, `ext_attr`, `resize_inode`, `dir_index`, `filetype`, `extent`, `64bit`, `flex_bg`, `sparse_super`, `large_file`, `huge_file`, `dir_nlink`, `extra_isize`, `metadata_csum`, `quota`, `project`, and no others | ext4's usual set plus project quotas. Every feature is kernel parser code an offline writer can reach (T68), so none is added without a reason: no `inline_data`, `encrypt`, `casefold`, `ea_inode`, `large_dir`, `mmp`, `verity`, `bigalloc`, `meta_bg` or `orphan_file`. `resize_inode` keeps [growing](#growing) cheap. |
| Quota | Project quota tracked from the start (`quotatype=prjquota`); user and group quota off | The init gives every service directory a project id and a limit ([init design](init.md#boot-as-root), step 5) |
| Block and inode size | 4096 and 256 bytes; one inode per 16 KiB | A 256-byte inode holds the project id |
| Reserved blocks | 2% | A backstop: the init mounts with `resuid` set to its own uid, so it can still write records once services fill the disk. Its own project quota is the real bound. |
| Errors | `remount-ro` | A metadata error stops all writes rather than writing on over corruption. The init sees write errors and reports them. |
| Default mount options | None | No `acl` (the kernel is built without ext4 ACLs) and no `user_xattr` from the superblock |
| Inode tables and journal | Written in full at build time | The kernel starts no background zeroing on first boot |
| Root directory | Owner 0:0, mode 0755, holding only `lost+found` (0:0, 0700) | Matches `$DATA` in the init's step 5; the init creates everything else |
| Label, UUID, hash seed | `ninelives-data`; both derived from the target's `disk_seed` | Reproducible. The init finds the partition by its GPT name, never by these. |

### Mounting

PID 1 mounts it at `data_mount` with
`nosuid,nodev,noexec,prjquota,resuid=<init_uid>`
([init design](init.md#boot-as-root), step 4). The error behavior comes from
the superblock.

### Growing

The image's filesystem is `data_mib` large and a machine's disk is larger. A
storage machine keeps its streams here: with the image's 128 MiB it was full
as soon as the namespace `system` had its caches and programs, and Felix
stopped the shard on the failed write.

After the mount, at every boot, PID 1 looks at the partition table of the
root's disk (`init/src/data/grow.rs`). If the data partition is the last one
and there is a MiB or more behind it:

1. it writes the larger table, in the order and with the checks of
   [the volumes'](volumes-partition.md#the-partition-table), and tells the
   kernel the partition's new length (`BLKPG`);
2. it grows the mounted filesystem with `EXT4_IOC_RESIZE_FS`. The kernel does
   it, group by group in its journal, and leaves one that fills its partition
   as it is. No program for it is in the root.

A cut before the table's header leaves the old table; one after it, a
filesystem smaller than its partition, which the next boot grows. Nothing is
moved, so what the partition holds is never written over. A disk that is made
larger later is used from the next boot on.

Decided: a machine that can't grow goes on with what it has. It is recorded
(`data partition: partition table` or `data partition: grow`, with the error)
and isn't `degraded`, since the partition is as good as it was.

PID 1 does it, not a helper with `CAP_SYS_ADMIN` and `CAP_SYS_RESOURCE`: it
writes the same table for the volumes already, and the filesystem takes one
call.

Two things stay as the build made them. The journal is the one of a 128 MiB
filesystem. And on the compute image the partition doesn't grow, since the
volumes begin right behind it.

### What a power cut costs

Felix's brokers run with `FELIX_DURABLE_FSYNC_MODE = on_commit`: a write is
answered once it is on the disk of every copy that counts, so a record that
was answered is there after the power comes back. Felix's own default is
`periodic`, which answers first and syncs every 250 ms. That is a fair trade
for a stream of measurements and the wrong one here, for two reasons.

**The log is the state.** A workload's effects, an address given to a VM and
a volume's owner are records. If one is lost after its answer, the program
does the effect again, or the address goes to a second VM.

**Copies don't help when the building loses power.** Under `periodic`, a
broker that crashed can't say which records it had answered, so it gives its
storage a new identity. When one copy of three does that, it catches up from
the others. When all of them do, no group forms again until an operator
re-forms each shard, and that can drop records. A cluster on one power supply
is the usual case for a home lab. Under `on_commit` nothing changes identity
and the shards open as they were.

The cost is one disk flush in front of each answer, which publishers on a
shard share. On a drive with power-loss protection that is tens of
microseconds. On a consumer SSD it is up to a few milliseconds. Those are
estimates: the slowdown isn't measured on a real drive yet. **Decided
2026-12-26:** sync first, and small writes are that much slower. Felix has one
setting for a whole broker; a setting for each stream would let a tenant pick
`periodic` for data it can lose.

It has to be so from a broker's first start. A data directory that ran under
`periodic` keeps a mark of it that Felix never removes, and goes on changing
identity after each crash.

## Invariants

- **D1.** Two builds of one commit and target write the same data
  partition bytes.
- **D2.** The data partition of a built image holds an ext4 filesystem whose
  superblock has exactly the features listed above, is clean and never
  mounted, says `remount-ro` on errors, carries no default mount options,
  has 256-byte inodes and a project quota inode, and has the label, UUID,
  hash seed and times the build derives, filling exactly `data_mib` MiB.
- **D3.** The root holds no program that creates, checks, resizes or edits
  an ext4 filesystem. Growing is the kernel's.
- **D4.** The filesystem is only ever mounted with `nosuid`, `nodev`,
  `noexec` and `prjquota`.
- **D5.** Every broker in the production image runs with
  `FELIX_DURABLE_FSYNC_MODE = on_commit`.

## Failure modes

| Failure | What happens | Why it is acceptable |
|---|---|---|
| Power cut on first boot | Nothing to finish: the filesystem was complete before the image left the build. The journal covers writes after mount. | No first-boot format window exists. |
| Metadata corruption at run time | The kernel remounts read-only; services' writes fail; the init counts its dropped records ([init design](init.md#failure-modes)) | A machine whose disk is corrupt is replaced (S25). Writing on would spread the damage. |
| Disk full | Each service's project quota stops it alone; the reserved 2% keeps the init able to record | The init's design bounds each writer. |
| Partition missing or unmountable | `degraded`; never formatted ([init design](init.md#failure-modes)) | Formatting on the machine is exactly what this design rules out. |
| Power cut while growing | The old size, the new one, or the new partition with a smaller filesystem on it; the next boot goes on | [Growing](#growing) |
| The disk is too small for the workload | Services hit their quotas or the disk fills | A larger disk is used from the next boot on, where the partition is the last. |
| A new e2fsprogs or profile change adds a feature | The image check fails the build | The feature list is exact. |

### Encryption at rest (S16, #60)

When `[machine].data_encryption` is configured in `init.toml` (`"tpm"` in
production, or explicit opt-in `"dev-fallback"` with `data_encryption_dev_keyfile`
for no-TPM development images; checked strictly by `init check`), PID 1
provisions or unlocks the data partition before mounting it
(`init/src/data/crypt.rs`, `init/src/data/tpm_seal.rs`,
`init/src/data/crypt_linux.rs`):

- **Cipher and container:** LUKS2 with `aes-xts-plain64`, 512-bit key (256-bit
  effective AES-XTS), 4096-byte sectors, Argon2id PBKDF, and optional
  `hmac-sha256` dm-integrity per [0037](../decisions/0037-encryption-at-rest.md)
  (`data_encryption_integrity = true`).
- **First boot:** only a partition whose first 4 KiB are all zeros or the
  explicit unformatted marker (`ninelives data partition, not formatted, v1\n`)
  is provisioned. PID 1 draws a 64-byte CSPRNG key (`getrandom`), seals it to
  the machine's TPM 2.0 under the SRK bound to the configured SHA-256 PCR
  policy (default `[7, 11, 12, 13]`: Secure Boot, UKI, kernel command line,
  sysext/addons) with `ADMIN_WITH_POLICY` and without `USER_WITH_AUTH`, formats
  LUKS2 storing the `NLSEAL1` sealed blob as a LUKS2 JSON token, unlocks
  `/dev/mapper/nl-data`, immediately volatile-zeroizes the key in memory
  (`sys::zeroize`), formats the hardened ext4 filesystem inside the decrypted
  mapping, and mounts it with `nosuid,nodev,noexec,prjquota,resuid=<init_uid>`.
- **Subsequent boots:** PID 1 validates the LUKS2 binary header and its SHA-256
  checksum, reads the sealed token, unseals the key from `/dev/tpmrm0` under a
  live `TPM2_PolicyPCR` session, unlocks `/dev/mapper/nl-data`, and immediately
  zeroizes the key. Any PCR mismatch (`TPM_RC_POLICY_FAIL`), absent TPM under
  `tpm` policy, corrupted LUKS header, existing plaintext ext4 partition,
  wiped tombstone, or unrecognized non-empty partition fails closed (`degraded`)
  and never falls back to plaintext or formats over existing bytes.
- **S25 cryptographic wipe:** `init wipe-data <devname> --confirm-wipe` closes
  `nl-data`, erases all LUKS2 keyslots, shreds the primary header and token
  metadata, removes any explicit dev keyfile, and writes the `NLWIPED1`
  tombstone so prior ciphertext is permanently unrecoverable and never mistaken
  for a blank partition.

## Security

**What runs.** On pre-M4 plaintext images (`data_encryption = "off"`), nothing
formats on the machine: `mke2fs` runs in the image build, in the tools set, on
no input but its fixed arguments. Moving it out of the machine removes a
program that would otherwise run before the drop and parse a disk an attacker
may have written (T68). When S16 encryption is enabled, PID 1 validates the
4 KiB header before running `cryptsetup` or first-boot `mke2fs` and passes raw
key material strictly over stdin pipes, wiping buffers immediately with
volatile writes (`sys::zeroize`).

**What the kernel parses.** On pre-M4 plaintext images, offline tampering (X7)
can reach the kernel's ext4 parser before the drop. With S16 enabled
(`data_encryption = "tpm"` and `data_encryption_integrity = true`), the
filesystem lives inside LUKS2 with keyed checksums (`0037`) and a key sealed to
the machine's TPM 2.0 measured boot (T52, T68). The exact ext4 feature list
keeps the parser's reach to what the init needs. `metadata_csum` catches
accidental corruption, not tampering, since a writer can recompute the
checksums.

**Shared values.** Every machine of one release and architecture has the
same filesystem UUID and directory hash seed on pre-M4 plaintext images.
Neither is a secret, and the machine's identity lives in the files the join
writes, not in the filesystem. A known hash seed lets someone who chooses many
names in one directory make them collide, which slows lookups in that directory
or fills its index early. Every directory on the partition belongs to one
service and sits under that service's quota, so a service can only slow
itself. This is revisited if Felix ever names files from client input.

**Requirements.** S3 (`noexec`, `nosuid`, `nodev`, with the init), S8 and
S11 (where credentials and records live), S16 (`init/src/data/crypt.rs`,
`init/src/data/tpm_seal.rs`, `init/src/data/crypt_linux.rs`; default-on in M4
images with S13). **Threats.** T68 (less code before the drop; closed against
offline tampering with S16 + S13), T52 (closed by S16 once enabled in M4
images), T19 unchanged (root on a running machine reaches the unlocked device).

## Test plan

| Test | Where | Proves |
|---|---|---|
| A superblock seeded with each violation: no ext4, wrong size, an extra or missing feature in each word, not clean, other error behavior, default mount options, 128-byte inodes, no project quota inode, other label, UUID or hash seed, other time, mounted once | Unit tests in `scripts/tests/test_check_image.py`, CI | D2's check fails on each |
| `mke2fs` with the profile twice into two files: the bytes match and the check passes | Same file, CI, where `mke2fs` is installed | D1, D2 |
| The image check reads the built image's superblock | `check_image.py` in the image jobs, CI | D2 |
| The rebuild comparison of the raw image | `image-compare`, CI | D1 |
| The executables allowlist holds no `mke2fs`, `e2fsck`, `resize2fs`, `tune2fs` or `debugfs` | `check_image.py`, CI | D3 |
| Mount with the init's options; `/proc/self/mountinfo` shows them; a project quota stops a writer; the init writes into the reserved blocks after a service filled the disk | qemu, once the init mounts the partition ([#48](https://github.com/GetFelix/ninelives/issues/48)) | D4, quotas, reserved blocks |
| The table for a larger disk, for one as large as the image, for a partition that isn't the last, damaged tables; the boot after a cut at each step | Unit (`volumes/table/tests.rs`, `data/grow.rs`) | [Growing](#growing) |
| A storage machine on a 12 GiB disk: the partition and the filesystem fill it, and stay so | The cluster test with VMs | [Growing](#growing) |
| Corrupt one metadata block in a copy and boot: the filesystem goes read-only or fails to mount, and the machine is `degraded` | qemu fault test ([#50](https://github.com/GetFelix/ninelives/issues/50)) | the corruption rows |
| S16 first-boot LUKS2 provision + TPM2 PCR seal -> unlock -> mount; subsequent-boot unseal -> unlock; PCR mismatch hard fail (even under dev-fallback); absent TPM refusal; corrupted/unknown/plaintext partition refusal; volatile key zeroization; S25 cryptographic wipe & replay refusal; TPM 2.0 Library Part 3 wire-protocol roundtrip; `init check` policy validation | Unit (`init/src/data/crypt/tests.rs`, `init/src/data/tpm_seal/tests.rs`, `init/src/config/tests.rs`) | S16, S25 wipe |
| End-to-end qemu with `swtpm`: disk read elsewhere or booted with modified UKI yields no plaintext and fails unseal | qemu + `swtpm` (with S13 M4 images) | S16, S13 |

## Open questions

| Question | Proposal | Decides | Needed by |
|---|---|---|---|
| Encryption at rest needs a key that exists only on the machine, so the filesystem inside it cannot come from the build | Implemented in `init/src/data/crypt.rs` and `init/src/data/tpm_seal.rs` ([#60](https://github.com/GetFelix/ninelives/issues/60)); M4 images will flip `data_encryption = "tpm"` on once S13 signed UKIs and `swtpm` boot checks land. | [#60](https://github.com/GetFelix/ninelives/issues/60), [#9](https://github.com/GetFelix/ninelives/issues/9) | M4 |
| Room for the data partition on the compute image, where the volumes lie behind it | A larger `data_mib` for the profile, or the volumes moved back when the machine first boots, before they hold anything | A machine that runs VMs and keeps streams | A cluster of one machine |
| A journal as large as the disk deserves | Measure a storage machine's writes on the small one first | Felix's writes on a real disk | Bare metal |
