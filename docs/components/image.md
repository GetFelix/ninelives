# Image build

The tool and the base are fixed by [0003](../decisions/0003-mkosi-image-build.md)
(mkosi, in CI, reproducible), [0004](../decisions/0004-components-from-pinned-releases.md)
(Felix and felixd from pinned releases), [0006](../decisions/0006-debian-base.md)
(minimal Debian 13 from snapshot.debian.org) and
[0007](../decisions/0007-kernel-from-upstream-source.md) (the kernel from
verified upstream source). This page says how the build meets them. The first
slice of the image, [#1](https://github.com/GetFelix/ninelives/issues/1), is
built: the x86_64 and aarch64 qemu `production` images, fetched, built offline, checked and
booted in CI (see [What the first slice builds](#what-the-first-slice-builds)). This
page is the design, and much of it is later: parts for M3 and later (signing,
rollback, updates), cloud images (M5) and the first published image say so
where they appear, and a part of M0's scope that the slice does not do yet
carries a *Not built yet* note with its issue. Signing and
secure boot [#9](https://github.com/GetFelix/ninelives/issues/9), cloud
images [#13](https://github.com/GetFelix/ninelives/issues/13) and pinning the
pipeline [#65](https://github.com/GetFelix/ninelives/issues/65).

The build is one of the main ways into a cluster: whatever it ships runs on
every machine. So the design starts from the attacker in the
[threat model](../threat-model.md#supply-chain) who controls one upstream
(X5) or one piece of the pipeline (X6), and asks at each step what stops
their bytes reaching a machine.

## What it does

From one commit of this repository, the build fetches every input by a pin
committed in the repository, verifies each one by hash and, where the
upstream signs, by signature, then builds offline: the kernel from source,
NineLives' own programs, and a root of named Debian packages, Felix and
felixd. It writes the root as a read-only filesystem with a dm-verity hash
tree, puts the kernel, its command line and the root hash into one unified
kernel image (UKI), and lays these out on a GPT disk. It checks the result
against the rules below and fails on any violation. CI builds the kernel, the init and the image twice, each second build on
its own clean runner with no cache and with the path, CPU count, clock and
user name changed, and fails unless the outputs are identical. That proves the
build is deterministic under those changes, and that one compromised kernel,
init or image runner cannot change both builds. Two runners are single points
of trust: `image-compare` itself, which a compromise would make pass any pair,
and `kernel-changes`, which supplies the timestamp and can skip the jobs. From the first
published image, an independent rebuild on other hardware must also match
before the maintainer signs the release's update metadata offline. One
pinned signing workflow, and only it, gets the UKI signed (from M3), and the
release publishes the image with its SBOM, provenance and source.

## What the first slice builds

The `image` job in `.github/workflows/ci.yml`, x86_64 qemu, and `image-aarch64`, its aarch64 twin ([aarch64](#aarch64)), `production` only:
the fetch phase and the offline build described below, the root as erofs with
dm-verity, the UKI with its command line, the GPT disk, and every check in
[Checks](#checks) except the two it names there. The outputs are the `.raw`,
`.root.erofs`, `.root.verity`, `.roothash`, `.efi`, `.inventory.json`,
`.files.json`, `.spdx.json` and `SHA256SUMS`, plus `.origins.json`. The `boot` job then
boots the `.raw` (see [Boot test](#boot-test)). The `image-rebuild` and
`image-compare` jobs build it a second time and compare ([Reproducibility](#reproducibility)). The
`image-sources` job makes the source archive ([The source archive](#the-source-archive)).
The slice does not build the provenance output ([#620](https://github.com/GetFelix/ninelives/issues/620)).

### aarch64

The same pipeline builds the aarch64 qemu image from the same pins, with jobs
named `*-aarch64` (`image-aarch64`, `image-rebuild-aarch64`,
`image-compare-aarch64`, `boot-aarch64`, `init-binary-aarch64`,
`init-rebuild-aarch64`, `kernel-rebuild-aarch64`, `image-test-aarch64`,
`boot-test-aarch64`, `image-development-aarch64`, `boot-development-aarch64`,
`image-issuer-aarch64`, `boot-issuer-aarch64`), so the x86_64 check names
stay what they were. `NL_ARCH` (`x86_64` unless set) picks the architecture in
every script; builds are native, so it is also the architecture of the machine
that runs them.

- **Native builds.** The image, its rebuild, the init, the init's rebuild, the
  comparison and the boot test run on GitHub's `ubuntu-24.04-arm` runners, in
  the same Debian container, whose digest is the multi-architecture index. The
  root's maintainer scripts then run on the machine they are for, with no
  emulation, and both builds use the same method. The kernel is the exception
  and is unchanged: it is cross-built with Clang on an x86_64 runner, in the
  `kernel` job and again in `kernel-rebuild-aarch64`, which resolves the same
  config and has to produce the same bytes.
- **One lock per architecture.** `images/debian.lock` is x86_64's and
  `images/debian-aarch64.lock` aarch64's, from the same snapshot, so every
  tool and the root are arm64 packages on an arm runner. `image_lock.py check`
  checks both. In `tools.toml` the keys directly in a table are x86_64's and a
  sub-table (`[boot.aarch64]`, `[cosign.aarch64]`) overrides them.
- **The target.** `images/qemu-aarch64/target.toml` sets `console=ttyAMA0,115200`,
  the `root-arm64` partition types, `BOOTAA64.EFI`, the `linuxaa64.efi.stub`
  stub and the kernel's `Image`. The allowlists (`executables.toml`,
  `rootfs/prune.toml`) take `{triplet}` and `{ld_so}` from it, and an entry can
  carry `arches`.
- **Components.** Felix and felixd both publish aarch64 builds, so an aarch64
  machine can take any role that needs no VMs. The fetch and the staging leave
  out a component with no build for the architecture. Felix's server came with
  0.8.1; before it, an aarch64 image had none.
- **Boot.** `qemu-system-aarch64` with the `virt` machine and Debian's AAVMF
  firmware (`qemu-efi-aarch64`), from the lock's boot set. GitHub's arm runners
  have no `/dev/kvm`, so the CI boot test runs under emulation (1500 s limit);
  KVM (180 s) is used where the host has it, and has not been tested. The three
  boots, pass and fail rules and corruption cases are the x86_64 ones. The logs
  are `boot-serial-logs-aarch64`.
- **Size budget.** `images/budget.toml` has an `[aarch64]` table. Its limits are the first build's sizes plus 20%,
  and the root's those of the first build with felixd 0.2.0-preview.3. The kernel
  image is not compressed, so the UKI is larger than x86_64's.

### Boot test

The `boot` job runs after `image` in the same workflow run and boots the
`image-qemu-x86_64` artifact of that run (`boot-aarch64` boots `image-qemu-aarch64`). A failed build uploads under another
name, so a failed image is never booted. `tools/boot.sh` runs
`scripts/boot-run.sh` in the bootstrap container, which gets `/dev/kvm` when the
runner has it and no other privilege. The script starts `qemu-system-x86_64` with UEFI firmware,
no display, the serial port written to a log file and a hard timeout. It uses
KVM if the runner has `/dev/kvm` (180 s) and falls back to emulation
otherwise (900 s). The `.raw` is the virtio disk.

- **Pass:** the init's ready line (`"machine":"up"`) appears on the serial
  console, qemu is still running 3 s later, and nothing on the console is a
  kernel panic, an oops, a dm-verity error or an init record whose machine
  state is not `up` after the ready line.
- **Fail:** any of those, the UEFI shell (the firmware found nothing to boot),
  the timeout, or a missing ready line.
- **Corruption.** The job boots two copies of the image, one with a byte
  flipped in block 0 of the root partition and one in block 0 of the hash tree.
  Both are read on every boot. Each must log a `data block` (root) or
  `metadata block` (hash tree) `is corrupted` line from dm-verity, then exactly
  `Kernel panic - not syncing: dm-verity device corrupted`, then qemu must exit
  (it runs with `-no-reboot`, so a guest reset ends it). Any other panic, a
  failed root mount or an oops fails the case, as does the ready line. Without
  `panic_on_corruption` the kernel would return `EIO` and panic on the mount
  instead, which this does not accept. The panic must also print the
  kernel's offset (`Kernel Offset: 0x… from 0x…`), and the second copy's
  offset must differ from the first's: two panics at the same place mean
  KASLR did not move the kernel (kernel.md, K12).
- **Power button.** A fourth boot waits for the ready line, then presses the
  platform's power button through qemu's QMP socket (`system_powerdown`). The
  init must have reported the button found at boot (`"step":"power button"`,
  `"result":"watching"`), record the press as a stop with `poweroff`, reach
  its final `reboot` record with `poweroff`, and qemu must exit within 90 s
  (the init's sync bound is 30 s). The `stopping` records after the press are
  expected; any other state after `up` still fails the case.
- **Splash** (x86_64). A fifth boot gives the machine a VGA display
  (`-device VGA`, still `-display none`), so the firmware has a graphics
  output for the stub. After the ready line it takes a QMP `screendump`. The
  case passes only if the screen is `boot/splash.bmp` pixel for pixel,
  centred the way the stub centres it, with every other pixel black, and the
  boot passes as a clean one. The kernel never draws on the display, so the
  dump after the ready line shows what the stub drew. The dump is converted
  to `splash-screendump.png` and uploaded as `boot-splash-screendump`. The
  dump is compared with `boot/splash.bmp` in the checkout, which is the
  image's own splash when the commit built the image, as in CI; booting an
  image from another commit with `tools/boot.sh` compares it with this
  commit's splash. Any `EFI stub:` lines from the serial log are printed with
  a failure, since text the firmware or the kernel's stub writes on screen
  also lands there.
  aarch64 runs the same stub code but boots without a display here.
- **Banner.** Every boot that reaches the init must show the init's banner
  line (`ninelives  <variant> <build>  linux <release>  <arch>`) exactly once,
  before its first record, with a variant, the commit's 12-digit build id, a
  kernel release and the architecture booted, so a banner that could not read
  `os-release` fails ([init design](init.md#console-banner)). The job's limit
  is 80 minutes for the five boots.
- **Shell** (development image). `boot-development` and
  `boot-development-aarch64` boot the development image with the serial
  console on a socket as well as the log. Once the shell's prompt
  (`nl-shell$ `) is on the console, the test types
  `printf p > /run/ninelives/init/request` at it. The init must record a stop
  from `"step":"request fifo"` with `poweroff`, reach its final `reboot`
  record with `poweroff`, and qemu must exit within 90 s.

`tools/boot.sh --console` boots an image with its serial console on the
terminal and checks nothing; on the development image that is its shell.

The serial logs and the verdicts are uploaded as `boot-serial-logs` on every
outcome. The job's Summary step also prints, in the job log and the run
summary, the verdicts, the clean boot's banner line and the records after it
(colour codes taken out), and on x86_64 the SHA-256 of
`splash-screendump.png`, so the proof can be read without downloading the
artifacts. `tools/boot.sh` runs the same boots on a Linux host with docker
or podman. qemu and the firmware are the `boot` set of `images/debian.lock`:
fetched, hash-checked and installed by the same mechanism as the build tools,
never from the runner's apt. The firmware is Debian's `ovmf`, the 4 MiB
`OVMF_CODE_4M.fd`. The bootstrap step that installs `python3` and `gpgv` into
the container is pinned by the same lock ([Bootstrap](#bootstrap)). The
unpinned part is the runner's kernel, KVM and container runtime ([#65](https://github.com/GetFelix/ninelives/issues/65)).
The `boot` job is part of `CI ok`.

## What it does not do

- **No package manager, compiler, shell or interpreter in a production
  image** (S1). They are used to build the image and are not in it.
- **No mutable root.** Nothing on the machine changes the root, the hash
  tree or the UKI. Only an M3 image swap replaces them, and that is
  [#8](https://github.com/GetFelix/ninelives/issues/8)'s design.
- **No per-machine content.** Every machine of one release and architecture
  gets the same bytes. Identity, credentials, the join token and the data
  partition's contents come later, on the machine (S19, S20). A built image
  contains no secret, key or token.
- **No filesystem work on the machine.** The build writes the data
  partition's empty ext4 filesystem ([data partition design](data.md));
  nothing on the machine formats or checks it, and only the kernel
  [grows it](data.md#growing). Encryption
  ([#60](https://github.com/GetFelix/ninelives/issues/60), S16, M3) is an
  open question there.
- **No initrd.** The kernel is built without initrd support
  (`CONFIG_BLK_DEV_INITRD=n`, [kernel design](kernel.md)), sets up dm-verity
  and mounts the root itself (see [Boot](#boot-without-an-initrd)). An
  initrd is a second root that needs its own checks.
- **No builds outside CI** for anything published (0003). A developer can run
  the same build on Linux to debug it; nothing they build is signed.
- **No retry until the two builds match.** A mismatch fails the run. Retrying
  would hide a nondeterministic input, and an attacker who can steer one can
  make the build ship whichever result they like.
- **No signing key in CI.** CI can ask for a UKI signature only from one
  pinned signing workflow, run for a protected tag ([Signing](#signing)). What
  machines install is decided by update metadata signed offline.
- **No rollback protection before M3.** Until then nothing stops an older
  image from booting. From M3 an older signed image still boots, but cannot
  unseal the machine's credentials and is never installed by the updater
  ([Rollback](#rollback)).

## Interfaces

### Partition layout

One GPT disk per architecture. Partition type GUIDs follow the
[Discoverable Partitions Specification](https://uapi-group.org/specifications/specs/discoverable_partitions_specification/)
where it has one, so standard tools recognise them; the init finds
partitions only by GPT name, on the root's disk (init design, boot step 4).

| # | GPT name | Type | Size | Contents | Written by | Mounted |
|---|---|---|---|---|---|---|
| 1 | `esp` | EFI system partition, vfat | 256 MiB, fixed | The UKI at the removable-media path (`\EFI\BOOT\BOOTX64.EFI`, `BOOTAA64.EFI`). Nothing else: no `loader/`, no `.extra.d/`, no addon, credential or system extension (see [The ESP is input to the stub](#the-esp-is-input-to-the-stub)). From M3, one UKI per slot, as #8 lays out. | The build; from M3 the updater | Never. Firmware reads it. |
| 2 | `ninelives-root-a` | root (per architecture), erofs | The root's size, budgeted | Every file the machine runs | The build | `/`, read-only, through dm-verity |
| 3 | `ninelives-verity-a` | root verity (per architecture) | Set by the root's size | The dm-verity hash tree over partition 2 | The build | Never; the kernel reads it |
| 4, 5 | `ninelives-root-b`, `ninelives-verity-b` | as 2 and 3 | as 2 and 3 | Empty until M3 | The M3 updater | Proposed: reserved now so the layout does not change at M3. #8 decides. |
| 6 | `ninelives-config` | NineLives config, no filesystem | 1 MiB, fixed | Zeros in the image. Provisioning writes the join config here before first boot; on a cloud it stays empty and the join reads cloud metadata. Format: [join design](join.md#the-config-partition). | Provisioning, before first boot; zeroed by the join after it succeeds | Never. The join reads it raw through an fd PID 1 opens before the drop ([join design](join.md#reading-it-without-root)). |
| 6a | `ninelives-people` (issuer image only) | NineLives provisioning, no filesystem, its own type | 1 MiB, fixed | Zeros in the image. The ceremony writes `nl-people`'s provisioning request here, then its answer ([issuer design](issuer.md#nl-people-beside-the-issuer)) | The ceremony; zeroed by `nl-people provision` once provisioned | Never. `nl-people provision` reads it raw through an fd PID 1 opens for it alone ([init design](init.md#the-config-partition-for-provisioning)) |
| 7 | `ninelives-data` | Linux data | The target's `data_mib` (qemu: 128 MiB); where it is the last partition, [grown to the disk](data.md#growing) at boot | An empty ext4 filesystem the build writes ([data partition design](data.md)) | The build; then services, in their own directories | `data_mount`, `nosuid,nodev,noexec,prjquota,resuid=<init_uid>`, by the init |
| 8 | `ninelives-volumes` | Linux data | Images of a profile with volumes only, the compute profile's ([#584](https://github.com/GetFelix/ninelives/issues/584)). The target's `volumes_mib` in the image (qemu: 512 MiB), grown to the disk by the init at first boot | A marker, then zeros, and the templates in the root at `/usr/lib/ninelives/volumes/`. An empty XFS from first boot on ([volumes partition design](volumes-partition.md)) | The init, once (planned); then the storage service | `nosuid,nodev,noexec`, by the init (planned) |
| 9 | `ninelives-volumes-sums` | Linux data | 1% of partition 8, rounded up to a MiB, right after it, on the grown disk too | Zeros, for dm-integrity's checksums (0033) when the profile seals ([0037](../decisions/0037-encryption-at-rest.md)) | The init, at first boot, through the device mapper, when the profile says `seal` | Never |

**Profiles.** `NL_PROFILE` picks the deployment profile ([plugins](../plugins.md#deployment-profiles),
0015): `base` when unset, the image above without partitions 8 and 9, byte for byte as before
profiles existed, or one in `images/profiles/`. A profile names the kernel profile it is built
with (`kernel/profiles/`) and whether the disk has the volumes partitions. Its image is named
`ninelives-dev-<commit>-<profile>-<variant>-<arch>`, its `os-release` (the root's and the UKI's)
says `NINELIVES_PROFILE=<profile>`, and `check_image.py` holds it to the profile's partitions,
kernel policy and templates. A profile also names the architectures it is built for (`arch`), and
its directory `images/profiles/<name>/` may add to the image's lists: `packages.toml`,
`executables.toml`, `users.toml`, `init.toml` (services, mounts and `[guest]`), `production/init.toml`
and `production/users.toml` (the production variant's only: a joined machine's services), and `removals.toml`,
`prune.toml` and `public-keys.toml` for what its packages pull in and its root doesn't need. A
service in a profile's `init.toml` with the name of one already in the config takes its place
(`image_common.without_services`): the compute profile's `figures` is the base worker's with
the VM driver's metrics port. Each
architecture's lock resolves every profile built for it. The only profile so far is `compute`,
x86_64 only: QEMU (`qemu-system-x86_64`, OVMF and SeaBIOS) for the VM driver's pool, trimmed to
the devices and firmware vm-qemu's command line uses, with its own root and raw size limits;
the guests' rules (`[guest]`) in every variant; and in the production image the ten services
that run VMs on a joined worker, each under a uid and seccomp profile of its own, with a
renewal helper for each of the six that reach Felix: `net-bridge`
(the only one with `CAP_NET_ADMIN`, `/dev/net/tun` its gid's), `storage-local`,
`storage-replicated` with `disk-relay` in front of it, `storage-box` with `box-relay` in front of
it, `backup`, which fetches VM images for
`storage-local` and alone reaches the bucket, `guest-dhcp`, `tunnel` and `vm-qemu`, the VM driver, whose pool runs each VM's QEMU in one of 64 slots under
`images/seccomp/qemu.toml`, with `/dev/kvm` the pool's group's. The image build writes the
join's `--join-env` from the whole config, since these take names (`NINELIVES_INCARNATION`)
the variant's own services don't. CI builds the compute image on x86_64
when a change touches the profile, its kernel or the volumes partition, and on every push to
main.

What is mutable where, at run time:

| Place | Mutable? | By whom |
|---|---|---|
| ESP, root, verity partitions | No. The root is erofs, which the kernel cannot write at all, and dm-verity refuses any changed block. | The M3 updater replaces an inactive slot |
| Config partition | Once: the join zeroes it after a successful join | Provisioning before first boot; the join, through the one fd PID 1 hands it on first boot |
| `ninelives-people` (issuer image) | Once: `nl-people provision` zeroes it once provisioned | The ceremony; `nl-people provision`, through the one fd PID 1 hands it while `$DATA/people/config` is absent |
| Data partition | Yes, the one writable disk | Services, in their own directories (init design) |
| `/run`, `/tmp` | Yes, tmpfs, `nosuid,nodev,noexec`, lost at reboot. The init mounts both: `/run` as a fixed early mount, `/tmp` from the `[[mount]]` entry in `init.toml` ([init design](init.md#boot-as-root)). The root only provides the empty mount points. | Services |

**Why erofs.** A read-only filesystem the kernel has no write path for, so a
remount cannot make it writable even before dm-verity is signed.
`mkfs.erofs` writes the same bytes for the same tree and timestamp. The root
is written uncompressed and without extended attributes, because the kernel
is built without erofs compression or xattr support (`EROFS_FS_ZIP=n`,
`EROFS_FS_XATTR=n`, [kernel design](kernel.md)): every erofs CVE so far was
in the compressed paths. The cost is a larger root partition, which the size
budget carries. squashfs is the
alternative with the same properties and an older parser; erofs is proposed
because its kernel code is maintained for exactly this use. erofs is the
choice and it needs no decision record of its own: the root is rebuilt from
pins every time, so the format is not a compatibility promise.

**Why the config partition is raw.** The join config is written by whoever
provisions the machine, so on a machine taken from its owner (X7) it is
attacker input. Mounting a filesystem from it would put the kernel's vfat or
ext4 parser on that input while the init is still root. A fixed-size,
length-prefixed blob read by the join (an unprivileged service) keeps it out
of the kernel and out of PID 1 (T21). The format is the
[join design](join.md#the-config-partition)'s
([#5](https://github.com/GetFelix/ninelives/issues/5)); the image only
provides the partition.

### Boot without an initrd

The UKI holds the kernel (built with `CONFIG_EFI_STUB` and `CONFIG_DM_INIT`,
microcode built in with `CONFIG_EXTRA_FIRMWARE`), the systemd EFI stub that
loads it, `os-release`, an `.sbat` section ([Rollback](#rollback)), the boot
splash ([The boot splash](#the-boot-splash)) and the command line. The build writes the line and checks it byte for byte. For the
qemu x86_64 target it is, on one line:

```text
init=/usr/lib/ninelives/init console=ttyS0,115200 ro rootfstype=erofs root=/dev/dm-0
dm-mod.waitfor=/dev/vda2,/dev/vda3
dm-mod.create="root,,,ro,0 <sectors> verity 1 /dev/vda2 /dev/vda3 4096 4096 <blocks> 0 sha256 <roothash> <salt> 1 panic_on_corruption"
panic=10 oops=panic page_alloc.shuffle=1 pti=on
sysctl.kernel.kptr_restrict=2 sysctl.kernel.yama.ptrace_scope=3
sysctl.net.core.bpf_jit_enable=1 sysctl.net.core.bpf_jit_harden=2
sysctl.vm.memfd_noexec=2 sysctl.fs.suid_dumpable=0
sysctl.fs.protected_symlinks=1 sysctl.fs.protected_hardlinks=1
sysctl.fs.protected_fifos=2 sysctl.fs.protected_regular=2
sysctl.kernel.perf_event_paranoid=2
```

The words from `panic=10` on are the kernel policy's, in the order of the
kernel's `policy.toml` ([kernel design](kernel.md#the-command-line)); `pti=on`
is x86_64 only. aarch64 uses `console=ttyAMA0` and drops `pti=on`. The build
fails if the line is missing a policy word or holds a word the kernel design
forbids (`mitigations=off`, `lockdown=`, `lsm=` and the rest of its list).
Everything the init design puts on the command line (`init=`, `panic=`,
`oops=`) is here.

The kernel creates the verity device from `dm-mod.create`, mounts it as the
root, and starts the init. A block that does not match the hash tree panics
the kernel, and `panic=10` reboots it, so a changed root is never read.

**Naming the root device.** Since about Linux 6.5, dm-init resolves the
devices in `dm-mod.create` through `early_lookup_bdev`, so `PARTLABEL=` and
`PARTUUID=` should work there
([dm-init](https://docs.kernel.org/admin-guide/device-mapper/dm-init.html)).
The line names the root and its hash tree by `PARTLABEL=` (or `PARTUUID=`,
both fixed by the build), so one UKI serves every target of an architecture.
A `/dev` path is the fallback, and a poor one: `/dev/nvme0n1` depends on
enumeration order, and some clouds present the boot disk as SCSI `sda`.
That `dm-mod.waitfor` and these names work on the pinned kernel is checked in
[#3](https://github.com/GetFelix/ninelives/issues/3) before M0 closes. A
wrong name is a liveness failure, not an integrity one: whatever the named
device holds must still match the root hash, or the kernel panics.

The root hash on the command line is inside the UKI, so from M3 one signature
on the UKI covers the kernel, the command line, the root hash and through it
every byte of the root. The kernel's own verity signature option
(`root_hash_sig_key_desc`) would add a second key for the same guarantee, and
needs a keyring that only an initrd could load, so it is not used.

**On corruption.** Before M3 there is one slot. A corrupt block panics the
kernel, the machine reboots, reads the same block and panics again: a reboot
loop, with each panic on the serial console. The alert is the cluster's: the
machine stops reporting to the log, and felixd's missing-node report names
it. Replacing the machine is the fix. From M3 a corrupt slot must not loop.
ChromeOS marks the running kernel slot bad on a verity error so firmware
falls back to the other slot
([dm-verity-chromeos.c](https://android.googlesource.com/kernel/tegra/+/android-tegra-dragon-3.18-nougat-mr2/drivers/md/dm-verity-chromeos.c));
that patch is not upstream. The proposal for #8: the table drops
`panic_on_corruption` for the default, where a bad block reads as `EIO`
and is never returned; dm-verity sends a uevent naming the block; the updater,
on that event, marks the running slot bad in the boot state and reboots into
the other slot. If the corruption kills PID 1 or the updater first, the
kernel panics, and boot counting abandons a slot that has not reported
healthy within three tries. A slot that fails only after reporting healthy,
with the updater unable to act, still loops; #8 has to close that case.

#### The ESP is input to the stub

The systemd EFI stub is boot code from Debian's `systemd-boot-efi` package,
pinned by version like every package. It runs in firmware, before the kernel,
so it is in the trusted base. It brings no systemd into the root. It is
chosen over a kernel with a built-in command line (`CONFIG_CMDLINE_FORCE`)
because that would make the kernel's bytes depend on the root hash, so every
root change would rebuild the kernel, and because the stub measures what it
loads into the TPM, which [Rollback](#rollback) and S16 need.

The ESP is not covered by any signature, so on a machine taken from its owner
(X7) everything on it except the signed UKI is attacker input to the stub.
The stub looks there for addons (PE files that can add command line words or
a devicetree), credentials and system extensions. Credentials and system
extensions are handed to the kernel as initrd archives, which a kernel
without initrd support never reads. Addons are the risk. With Secure Boot on,
an addon must pass the firmware's signature check, and the image key never
signs one; the stub also ignores a command line passed by firmware. Before
M3 nothing is checked, which is the accepted pre-M3 state (T46).

What this page requires of the pinned stub, checked in
[#9](https://github.com/GetFelix/ninelives/issues/9) against the pinned
version: it loads no addon, credential or system extension, either by
configuration or because nothing on the ESP passes its checks; and with
Secure Boot on it ignores firmware load options. If the pinned stub cannot be
made to load nothing, that is an [open question](#open-questions), with a
minimal stub that only loads the UKI's own sections as the fallback.

Two checks back it:

- **At build**, the ESP holds exactly the expected files (the UKI, and from
  M3 one per slot) and nothing else.
- **At boot**, the stub measures any addon, credential or command line
  override into PCR 12, and system extensions into PCR 13. With none loaded
  both stay at their initial value. From M3 the policy that unseals the
  machine's credentials requires that value ([Rollback](#rollback)), so a
  boot that loaded anything from the ESP gets no credentials. Before M3, PID 1
  compares `/proc/cmdline` with the words it expects, taking the device and
  root hash words as given, and refuses to start on any other word. That
  check is the init's to own ([open question](#open-questions)).

#### The boot splash

The stub draws the UKI's `.splash` section, a BMP, while it loads the kernel.
The splash is `boot/splash.bmp`, generated from the brand's dark mark by
`scripts/brand/splash.py` and committed, with its size and SHA-256 in
`boot/splash.toml` ([brand](../brand/README.md#boot)). `image_assemble.py`
passes it to `ukify` with `--splash`. Nothing about it depends on the build
machine or the time, so it keeps the image reproducible.

- **Size.** 480 by 480 pixels. The stub fills the screen black, then draws
  the image centred at its own size, and draws nothing if the image is larger
  than the display mode. 480 fits every mode down to 640 by 480.
- **Format.** 24 bits per pixel, uncompressed, a 40-byte BITMAPINFOHEADER,
  no colour table, resolution fields zero. The stub reads only that.
- **Checks.** `image_assemble.py` refuses to build, and `check_image.py`
  fails the image, if the committed file's SHA-256 is not the one in
  `splash.toml`, if it is not that exact BMP format, if its size does not
  match the record or does not fit 640 by 480, or if the UKI's `.splash` is
  not those bytes ([Checks](#checks)). A missing `.splash` fails the UKI
  section check like any other missing section.
- **The ESP is unchanged.** The splash is inside the UKI, so the ESP still
  holds exactly the UKI files. The stub draws only from its own section.
- **Firmware without a display.** The stub ignores a missing graphics
  output and boots. The splash is cosmetic; nothing waits for it.
- **After the stub.** The kernel has no DRM, framebuffer or VT drivers
  ([kernel design](kernel.md)), so nothing draws over the splash. It stays on
  screen until the firmware or the next boot clears it.

### Inputs

Every input, how it is pinned, and what verifies it. A pin is a file in this
repository; changing one is a reviewed pull request
([Component bumps](#how-a-bump-flows-through-review)).

| Input | Pin | Verified by | On failure |
|---|---|---|---|
| **Debian packages**, for the root and for the build's tools | `images/debian.lock`: the snapshot timestamp, the architecture, and every package's name, version and SHA-256, for the root and the tools tree separately | The snapshot's `InRelease` is checked with `gpgv` against the Debian archive keys in `images/keys/debian/`, by fingerprint, never against the runner's keyring. The `Packages` index is checked against the hashes in `InRelease`, and each `.deb` against both the index and the lock. Valid-Until is off (0006); the timestamp is what makes the set fixed. | Build fails |
| **Debian source packages** (S12) | The same lock, by source package: one `[[root.source]]` entry per source of a root package, with its name, version, archive, pool directory and the SHA-256 of its `.dsc` | `.dsc` hashes from the signed `Sources` index. *Built so far:* `image_lock.py generate --sources` reads each suite's `Sources.xz` against the hash its verified InRelease lists and records the root's sources (a binNMU's by the source version in its `Source` field), and fails if one is missing; a regeneration keeps them once the lock holds them, and `check` requires one entry for every root package's source and no other. Both locks hold them. `check` also requires the source of the UKI's stub, which comes from the tools set. `image_sources.py` fetches each `.dsc` against the lock's hash, and the files it lists against the `.dsc`'s ([The source archive](#the-source-archive)). | Release fails |
| **Kernel source** | `kernel/VERSION`: the version, the `.tar.xz` URL on cdn.kernel.org and its SHA-256 | The SHA-256 first, then the `.tar.sign` signature over the decompressed tarball with `gpgv` against `kernel/keys/`. The signing key's fingerprint must be in the pinned list (0007). Both checks, because a hash alone trusts the reviewer and a signature alone accepts any release the maintainers signed. The bump job also compares the tarball with `git archive` of the signed stable tag ([Tarballs against tags](#tarballs-against-tags)). The kernel job does this; the image job takes its artifact. | Build fails |
| **Microcode** (x86_64) | Debian's `intel-microcode` and `amd64-microcode`, in the lock | As Debian packages. Built into the kernel with `CONFIG_EXTRA_FIRMWARE`, never installed in the root ([kernel design](kernel.md)). *Not built yet:* the qemu kernel is built without microcode; it arrives with the real-hardware targets. | Build fails |
| **Felix and felixd** | `images/components.toml` | As 0004: SHA-256, and for felixd the Sigstore bundle on `SHA256SUMS` against the identity and issuer in the manifest, verified offline against a Sigstore trusted root pinned in `images/keys/sigstore/`. Felix 0.7.2 has no signature and is checked by hash only. On main, after v0.7.2, the server `SHA256SUMS` is signed with Sigstore ([felix#2845](https://github.com/GetFelix/felix/pull/2845)); once M1 pins a release that has the bundle, the manifest records it like felixd's and the fetch verifies it. A nightly is never pinned. The fetch downloads `SHA256SUMS` and its bundle, verifies the bundle offline with the pinned cosign, checks that the certificate carries exactly the manifest's identity and issuer, and then requires the artifact's hash to match the manifest and the signed line for its file name. *Not built yet:* Felix is checked by hash only until a pinned release carries a bundle ([#93](https://github.com/GetFelix/ninelives/issues/93)). | Build fails |
| **NineLives' own programs** (init, join, the firewall loader) | This commit, `Cargo.lock`, and the Rust toolchain by exact version in `rust-toolchain.toml`. `images/tools.toml` pins the `rustc`, `cargo` and `rust-std` archives of that version by URL and SHA-256, for each architecture, and the `build` set of the lock pins gcc and the C library the linker needs | Cargo checks each crate's checksum against `Cargo.lock`. The toolchain archives are checked against the SHA-256s in `images/tools.toml`, because rustup does not enforce its signatures. The build runs in the bootstrap container, installs the archives offline and builds with `--locked --offline` ([Building the init](#building-the-init)). A bump checks the published signature once. The join's programs (`nl-join`, `nl-tpm`, `nl-renew`, `nl-form`) build the same way, from `join/Cargo.lock`, and the network service's `nl-network` from `network/Cargo.lock`, and `nl-credentials` and a profile's plugin programs from their own locks with felixd's crates at a pinned commit ([Building the init](#building-the-init)). The firewall loader is the init itself (`init firewall load`). | Build fails |
| **mkosi** | `images/tools.toml`: an exact release, its source archive URL and SHA-256 | SHA-256. mkosi needs only Python's standard library, so it runs from the archive with nothing resolved from PyPI. The version is chosen in #1. | Build fails |
| **Bootstrap container** | `images/tools.toml`: the official Debian 13 slim container image by digest, plus the `bootstrap` set of `images/debian.lock` (python3, `gpgv`, xz-utils, ca-certificates and their dependencies) | The container runtime checks the digest. `scripts/bootstrap.sh` checks each bootstrap `.deb` against the lock's SHA-256 with `sha256sum` before `dpkg` unpacks it, and the lock is then regenerated against the signed archive, which catches drift but not a tampered lock ([Bootstrap](#bootstrap)). | Build fails |
| **Build tools** (`mkfs.erofs`, `veritysetup`, `ukify`, `sbsign`, Clang (the kernel's compiler, [kernel design](kernel.md)), the Sigstore verifier, diffoscope) | mkosi's tools tree, built from the same Debian snapshot and listed in the lock; the Sigstore verifier (cosign, a static binary not in Debian 13), by version and SHA-256 in `images/tools.toml` | As Debian packages *Built so far:* `mkfs.erofs`, `veritysetup`, `ukify`, `systemd-repart` and their dependencies from Debian, in the lock, and diffoscope as the lock's `compare` set. cosign is fetched and hash-checked before it runs. *Not built yet:* `sbsign` and Clang in the image job; the tools are installed straight from the verified store, not through mkosi's tools tree. | Build fails |
| **CI runner** | The `ubuntu-24.04` label for jobs that build what ships, `ubuntu-26.04` for the checks that do not, never `ubuntu-latest`. The image version GitHub reports is recorded in the provenance. | Nothing can verify a hosted runner. The bootstrap container and tools tree keep it to its kernel, its container runtime and the network. *Not built yet:* the runner image version is not recorded in provenance (no provenance yet, [#620](https://github.com/GetFelix/ninelives/issues/620)). | See [Open questions](#open-questions) |
| **Boot splash** | `boot/splash.bmp` and its SHA-256 in `boot/splash.toml`, generated from `docs/brand/mark-dark.svg` | `scripts/brand/splash.py --check` in the Python tests; the build and `check_image.py` compare the file with the recorded hash and the UKI's `.splash` with the file ([The boot splash](#the-boot-splash)) | Build fails |
| **GitHub Actions** | Each by full commit SHA, with the tag in a comment | The workflow checks in [Actions hygiene](#actions-hygiene) (S21, #65) | PR fails |

#### Building the init

The init is built in the bootstrap container, never with rustup on the runner
(`scripts/init-build.sh`, the `init-binary` and `init-rebuild` jobs and their
aarch64 twins). `prepare` installs the `build` set of the lock (gcc and
`libc6-dev`, each `.deb` checked against its SHA-256; rustc links through
`cc`), then `scripts/init_toolchain.py` downloads the three Rust archives and
checks each against its SHA-256 in `images/tools.toml`. It downloads every crate
in `init/Cargo.lock`, `issuer/Cargo.lock` and `join/Cargo.lock` (once each;
a version two of them name must have one checksum) and checks each against the checksum there, so a registry
that served other bytes fails the build. `build` unpacks the archives with their own
installer, lays the crates out as a cargo directory source and runs
`cargo build --release --locked --offline`. It stops unless `rustc` is the
pinned version at the path it installed. `build --issuer` does the same in
`issuer/` for the issuer image's `nl-issuer`, from a copy of `issuer/` and
`join/` at the fixed path `/build`: `ninelives-join` is a path dependency
outside `issuer/`'s workspace, and cargo puts such a dependency's absolute path
into its crate hash and so into every symbol after it, which made two
checkout paths give two binaries.
`build --join` builds `nl-join`, `nl-tpm`, `nl-renew` and `nl-form` in
`join/` the same way, in place, since the join has no path dependency.
Every variant installs the four in `/usr/lib/ninelives` (`tools/image.sh --join DIR`,
which every build but `--fetch-only` needs), the inventory and SBOM list
each with its hash, and `image-compare` holds the two builds' copies to the
same bytes. Only the production variant's services run them
(`images/production/init.toml`); a qemu boot with a test issuer, which
shows them working together, comes with
[#5](https://github.com/GetFelix/ninelives/issues/5). `build --network`
builds `nl-network` in `network/` the same way, into the same directory,
and every variant installs it beside them, with its own inventory and SBOM
entry and the same `image-compare` check; the base `init.toml` runs it as
the `network` and `network-parse` services ([network.md](network.md)),
under their own seccomp profiles (`images/seccomp/network.toml`,
`network-parse.toml`). `/etc/resolv.conf` is a link to
`/run/resolv/resolv.conf`, where the applier writes its lease's DNS
servers (`images/symlinks.toml`). A change under
`join/` runs the x86_64 image jobs, as one under `init/` does.

Two kinds of program are not in every image (`image_common.PROGRAMS`). The
production variant of every profile installs `nl-credentials`, `nl-links` and `nl-figures`
(`PRODUCTION_PROGRAMS`; [credentials.md](credentials.md), [vm-images.md](vm-images.md),
[figures.md](figures.md)),
which only a joined machine runs. A profile may install plugins' programs, which it lists
as `programs` in `images/profiles/<name>.toml`: the compute profile's
`nl-net-bridge`, `nl-guest-dhcp`, `nl-vm-driver`, `nl-storage-local`,
`nl-storage-replicated`, `nl-disk-relay`, `nl-storage-box`, `nl-backup` and `nl-tunnel`.
`prepare --plugins` and `build --plugins [NAME...]` build them with the same
toolchain from each crate's own `Cargo.lock`, into the same directory as the
join's, and from a copy of `system/` and `plugins/` at `/build`, for the
issuer's reason: each has path dependencies outside its workspace. Those locks take felixd's driver crates from git,
which a directory of `.crate` files cannot hold, so `prepare --plugins` has
the pinned cargo, once installed from the checked archives, lay their crates
out (`init_toolchain.py vendor`, `cargo vendor --locked`). Before it runs,
every package of the seven locks must be a crates.io one with a checksum,
which cargo checks each download against, or come from a git source
`images/tools.toml` pins (`[[plugins.git]]`, a repository and a full commit
id, which git checks every object against); the config cargo prints must
replace exactly crates.io and those sources. `build --plugins` is then
offline, with the vendored crates' paths remapped for rustc and for the C
that aws-lc's build script compiles (`-ffile-prefix-map`). The image
installs each in `/usr/lib/ninelives`, with its libraries pinned in the
profile's `executables.toml` or `images/production/`'s, its hash and crate in
the inventory (`programs`) and an SBOM entry. CI builds the production image's in the
init's jobs, for the join's artifact, and the others in `programs-compute` for
`image-compute`. A change to one of their locks or toolchain files runs the
image's jobs or the compute ones. `image-compare` holds the production image's to the
same bytes. The image build B does not build a profile, so it does not hold the
others to them yet.

Builds are native, so each architecture pins its own host archives and builds
for its own target. The two builds of the reproducibility check differ in
checkout path, work directory, job count and clock as before; path prefixes of
the checkout, the crates and the toolchain are remapped to fixed names.

A bump of the toolchain is a pull request that changes the version in
`init/rust-toolchain.toml`, `issuer/rust-toolchain.toml` and the pins in
`images/tools.toml` together:
`scripts/pin_toolchain.py VERSION --work DIR --write` downloads each archive,
requires the published `.sha256` to match, requires the `.asc` signature to
verify against the Rust release key in `images/keys/rust/` (by fingerprint,
as for the Debian keys), and writes them all. The signature is checked only
there; the build checks the hashes the bump wrote. CI fails if the files
name different versions (`scripts/init_toolchain.py check`).

The `init` job (rustfmt, clippy, tests, cargo-deny) still uses rustup. It
produces nothing that ships.

#### Two phases: fetch, then build offline

```mermaid
flowchart LR
    pins["pins in this commit"] --> fetch["fetch: download and verify every input"]
    fetch --> store[("verified store, by SHA-256")]
    store --> build["build: no network"]
    build --> out["outputs"]
    out --> checks["checks"]
    checks --> cmp{"two builds identical?"}
    cmp -->|yes| art["CI artifacts"]
    cmp -->|no| fail["fail, diffoscope report"]
    art -->|"protected v* tag on main"| sign["pinned signing workflow: rebuild twice, sign UKI"]
    sign --> indep{"independent rebuild matches?"}
    indep -->|yes| targets["maintainer signs TUF targets offline"]
```

The fetch phase downloads every input and verifies it as above. Debian
inputs are kept as a partial mirror with the snapshot's own paths, signed
`InRelease` and indexes included, so apt inside mkosi verifies the chain again
from the same signatures. The build phase runs with no network (a network
namespace with only loopback), so the only bytes it can use are ones the fetch
phase verified. A build step that tries to download fails, which is how a
missed pin shows up.

CI keeps the verified store as an artifact (0006), so a later rebuild does not
depend on snapshot.debian.org, kernel.org or GitHub releases staying up.
Decided ([#102](https://github.com/GetFelix/ninelives/issues/102)): the store
is everything the fetch phase leaves in `WORK/store`: the Debian mirror with
its signed `InRelease` files and indexes, the bootstrap step's `.deb`s, mkosi,
kernel-hardening-checker and the components with their signatures. The image
jobs upload it as `image-store-qemu-ARCH` on pushes to main, the builds that
are released; a pull request's store is not kept, since nothing is released
from it. A push whose run a newer push replaced while it waited (ci.yml's
concurrency) keeps none either, so a release tags a main commit whose run
finished. `tools/image.sh --store DIR` seeds a build's work directory with a
kept store, and the fetch phase then reads what the store holds instead of
downloading it: `fetch_image.py`, the bootstrap step and the lock's
regeneration (`image_lock.py generate --mirror`) each check every file against
its pin, its signed index or gpgv exactly as they check a download, so a kept
store is trusted no more than the network. `--offline` runs the fetch phase
with no network, and each image job checks with it that its own store is
enough: the fetch phase again, in a fresh work directory seeded only from the
store, offline (`--fetch-only`). Build B of the reproducibility check still
fetches everything itself, so it keeps testing the fetch. The kernel job keeps
the kernel's source the same way: the tarball and signature its fetch
verified, as `kernel-source` on pushes to main, checked offline from a fresh
directory on every run, and taken by `scripts/kernel_build.sh resolve --source
DIR --offline` ([kernel/README.md](../../kernel/README.md)). The pinned base
container is kept too: `scripts/base_image.py` fetches the index the digest
pins, takes its one linux entry for the architecture, checks that manifest,
its config and its layers against the digests and sizes the index and
manifest name, and writes them as an OCI layout. A refusal the registry
may lift on its own, Docker Hub's rate limit (429), a 408 or 5xx answer, or a
connection dropped or timed out, is tried again after 2, 4, 8 s and so on,
or after the answer's `Retry-After` when that is longer, each wait at most
60 s and all of them
at most 300 s ([#480](https://github.com/GetFelix/ninelives/issues/480));
any other answer fails the job at once, and every blob is still checked
against its digest. The production image jobs
build from that layout (`tools/image.sh --base DIR`, which loads it into the
engine, so the build never pulls the image from the registry), check it again
offline in the store fixture, and keep it as `image-base-qemu-ARCH` on pushes
to main. *Not kept yet:* the kernel job's toolchain packages, which it
installs from snapshot.debian.org, and the container the kernel and init jobs
run in, which the runner pulls by the same digest.

#### Bootstrap

Something has to verify the first signature, and that something is not
covered by it. Here that set is python3 (which runs mkosi and the fetch
script), `gpgv` (which checks `InRelease` and the kernel signature) and apt
(which resolves and unpacks the tools tree). Taken from the runner, they
would be whatever GitHub's image ships that week. So the fetch phase and
mkosi run inside the bootstrap container, pinned by digest, and the runner
supplies only its kernel, container runtime and network. The alternative is
mkosi's `ToolsTree=` with `ToolsTreeSnapshot=` pinned to the lock's
snapshot, which still bootstraps from the runner's python3 and apt; #1
picks one. #1 took the container, because it removes the runner's userland
entirely.

The container is Debian's official 13 slim image, by digest. It has bash,
dpkg, `sha256sum` and apt's download helper, and nothing else the fetch phase
needs. `scripts/bootstrap.sh` adds the rest, with no network resolution:

1. It reads the `bootstrap` set of `images/debian.lock`: the closure of the
   roots in `images/tools.toml` (python3, `gpgv`, xz-utils, ca-certificates),
   by name, version and SHA-256.
2. It downloads each `.deb` that the container does not already have from
   the pinned snapshot over plain http, and compares its SHA-256 with the
   lock using `sha256sum`. One mismatch stops the run before `dpkg` sees
   any of them.
3. `dpkg -i` runs on all of them. A Pre-Depends is checked when the
   dependent is unpacked, so python3 is refused until python3-minimal is
   configured, while dpkg carries on with the rest. The script calls dpkg
   again with what is left, as long as that set keeps shrinking, and fails
   when a call gets nowhere. It then checks that each package is installed
   at the locked version.

A package the container already has is left as it is: the digest vouches for
it. The bootstrap hashes are a reviewed pin, like the rest of the lock: nothing
checks them before the packages run. The fetch phase then regenerates the lock
from the signed `InRelease` files and fails on any difference. That runs on
the python3 and `gpgv` just installed, so it cannot vouch for itself. It
catches honest drift between the lock and the archive, not a tampered lock or
a tampered package that the lock names. The build phase still fails if the bootstrap upgraded a package
the container had, purges what it added beyond the locked tools, reinstalls
the tools from the verified store and checks that the installed set is the
container's plus the locked tools.

The trust root left is the base image's digest. The official `debian` image
is built from tarballs made by
[debuerreotype](https://github.com/debuerreotype/debuerreotype), whose stated
aim is reproducible rootfs builds from point-in-time snapshots of
snapshot.debian.org, in
[docker-debian-artifacts](https://github.com/debuerreotype/docker-debian-artifacts).
That makes the digest an input that can be rebuilt and compared, not one to
take on faith. This build does not do that rebuild itself. Building our own bootstrap container from the snapshot would
add a second image to pin and would itself need a container to run in, so it
would move the root without removing it.

The container has no git. The commit and its timestamp come from CI's
workflow context, or from the git of the host that runs `tools/image.sh`, and
reach the build as `COMMIT` and `SOURCE_DATE_EPOCH`.

#### Tarballs against tags

The xz backdoor (CVE-2024-3094) was only in the release tarballs, not in git,
and a backdoored tarball builds reproducibly
([Freund](https://www.openwall.com/lists/oss-security/2024/03/29/4)). Two
builds and an independent rebuild would all have matched. Where an upstream
publishes both, the bump job compares the tarball with the signed git tag and
fails on any difference it cannot explain: the kernel tarball against
`git archive` of the stable tag, and Felix's and felixd's source archives
against their tags. A component's source archive is pinned in
`images/components.toml` as an optional `[component.source_archive]`: GitHub's
archive of the `v<version>` tag, its SHA-256, and the full commit the tag
named when it was compared. `check_components.py` requires the URL to be that
tag's archive in the component's own repository, so a version bump that
leaves the old archive fails, and refuses a change that drops the table.
`bump_component.py` makes the comparison and writes the pin, on each bump of a
component that has one and with `--pin-source` for the version already pinned.
Debian's packages are out of reach this way; for them
NineLives relies on Debian's own reproducible builds and keeps the exposure
small: every network-facing binary (Felix, felixd, the time and DHCP
clients) has its `DT_NEEDED` libraries listed in `images/executables.toml`,
and a new one fails the build. xz reached sshd through a library sshd did not
need.

### Building the root

1. mkosi installs exactly the packages in `images/packages.toml` from the
   mirror, unprivileged, in a user namespace ([Build environment](#build-environment)).
   Debian's maintainer scripts run here, inside the build sandbox. That is code from Debian running on the
   runner, accepted with Debian (T36); the checks below catch what it leaves
   behind.
2. Felix's and felixd's archives are unpacked from the verified store. Only
   the members their release documents are taken (for felixd, the
   [contract](../felixd-contract.md#the-release)), and the unpack refuses
   links, device nodes, absolute paths and `..`. Each binary is installed
   at a fixed path, owner 0:0, mode 0555.
3. NineLives' programs, the init's config (`/usr/lib/ninelives/init.toml`),
   its compiled seccomp filters ([Service profiles](#service-profiles)),
   `/etc/passwd` and `/etc/group` from `images/users.toml`, and the files in
   `rootfs/` are added. *Built so far:* the init and its config (from
   `images/init.toml`), `passwd`, `group`, `os-release` and
   `nsswitch.conf`, and the filters the init loads, which the installed
   init compiles from the installed config with `init filters` into
   `/usr/lib/ninelives/filters/` (init.md, "Filters compiled at build
   time"). `rootfs/` has no files to copy.
4. Every package that is installed has to be in `images/packages.toml` or in
   `rootfs/removals.toml`, which gives each removal a reason; a package in
   neither fails the build, so a new dependency is never dropped silently.
   Packages Debian marks essential but the image does not need (the shells,
   `perl-base`, `dpkg`, `apt`, `login`, `passwd` and the like) are removed.
   The inventory and each file's origin are recorded first, from the
   verified `.deb` files themselves: the SHA-256 of every member of each
   package's data archive. dpkg's database is then deleted. Its recorded
   checksums are MD5 and are not used.
5. The tree is normalised: owner 0:0 for everything, no write bits, no
   extended attributes, timestamps clamped to `SOURCE_DATE_EPOCH`.
6. `mkfs.erofs` writes the root uncompressed, with extended attributes off,
   `veritysetup format` writes the hash tree with a salt derived from the
   commit, the UKI is assembled, and `systemd-repart` writes the GPT with
   partition UUIDs derived from a fixed seed in the config.

Variants: one config builds `production`, `development` (adds a serial console
shell as an unprivileged service, S1) and `test` (adds the init design's
inspector and fault hooks). Each has its own name in the file name and in
`os-release` (`VARIANT_ID`), so S22's "production refuses a development
image" has something to read. Only `production` is published. The
production image appends `images/production/` to `images/init.toml` the
same way the others append theirs: the first-boot join (`nl-join`, phase
2, `first_boot`, its own uid `join`; [join design](join.md), #5), which
only a machine that joins a cluster runs, and after it the services the
join's role and values start (#6): `nl-tpm`, the renewal helpers, the
control plane and `nl-form` on core machines (`nl-form` once, at a uid of
its own, `form`, reaching only the bootstrap listener on loopback;
[formation](formation.md#the-cluster-tenant)), the broker on core and
storage machines, as `broker` on core and its role variant `broker-storage`
on storage, one program at one account with each role's own settings and
ports ([formation](formation.md#a-brokers-own-address), [init
design](init.md#role-variants)), and felixd on every role ([init design](init.md#programs-it-starts)). Booted as built, with an
all-zero config partition, the join exits 78 and the machine is
`degraded`; `boot_image.py` accepts that state only after that exit, and
only when no service that needs the join has started. *Built so
far:* `production`, `test` for both architectures (`NL_VARIANT=test`) and
`development` for both (`NL_VARIANT=development`). The test
image's init is the same source built with the `test-image` feature, which
adds `init probe`, a program its test services run; `images/test/` holds
those services (appended to `images/init.toml`, which may only gain
`[[service]]` tables), their users and the allow-all seccomp program they
name, behind which each launcher still puts the rules every service's
filter keeps (init.md, "The config"), the reviewed kernel config for the build's architecture at `/usr/lib/ninelives/test/kernel.config` (kernel.md, K4), `kernel/policy.toml`'s sysctls for that architecture at `/usr/lib/ninelives/test/sysctl.conf` (K6), and the inspector `nl-inspect`, the one service in the `nl-inspect` group, which checks I2, I19 and the launchers' OOM score from `/proc` (init.md, "Test plan"). The image check runs the image's own init with `init probe exit 0`:
it must exit 0 in the test image and give the usage line in any other, so
a production image cannot ship the test build. The `image-test` job builds
it and `boot-test` boots it (`boot_image.py --services`), and
`image-test-aarch64` and `boot-test-aarch64` do the same for aarch64.
`fault-test` boots a writable copy of it twice per fault, a power cut
during shutdown, a power-off, a power-off once `probe-fill` has filled
its quota and one after a records flood and `probe-flood`'s 48 MiB of
output, a panic in PID 1, a hang of its loop that the watchdog must
reset, a shutdown whose `syncfs` and `sync` are skipped and a drop of
PID 1's that fails at its last step, each picked by
a read-only second disk (the fault switch), and checks what the next boot
reads of the previous one, `probe-writer`'s unsynced block included (`fault_image.py`, init.md "Test plan"; x86_64, and daily). The
test build's first fault hook is PID 1's own (I17): after the drop and again
after its seccomp filter loads, it tries `setresuid(0, 0, 0)`, `setresuid` to
the first service's uid and a bind `mount`, and records each refusal;
`boot_image.py --services` fails unless all six are refused with the
expected errors and the boot goes on. The second is each launcher's (I20):
from its own sandbox, before it reports `up`, it tries `ptrace` and
`prlimit64` and `sched_setaffinity` on PID 1, a bind `mount`,
`setresuid(0, 0, 0)` and a raw packet socket, and PID 1 records what each
got; `boot_image.py --services` fails unless every test service's launcher
had all six refused with `EPERM`. The same message carries the launcher's
read-back after its drop, which PID 1 records as `launcher drop`: the
check wants the service's ids, no groups, every capability set empty, the
launcher's securebits, `no_new_privs` and not dumpable. The third checks a launcher's own checks
on `start`: PID 1 sends a throwaway launcher a `start` with an unlisted
name, with `LD_PRELOAD`, and with a value that is not printable ASCII, and
`boot_image.py --services` fails unless each launcher exits 1 without
answering. The development image is the
production build and init with `images/development/` appended the same way:
one service, `nl-shell`, runs `dash -i` as the init's one `console` service
(init.md, "The config") at its own uid, in group `nl-stop` so it can write
the init's request FIFO (`printf p` powers off, `printf r` reboots), with no
capabilities, an allow-all seccomp program behind the same rules, and Landlock that lets it read
the root, run what is under `/usr` and write only `/tmp` and the FIFO. Its
`packages.toml` and `executables.toml` keep `dash`, which the other variants
remove, and mark it `shell = true`: the image check lets a marked shell
through only in a development image, and `image_common` refuses the mark,
and a `console` service, in any other. The `image-development` job builds
it and `boot-development` boots it (`boot_image.py --shell`): once the
prompt is on the serial console the test types the power-off request at it,
and the init must take it as an ordered stop and power the machine off;
`image-development-aarch64` and `boot-development-aarch64` do the same for
aarch64. The issuer image (`NL_VARIANT=issuer`) is an issuer machine's
([issuer design](issuer.md#where-it-runs)): the production build and init,
`nl-issuer` at `/usr/lib/ninelives/nl-issuer`, `nl-people` at
`/usr/lib/ninelives/nl-people`, and `images/issuer/` appended the same way.
The issuer's two services run as one user, `nl-issuer`: `nl-issuer`
(`nl-issuer provision`, `once`, phase 2, the `config_partition` service of
`ninelives-config`) and `nl-issuer-serve` (`nl-issuer serve` on TCP 7443,
phase 3, `state_of` the first; init.md, "Serving the provisioned state").
`nl-people`'s two run as another, `nl-people` (uid 1202), the same way:
`nl-people` (`nl-people provision`, `once`, phase 2, the
`config_partition` service of `ninelives-people`, `state_dir = "people"`)
and `nl-people-serve` (`nl-people serve` on TCP 7444, phase 3, `state_of
= "nl-people"`; [issuer design](issuer.md#nl-people-beside-the-issuer)).
Its disk has one more partition than the others: `ninelives-people`, 1 MiB
of zeros, after the config partition (the layout above). A variant's `init.toml` holds only services, so the build writes
the machine's fixed role, `role = "issuer"`, into the base config's
`[machine]` table itself (`image_common.fix_issuer_role`; init.md, "A
fixed role"). Its `executables.toml` adds `nl-issuer` and `nl-people`
with their shared libraries pinned, and the four services' seccomp program
is allow-all behind the same rules, until `nl-issuer` has a seccomp profile
of its own ([#272](https://github.com/GetFelix/ninelives/issues/272));
`nl-people` is built from the same crate with the same calls, so it takes
the same program and gets its profile with it. `scripts/init-build.sh build
--issuer` builds `nl-issuer` and `nl-people` in the `init-binary` job with
the init's pinned toolchain and the crates of `issuer/Cargo.lock`, which
`prepare` now fetches and checks with the init's; `tools/image.sh --issuer
FILE` installs FILE and the `nl-people` beside it, and the inventory and
SBOM list both. The `image-issuer` job builds the image and `boot-issuer`
boots it (`boot_image.py --issuer`) from a copy with the test ceremony's
request on each provisioning partition: the init must open each partition
for its own service, `nl-issuer provision` and `nl-people provision` must
each exit 75 and be started again, neither serving service may start, and
the power button must power the machine off. With the hypervisor's clock
(chrony on `/dev/ptp0`), each must also show its own block on the console,
under its own header; without it, provisioning waits at the clock (exit
75, "not synchronized yet") before it reads the partition, and no block
can show. A second boot attaches the host's voucher for its RTC
([init.md](init.md#the-hosts-clock-without-kvm)), so under TCG too each
must show its block. `image-issuer-aarch64` and `boot-issuer-aarch64` do
the same on aarch64. `init-rebuild` builds `nl-issuer` and `nl-people` a
second time and `image-compare` requires each pair to be identical, as for
the init
([Reproducibility](#reproducibility)); the issuer image itself is not built
twice, since its root is the production root, which `image-compare`
already checks, plus `nl-issuer`, `nl-people` and files from the commit. *Not built
yet:* chrony and the other fault hooks
([#98](https://github.com/GetFelix/ninelives/issues/98)).

### Reproducibility

*Built so far:* `SOURCE_DATE_EPOCH` from the commit, fixed UUID and verity seeds, a salt derived from the commit, a check that every file's time is `SOURCE_DATE_EPOCH`, and the two-build comparison below: the `image-rebuild` and `image-compare` jobs, part of `CI ok`. *Not built yet:* the independent rebuild on other hardware (first published image); the provenance ([#620](https://github.com/GetFelix/ninelives/issues/620)).

S5 asks for the same bytes from the same commit, on a clean runner, with a
different build path and time.

**Time.** `SOURCE_DATE_EPOCH` is the commit time of the commit being built
(`git log -1 --format=%ct`). mkosi passes it to every tool. Every timestamp in
every output, filesystem, archive, SBOM and UKI is that value or derived from
it. The build fails if any file's modification time in the root differs from
it.

**Everything else that varies.** The kernel build sets
`KBUILD_BUILD_TIMESTAMP`, `KBUILD_BUILD_USER`, `KBUILD_BUILD_HOST` and
`-ffile-prefix-map`. With no loadable modules there is no per-build module
signing key. randstruct is off, as in the
[kernel design](kernel.md): for a public image its layout is public anyway,
because anyone can read it out of the published kernel. Any other build-time
randomness in a hardening option is fixed or the option is off, and each is
listed with the other hardening exceptions in `kernel/` (S2). Rust builds use
`--remap-path-prefix`, `--locked` and `--offline`. UUIDs, the verity salt and
any other value a tool would pick at random come from fixed seeds in the
config or from the commit.

**How two builds are compared.** On a pull request, CI runs build A on one
runner, using caches (the kernel build is cached by version, config and
toolchain lock). The release workflow uses no cache in either build: a
poisoned Actions cache can backdoor a build that still carries valid
provenance ([Khan](https://adnanthekhan.com/2024/05/06/the-monsters-in-your-build-cache-github-actions-cache-poisoning/)). Build B
runs on a fresh runner with no cache of any kind, fetches every input itself
rather than reusing A's store, and varies what should not matter: a different
build path, user name, umask, time zone, locale and CPU count. Each build
writes `SHA256SUMS` over its outputs. The comparison job checks the two files
are identical and that each line is true of the file next to it, so a stale
`SHA256SUMS` cannot pass. On a mismatch it runs diffoscope on the differing
outputs, uploads the report as `image-reproducibility-report` and fails.
Partitions of a differing disk are also hashed one by one, so the report
starts from the partition that differs. Nothing retries. Before the real
comparison the job changes one byte in a copy of build A's root filesystem
and requires that to be reported with a diffoscope report, so a comparison
that cannot fail does not pass quietly.

*What the slice does:* three builds run twice, each on its own runner, for each architecture (the aarch64 jobs are the same with `-aarch64` added and run on arm runners, except the kernel, which both architectures build on x86_64).

| Build A | Build B | What B changes |
|---|---|---|
| `kernel` (x86_64) | `kernel-rebuild` | the work path, one job against the runner's four, the clock 400 days ahead for the build step |
| `init-binary` | `init-rebuild` | the checkout path, `CARGO_HOME`, one cargo job, the clock 400 days ahead for cargo and its build scripts (rustc hangs under libfaketime, so it runs at the real time); for the init and for `nl-issuer` |
| `image` | `image-rebuild` | the checkout, work and output paths, `USER`, `LOGNAME` and `HOME`, `TZ=Pacific/Kiritimati`, one CPU (`taskset`) against four, the clock 400 days ahead for mkosi, the tools it runs and the root's package install |

No job in the table shares a cache, a store or a runner with its partner.
`image-rebuild` takes only the `kernel-qemu-x86_64-rebuild` and
`init-x86_64-rebuild` artifacts, never build A's, so a compromised kernel or
init runner reaches only one of the two image builds. `image-compare` takes the
image, kernel, init and `nl-issuer` of both, checks that the two image uploads,
the two init uploads and the two `nl-issuer` uploads have different artifact IDs
so that a build is never compared with itself, and requires identical
`SHA256SUMS` plus identical kernel image (`bzImage`, aarch64 `Image`),
`System.map`, `.config`, init binary and `nl-issuer`. Both `SHA256SUMS` must name each of the
nine outputs (`.raw`, `.root.erofs`, `.root.verity`, `.roothash`, `.efi`,
`.inventory.json`, `.files.json`, `.origins.json`, `.spdx.json`), so two empty files cannot
match.

The clock is moved with libfaketime, the `faketime` set of
`images/debian.lock`: `scripts/faketime_lib.py` unpacks the SHA-256-checked
`.deb` and the build preloads the library; it is never installed. It is applied
after the fetch phase (TLS certificates and signatures are checked at the real
time), and `scripts/faketime.sh` stops the build unless a direct child that
loads the library sees the offset. Only processes that load it are moved: a
static binary, or a program run in a chroot that lacks the library, still sees
the real time. mkosi 27.1 rebuilds the environment of every command it starts,
so the rebuild passes `LD_PRELOAD` and `FAKETIME` to it with `--environment`,
and puts the library at `/usr/lib/ninelives-faketime/` in mkosi's sandbox (the
sandbox tree) and in the root (a skeleton tree, copied in before the install).
apt, dpkg and the maintainer scripts then run at the moved clock. The first
build gets none of this. `rootfs/probe-clock.chroot` runs inside the root after
the install, compares its clock with the real one and fails the build unless
it is the asked-for number of days ahead (0 in the first build).
`image_stage.py` deletes the library directory before anything else and stops
if a `libfaketime` is left anywhere; `check_image.py` fails a sealed root that
holds one, on top of I3's origin check: by its name or directory, or as an
ELF file that carries its soname or its `FAKETIME_NO_CACHE` setting, so a
renamed copy is caught too. Decided (#113): the maintainer scripts get no
probe of their own. dpkg starts them in the root with the environment apt
gave it, which is the one mkosi gives every command, so they see what
`probe-clock.chroot` sees; a probe package would be one more package
installed and taken out of the root in every build, only to repeat that. SOURCE_DATE_EPOCH and the commit time, not the clock, give every
timestamp, so an output that depended on the clock would differ.

The build runs as an unprivileged user, so the second build varies that user's
uid (2345, not 1000) as well as its name. The umask (`022`) and locale (`LC_ALL=C`) are
pinned by the build scripts, not varied: the caller's values do not reach the
build, and nothing proves more than that. The kernel and init jobs run in
the pinned container, so the runner supplies only its kernel and container
runtime.

A red `image-compare` must not be cleared by running it again: a retry would hide
the nondeterminism it found, so a mismatch is fixed in a commit.

diffoscope is the `compare` set of `images/debian.lock` (with the readers it
calls for the disk, erofs and PE files), installed in the pinned container by
`scripts/image-compare.sh` from the verified store, never from the runner or
PyPI. A diffoscope that does not report the differences (any exit status but 1
on files that differ) fails the job. `ukify`, `systemd-repart`, `mkfs.erofs`
and `veritysetup` come out byte-identical under these variations. Each is given
its time, UUID, salt or seed explicitly ([Building the root](#building-the-root),
step 6).

**What is compared**, and must be identical: the raw disk image, each
partition image, the unsigned UKI, the root hash, the inventory, the file
manifest and the SBOM. Cloud formats (M5) are compared the same way.

**What may differ:** only things that describe the run rather than the image:
build logs, timings, and the provenance attestation, which records which
runner and which workflow run produced the bytes. Signatures are added after
the comparison and are not part of it (S5). A cloud format that embeds a
creation time or a random identifier (a VHD footer has both) gets them from
`SOURCE_DATE_EPOCH` and a fixed value; if a format cannot, the fields that may
differ are listed here by offset, and the comparison masks only those.

A signed UKI is not detached: Secure Boot needs the Authenticode signature
embedded in the PE file, which S5 allows. The signer signs the Authenticode
digest of the compared, unsigned UKI, and that digest excludes the signature.
Anyone who rebuilds checks that the published signed UKI's Authenticode
digest equals their unsigned UKI's. Stripping the signature is not relied
on to give back the exact bytes.

**What two builds prove.** Two builds on GitHub share GitHub, the runner
image, the snapshot and the pinned tools, and each build's kernel, init and
image come from different runners. They prove the build is deterministic under
the variations above, and that one compromised kernel, init or image runner
cannot change both builds' bytes. They do not prove it is honest: a compromise common to both,
GitHub, the runner image, the snapshot or a pinned tool, builds the same bad
bytes twice and passes (T39), and neither does a compromised `image-compare` runner, which passes any pair, or a compromised `kernel-changes` runner, which supplies the epoch and can skip the jobs. What catches a compromised builder is an independent
rebuild on other hardware, outside GitHub, that fetches every input itself
from the pins and must produce the same `SHA256SUMS`. From the first
published image the maintainer signs a release's update metadata only after
that rebuild matches ([Signing](#signing)), which is what S23 asks of
components, applied to the image. Who runs it is an
[open question](#open-questions).

**Provenance.** SLSA Build L3 needs a build platform that keeps runs apart and
keeps the provenance key away from build steps
([SLSA levels](https://slsa.dev/spec/v1.1/levels)). GitHub artifact
attestations from a reusable workflow reach it, and are what the release
uses. slsa-github-generator is not used: it has been unmaintained since
February 2025. Provenance says where bytes came from. It is not why a machine
trusts them.

### Build environment

The container image is the digest-pinned Debian one. Nothing runs with
`--privileged`, extra capabilities or devices. `tools/image.sh`, which CI runs
too, starts two containers from it:

1. **Fetch**, as the container's root, with the engine's default seccomp
   profile and masked `/proc`. It downloads and verifies the inputs (with the
   network), installs the locked bootstrap and build tools, whose maintainer
   scripts run here, and prepares the build user. Its result is committed.
2. **Build**, from that result, as an unprivileged user (`nlbuild`, uid 1000,
   or `NL_BUILD_UID`), never root. mkosi and Debian's maintainer scripts for
   the root, staging, `mkfs.erofs`, `veritysetup`, `ukify`, `systemd-repart` and
   every check run here, in a user namespace of its own and a network
   namespace holding only loopback.

mkosi sees an ordinary user and uses its single-user mode (since v25): files in
the tree are owned by that user, and a `chown` to another owner by a
maintainer script is suppressed. This costs nothing in the image, because
`mkfs.erofs --all-root` sets every owner to 0:0 and the checks read the owners
back from the erofs.

Only the second container gets relaxed settings, because a container engine's
default seccomp profile blocks creating a user namespace and its masked
`/proc` paths block mounting a fresh `/proc` in one, which mkosi's sandbox does:
seccomp and AppArmor off and `/proc` unmasked (`--security-opt
seccomp=unconfined`, `apparmor=unconfined`, `systempaths=unconfined`; podman's
`unmask=ALL`). Its user is not root and has no capabilities in the container;
it gets them only inside the user namespace it makes, over that namespace. A
root process with a writable `/proc/sys` could set `kernel.core_pattern` and
reach the host, which is why the root phase does not get these settings. The
Ubuntu 24.04 runner also restricts user namespaces with AppArmor, a setting of
the host that a container cannot change, so the image jobs run on the runner
itself, set `kernel.apparmor_restrict_unprivileged_userns=0` and start the
containers through `tools/image.sh` instead of as the job's container.

Nothing in the build or the checks needs root or a mount. The checks read the
root through `scripts/erofs_read.py`, which parses the erofs format (the
superblock, compact and extended inodes, plain and inline data, directories
and extended attributes), so a setuid bit, an owner, a timestamp or an
extended attribute is seen as the image stores it. The number of distinct inodes
it walks must equal the superblock's count, so an inode it missed fails the
build, and an incompatible feature bit it does not implement is refused. An extraction by
`fsck.erofs --extract` as an unprivileged user would lose the owners and the
attributes, and a mount needs root. The reader refuses compressed or
chunk-based inodes, which the build never writes. `fsck.erofs` also runs on the
image as an independent structural check, and `veritysetup verify` works on
files, with no device-mapper.

### Checks

Each check runs on what boots: the erofs image hashed into dm-verity and the
UKI, read back by the checker, not the staging directory they were made from.
The checker reads the erofs itself, without mounting it.
A tool between the two that changed an owner or a mode would otherwise pass.
Each check fails the build on any violation. Each allowlist lives in
`images/`, and every entry gives the requirement or component it serves.

| Check | Rule | Requirement |
|---|---|---|
| No setuid or setgid | No inode has `S_ISUID` or `S_ISGID`, files and directories alike. No exceptions. | S24 |
| No file capabilities | No inode has any extended attribute: no `security.capability`, no ACL, no `security.*`, `trusted.*` or `user.*`. The root is written with extended attributes off, and the check confirms none got through. | S24 |
| No root-owned writable files | Every inode is owned by 0:0 and has no write bit for anyone. Nothing on a read-only root needs one, and a write bit would matter the day something remounted it. Mount points (`/proc`, `/sys`, `/dev`, `/run`, `/tmp`, `data_mount`) are 0555; their run-time mode comes from the mount. | S3, S24 |
| No world-writable files | Implied by the previous rule, checked on its own so the failure names it. | S3 |
| No special files or stray links | No device nodes, FIFOs or sockets (devtmpfs provides `/dev`). A symlink may point outside the root only if it is listed, with the reason (`/etc/resolv.conf` to `/run/resolv/resolv.conf`); a link from the root into writable storage lets a writer redirect a path the root vouches for. | S3 |
| Only allowed users and groups | `/etc/passwd` and `/etc/group` hold exactly the entries in `images/users.toml`, with fixed numbers that match every `uid` and `gid` in the init's config: `init check` compares the config with the sealed root's two files, and refuses a service without its user and an account no service runs as ([init design](init.md#the-config)). uid 0 has one entry, `root`, which exists only to name the owner of the files. `init` (900) is the user PID 1 drops to; the init's constants must match it, and a test checks that. The group `nl-stop` (901) owns the init's request FIFO and has no members but the development image's console shell; the init's `STOP_GID` must match it, and a test checks that too, and `init check` refuses gid 901 for any service but the `console` one. The group `nl-inspect` (902) is the one `/proc` lets see every process; it has no members in production, the init's `INSPECT_GID` must match it, and a test checks that as well. No entry has a password, a shell other than `/usr/sbin/nologin`, or a home directory that exists. `/etc/shadow` and `/etc/gshadow` hold only locked entries. A child pool's uids ([0017](../decisions/0017-jailed-child-pools.md)) have no lines in `/etc/passwd`: `users.toml` reserves them as a `[[uid_range]]` with the pool's numbers, its group `<service>-pool` and the requirement it serves, and the check refuses a range with no pool or a pool with no range, ranges that overlap, and a named user inside one. | S6, S24 |
| No shells or interpreters | Every regular file with an execute bit, every ELF file and every shared library is in `images/executables.toml`, with its package or component. A file starting with `#!` is never allowed. The production list holds no shell or interpreter: no `sh`, `bash`, `dash`, `busybox`, `perl`, `python`, `awk`, `lua`, `tclsh` or the like, and a second check refuses those names whatever list they are added to. The development variant's list adds one shell, named, for the serial console. The dynamic loader is listed: it cannot load code from the `noexec` data partition, because the kernel refuses executable mappings of files there. | S1 |
| No kernel modules | No file under `/lib/modules` or `/usr/lib/modules`, and no file named `*.ko`, `*.ko.xz`, `*.ko.zst` or `*.ko.gz`, anywhere. The kernel has no module support (0007) and every driver is built in, so a module is never needed, not even one of the pinned kernel's own. Checked by name because a compressed module is neither ELF nor executable, so the executables check would not see it. ([#49](https://github.com/GetFelix/ninelives/issues/49)) | S2, 0001 |
| Time client config | `/etc/chrony/chrony.conf`, from `images/chrony.conf`, holds `user time` (chronyd stops at start if `/etc/passwd` lacks its account, which Debian builds in as `_chrony`), `rtcsync` (chrony clears the kernel's `STA_UNSYNC` only with it, and the join reads that flag), `makestep 1 3`, `maxchange 1000 1 2` and `maxslewrate 500` (PID 1's clock policy), `port 0`, `cmdport 0` and `bindcmdaddress /` (no listener), each once; no `server`, `pool` or `peer` without `nts`, and no `include`, `confdir` or `sourcedir`, so the file is the whole config and no unauthenticated source can move the clock (`check_chrony`, [#59](https://github.com/GetFelix/ninelives/issues/59)) | S15, S7 |
| ELF hygiene | No ELF has an executable stack or a segment that is both writable and executable. | S2 |
| Package allowlist | The installed set equals `images/packages.toml` exactly: a package pulled in by a dependency and not listed fails, and so does a listed one that is missing. Each version and hash equals the lock. No package manager, compiler or SSH server is installed, whatever the list says. | S1, S4 |
| Every file has an origin | Every file in the root is accounted for: by a member of a verified `.deb` with the same SHA-256, by a component's archive, by `rootfs/` in this commit, or by a short list of files the build generates (`/etc/passwd`, `/etc/group`, `init.toml`, the seccomp filters, `ld.so.cache`, the CA bundle, the inventory). Anything else fails. | S4 |
| Components match the manifest | Each Felix and felixd binary in the root has the hash of the member in the verified archive. | S4 |
| No secrets | No file holds a private key, a token in a known format, or a test credential the S8 test plants. The one exception is a key a Debian package publishes, such as GnuTLS's self-test keys: `images/public-keys.toml` lists the file, its package and how many it holds, and the file must be that package's own, unchanged. | S8 |
| Data filesystem | The data partition holds the ext4 filesystem the build writes: exactly the [listed features](data.md#the-filesystem), clean and never mounted, `remount-ro` on errors, no default mount options, 256-byte inodes, a project quota inode, the derived label, UUID, hash seed and times, and exactly `data_mib` MiB. No filesystem tool (`mke2fs`, `e2fsck`, `resize2fs`, `tune2fs`, `debugfs` and the like) is in the root, whatever list names it. | S3, data design |
| Boot splash | The UKI's `.splash` section is `boot/splash.bmp` byte for byte, that file has the SHA-256, size and format `boot/splash.toml` records, and it fits a 640 by 480 display ([The boot splash](#the-boot-splash)). | brand |
| Kernel command line | The UKI's command line equals the expected string for its target, its root hash is the root partition's in this image, it holds every word the kernel's `policy.toml` requires, and none it forbids. | S13, S17 |
| ESP contents | The ESP holds exactly the expected UKI files and nothing else, and its FAT has 512-byte sectors like the disk. Firmware ignores a FAT with other sectors, so the machine would boot nothing. | S13 |
| Shared libraries of network daemons | Each network-facing binary's `DT_NEEDED` set equals its entry in `images/executables.toml`. | S4 |
| erofs structure | `fsck.erofs` passes on the root image, and `scripts/erofs_read.py` can read every inode. | S13 |
| Verity | `veritysetup verify` passes for the root against its hash tree and the root hash in the UKI. | S13 |
| Kernel config | kernel-hardening-checker passes with the listed exceptions, and `CONFIG_MODULES` is off (0007). The image job fetches the tarball pinned in `images/tools.toml` with the build inputs and runs it on the `.config` of the kernel artifact the image was built from, with the kernel job's policy and exceptions (`scripts/image_hardening.py`). The artifact's `bzImage` is what the UKI holds, and its `.config` hash is in the inventory. | S2 |
| Init config | `init check` passes on the image's `init.toml`. The image's own init, `/usr/lib/ninelives/init` read from the sealed root, runs `init check` on the sealed root's `/usr/lib/ninelives/init.toml`, `/etc/passwd` and `/etc/group`, so the config that boots is checked by the binary that reads it ([#97](https://github.com/GetFelix/ninelives/issues/97)). Run as anything but PID 1 the binary only parses the file. The init job's tests also run it on `images/init.toml`, and "Every file has an origin" holds the image's copy to that file's hash. | init design |
| Compiled filters | The files in `/usr/lib/ninelives/filters/` are exactly what the image's own init writes with `init filters` from the sealed root's `init.toml`, byte for byte, and no others ([#370](https://github.com/GetFelix/ninelives/issues/370)). The init's boot check reads each program's shape and what its compiler always writes; this holds the rest of each file to the config that boots. | init design, S2 |
| Actions hygiene | The workflow checks in [Actions hygiene](#actions-hygiene). | S21 |
| Size budget | Each output is within `images/budget.toml`: the root partition, the UKI, the ESP's contents and the raw image. The budget is set from the first M0 build with a margin, the build warns at 90%, and raising it is a reviewed change that says why. Every pull request reports the size change: each image job records the size of every output it names in `SHA256SUMS`, and the `sizes` job writes a table to the job summary comparing them with the newest build of the target branch that has a record (`scripts/image_sizes.py`, [#103](https://github.com/GetFelix/ninelives/issues/103)). The report never fails a pull request; the budget does. | S1 |

The other half of [#49](https://github.com/GetFelix/ninelives/issues/49),
keeping the image on standard system calls, needs no list of its own.
Decided: the allowlist is the services' seccomp profiles, kept in the
repository once they exist, compiled at image build and checked against
the recorded syscall trace ([init design](init.md#the-config)). A second list would
have to agree with them and could drift. A change to a profile is reviewed
as an API change: its pull request names each call added, which program
makes it and why. The trace that records the calls is the kernel design's
five-minute run under every real profile, built with the profiles in M1.

Every check above runs in CI; Actions hygiene is `scripts/check_workflows.py`
in the `lint` job ([#65](https://github.com/GetFelix/ninelives/issues/65)). The pull request check
that a pin change touches nothing else (I12) is `scripts/check_pins.py` in the
python job ([#101](https://github.com/GetFelix/ninelives/issues/101)). The size budget in
`images/budget.toml` was set from the first build plus 20%. The UKI and ESP
limits were raised by the splash's 691,254 bytes plus 20% when the splash was
added, and the aarch64 root's for felixd 0.2.0-preview.3. The ESP check also
requires the UKI to hold exactly the sections the build writes and the kernel
of the same run, and the partition check requires the design's sizes and an
all-zero config partition, and the data filesystem check reads the built
image's superblock.

Each check has a test that seeds one violation into a small fixture image and
watches the check fail ([Test plan](#test-plan)).

### Service profiles

*Not built yet:* there are no service profiles until the init has a config ([#48](https://github.com/GetFelix/ninelives/issues/48)).

How profiles are written, reviewed and tested is the
[init design](init.md)'s. The build's part: each service's reviewed policy
file in `rootfs/` is compiled to BPF deterministically, and the compiled file
is what `init.toml` names. The init never compiles a filter.

### Signing

Signing starts in M3 (S13, #9). Before M3 no image is signed and none is
published (threat model, [Boot integrity](../threat-model.md#boot-integrity)).

**Two trust paths.** Firmware decides what boots; the updater decides what is
installed. They use different keys, held differently.

- The **image key**, a Secure Boot `db` key, signs the UKI's Authenticode
  digest. That one signature covers the kernel, its command line and the
  verity root hash, so the whole root. The firmware's key database holds
  only NineLives keys (S13), so nothing signed by another vendor boots.
- The **PCR policy key** signs the UKI's expected PCR 11 values. It is used
  offline at the targets ceremony, after the independent rebuild matches,
  and CI never holds it. A UKI signed by the pipeline alone boots but cannot
  unseal credentials ([Rollback](#rollback)).
- **Update metadata** follows TUF
  ([specification](https://theupdateframework.github.io/specification/latest/)).
  Machines trust a NineLives-owned TUF root, not "signed by this GitHub
  repository". The root role has a threshold (proposed: 2 of 3 hardware
  keys, kept offline). The targets key is separate from the root keys and
  also offline. The targets role, which lists each release's digests and the
  minimum version, is signed by the maintainer only after the independent
  rebuild matches ([Reproducibility](#reproducibility)). The snapshot and
  timestamp keys are online, held in the release job's protected
  environment, with short expiry (proposed: snapshot 7 days, timestamp 1
  day), so a frozen mirror is noticed; they cannot add a target.
  The metadata format and expiries are #8's and
  [#66](https://github.com/GetFelix/ninelives/issues/66)'s.
- The **provenance attestation** is signed keylessly through Sigstore by the
  signing workflow's identity. It says which workflow built which digests. A
  machine never trusts it.

A UKI signed through a subverted pipeline can therefore boot only where
someone writes it to disk by hand. No updater installs it, because it is not
in offline-signed targets, and it cannot unseal credentials, because its PCR
11 values were not signed at the ceremony.

**Where the keys live.** Outside CI, generated in and never exported from
hardware. Custody follows [0008](../decisions/0008-ca-keys-and-machine-certificates.md)'s
model of offline roots and ceremonies; 0008 leaves the image key itself to
[#9](https://github.com/GetFelix/ninelives/issues/9) and
[#16](https://github.com/GetFelix/ninelives/issues/16). Rotation and
revocation are written down with #9 (S13).

**How CI gets a UKI signature.**

1. A release is a tag `v*` on `main`, under a tag ruleset that only
   maintainers can create and nobody can move or delete.
2. The signing workflow is a reusable workflow in a separate repository with
   its own branch protection. The release workflow in this repository calls
   it by full commit SHA. It checks out the tag, runs both builds itself with
   no cache, checks they are identical, and only then asks for a signature.
   It accepts no artifacts from the caller, so a changed caller cannot hand
   it other bytes.
3. Before building, it checks that the tag's commit is an ancestor of `main`
   (`git merge-base --is-ancestor`), so a tag on an unmerged branch signs
   nothing.
4. It runs in a GitHub environment that accepts only that tag pattern and
   needs a maintainer's approval. With one maintainer account that approval
   is an audit record, not a second party: whoever holds the account also
   approves.
5. The signer accepts a request only with an OIDC token whose
   `job_workflow_ref` names the signing workflow at a SHA on its allowlist,
   and whose `repository`, `ref` and `environment` claims name this
   repository, a `v*` tag and that environment. A change to any workflow in
   this repository changes none of those claims' meaning, and a change to the
   signing workflow is a new SHA the signer does not accept until its
   allowlist is updated. That update is reviewed, but the account that tags
   can also edit the allowlist, so it is not a second party.
6. Every signature is recorded in Rekor, Sigstore's public transparency log,
   and a monitor ([rekor-monitor](https://github.com/sigstore/rekor-monitor))
   watches for entries under NineLives' identities and alerts on any that do
   not match a release. Without a monitor, the log shows misuse to nobody
   ([Sigstore security model](https://docs.sigstore.dev/about/security/)).
7. Build jobs and pull request workflows have no `id-token` permission and no
   secrets.

The main-ancestor check only stops a tag on a commit that was never merged.
None of these steps stops whoever controls the maintainer account. The
backstop is outside CI: targets are signed offline only after an independent
rebuild matches, so a UKI the pipeline signs is neither installed nor able to
unseal credentials without that ceremony.

What this does not stop: whoever controls the maintainer account merging and
tagging a malicious commit (T42, open in
[#71](https://github.com/GetFelix/ninelives/issues/71)). The offline targets
signature after an independent rebuild narrows it to a malicious commit the
maintainer then also signs.

### Rollback

Firmware boots any UKI the image key ever signed. Nothing in firmware knows a
version. So "no rollback" is not met before M3 and, from M3, is met in layers,
none of which stops an old image from booting by itself:

| Layer | What it does | Lands |
|---|---|---|
| **TPM-sealed credentials** | The data partition key (S16) and the machine's cluster key are sealed to the TPM under a policy that authorises PCR 11 values signed offline by the PCR policy key, requires PCR 12 and 13 at their initial value ([The ESP](#the-esp-is-input-to-the-stub)), and compares a TPM NV index holding the machine's minimum version with the image's version. systemd-measure and `SignExpectedPcr=` produce only the PCR part (a PolicyPCR under PolicyAuthorize); the NV comparison is its own PolicyNV, combined with it through PolicyAuthorize or PolicyOR. The exact construction is prototyped at M3. The NV index's write policy (PolicySigned or PolicyAuthorize) accepts only a raise signed offline for that exact value, so no process on the machine can raise it alone, and raising it to a bogus maximum to brick the machine needs the offline key. An older image boots, but once the minimum version rises or the policy key rotates it cannot unseal, so it has no cluster identity and no data. Unsealing needs TPM drivers built into the kernel ([kernel design](kernel.md)). | M3, with S16 ([#60](https://github.com/GetFelix/ninelives/issues/60)) |
| **Updater floor** | The updater refuses any image below the minimum version. The floor is in the offline-signed targets metadata and in the TPM NV index, which only rises, and only by an offline-signed raise. | M3 (#8, #66) |
| **SBAT generations** | The UKI's `.sbat` section carries a NineLives generation, bumped when a release fixes a hole that must not be booted again. It is enforced only where a shim or stub checks SBAT; NineLives' chain has no shim, so today it is metadata for that day. | M3, enforcement open |
| **`dbx`** | A specific vulnerable UKI's Authenticode hash is added to the firmware's forbidden list, so it does not boot at all. `dbx` space is small, so this is for serious holes only. | M3 (#9) |

Until M3 no layer exists, and an older image boots with everything.

### Actions hygiene

The tj-actions compromise (CVE-2025-30066) moved existing version tags to a
commit that dumped runner secrets into public logs in thousands of
repositories ([GHSA-mrrh-fwg8-r2c3](https://github.com/advisories/GHSA-mrrh-fwg8-r2c3)).
So CI checks every workflow, and fails on:

- an Action or reusable workflow not pinned by full commit SHA;
- a `docker://`, job container or service image not pinned by sha256 digest;
- any `pull_request_target` trigger;
- a workflow without top-level `permissions: {}` (jobs ask for what they
  need);
- `actions/checkout` without `persist-credentials: false`;
- a publishing or signing job that can run on anything but a protected `v*`
  tag;
- a `curl | bash`, or a `curl` or `wget` download without a SHA-256;
- a `runs-on` that is not a single runner label with a version, such as
  `ubuntu-latest` or an expression (S21, #65).

`scripts/check_workflows.py` does this in the `lint` job. A publishing or
signing job is one with `id-token`, `attestations` or `packages` write, and
it may also not restore a cache. The Pages deployment is the one exception:
its only step is `actions/deploy-pages` and its only permissions are
`pages` and `id-token` write, a token good only for the Pages site. The
check reads workflows with its own small YAML reader, so CI needs nothing
outside Python's standard library, and a workflow it cannot read fails.
That `v*` tags are protected is the ruleset's part, not a workflow's.

A ruleset is changed in the web UI, where no pull request sees it. The
`Ruleset` workflow compares the `main` branch ruleset with
[`.github/rulesets/main.json`](../../.github/rulesets/main.json) daily, and on
a pull request that changes either file or the script
(`scripts/check_ruleset.py`). It covers the required checks, squash only, no
deletion and no force push, and every other setting the API returns. The job
has `permissions: {}`: a public repository's rulesets need no more than the
metadata read every token has. That token is not shown `bypass_actors`, which
GitHub returns only to a caller with write access to the ruleset, so the job
does not compare them and says so. It does compare the ruleset's
`updated_at`, so an edit to the bypass list is expected to fail the job too,
but that has not been tried against a live edit. To compare the bypass list,
run the script with a maintainer's token in `GH_TOKEN`. A change to the
ruleset comes with a change to the file. The expected file records zero
required reviews, which is open in
[#71](https://github.com/GetFelix/ninelives/issues/71).

*Not built yet:* the `v*` tag ruleset, and a check of it.

### Outputs

Per architecture and variant, named
`ninelives-<version>-<variant>-<arch>`:

| Output | What | From |
|---|---|---|
| `.raw` | The GPT disk image above, sparse | M0 |
| `.root.erofs`, `.root.verity`, `.roothash` | The root, its hash tree and root hash, for the M3 updater to write into a slot | M0 (used from M3) |
| `.efi` | The unsigned UKI per architecture; after a release, also `.signed.efi` and the signed expected PCR 11 values | M0; signed from M3 |
| Cloud formats | Converted from `.raw` with pinned tools: qemu needs none, then per cloud as M5 adds them (#13) | M5 |
| `.inventory.json` | Every package (name, version, architecture, source package, `.deb` SHA-256, licenses), every component from `components.toml` (with its license and source), the kernel (version, tarball URL and SHA-256, config SHA-256), mkosi and the toolchain. A package's licenses are the License fields of the machine-readable copyright file in its verified `.deb`, or of the package its doc directory links to; `[]` means it has no such file, so its licenses are unknown rather than guessed | M0 |
| `.files.json` | Every path in the root with type, mode, owner, size and SHA-256, sorted. Pull requests diff it. | M0 |
| `.spdx.json` | SPDX 2.3 SBOM built by `scripts/image_sbom.py` from the inventory and the `.raw`, deterministic: created at `SOURCE_DATE_EPOCH`, its namespace derived from the `.raw`'s SHA-256. It lists what the image holds (kept packages with a Debian purl, components, kernel, init) and the image `CONTAINS` each. A package's `licenseDeclared` is the SPDX form of its Debian license names only when every one has an SPDX identifier, otherwise `NOASSERTION`; `licenseComments` keeps the Debian names either way | M0 |
| Provenance | A SLSA build provenance attestation over every output's digest, a GitHub artifact attestation from the signing workflow | First published image (S12) |
| `.source.tar` | The kernel tarball and configs, every Debian source package, and the tagged source of Felix and felixd. One file for both architectures and every variant, `ninelives-<version>.source.tar` ([The source archive](#the-source-archive)) | M0; published from the first published image (S12) |
| `SHA256SUMS` | Over everything above but the provenance and the source archive, which has its own inside | M0 |

The release workflow fails if any of the S12 outputs is missing
(*not built yet,* [#620](https://github.com/GetFelix/ninelives/issues/620)).

#### The source archive

`scripts/image_sources.py` makes it, in three steps that anyone can run from a
checkout with Python and no other tool:

1. `fetch --store DIR` downloads every source the pins name and checks each
   file: a `.dsc` against the SHA-256 in the locks, the files it lists against
   the hashes in it, the kernel's tarball against `kernel/VERSION`, and Felix
   and felixd against their `[component.source_archive]`.
2. `pack` checks the store again and writes the archive from it, with no
   network. The bytes depend only on the pins, the commit and its time.
3. `check FILE` holds a finished archive against the pins of the checkout. It
   fails on a file that is missing, changed or not pinned. The release
   workflow runs it before it publishes.

The archive holds `debian/`, `kernel/`, `components/`, a `README` and
`SHA256SUMS`. It is about 0.5 GB, and is not compressed again. The root's
packages are the same sources on both architectures, and each variant's are
among them, so there is one archive. NineLives' own source, with the scripts
that build the kernel and the image, is the commit the `README` names.

The `image-sources` job does all three when a pull request changes a source's
pin or these scripts, and on every push to main, where it keeps the archive as
the artifact `image-source`.

### How a bump flows through review

The component bump job is [`.github/workflows/bump.yml`](../../.github/workflows/bump.yml) with [`scripts/bump_component.py`](../../scripts/bump_component.py) (#52). It is started by hand with a component and a version, or by a `repository_dispatch` of type `component-release` from an upstream release workflow, and opens a draft pull request on `bump/<name>-<version>`. A pull request opened with the workflow's own token does not start CI, so until the `NL_BUMP_TOKEN` secret is set, someone pushes to the branch or closes and reopens the pull request to run it. The workflow token is used to write only in the last job, which runs nothing it fetched.

Before that job, [`rebuild.yml`](../../.github/workflows/rebuild.yml) rebuilds the new version from its release tag, on the runners the upstream release uses, with the tag's own `scripts/release-build.sh`. A second job, which runs none of that source, uses `scripts/rebuild_component.py` to compare the archive byte for byte with the released one (S23). A difference fails the run and no pull request is opened. `CI ok` includes the same rebuild for every pin that differs from the target branch, so a hand-edited pin is held to it too; a change to the rebuild, to the list of what is rebuilt or to their shared helpers rebuilds every pin. The build runs the tagged source in a job with no secret and a read-only token. It catches a release that was not built from its tag, not a tag that is itself malicious. A rebuild matches only with the same C toolchain as the release's, and today both take it from GitHub's runner image, which neither side pins. So a release can stop matching, or match on one architecture only, when GitHub updates an image: felixd v0.1.0 for aarch64 was built with Ubuntu's GCC `13.3.0-6ubuntu2~24.04.1`, and the `24.04.2` package on a later runner gives a binary that differs in `.comment` and the build ID. The failure message prints both sides' `.comment`.

`scripts/check_components.py` lists every component as rebuilt or not, and fails on one that is not in exactly one list. felixd is rebuilt. Felix is not: NineLives has no rebuild for it, and releases from before [felix#2799](https://github.com/GetFelix/felix/issues/2799) was fixed cannot be reproduced at all.

*Built:* the kernel and snapshot bump jobs, `.github/workflows/advisories.yml` every six hours ([#57](https://github.com/GetFelix/ninelives/issues/57)). The same workflow's `times` job reports each bump's hours from the fix to the merge against its S9 deadline, from the `<!-- s9 ... -->` line each bump's text ends with, and fails while an open bump is past its deadline (`scripts/advisory_times.py`). *Not built yet:* CI's diff comments. A bump opened by hand is the same change: the pin file edited, `scripts/image_lock.py generate` for the lock, and `scripts/check_pins.py` holds either kind to the rule below ([#101](https://github.com/GetFelix/ninelives/issues/101)).

Every pin moves the same way: a pull request that changes only pin files
(`images/components.toml`, `images/debian.lock`, `images/debian-aarch64.lock`,
`images/tools.toml`, `init/rust-toolchain.toml`, `kernel/VERSION`,
`kernel/keys/`, `images/keys/`) and the pages that describe what they pin,
such as felixd's contract. A pull request that moves a pin and changes
anything else fails `scripts/check_pins.py`, so a pin change is never one line
in a large diff. What the check counts:

- **A moved pin** is a changed value in a pin file (a version, URL, hash,
  digest, snapshot or release), an entry renamed or replaced by another in a
  hand-written pin file, or any change to a key directory that already exists.
- **Not a move:** a new entry, tool or key directory, which is reviewed with
  the code that uses it; a package name added to or dropped from a list of
  roots in `tools.toml`, since the snapshot pins what they resolve to; a
  package the generated lock gains or drops; comments and formatting.
- **What may come with a move:** other pin files, Markdown pages anywhere,
  and for `kernel/VERSION` the rest of `kernel/` but `keys/`, because a
  kernel bump regenerates `resolved/` and may need a policy or fragment
  change (`kernel/README.md`, "Bumping the version").

1. **Opened by a job.** The bump job (#52) opens a component bump when Felix
   or felixd releases. Before opening it, the job verifies the new release's
   signature and, for a component whose upstream builds reproducibly
   (felixd), rebuilds it from the tag and compares (S23). The advisory job
   ([#57](https://github.com/GetFelix/ninelives/issues/57)) opens a snapshot
   bump when Debian fixes a package in the image, and a kernel bump when
   kernel.org releases a fix for the pinned series (S9). Each regenerates its
   lock with a script, and CI regenerates it again and fails if the committed
   lock differs, so a hand-edited lock cannot add a package resolution would
   not.
2. **CI shows what changes.** On top of the normal build, checks and boot, CI
   reports the diff of the inventory (packages, components, the kernel, the
   init and the toolchain added, removed or changed), the diff of
   `.files.json` with executables, files not owned by root and symlinks
   called out, and the size change, in the `sizes` job's summary against the
   target branch's latest build (`scripts/image_diff.py`,
   `scripts/image_sizes.py`). It is a summary, not a comment, so the pull
   request's token stays read-only (S21). For the kernel, a changed resolved
   config fails check 1 with the new config as an artifact.
3. **A reviewer checks it.** That the diff matches the upstream's release
   notes and advisories; that no package or executable appears without a
   reason; that a component's contract still holds; and, for Felix while it
   is unsigned, that the hash matches the release page, which is all that
   stands behind it (T35).
4. **Merged on green.** `CI ok` passes only if every check, both builds and
   the boot passed.

A new trusted key (a kernel maintainer's, a Debian archive key, a Sigstore
root update) is its own pull request, with the fingerprint checked against at
least two independent sources, named in the pull request.

## Invariants

Each is written so a test can check it.

- **I1** Two builds of the same commit, one with caches and one on a clean
  runner with no cache, produce byte-identical compared outputs.
- **I2** The build phase has no network. Every byte it reads that did not
  come from this commit came from the verified store and matches its pin.
- **I3** Every file in the root has an origin: a member of a verified `.deb`
  with the same SHA-256, a component archive member it matches, a file in
  `rootfs/` at this commit, or a named generated file.
- **I4** No inode in the root has a setuid or setgid bit, an extended
  attribute, a write bit, an owner other than 0:0, or a type other than file,
  directory or listed symlink.
- **I5** `/etc/passwd` and `/etc/group` equal `images/users.toml`, uid 0
  appears once, and every uid and gid in `init.toml` is one of them.
- **I6** The executables and shared libraries in a production root equal
  `images/executables.toml`, which contains no shell or interpreter.
- **I7** The installed packages equal `images/packages.toml`, at the
  versions and hashes in the lock.
- **I8** The UKI's command line equals the expected string for its target,
  holds every word the kernel policy requires and none it forbids, and its
  root hash is the hash of the root partition in the same image. The ESP
  holds only the expected UKI files.
- **I9** Every output is within its size budget.
- **I10** No job can obtain a UKI signature except the pinned signing
  workflow, at an allowlisted SHA, for a protected `v*` tag whose commit is
  an ancestor of `main`. No workflow uses `pull_request_target`, an unpinned
  Action, or a checkout that keeps credentials.
- **I11** A signed UKI's Authenticode digest equals the digest of the
  unsigned UKI both builds produced.
- **I12** A pull request that changes a pin file changes nothing else but
  the pages that describe the pin.
- **I13** A published release has every S12 output.
- **I14** The release workflow restores no cache.
- **I15** From M3, a machine whose minimum version is above an image's cannot
  unseal its credentials under that image, and its updater refuses to
  install it.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| A hash or signature does not verify | Fetch fails, nothing is built | Fail closed is the point (S4) |
| An upstream rotates a signing key (a kernel maintainer, Debian, Sigstore) | Builds of new pins fail until a reviewed pull request adds the key | A new key is exactly what an attacker would bring; it gets its own review |
| snapshot.debian.org, kernel.org or GitHub releases are down | Pull request builds use CI's kept store for pins already fetched; a new pin waits | Availability of the build, not of machines |
| The two builds differ | Fails, with a diffoscope report; never retried to green | A nondeterministic input is a way to steer the output |
| A Debian maintainer script creates a user, a setuid file or a capability | The checks fail | They exist to catch what package scripts leave |
| A dependency pulls in a new package | The package allowlist fails | Every package needs a stated reason (S1) |
| A build tool bug writes a wrong image twice | The checks read the result, not the tree; the boot test catches what boots wrong | Checks on the output, not on the tool's intent |
| The root grows past its budget | Fails; raising the budget is a reviewed change | Growth is a review decision, not an accident |
| A compromised runner, cache or tool builds bad bytes in both builds | One compromised kernel, init or image runner is caught, since the two builds of each run on different runners and the second image build takes only the second kernel and init. A compromise common to both (GitHub, the runner image, the snapshot, a pinned tool), a compromised `image-compare` runner (it passes any pair) and a compromised `kernel-changes` runner (it supplies the epoch and can skip the jobs) are not caught by I1 (T39). The independent rebuild differs, so targets are not signed and no machine installs it. | Before the first published image nothing ships; after it, the independent rebuild is the check |
| A backdoor in an upstream tarball that builds reproducibly | Caught only where the tarball is compared with its git tag | Debian packages are out of reach; keeping network daemons' libraries few limits where one can land |
| A corrupt block in the root | Before M3: panic and a reboot loop, the panic on the console, and the cluster reports the machine missing. From M3: the slot is marked bad and the machine falls back ([Boot](#boot-without-an-initrd)) | One machine is lost, never a wrong byte read |
| The signer is down at release time | The release waits | There is no fallback key in CI, on purpose |
| The image key is stolen | Signed malicious images boot where someone writes them to disk, until the key is revoked in `dbx`. No updater installs them without offline-signed targets, and they cannot unseal credentials, because the PCR policy key is offline and was not stolen with it. The Rekor monitor shows the signatures. | Rotation and revocation are written down with #9 (S13) |
| An older signed image is written to a machine | It boots. From M3 it cannot unseal credentials once the minimum version has risen, and the updater never installs it; before M3 nothing stops it | Firmware has no version; [Rollback](#rollback) is layered for that reason |
| A file added to the ESP | Before M3, the stub may load it. From M3 an unsigned addon fails the firmware check, and anything measured into PCR 12 or 13 blocks unsealing | Pre-M3 has no boot integrity (T46) |
| The runner's disk fills or a job times out | The run fails | Nothing partial is kept or published |

## Security

**What it runs as.** CI jobs on GitHub-hosted runners. mkosi builds
unprivileged, in a user namespace, in a container that is not privileged
([Build environment](#build-environment)), and the build phase has no network. Build
jobs hold a read-only token and no secrets. Only the pinned signing workflow
can reach the signer.

**What it trusts, and why.** The Debian archive keys, the kernel.org stable
maintainers' keys and the Sigstore trusted root, each pinned in the
repository; the bootstrap container by digest; GitHub as host, runner and
OIDC issuer, checked from the first published image by an independent
rebuild; the maintainer's offline TUF and targets keys; Debian's packages and the
upstream kernel's accepted commits (threat model, [What we
trust](../threat-model.md#what-we-trust)). Felix's release is trusted on a
reviewer's word until a pinned release carries a Sigstore signature
(on main, after v0.7.2: [felix#2845](https://github.com/GetFelix/felix/pull/2845))
and its server build is checked as reproducible
([felix#2799](https://github.com/GetFelix/felix/issues/2799)).

**Requirements it meets:** S1 (allowlists, no shells), S3 (read-only erofs
root, write bits, layout), S4 (every input verified), S5 (two builds),
S8 (no secrets in the image), S12 (outputs), S13 (verity from M0, the signed
UKI from M3, rollback only in the layers [Rollback](#rollback) lists, from
M3), S17 (command line check), S21 (pinned tools and Actions, permissions),
S22 in part (the variant marker), S23 (bump flow), S24 (no setuid, no file
capabilities, no root-owned writable file).

**Threats it answers:** T34 to T45 in the supply chain table, and T46, T47,
T49 and T53 in the boot table, as far as the image's part goes. T48 (an older
signed image) is answered only in part: from M3 that image boots without
credentials and is never installed, and only a `dbx` entry stops it booting.
It does not answer T42 (a malicious change merged by a maintainer account).
The common-mode case of T39 is answered by the independent rebuild from the
first published image.

## Test plan

| Test | Where | Proves |
|---|---|---|
| Build the kernel, the init, `nl-issuer` and the image twice on separate clean runners, the second with another path, user name, time zone, CPU count and clock (libfaketime, +400 days); the umask and locale are pinned by the scripts, not varied. Compare `SHA256SUMS` of the image, and the kernel, `System.map`, `.config`, init binary and `nl-issuer` | The `kernel-rebuild`, `init-rebuild`, `image-rebuild` and `image-compare` jobs, plus a fixture that changes one byte and must be reported. CI, every pull request. *Not built yet:* the independent rebuild on other hardware, first published image | I1 |
| The build phase run with a step that tries to download: it fails | CI fixture. The slice checks that a download fails inside a fresh network namespace, and the build itself fails if the network is reachable in its phase; a fixture that runs a whole build step that downloads is not built | I2 |
| One fixture image per check, each seeded with one violation (a setuid file, a setgid directory, a `security.capability` attribute, a write bit, a file owned by uid 1, a FIFO, a link into `/var/lib`, an extra passwd entry, a `#!` script, a `dash` binary, an unlisted package, an orphan file, a planted test token, an oversized root, a changed command line): each check fails, and the clean fixture passes | *Built as unit tests on in-memory trees, one per check, not as fixture images; the clean tree passes.* CI, every pull request | I3 to I9 |
| `veritysetup verify` on the built image | CI | I8 |
| Boot the image in qemu, x86_64 and aarch64: the init reports ready on the serial console | The `boot` and `boot-aarch64` jobs ([Boot test](#boot-test), [aarch64](#aarch64)). CI, every pull request | the image boots |
| In qemu: a write to the root fails with `EROFS`; a binary copied to the data partition does not run; `ld.so` on it fails | The test image's `probe-fs` service (`init probe fs`) does all three from its state directory, with Landlock allowing each, so only the mounts refuse them; `boot-test` requires it to exit 0. CI, every pull request, x86_64. *Not built yet:* aarch64, with the aarch64 test image ([#98](https://github.com/GetFelix/ninelives/issues/98)) | S3 |
| Flip one byte in a copy's root partition, in a block a boot reads, and boot: the kernel panics on that read and the VM reboots; the same for the hash tree | The `boot` job does both ([Boot test](#boot-test)); each must show a dm-verity error and a panic, then a reboot. CI | dm-verity |
| From M3, the same with two slots: the machine falls back to the other slot and does not loop | CI, from M3 (#8) | slot fallback |
| A workflow policy check on fixtures: an Action pinned by tag, a `pull_request_target` trigger, missing top-level `permissions: {}`, a checkout without `persist-credentials: false`, a signing job reachable from a branch, a release job that restores a cache, an unhashed download: each fails | `scripts/tests/test_check_workflows.py`, one fixture per rule, and the `lint` job runs `check_workflows.py` on the repository's own workflows. CI, every pull request (#65) | I10, I14, S21 |
| The signer refuses a token from a different workflow SHA, from a branch, and for a tag whose commit is not on `main` | Signer test, from M3 | I10 |
| A fixture ESP with an extra file fails the ESP check; in OVMF with Secure Boot on, an unsigned addon in `.extra.d/` is not loaded and PCR 12 stays at its initial value | CI, from M3 (#9) | I8, stub requirement |
| A pull request that moves a pin and changes another file fails the pin check; a new pin, a lock that gains a package, and a kernel bump with its resolved configs pass | unit (`scripts/tests/test_check_pins.py`) | I12 |
| Every file of the source archive is one the pins name, with its hash; a missing, changed or extra file, a link, and a component with no source fail. The same pins give the same bytes | `scripts/tests/test_image_sources.py`; the `image-sources` job on the real archive | I13, for the source |
| Release dry run on a test tag: every S12 output present, the signed UKI's digest equals the unsigned one's | *Not built yet,* first published image. Release workflow | I11, I13 |
| With secure boot on and only NineLives keys enrolled (OVMF): a modified UKI, a modified root, a stock signed shim and a UKI whose hash is in `dbx` do not boot | CI, from M3 (#9) | S13 |
| With swtpm: an older signed image boots after the minimum version rose and cannot unseal the data key or the cluster key; the updater refuses to install it | CI, from M3 (#8, #60) | I15, S13 |
| A weekly rebuild of the last release from its tag, compared to the published bytes | *Not built yet,* first published image. Scheduled | I1 over time, and that the kept store is enough |

## Open questions

| Question | Proposal | Decides | Needed by |
|---|---|---|---|
| Do `PARTLABEL=` or `PARTUUID=` and `dm-mod.waitfor` work in `dm-mod.create` on the pinned kernel? | Verify in #3; if not, fall back to `/dev` paths per target, which some clouds do not keep stable | Kernel (#3) | M0 |
| Can the pinned systemd stub be made to load no addon, credential or system extension from the ESP, and ignore firmware load options? | Verify in #9; if not, a minimal stub that loads only the UKI's own sections | #9 | M3 |
| PID 1 checks `/proc/cmdline` against the expected words before M3 | Add it to the init design's boot steps | Init design | M1 |
| Whether the image key is signed offline at the targets ceremony instead of by a CI signer | Keep a CI signer for the UKI, since the offline targets decide what is installed; revisit if the CI signer is ever misused | #9 | M3 |
| The exact TPM policy: PolicyPCR under PolicyAuthorize combined with the PolicyNV floor, the NV index, and how an offline-signed raise reaches each machine in a cluster | Prototype at M3; the updater applies the signed raise after the new image reports healthy | #8, #60 | M3 |
| Whether the B slot is reserved from M0 | Reserve it, so M3 does not change the layout | A/B design (#8) | M3, but cheapest now |
| The config partition's format, and how the join reads it without root | Answered in the join design: [format](join.md#the-config-partition), [read through an fd PID 1 opens before the drop](join.md#reading-it-without-root). The init's half is its open question. | Join (#5) with the init design | M1 |
| Where the image key lives | 0008's custody model, as a separate key | #9, #16 | M3 |
| Development images: unsigned, or signed with a development key production firmware never enrolls | A separate development key | #9 | M3 |
| GitHub-hosted runners cannot be pinned to an exact image build, which S21 asks for | Record the version in provenance and accept it with the bootstrap container; the independent rebuild checks the result | NineLives maintainers | First published image |
| Who runs the independent rebuild (T39) | The maintainer, on their own hardware, before signing targets, fetching every input from the pins; a second rebuilder later | Threat model | First published image |

### Decided

| Question | Decision |
|---|---|
| Felix's AGPL source for S12 | `components.toml` pins each component's tag archive by SHA-256 and commit, compared with `git archive` of the tag when it is pinned, and the source archive holds it. A component that pins none fails the `image-sources` job. |
| aarch64: native arm runners or cross-compiled on x86_64, given both builds must match | Native `ubuntu-24.04-arm` runners for the image and init builds and their rebuilds, so one method builds both A and B and the root's maintainer scripts run for real. The kernel stays cross-built on x86_64 in both builds, as before. See [aarch64](#aarch64). |
