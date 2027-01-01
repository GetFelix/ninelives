# kernel configuration

The kernel is stock upstream Linux, built from verified source with no
patches and no loadable modules ([0001](../decisions/0001-linux-kernel.md),
[0007](../decisions/0007-kernel-from-upstream-source.md)). This page says
which release, how its config is produced and checked, what is built in and
left out and why, what the command line and sysctls are, and how a booted
image proves all of it. Nothing here is built yet; the work is
[#3](https://github.com/GetFelix/ninelives/issues/3).

The rule behind every choice: a service that gets code execution is assumed
to try a kernel exploit next ([threat model](../threat-model.md#how-to-read-it)).
Code that is not compiled in cannot be exploited, and a check that a seccomp
filter forgot is still made by the kernel if the feature is absent. So the
config is an allowlist: everything is off unless a line in a fragment turns
it on and says which requirement needs it.

## What it does

It defines the kernel every NineLives image boots: one pinned upstream
long-term release, built with Clang from a config that starts from
`allnoconfig` and adds only what a listed requirement, the init, Felix or a
target's hardware needs. It sets the command line words and boot-time
sysctls, so the kernel is locked down in confidentiality mode, cannot load
code, offers no unprivileged namespaces, BPF, io_uring or userfaultfd, and
has no packet path a process can rewrite except the nftables ruleset loaded
at boot. CI resolves the config, compares it with the reviewed resolved
config and a policy file, and runs kernel-hardening-checker on it; a qemu
test reads the effective state back from the running kernel.

## What it does not do

- **No patches and no out-of-tree code.** A feature that needs a patch is a
  reason to reopen [0001](../decisions/0001-linux-kernel.md), not a patch.
- **No loadable modules, ever.** New hardware is a config change and a new
  image ([0007](../decisions/0007-kernel-from-upstream-source.md)).
- **No kernel tuning without a measurement.** Network sysctls, qdiscs, IRQ
  and CPU settings belong to the network design and N3. This page sets only
  security sysctls and the few the init's design depends on.
- **No crash memory dumps.** kexec is compiled out, so kdump cannot exist.
  What the kernel keeps after a panic is the log (see
  [Open questions](#open-questions)).
- **No profiling or tracing in a shipped image.** No ftrace, kprobes,
  debugfs or BPF. A profiling kernel for investigating a performance gap is
  a separate build that never ships and is never used for an N1 result. The
  syscall trace CI records uses `strace` in a separate test image (see
  [How the config is produced](#how-the-config-is-produced)), which is never
  signed for production.
- **No per-image or per-machine variation beyond the target and the
  deployment profile.** Every image for one target, profile and
  architecture boots the same bytes and the same command line. A
  development image differs in what the root contains, not in the kernel.
  The base profile's kernel is the one this page describes; a profile with
  host parts ([0015](../decisions/0015-plugins.md)) may add kernel options
  as [Deployment profiles](#deployment-profiles) says.
- **Not the verified boot design.** The root boots through dm-verity from M0
  ([image design](image.md#boot-without-an-initrd)); signing the kernel, the
  command line and the root hash is M4
  ([#9](https://github.com/GetFelix/ninelives/issues/9)). This page lists
  only what the kernel must build in for both.
- **Not the exact command line.** The image design owns it. This page lists
  the parameters the kernel policy requires, and CI checks the image's
  command line contains them (see [The command line](#the-command-line)).

## Interfaces

### The release and how it moves

**The pinned line is 6.18**, at **6.18.64** (released 2026-11-17).
kernel.org projects support for 6.18 until December 2028 (checked against
[kernel.org's releases page](https://www.kernel.org/category/releases.html)
on 2026-11-18).

Why 6.18 and not 6.12, which has the same projected end of life (December
2028, same page) and is the series Debian 13 ships:

- kCFI under its final name (`CONFIG_CFI`), FineIBT with the branch history
  variant, and the newer slab hardening, all in upstream's
  `hardening.config` fragment for this series.
- A year of point releases already behind it, so it is not a fresh series.

Landlock is not a reason: the ABI 6 scopes the init depends on (signal and
abstract socket scoping) are in both, and ABI 7's addition, denial logging,
goes through audit, which is off (see [Open questions](#open-questions)).

The cost: N1 compares against Debian 13's stock 6.12 kernel, so a gap in
the matrix can come from the version as well as the config. A cell that
fails gets a diagnostic run that separates the two (see
[Test plan](#test-plan)).

`kernel/VERSION` holds the version and the tarball's SHA-256. The build
downloads the tarball, checks its PGP signature against the fingerprints in
`kernel/keys/` and the hash in `kernel/VERSION`, and fails closed on
either (S4, [0007](../decisions/0007-kernel-from-upstream-source.md)).

**Point releases.** Every stable release of the pinned line is taken.
Upstream does not rate kernel fixes by severity and assigns CVEs to most of
them, so there is no way to pick only the security ones. The advisory job
([#57](https://github.com/GetFelix/ninelives/issues/57)) opens a pull
request for each release; it is built and tested like any kernel change and
merged within S9's 72 hours. A point release that changes the resolved
config (rare, but it happens when a fix adds an option) shows up as a diff
and is reviewed line by line.

**Moving to the next long-term line** is one pull request, made after
kernel.org lists the new line as longterm and it has had at least three
months of point releases, and no later than twelve months before the pinned
line's end of life. That pull request carries the resolved config diff with
every new option reviewed, the kernel-hardening-checker result, the qemu
tests on both architectures, the durability tests from
[0001](../decisions/0001-linux-kernel.md) (Felix's `fsync`, `pread` and
preallocation assumptions), and an N1 run. Nothing else goes in the same
pull request.

### How the config is produced

Base: upstream `allnoconfig` for the architecture, then upstream's
`kernel/configs/hardening.config`, then our fragments, then
`olddefconfig`, all with `LLVM=1`.

The result may not depend on the build machine. Kconfig asks the compiler
whether it takes `-march=native` (`CC_HAS_MARCH_NATIVE` on x86_64), and
the answer comes from the machine's CPU, so two CI
runners once resolved two configs. `scripts/kernel_build.sh` runs every
clang call through a wrapper that refuses `-march=native`, so the option is
off everywhere and `X86_NATIVE_CPU` never appears.

Why not a defconfig. With `CONFIG_MODULES=n`, Kconfig treats every tristate
option as a boolean, so every `=m` in a defconfig would be built into the
kernel; arm64's defconfig alone would bring in drivers for hundreds of
boards. A defconfig also turns on whole subsystems that would each need an
`=n` line, and every new release adds defaults that someone has to notice.
Starting from `allnoconfig` makes the fragments an allowlist. The price is a
longer fragment set (a few hundred lines across all files), each line
justified.

```
kernel/
  VERSION                     6.18.64 and the tarball's SHA-256
  keys/                       stable maintainers' fingerprints (0007)
  fragments/
    common.config             both architectures, every target
    x86_64.config             architecture hardening and CPU support
    aarch64.config
    qemu.config               M0 to M2 targets' drivers
    <cloud>.config            one per M6 target
    profile-compute.config    a deployment profile's options, then its
    profile-compute-<arch>.config  architecture's
  resolved/
    qemu-x86_64.config        the full resolved .config, committed
    qemu-aarch64.config
    qemu-compute-<arch>.config  the compute profile's, committed
    qemu-guest-<arch>.config  the guest profile's, committed
  profiles/compute.toml       what the compute profile changes in policy.toml
  profiles/guest.toml         what the guest profile changes in policy.toml
  policy.toml                 options that must be set or unset, expected
                              sysctls, required command line words and the
                              image parameters allowed beside them; a common
                              table and one per architecture
  hardening-exceptions.toml   each kernel-hardening-checker finding we do
                              not fix, with the reason
```

Every line in a fragment carries a comment naming what needs it: a
requirement (`S6`), a component (`init: signalfd`), or a target
(`qemu: virtio-blk root`). A line with no reason fails CI. Example:

```
# S6, init: Landlock per service; signal and socket scoping need ABI 6.
CONFIG_SECURITY_LANDLOCK=y
# S2: no runtime code loading. Everything the image needs is built in.
# CONFIG_MODULES is not set
```

`allnoconfig` turns off every option it can see, including many a working
system needs that are hidden behind `CONFIG_EXPERT`. `common.config` sets
`CONFIG_EXPERT=y` and lists each one it needs, so these are explicit rather
than inherited. The EXPERT options, and who needs each:

| On | Needed by |
|---|---|
| `MULTIUSER`, `POSIX_TIMERS`, `PRINTK`, `BUG` | everything: uids, `timer_create`, a kernel log, `BUG()` that stops instead of running on |
| `BLOCK` | the block layer: virtio-blk, dm-verity, ext4 |
| `TTY` | the serial console and `/dev/console` |
| `NAMESPACES` | `PID_NS`, which depends on it (see below) |
| `FW_LOADER` | `EXTRA_FIRMWARE`, which builds the microcode into the kernel |
| `FUTEX`, `EPOLL`, `EVENTFD`, `SIGNALFD`, `TIMERFD` | Felix and felixd (tokio's reactor, Rust's locks), the init's loop |
| `FILE_LOCKING` | Felix: `flock` on each log directory (`felix-storage`'s `disk_log/dir_lock.rs`) |
| `SHMEM` (with `TMPFS`, `MEMFD_CREATE`) | `/run`, `/tmp`, memfds |
| `ADVISE_SYSCALLS` | `madvise`, which glibc's `malloc` uses to return memory (Felix and felixd use the system allocator). Felix's storage code calls neither `madvise` nor `fadvise`: it uses `pread`, `fallocate` with `FALLOC_FL_KEEP_SIZE`, `fdatasync`, `fsync` and `flock` |
| `MEMBARRIER`, `RSEQ` | glibc registers rseq for every thread; Rust's runtime and wasmtime use membarrier |

| Off | Why |
|---|---|
| `UID16`, `SGETMASK_SYSCALL`, `SYSFS_SYSCALL`, `FHANDLE`, `AIO`, `IO_URING`, `KALLSYMS`, `CACHESTAT_SYSCALL`, `PCSPKR_PLATFORM` | Unused interfaces; most are in the tables below |
| `ELF_CORE` | Goes with `COREDUMP=n` |

The visible non-EXPERT options `allnoconfig` turns off are handled the same
way: what Felix, felixd and the init need is listed with its user
(`INOTIFY_USER` only if a service watches files, for example). This table
is a reading of the code, not proof. The proof is a test that this page
owns: a syscall trace of every real service under its real profile, from a
qemu boot. The production config has no tracing facility, so the trace is
recorded with `strace` in a separately built test image whose command line
relaxes `kernel.yama.ptrace_scope` to 1. That image fails CI check 5 by
design and is never signed for production. The image design checks each
seccomp profile against the same trace ([image design](image.md#service-profiles),
[init design](init.md#the-config)).

A traced call fails the build when it returned an error that can mean a
compiled-out option: `ENOSYS`, `EINVAL` for an unknown flag,
`EAFNOSUPPORT`, `ENOPROTOOPT`, `ENOENT` or `ENODEV` on a `/proc`, `/sys` or
`/dev` path, and `EOPNOTSUPP`. Some of these are silent: quinn falls back
without a word when `UDP_SEGMENT` or `UDP_GRO` returns `ENOPROTOOPT`, and
Felix's preallocation falls back when `fallocate` returns `EOPNOTSUPP`. A
call that is expected to fail that way is listed with its reason.

That only works if a seccomp denial cannot be mistaken for a missing
option. So every service's filter denies with one errno that nothing in the
built kernel returns, and the trace check treats that errno as a profile
gap, not a config gap. [init.md](init.md#the-config) does not name a deny
action yet; the change it needs is in [Open questions](#open-questions).

Felix's own test binaries (`felix-storage`, `felix-broker` and the QUIC
tests, built for the image's target) also run on the built kernel in qemu,
which reaches calls a five-minute service run may not.

**The compiler is Clang** (`LLVM=1`), from the pinned Debian 13 snapshot
([0006](../decisions/0006-debian-base.md)). kCFI and arm64's shadow call
stack need it, and one toolchain for both architectures keeps the
reproducible build simpler. The Rust toolchain is not involved:
`CONFIG_RUST` is off.

**Reproducibility** (S5): `KBUILD_BUILD_TIMESTAMP`, `KBUILD_BUILD_USER`,
`KBUILD_BUILD_HOST` and `LOCALVERSION` are fixed, and nothing in the config
injects build-time randomness. That is why `CONFIG_RANDSTRUCT` is off: its
seed would have to be fixed and published for the build to reproduce, and
a published seed gives an attacker the layout. It is listed as a
hardening-checker exception.

### Deployment profiles

A profile with host parts ([0015](../decisions/0015-plugins.md)) can need
kernel options the base image turns off. Its fragments,
`profile-<name>.config` and `profile-<name>-<arch>.config`, go after the
target's, and `kernel/profiles/<name>.toml` changes the policy for that
profile alone. `policy.toml` stays the base image's, byte for byte, and the
base kernel does not change when a profile is added.

The profile's file can only do what review can see:

- `lift` names each option `policy.toml`'s unset list or a base fragment
  turns off that the profile turns on, with the reason. Only a profile
  fragment may override a base fragment's line, and only for a lifted
  option; a lift of an option nothing turns off is an error, so a typo
  cannot hide one.
- `set` and `unset` add to the base policy's. A profile cannot set what the
  base unsets without a lift, or change a value the base sets.
- `applicable` moves an option out of the base `not_applicable` table,
  where a mitigation the base cannot build is listed; it must then be set.
- `cmdline.required` adds command line words, checked like the base's.
  Sysctls, the hardening lines that do not apply and the all-listed
  prefixes stay the base's.

A hardening-checker exception may name the profiles it holds for
(`profiles`); one the profile fixes is limited to `base`.

**The guest profile** ([app-runner.md](app-runner.md), [#508](https://github.com/GetFelix/ninelives/issues/508))
is not a machine's kernel: it is the app runner's VM kernel, which runs one
program's containers under `nl-runner`, so what it adds is surface inside a
guest whose root is nobody on the host. It keeps every other line of the
policy, no modules, no user or network namespaces among them.

| On | Why |
|---|---|
| `BLK_DEV_INITRD`, no `RD_*` decompressor | `nl-runner` is the initial file system, uncompressed in the UKI |
| `VIRTIO_CONSOLE` | The channel to `nl-guest` is one virtio serial port |
| `OVERLAY_FS`, `TMPFS_XATTR` | A container runs on its read-only image with an overlay in memory |
| `IPC_NS`, `UTS_NS` | Each container's own IPC and host name |
| `SYSVIPC`, `POSIX_MQUEUE`, `BINFMT_SCRIPT` | What programs packaged as images expect: PostgreSQL's interlock segment, Docker's `/dev/mqueue`, entry points that are scripts |

**The compute profile** ([#347](https://github.com/GetFelix/ninelives/issues/347))
is for machines that run VMs ([#264](https://github.com/GetFelix/ninelives/issues/264),
[#345](https://github.com/GetFelix/ninelives/issues/345)). Each option it
turns on is surface a guest or a VM's QEMU can reach, and a bug there is
host root (T16), so it turns on as little as a q35 or `virt` guest with
virtio devices needs:

| On | Why |
|---|---|
| `VIRTUALIZATION`, `KVM`, `KVM_INTEL`, `KVM_AMD` (x86_64) | The one way NineLives runs a VM |
| `TUN` | Each VM's NIC is a tap that the net-bridge helper makes and hands to QEMU as an fd ([#349](https://github.com/GetFelix/ninelives/issues/349)) |
| `BRIDGE`, `VLAN_8021Q` | A bridge per guest VLAN, over an 802.1Q interface on the machine's NIC, the taps its ports ([#330](https://github.com/GetFelix/ninelives/issues/330)). A guest's own tagged frames get the bridge's tag on top, so they stay in its VLAN |
| `VXLAN`, `WIREGUARD` | A guest network that names no VLAN goes between the machines as VXLAN inside WireGuard ([0032](../decisions/0032-volumes-and-networks-stand-alone.md), [#585](https://github.com/GetFelix/ninelives/issues/585)). The other kernels keep both off, since a `CAP_NET_ADMIN` holder could send traffic away through them (T70). Here `nl-net-bridge` holds it for the bridges anyway, and the packet filter fixes what may go in and out. They bring `NET_UDP_TUNNEL`, `NET_IP_TUNNEL`, `DST_CACHE`, `GRO_CELLS` and WireGuard's own ciphers |
| `NF_TABLES_BRIDGE` | nftables' bridge family, for the per-port rules that pin each tap to its lease's MAC and IP and keep guests off the host, Felix and the metadata address ([#346](https://github.com/GetFelix/ninelives/issues/346)). They load with the packet filter and need no bridge meta keys, reject or connection tracking |
| `SCHED_CORE` (and `SCHED_SMT` on aarch64) | Each child pool's slot launcher gives every child process group a fresh core scheduling cookie (`prctl(PR_SCHED_CORE, PR_SCHED_CORE_CREATE, 0, PR_SCHED_CORE_SCOPE_PROCESS_GROUP, 0)`) before `execve`, so two VMs, or a VM and host services, never share a core's SMT threads at once. Turning SMT off on machines with more than one tenant was the other answer; it costs every machine its second thread whether or not it shares |
| `MITIGATION_VMSCAPE` (x86_64), `ARM64_ERRATUM_834220` (aarch64) | The VMSCAPE mitigation and the Cortex-A57 KVM erratum, which only a KVM host builds |
| `XFS_FS` | The volumes partition ([0033](../decisions/0033-vm-volumes-on-xfs.md), [volumes-partition.md](volumes-partition.md)): a snapshot, a copy or a volume from an image is a clone of an open file, which needs no capability. Without its v4 format, case-folding, quotas, ACLs, realtime device, online repair and debugging. `EXPORTFS` comes with it |
| `AIO` | A VM's disks are opened with `O_DIRECT` and served with native AIO ([0021](../decisions/0021-vm-disks-are-files.md)). Without it QEMU falls back to a pool of threads, and says so only in its output. QEMU's is the one seccomp profile that allows the `io_*` calls |

| Off | Why |
|---|---|
| `VHOST_NET` (and all of vhost) | A VM's virtio queues are served by its QEMU, in its jail, not by host kernel threads reading guest memory. vhost-net comes on only once a measured throughput need is weighed against its surface |
| `KVM_IOAPIC`, `KVM_SMM`, `KVM_HYPERV`, `KVM_XEN` (x86_64) | No in-kernel I/O APIC, PIC or PIT: a VM runs with `kernel-irqchip=split`, the local APICs in KVM and the rest in QEMU's jail. No SMM, so guest firmware is built without it. No Hyper-V or Xen guest interfaces |
| `BRIDGE_VLAN_FILTERING`, `BRIDGE_NETFILTER`, `NF_CONNTRACK_BRIDGE`, `BRIDGE_IGMP_SNOOPING`, `BRIDGE_MRP`, `BRIDGE_CFM`, `VLAN_8021Q_GVRP`, `VLAN_8021Q_MVRP` | Per-VLAN bridges need no VLAN filtering; br_netfilter would pass bridged frames through the IP family's hooks too, and the bridge family's rules need no connection tracking; each of the rest is a protocol a guest could send frames to |
| KVM's test and debugging options, SGX, TDX and SEV | Not needed by a q35 or `virt` guest; each is its own surface |

The compute command line adds `kvm.nx_huge_pages=force` (executable huge
pages split on every CPU, not only those the kernel knows have the iTLB
multihit erratum) and `kvm_intel.nested=0` and `kvm_amd.nested=0` (no
nested virtualization) on x86_64. aarch64 adds none: nested virtualization
is off by default and pKVM is not asked for, and the allowlist keeps an
image parameter from changing either.

CI resolves the compute profile in the kernel job from the same tree and
holds it to checks 1 to 4. It is not built until the image build makes a
compute image (0015, "The image build gains profiles").

### What CI checks

On every pull request that touches `kernel/` or the image build, and on
every point-release bump:

1. **Resolved config matches.** CI regenerates the config and compares it
   byte for byte with `kernel/resolved/<target>-<arch>.config`. A change in
   any fragment, or a new upstream default, fails until the resolved file is
   updated in the same pull request, so the reviewer sees the full effect.
2. **Every fragment line landed.** An option a fragment sets that the
   resolved config does not contain as written (a missing dependency, an
   option renamed upstream) fails. Lines in upstream's `hardening.config`
   that cannot apply here are listed in `policy.toml` with the reason (for
   example `STRICT_MODULE_RWX`, which needs modules).
3. **Policy holds.** `policy.toml` lists options that must be set and must
   be unset. The must-be-unset list is the attack surface this page removes
   (modules, io_uring, BPF syscall, user namespaces, kexec, `/dev/mem`,
   debugfs, xtables, tc, and the rest named below). It is checked
   separately from the resolved diff so that removing one cannot slip
   through as part of a large diff.
4. **kernel-hardening-checker passes** on the resolved config, the command
   line and the expected sysctls, with every finding either fixed or listed
   in `hardening-exceptions.toml` (S2). Its version is pinned (S21).
5. **The command line carries the kernel policy.** The image design owns
   the exact command line and checks it byte for byte. This check reads
   that line from the built UKI and fails unless it contains every word
   `policy.toml` requires for the architecture (see
   [The command line](#the-command-line)). Every other word must be a
   parameter the image design owns, which `policy.toml` lists (the root,
   `dm-mod.*`, `init`, the console). Anything else fails, so `nokaslr`,
   `mitigations=auto,no_user_kernel`, `init-on-free=0`, `clearcpuid=smep`
   and spellings nobody thought to list are all rejected. Keys are compared
   with dashes and underscores alike, as the kernel compares them. A
   required key with another value (`panic=0`, a `sysctl.` word that differs
   from `policy.toml`) fails too.
6. **The pinned kernel accepts the built-in AMD microcode.** From 6.14 the
   AMD loader refuses a patch whose SHA-256 is not in the kernel's own
   table (`arch/x86/kernel/cpu/microcode/amd_shas.c`), so a microcode
   package newer than the kernel would build in and then never load. CI
   hashes every patch in the built-in AMD files and fails on any hash the
   pinned tree does not list.

### Hardening, by what it stops

Each group names the threat it addresses. Threat and requirement numbers
are from the [threat model](../threat-model.md) and
[requirements](../requirements.md).

#### No new kernel code at run time (T16, S2)

| Setting | Why |
|---|---|
| `CONFIG_MODULES=n` | Nothing can be loaded into the kernel. With no modules, module signing, `modules_disabled` and module autoloading (including line discipline and netdev autoload) do not exist. |
| `CONFIG_KEXEC=n`, `CONFIG_KEXEC_FILE=n`, `CONFIG_CRASH_DUMP=n`, `CONFIG_KEXEC_HANDOVER=n` | kexec replaces the running kernel with any image root supplies, which undoes verified boot from inside. The cost is no kdump (see S11 under [Open questions](#open-questions)). |
| `CONFIG_HIBERNATION=n`, `CONFIG_SUSPEND=n` | Hibernation writes all memory, credentials included, to disk and reads it back as trusted kernel state. The init has no suspend. |
| `CONFIG_BINFMT_MISC=n`, `CONFIG_BINFMT_SCRIPT=n` | No interpreter registration and no `#!` scripts. There is no shell or interpreter in the image (S1), so a script on any mount cannot run. |
| `CONFIG_STATIC_USERMODEHELPER=y` with an empty path, `CONFIG_UEVENT_HELPER=n` | The kernel never starts a user program on its own (core dump pipes, `request-key`, hotplug, `poweroff_cmd`). Each of those helpers would run as full root. One consequence: with an empty helper path, `call_usermodehelper` returns 0 without running anything, so `orderly_poweroff` thinks it succeeded and never falls back to a forced power-off. A host shutdown request that arrives that way (Hyper-V's `hv_utils`, Xen's shutdown watch) does nothing. The M6 targets on those hypervisors need another path. The power button is not affected: on both architectures it is an ACPI button that reports `KEY_POWER` to PID 1 as an input event, with no helper involved. |
| `CONFIG_COREDUMP=n` | See [Core dumps](#core-dumps). |

#### Lockdown in confidentiality mode (T16, T22, T47)

`CONFIG_SECURITY_LOCKDOWN_LSM=y`, `CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y`,
`CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY=y`.

Integrity mode stops user space from modifying the running kernel: `/dev/mem`
and friends, unsigned kexec, MSR writes, `ioperm`, ACPI table overrides, PCI
BAR access through sysfs, module parameters that set hardware addresses.
Confidentiality mode adds the ways to *read* kernel memory: `/proc/kcore`,
kprobes, BPF and perf reads of kernel data, tracefs, and dumping xfrm
secrets. On a machine where every service's credentials and every tenant's
records pass through kernel memory, reading it is as good as writing it.
The level is set by config, before any user process runs, and cannot be
lowered afterwards. Most of what lockdown blocks is also compiled out below;
lockdown is the second check for anything that is not.

[0007](../decisions/0007-kernel-from-upstream-source.md) said integrity mode
and is amended to match.

#### Interfaces that bypass or widen the sandbox (T16, S6)

| Setting | Why |
|---|---|
| `CONFIG_IO_URING=n` | io_uring performs file and network operations that seccomp never sees, and has been one of the largest sources of local privilege escalation. S6 and [0007](../decisions/0007-kernel-from-upstream-source.md). |
| `CONFIG_BPF_SYSCALL=n` | No `bpf(2)` at all, so no unprivileged eBPF, no verifier to attack, no BPF LSM, no XDP. `kernel.unprivileged_bpf_disabled` does not exist and is not needed. Classic BPF stays: seccomp filters and socket filters are built on it. |
| `CONFIG_BPF_JIT=y`, `net.core.bpf_jit_enable=1`, `net.core.bpf_jit_harden=2` | Classic BPF programs (seccomp filters, socket filters any process can attach) are JIT-compiled with constant blinding. `CONFIG_BPF_JIT_ALWAYS_ON` would also remove the interpreter, a known speculative execution gadget, but it depends on `BPF_SYSCALL`, which is off. So the interpreter is still built, and the JIT is what keeps it unused: `bpf_jit_enable=1` is the default on both architectures, the command line sets it anyway so CI checks it, and `/proc/sys` is read-only after boot. |
| `CONFIG_USER_NS=n` | Unprivileged user namespaces hand any process `CAP_NET_ADMIN` and `CAP_SYS_ADMIN` over objects it creates, which has exposed nf_tables, mount and filesystem code to unprivileged users for years. Compiled out, nobody can create one. Ubuntu and Debian restricted unprivileged user namespaces for the same reason: they were the first step of many privilege-escalation chains. |
| No network, IPC, UTS or time namespaces (`NET_NS`, `IPC_NS`, `UTS_NS`, `TIME_NS` off) | Nothing in the image uses them: the init isolates services with uids, cgroups, Landlock and seccomp ([init design](init.md#what-it-does-not-do)). |
| `CONFIG_PID_NS=y`, kept for one sysctl | `vm.memfd_noexec` (below) is built only with PID namespaces. Creating one needs `CAP_SYS_ADMIN`, which no process holds after the drop, and with no user namespaces there is no way to get it. Mount and cgroup namespaces cannot be compiled out and need the same capability. |
| `CONFIG_USERFAULTFD=n` | userfaultfd lets a process stall the kernel at a chosen page fault, which turns narrow race conditions into reliable exploits. Nothing in the image uses it. Stronger than `vm.unprivileged_userfaultfd=0`. |
| `CONFIG_KEYS=n` | No `add_key`, `keyctl` or `request_key`. Nothing uses the kernel keyring until M4 may need it for S16's sealed key (see [Open questions](#open-questions)). The seccomp deny errno, `EKEYREJECTED`, relies on it: only the keys code returns that errno ([init design](init.md#the-config)). |
| `CONFIG_SYSVIPC=n`, `CONFIG_POSIX_MQUEUE=n`, `CONFIG_CHECKPOINT_RESTORE=n`, `CONFIG_KCMP=n`, `CONFIG_FHANDLE=n`, `CONFIG_SYSFS_SYSCALL=n`, `CONFIG_UID16=n`, `CONFIG_AIO=n`, every `CRYPTO_USER_API_*` option (no `AF_ALG`) | Unused system calls and socket families with a history of bugs. The qemu test that runs every real service under its real profile for five minutes ([init design](init.md#test-plan)) catches anything we were wrong about. |
| `vm.memfd_noexec=2` | A memfd can never be made executable, so a service cannot run code from memory and bypass the `noexec` data partition. Landlock does not cover this: its rules are about paths, and a memfd lives on an internal mount it does not check. |

On x86_64 also: `CONFIG_IA32_EMULATION=n` and `CONFIG_X86_X32_ABI=n` (one
system call ABI, so a seccomp filter has one table to get right),
`CONFIG_MODIFY_LDT_SYSCALL=n`, `CONFIG_X86_IOPL_IOPERM=n`,
`CONFIG_X86_MSR=n`, `CONFIG_X86_CPUID=n`, `CONFIG_LEGACY_VSYSCALL_NONE=y`.
On aarch64, `CONFIG_COMPAT=n`.

On aarch64 also `CONFIG_ARM64_SVE=n`, and with it no SME, which depends on
it. Decided ([#90](https://github.com/GetFelix/ninelives/issues/90)): with
SVE on, the kernel keeps, switches and exposes a second, larger vector state
for every task that uses it, up to 2048-bit registers, with its own signal
frame records, `ptrace` register sets and `prctl` calls for the vector
length; SME adds a streaming mode and a matrix register on top. That is
kernel code reachable from every service, for a gain Felix does not use:
Felix and felixd are Rust built for the baseline aarch64 target, and
wasmtime lowers wasm SIMD to NEON. On Graviton 3 and 4, code that picks an
SVE version at run time, such as glibc's string functions where they have
one, uses its NEON version instead, and an SVE instruction gets `SIGILL`.
N1 measures Felix on Graviton with an SVE image as one of its cells; SVE is
turned on only by a decision record that shows a gain, and SME only if a
workload needs it. x86_64 has no equivalent switch: AVX and AVX-512 state
is always handled.

#### Reading other processes (T17, T67)

| Setting | Why |
|---|---|
| `CONFIG_SECURITY_YAMA=y`, `kernel.yama.ptrace_scope=3` | No process can `ptrace` another, whatever its uid or capabilities, and the value can never be lowered. Yama's check covers every attach-mode access, so `process_vm_readv`, `process_vm_writev`, opening `/proc/<pid>/mem` and `pidfd_getfd` are refused too. Debugging a live process needs a test image with a different command line, which is a different image. |
| `CONFIG_PROC_MEM_NO_FORCE=y` | A process's own `/proc/self/mem` writes obey page permissions, so it cannot patch its read-only code pages (the `FOLL_FORCE` override). That would bypass `noexec` and W^X the same way an executable memfd would. |
| `fs.suid_dumpable=0` | A process that changed credentials stays non-dumpable, so its `/proc` files stay root-owned. There are no setuid binaries (S24); this covers the launchers' uid change. |
| `fs.protected_symlinks=1`, `fs.protected_hardlinks=1`, `fs.protected_fifos=2`, `fs.protected_regular=2` | A service cannot plant a link or FIFO in a shared directory (`/run`, `/tmp`) that another uid then follows or opens. |
| `CONFIG_SECCOMP=y`, `CONFIG_SECCOMP_FILTER=y` | Each service's filter (S6). |
| `CONFIG_SECURITY_LANDLOCK=y` | Each service's file, signal and socket rules (S6). The init needs ABI 6 or later. |

**LSMs and their order.** `CONFIG_LSM="landlock,lockdown,yama"`, with the
capability module always first. These LSMs only deny, and every enabled LSM
must allow an operation, so the order does not change any outcome; it
decides which module refuses first and so which error a caller sees. The
string does decide which LSMs run at all: one built in but missing from it
is off. That is why the command line may not carry `lsm=` or `security=`.
No SELinux, AppArmor, Smack, TOMOYO or BPF LSM: the init's policy is uids,
Landlock and seccomp, and a MAC policy nobody writes is surface without
protection. LoadPin and SafeSetID are off too: with no modules and no kexec,
LoadPin would guard only firmware loads from the read-only root, and
nothing changes uid after the drop. IPE (only run what the dm-verity root
holds) is the likely addition in M4 and is an open question.

#### Information that makes exploits reliable (T16)

| Setting | Why |
|---|---|
| `CONFIG_KALLSYMS=n` | No `/proc/kallsyms`. Panics print raw addresses and the KASLR offset, and are symbolised offline from the `System.map` the reproducible build keeps for each release. |
| `kernel.kptr_restrict=2` | Kernel pointers printed with `%pK` show as zero to everyone. |
| `CONFIG_SECURITY_DMESG_RESTRICT=y` | Reading the kernel log needs `CAP_SYSLOG`, which no process holds after the drop. The serial console still carries it (S11). |
| `CONFIG_DEBUG_FS=n`, `CONFIG_FTRACE=n`, `CONFIG_KPROBES=n`, `CONFIG_UPROBES=n`, `CONFIG_PROFILING=n`, `CONFIG_PROC_KCORE=n`, `CONFIG_MAGIC_SYSRQ=n`, `CONFIG_KGDB=n` | Debug and tracing interfaces leak layout and often allow writes. SysRq would let anyone at the console dump memory or crash the machine. |
| `CONFIG_DEVMEM=n`, `CONFIG_DEVPORT=n` | No `/dev/mem` or `/dev/port`. `/dev/kmem` was removed upstream in 5.13; nothing to set. |
| `CONFIG_ACPI_TABLE_UPGRADE=n`, `CONFIG_ACPI_DEBUGGER=n`, `CONFIG_EFIVAR_FS=n` | Ways to run or install firmware-level code, or to write firmware variables, from user space. |
| `perf_event_open` | x86_64 selects `CONFIG_PERF_EVENTS` unconditionally, so there it stays, with `kernel.perf_event_paranoid=2` (the strictest level upstream defines; `3` is a distribution patch), lockdown blocking kernel reads, and every service's seccomp filter denying the call. On aarch64 `CONFIG_PERF_EVENTS=n`. |
| `CONFIG_SWAP=n` | No swap, so memory holding credentials is never written to disk. |

#### Memory corruption hardening (T16)

Most of this comes from upstream's `hardening.config`; the fragment states
it again where we depend on it, so a change upstream does not quietly
remove it.

| Purpose | Settings |
|---|---|
| Stack overflows | `STACKPROTECTOR_STRONG`, `VMAP_STACK` (guard pages), `SCHED_STACK_END_CHECK`, `RANDOMIZE_KSTACK_OFFSET_DEFAULT`, `INIT_STACK_ALL_ZERO`, `KSTACK_ERASE` where the compiler supports it, `ZERO_CALL_USED_REGS` |
| Copies between user and kernel memory | `HARDENED_USERCOPY`, `FORTIFY_SOURCE`, `UBSAN_BOUNDS` with `UBSAN_TRAP` |
| Heap use-after-free and info leaks | `INIT_ON_ALLOC_DEFAULT_ON`, `INIT_ON_FREE_DEFAULT_ON`, `SLAB_FREELIST_RANDOM`, `SLAB_FREELIST_HARDENED`, `SLAB_BUCKETS`, `RANDOM_KMALLOC_CACHES`, `SLAB_MERGE_DEFAULT=n`, `SHUFFLE_PAGE_ALLOCATOR` with `page_alloc.shuffle=1`, `KFENCE` |
| Corrupted kernel data structures | `LIST_HARDENED`, `BUG_ON_DATA_CORRUPTION`, `PAGE_TABLE_CHECK_ENFORCED`, `DEBUG_WX`, `STRICT_KERNEL_RWX` |
| Address layout | `RANDOMIZE_BASE`, `RANDOMIZE_MEMORY` (x86_64), `vm.mmap_rnd_bits` at the architecture's maximum, `DEFAULT_MMAP_MIN_ADDR=65536` |
| Forward-edge control flow | `CFI` (kCFI, Clang), `CFI_PERMISSIVE=n`; on x86_64 `X86_KERNEL_IBT` with `CFI_AUTO_DEFAULT` (`cfi=auto`), so FineIBT replaces kCFI on CPUs with IBT; on aarch64 `ARM64_BTI_KERNEL` |
| Return addresses | aarch64: `SHADOW_CALL_STACK` and `ARM64_PTR_AUTH_KERNEL`. x86_64 has no kernel shadow stack upstream: return addresses there are protected only by the stack protector and the return thunks of the CPU mitigations. |
| User space return addresses | aarch64: `ARM64_GCS`, the guarded control stack for user space, used where the CPU has it and the program asks for it. x86_64: `X86_USER_SHADOW_STACK`, from upstream's `hardening.config`. The kernel's own return addresses are the row above. |
| aarch64 extras | `ARM64_MTE` (used where the CPU has it), `ARM64_E0PD`, `UNMAP_KERNEL_AT_EL0`. Hardware tag KASAN (`KASAN_HW_TAGS`, in upstream's arm64 `hardening.config`) is off: it costs memory and CPU on every allocation and reports a bad access rather than panicking. |
| Hostile DMA (T54) | `IOMMU_SUPPORT`, `IOMMU_DEFAULT_DMA_STRICT`, `INTEL_IOMMU_DEFAULT_ON`, `AMD_IOMMU`, `EFI_DISABLE_PCI_DMA`. In qemu with no virtual IOMMU this is inert; it matters on bare metal (M6). |

KASLR is a speed bump, not a wall: side channels against it are public on
both architectures. Removing kallsyms, debugfs and pointer leaks takes away
the easy ways; it does not make the layout secret from a determined local
attacker.

On aarch64, KASLR needs a seed from the firmware. Without one the kernel
boots unrandomised and says so on the console; the qemu test fails on that
message (K12).

#### The packet filter, and nothing that rewrites packets after it (T18, T70, S7, S18)

S7 and S18 are enforced by one nftables ruleset loaded at boot. The kernel
side has three jobs: offer nftables and nothing else, keep the netfilter
netlink family to the one process that loads the ruleset, and leave no
other way for a holder of `CAP_NET_ADMIN` to filter, rewrite or redirect
traffic. These follow the netfilter/tc rule in S2 or S7, pending.

**Built in, nothing more:**

| Setting | Why |
|---|---|
| `NETFILTER`, `NF_TABLES`, `NF_TABLES_INET`, `NF_TABLES_IPV4`, `NF_TABLES_IPV6` | The ruleset. `meta skuid` and `skgid`, which S18 matches per service, are part of the nf_tables core. |
| `NF_CONNTRACK`, `NFT_CT` | `ct state established,related` for replies. |
| `NFT_REJECT`, `NFT_REJECT_INET`, `NFT_LIMIT` | Refuse unlisted traffic visibly to local senders, and rate-limit. |
| `NETFILTER_NETLINK` | Selected by `NF_TABLES`; the interface the loader uses. |

**Off:** every legacy xtables option (`NETFILTER_XTABLES`, its `_LEGACY`
and `_COMPAT` variants, `IP_NF_IPTABLES`, `IP6_NF_IPTABLES`,
`IP_NF_ARPTABLES`, `BRIDGE_NF_EBTABLES` and their `_LEGACY` options), so
nftables is the only packet filter and `nft_compat` cannot be built;
`NF_TABLES_ARP`, `NF_TABLES_BRIDGE`, `NF_TABLES_NETDEV`; NAT; every
conntrack helper (in-kernel parsers for FTP, SIP and others); `NF_CT_NETLINK`,
`NETFILTER_NETLINK_QUEUE`, `NETFILTER_NETLINK_LOG`, `NETFILTER_NETLINK_ACCT`,
`NETFILTER_NETLINK_OSF`; IPVS (`IP_VS`), which also takes rules through
`setsockopt` (S2).

**Who can reach `NETLINK_NETFILTER`.** nfnetlink accepts a message only from
a sender with `CAP_NET_ADMIN` in the network namespace's user namespace.
With no user namespaces that is the initial one, so the only candidates are
processes holding `CAP_NET_ADMIN`: the loader that runs once at boot and
exits, and the DHCP client (S6). The DHCP client's seccomp filter refuses
`socket(AF_NETLINK, *, NETLINK_NETFILTER)` by matching the first and third
arguments. The kernel has no way to freeze a ruleset, so this is the whole
guarantee: after the loader exits, no process holds both `CAP_NET_ADMIN`
and a filter that lets it open that family. The loader is the phase-0
firewall service, which runs the init binary's `init firewall load`
([firewall.md](firewall.md)); PID 1 itself never opens the family.

**Traffic control is compiled out.** `CONFIG_NET_SCHED=n`. That removes
the tc netlink interface entirely (`sch_api`, `cls_api`, `act_api` are not
built), so `RTM_NEWQDISC`, `RTM_NEWTFILTER` and `RTM_NEWACTION` have no
handler, and no classifier or action can exist: in particular `act_pedit`,
`act_nat` and `act_mirred`, which a `CAP_NET_ADMIN` holder could otherwise
use over `NETLINK_ROUTE` to rewrite or mirror traffic after netfilter has
passed it. The ingress and clsact hooks (`NET_XGRESS`) go with them.

What stays of tc is what upstream builds unconditionally and cannot be
configured without `NET_SCHED`:

| Piece | Why it stays |
|---|---|
| `sch_generic`: `pfifo_fast` and `noqueue` | The default queue on each transmit queue, and on loopback. Always built; with no tc interface, nothing can replace or reconfigure it. |
| `sch_mq` | The root that gives a multiqueue device (virtio-net with several queues) one `pfifo_fast` per queue. Always built. |
| `sch_frag` | Built with `INET`; it is only called from tc actions and Open vSwitch, neither of which exists here. |

If N1 shows that a better queue discipline (`fq` or `fq_codel`) matters for
Felix, `NET_SCHED` comes back with exactly that qdisc and still no
classifiers or actions (`NET_CLS=n`, `NET_CLS_ACT=n`). That reopens the
qdisc netlink messages to `CAP_NET_ADMIN` holders, so it needs a decision
record.

**Other ways to redirect traffic, also off:** `TUN` (a tap device turns
routed traffic into a file a process reads), `BRIDGE`, `VLAN_8021Q`,
`MACVLAN`, `IPVLAN`, `VETH`, `VXLAN`, `GENEVE`, every IP tunnel,
`WIREGUARD`, `XFRM` (IPsec policies can redirect and encrypt traffic
elsewhere), `MPLS`, `FIB_RULES` (policy routing), `LWTUNNEL`, `NET_SHAPER`,
`OPENVSWITCH`. The compute profile turns on the few of these that guest
networks need ([above](#deployment-profiles)). What a `CAP_NET_ADMIN` holder can still change is addresses,
routes, link state and neighbour entries, which the DHCP client needs. A
hostile route can send traffic elsewhere; TLS keeps it unreadable (T70, S10).

Other protocol families are off unless a service uses them: no SCTP, TIPC,
RDS, L2TP, CAN, Bluetooth, wireless, NFC, X.25, AX.25, ATM, `VSOCKETS`, or
`PACKET_DIAG` and the other `*_DIAG` modules. `PACKET` stays because a DHCP
client sends before it has an address, and opening one needs `CAP_NET_RAW`.

#### CPU flaws and microcode (T56, T47, S17)

- `CONFIG_CPU_MITIGATIONS=y` and every `MITIGATION_*` option the pinned
  tree offers for the architecture is on. `policy.toml` lists them, so a new
  one in a point release is noticed. The command line sets none of them off
  (CI check 5).
- `pti=on` forces page table isolation even on CPUs that report they do not
  need it, because isolation also hides the kernel's mappings from
  prefetch-based KASLR attacks. This costs every system call (see
  [What the hardening costs](#what-the-hardening-costs)).
- `CONFIG_X86_INTEL_TSX_MODE_OFF=y`: TSX has carried several data leaks and
  nothing in the image uses it.
- Speculative store bypass and indirect branch protections stay at the
  upstream default (`prctl`), so a process can ask for them. felixd runs
  untrusted WebAssembly in its own address space (B3), which is the case
  those controls exist for; whether felixd asks is an open question for
  felixd, not a kernel default that would slow every service.
- SMT stays on. `nosmt` would halve the CPUs a machine has. On a cloud, the
  guest's view of sibling vCPUs says little about the host's cores, so
  `nosmt` in a guest buys less than it costs. Bare metal (M6) reopens this.
- **Microcode** (x86_64): `CONFIG_MICROCODE` with
  `CONFIG_MICROCODE_LATE_LOADING=n`. There is no initrd
  (`CONFIG_BLK_DEV_INITRD=n`), so microcode is built into the kernel with
  `CONFIG_FW_LOADER` and `CONFIG_EXTRA_FIRMWARE`, listing the files from
  Debian's `intel-microcode` and `amd64-microcode` packages (pinned like
  every package). The early loader tries built-in firmware first, so it
  loads before the kernel starts PID 1, and from M4 the UKI's signature
  covers it. From 6.14 the AMD loader also refuses any patch whose hash is
  not in the kernel's table; CI check 6 catches that at build time. The cost: a microcode update is a
  kernel rebuild. That is the same pull request, review and tests as a point
  release, and fits S9's 72 hours. In a VM the hypervisor owns microcode and
  the guest's load does nothing; the cloud provider's microcode is in what
  we trust. aarch64 has no OS-loaded microcode.

### Core dumps

`CONFIG_COREDUMP=n`. No process on the machine can produce a core, and
`/proc/sys/kernel/core_pattern` does not exist: the sysctl is registered by
the core dump code, so a write to it fails with `ENOENT`. That is a stronger form of what S24
asks for: the risk is a `core_pattern` that names a pipe (`|`), or in recent
kernels a socket (`@`), whose handler the kernel runs or trusts as root on the
next crash. With core dumps compiled out there is no pattern to point
anywhere. Services already get a hard `RLIMIT_CORE` of 0 from the init.

If a later design (S11) wants service cores, `COREDUMP` comes back with the
pattern fixed on the command line as
`sysctl.kernel.core_pattern=/usr/lib/ninelives/no-core`: a path on the
read-only root, so every write fails, never `|` or `@`, and CI rejects any
other value. Either way the init does not write `core_pattern`: there is
no file to write now, and the command line would set it then. S24 states
the current choice.

### The command line

The image design owns the exact line, including `init=`, the console, the
root and the dm-verity table ([image design](image.md#boot-without-an-initrd)).
This page owns the words the kernel policy requires, kept in `policy.toml`
per architecture, and the only other parameters the line may carry: `root`,
`rootfstype`, `rootflags`, `rootwait`, `init`, `console`, `earlycon`,
`loglevel`, `quiet` and anything under `dm-mod.`. CI check 5 fails if the
image's line is missing a required word or carries any other word. The
image design adding a parameter means adding it to `image_keys` in the same
pull request.

Both architectures:

```
ro panic=10 oops=panic page_alloc.shuffle=1
sysctl.kernel.kptr_restrict=2
sysctl.kernel.yama.ptrace_scope=3
sysctl.net.core.bpf_jit_enable=1
sysctl.net.core.bpf_jit_harden=2
sysctl.vm.memfd_noexec=2
sysctl.fs.suid_dumpable=0
sysctl.fs.protected_symlinks=1
sysctl.fs.protected_hardlinks=1
sysctl.fs.protected_fifos=2
sysctl.fs.protected_regular=2
```

x86_64 adds:

```
pti=on
sysctl.kernel.perf_event_paranoid=2
```

aarch64 adds nothing. `pti=on` has no meaning there (its equivalent,
`UNMAP_KERNEL_AT_EL0`, is set in config), and with `PERF_EVENTS=n`
`kernel.perf_event_paranoid` does not exist, so setting it would only log
an unknown sysctl. `policy.toml`'s expected sysctls are split the same way.

The root is erofs on dm-verity, set up by the kernel from `dm-mod.create`.
That parameter takes each device as `major:minor` or a `/dev` path, not
`PARTUUID=`, so the image's line names the devices that way.

Where a setting has a config default, the config sets it and the command
line does not repeat it: lockdown, `init_on_alloc`, `init_on_free`,
`dmesg_restrict`, `slab_nomerge`, hardened usercopy, IOMMU strict mode,
`mmap_min_addr`. The rest are `sysctl.` words, which the kernel applies
before it starts PID 1, so no process ever sees the defaults and the init
needs to write no sysctl. From M4 the command line is inside the signed kernel
image (S13); before M4 it is as trusted as the kernel file itself (T46).

`panic_on_warn` is deliberately not set. A `WARN` is a kernel bug report,
not proof of corruption, and every machine in a cluster runs the same
kernel: one `WARN` reachable from the network or from a hypervisor event
would then reboot every machine at once and take the quorum with it. An
oops still panics (`oops=panic`). This is listed as a hardening-checker
exception and is reopened with fleet data.

### Read-only `/proc/sys`

Every sysctl is final when PID 1 starts. The init then bind-mounts
`/proc/sys` on itself and remounts the bind read-only (step 7 of
[Boot, as root](init.md#boot-as-root)), before any service runs. After that
no write to `/proc/sys` succeeds for any process (`EROFS`). Undoing the
remount needs `CAP_SYS_ADMIN` in the initial user namespace, which no
process holds after the drop, and with no user namespaces there is no other
one. The `sysctl(2)` system call no longer exists upstream.

This matters even without root: the `net.*` sysctls let any holder of
`CAP_NET_ADMIN` write them (`ip_forward`, `rp_filter`, and the rest), and
the DHCP client holds it. The read-only mount stops that.

### What the init needs from the kernel

From the [init design](init.md):

| The init uses | Config |
|---|---|
| cgroup v2 with `cgroup.kill`, `nsdelegate`, `memory_recursiveprot`, and the cpu, memory, io and pids controllers | `CGROUPS`, `MEMCG`, `CGROUP_PIDS`, `CGROUP_SCHED`, `FAIR_GROUP_SCHED`, `BLK_CGROUP`, `BLK_CGROUP_IOCOST` (for `io.weight`) |
| A child pool slot's limits ([0017](../decisions/0017-jailed-child-pools.md)): `cpu.max` and `io.max` | `CFS_BANDWIDTH`, `BLK_DEV_THROTTLING`. A cgroup file the init writes exists only if its option is built, and a missing one stops the boot in `emergency` at the file's `chown`. `scripts/tests/test_cgroup_kernel.py` ties every cgroup file named in the init's source to its options, and fails unless `policy.toml` requires each and every resolved config has it |
| `clone3` with `CLONE_INTO_CGROUP` and `CLONE_PARENT`, `waitid`, pidfds | core, always built |
| Landlock ABI 6 or later, seccomp filters, `no_new_privs`, securebits, ambient capabilities | `SECURITY_LANDLOCK`, `SECCOMP_FILTER`, `MULTIUSER`; the rest is core |
| `signalfd`, `epoll`, `timerfd`, `eventfd` | `SIGNALFD`, `EPOLL`, `TIMERFD`, `EVENTFD` (each behind `EXPERT`, so listed) |
| Project quotas on the data partition (`prjquota`) | `QUOTA`, `QUOTACTL`, `QFMT_V2` (the format of ext4's internal quota files; without it the `prjquota` mount fails), ext4 |
| `/proc` with `hidepid`, sysfs, devtmpfs, tmpfs for `/run`, cgroup2 | `PROC_FS`, `PROC_SYSCTL`, `SYSFS`, `DEVTMPFS`, `TMPFS` (`SHMEM`); `DEVTMPFS_MOUNT=n` so the init mounts `/dev` with its own options |
| The power button as an input device reporting `KEY_POWER` | `INPUT`, `INPUT_EVDEV`, `ACPI_BUTTON` on both architectures. On aarch64 the button is an ACPI Generic Event Device, which the ACPI core handles. |
| `/dev/watchdog` | `WATCHDOG`, `I6300ESB_WDT`, `SOFT_WATCHDOG` as the fallback, and `WATCHDOG_NOWAYOUT=y`, so no process holding the device can disarm it |
| `reboot(2)` with `LINUX_REBOOT_CMD_CAD_OFF`, `RB_AUTOBOOT`, `RB_POWER_OFF` | core |
| `/sys/kernel/security` for the tests below | `SECURITYFS` |

### Drivers and filesystems for M0 to M2

The targets are qemu's `q35` machine on x86_64 and `virt` on aarch64, both
booting through UEFI.

| Need | x86_64 | aarch64 |
|---|---|---|
| Guest support | `ACPI`, `HYPERVISOR_GUEST`, `PARAVIRT`, `KVM_GUEST` (kvm-clock) | `ACPI`, `ACPI_SPCR_TABLE`. Booted through UEFI, `virt` describes the machine with ACPI tables, not a device tree, as arm64 clouds do. To verify in [#3](https://github.com/GetFelix/ninelives/issues/3): the kernel picks ACPI. The power button reaching PID 1 is checked by the `--powerdown` boot in CI on both architectures ([#86](https://github.com/GetFelix/ninelives/issues/86)). |
| Firmware boot | `EFI`, `EFI_STUB` | same |
| Console | `SERIAL_8250`, `SERIAL_8250_CONSOLE`; `VT=n`, no framebuffer | `SERIAL_AMBA_PL011`, `SERIAL_AMBA_PL011_CONSOLE` |
| Bus | `PCI`, `VIRTIO_PCI` | `PCI`, `PCI_HOST_GENERIC`, `VIRTIO_PCI` |
| Disk | `VIRTIO_BLK`, `EFI_PARTITION` (GPT, with partition names in uevents for the init) | same |
| Network | `VIRTIO_NET`, with UDP GSO and GRO (N2) from the core | same |
| Entropy | `HW_RANDOM_VIRTIO`, which also seeds the boot | same; aarch64 KASLR also needs the firmware's RNG |
| Clock | `RTC_DRV_CMOS`; `PTP_1588_CLOCK_KVM`, so chrony can use the hypervisor's clock (S15) | `RTC_DRV_EFI`, since `virt`'s PL031 is the firmware's and not in its ACPI tables; `PTP_1588_CLOCK_KVM` |
| Power button, watchdog | as in the table above | as above; `i6300esb` is a PCI device and works on `virt` too |
| TPM, for the attested join | `TCG_TPM`, `TCG_TIS` (qemu's `tpm-tis`), `TCG_CRB`; `HW_RANDOM_TPM`, the RNG where there is no virtio-rng; `TCG_TPM2_HMAC=n` | `TCG_TPM`, `TCG_TIS` (qemu's `tpm-tis-device`), `TCG_CRB`; same |

**The root, from M0.** The image design boots an erofs root on dm-verity,
set up by the kernel itself with no initrd
([image design](image.md#boot-without-an-initrd)). So `common.config` has:

| Setting | Why |
|---|---|
| `BLK_DEV_DM`, `DM_VERITY`, `DM_INIT` | dm-verity, created from `dm-mod.create` on the command line before the root is mounted |
| `CRYPTO_SHA256` | The verity hash |
| `DM_VERITY_FEC=n`, `DM_VERITY_VERIFY_ROOTHASH_SIG=n` | No error correction (a bad block panics, it is not repaired), and the root hash is covered by the UKI's signature, not a kernel keyring |
| `EROFS_FS` | The root |
| `EROFS_FS_ZIP=n`, and so no LZ4, LZMA, DEFLATE or zstd decompressor | The root is uncompressed. Every erofs CVE so far has been in the compressed-data paths, and a decompressor is a parser for attacker-shaped bytes if verity is ever bypassed. The cost is a larger root partition, which the image design budgets. |
| `EROFS_FS_XATTR=n`, `EROFS_FS_POSIX_ACL=n` | The image writes no extended attributes |
| `BLK_DEV_INITRD=n` | No initrd at all; microcode is built in (see [CPU flaws and microcode](#cpu-flaws-and-microcode-t56-t47-s17)) |

What happens when verity finds a bad block is the image design's call. The
table it uses panics, and `panic=10` reboots into the same corrupted root.
ChromeOS avoids that loop by marking the kernel slot bad on verity
corruption so the firmware falls back to the other slot; the A/B layout in
the image design is where that belongs.

**Other filesystems:** ext4 with `QUOTA` and `QFMT_V2` (the data
partition), tmpfs, proc, sysfs, devtmpfs, cgroup2, securityfs. Off: every
other disk filesystem, FUSE, overlayfs, NFS, CIFS, 9p, squashfs, and vfat
(the kernel never mounts the EFI partition). M4 adds, for S16, `DM_CRYPT`
and `DM_INTEGRITY` or authenticated encryption.

**Off for every M0 to M2 target:** USB, Thunderbolt, FireWire, sound, DRM,
framebuffers, HID, wireless, Bluetooth, NVMe and SCSI (no target uses them
yet), KVM host support, and virtio devices nothing uses (balloon, vsock,
9p, input, GPU). Each driver left in is parsing input from a device; T54
says the device may be hostile.

**Adding a driver or filesystem.** A pull request adds the lines to the
target's fragment with the reason, updates the resolved config, and shows
the target booting in CI. A driver goes in a target fragment, not
`common.config`, unless every target needs it. A driver that needs firmware
gets it from Debian's firmware packages ([0007](../decisions/0007-kernel-from-upstream-source.md)).
A driver that is not in mainline, or needs a module, is a reason to reopen
0007.

## Invariants

Each is checked by a test in the [Test plan](#test-plan).

- **K1.** The running kernel is in lockdown confidentiality mode:
  `/sys/kernel/security/lockdown` reads `none integrity [confidentiality]`,
  and `/proc/kcore`, `/dev/mem`, `/dev/port` and `/sys/kernel/debug` do
  not exist.
- **K2.** No code can be added to the running kernel: `init_module`,
  `finit_module`, `kexec_load` and `kexec_file_load` return `ENOSYS`, and
  `/proc/modules` does not exist.
- **K3.** System calls for compiled-out features return `ENOSYS` even when
  the caller's seccomp filter allows them: `io_uring_setup`, `bpf`,
  `userfaultfd`, `add_key`, `keyctl`, `msgget`, `shmget`, `semget`,
  `mq_open`, `kcmp`, `modify_ldt`, `iopl`, `ioperm`, `uselib`,
  `name_to_handle_at`; `perf_event_open` too on aarch64.
  `/proc/self/ns/net`, `ipc`, `uts`, `time` and `user` do not exist, and
  neither does `/dev/userfaultfd`. (`unshare` without privilege cannot show
  this: only the user namespace flag returns `EINVAL`, the others return
  `EPERM` before the kernel looks at the config.)
- **K4.** The booted kernel's config is the reviewed one: `/proc/config.gz`
  (`IKCONFIG_PROC`, kept for this test; the config is public anyway) equals
  `kernel/resolved/<target>-<arch>.config`. *Built (qemu):* the test image
  holds `kernel/resolved/qemu-<arch>.config` at
  `/usr/lib/ninelives/test/kernel.config`, and the inspector (`nl-inspect`)
  compares the CRC-32 and length that `/proc/config.gz`'s gzip trailer
  records with that file's; a difference sets its kernel bit (16). Decided:
  the trailer, not the inflated text, since the init has no inflate and the
  kernel writes `config.gz` from the `.config` it was built with; the check
  finds a kernel built from another config, not one made to collide.
- **K5.** `/proc/cmdline` contains every word `policy.toml` requires for
  the architecture and no word outside `policy.toml`'s allowlist. That it
  equals the image's line byte for byte is the image design's check.
- **K6.** Every sysctl in `policy.toml` reads back its value, and after boot
  every write to any file under `/proc/sys` fails with `EROFS`, from every
  process including those holding `CAP_NET_ADMIN`. *Built (qemu):* the test
  image holds `policy.toml`'s sysctls for its architecture, one
  `name = value` line each, at `/usr/lib/ninelives/test/sysctl.conf`, and
  the inspector (`nl-inspect`) reads each back from `/proc/sys`; a value
  that differs, a file missing or a list it cannot parse sets its kernel bit
  (16). A file only root may read (`net.core.bpf_jit_harden` is 0600) may
  refuse it; for those the boot test fails on any console line in which the
  kernel says it could not set a command-line sysctl, and K5 needs the word
  on the command line. The writes are I19's check: `probe-sysctl`, holding `CAP_NET_ADMIN`,
  opens every file under `/proc/sys` for writing and needs `EROFS` or
  `EACCES` from each (init.md, "Test plan"). Decided: the image carries the
  list rather than the inspector printing values for the host to compare,
  since a service's output never reaches the console, and the inspector
  accepts only dotted lowercase names and numbers, so the file cannot point
  it outside `/proc/sys`.
- **K7.** No process can ptrace, `process_vm_readv` or open
  `/proc/<pid>/mem` of another; `kernel.yama.ptrace_scope` reads 3. A write
  through `/proc/self/mem` to a read-only page of its own code fails.
  *Built (qemu):* the test image's `probe-trace` forks a sibling that calls
  `PTRACE_TRACEME` and one it tries to look into, both with its uid, its
  Landlock domain and the seccomp program that allows every call. It needs
  `EPERM` from `PTRACE_TRACEME` and `PTRACE_SEIZE`, `ENOSYS` or `EPERM` from
  `process_vm_readv` (`CROSS_MEMORY_ATTACH` is off), and the open of the
  sibling's `/proc/<pid>/mem` refused, and the same against PID 1. The
  inspector already checks that `ptrace_scope` reads 3. Decided: the
  `/proc/self/mem` write is refused by Landlock before the kernel sees it,
  since `init check` refuses a write rule on `/proc`, so from a service it
  shows the open refused, not `PROC_MEM_NO_FORCE`; that option's half rests
  on K4. The probe writes back the byte it read, so if the write ever went
  through it changes nothing.
- **K8.** The set of active LSMs in `/sys/kernel/security/lsm` is exactly
  {capability, landlock, lockdown, yama}, compared as a set since the order
  changes no outcome, and Landlock reports ABI 6 or later.
- **K9.** After the packet filter is loaded, no service can open a
  `NETLINK_NETFILTER` socket or change the ruleset: the ruleset's hash at
  the end of a run equals the hash right after loading.
- **K10.** No process can create a qdisc, filter or action:
  `RTM_NEWQDISC`, `RTM_NEWTFILTER` and `RTM_NEWACTION` from a process
  holding `CAP_NET_ADMIN` are refused. *Built (qemu):* the test image's
  `probe-sysctl`, which holds `CAP_NET_ADMIN` alone, sends each over
  `NETLINK_ROUTE` (a qdisc and a filter on `lo`'s root, an empty action)
  and needs `EOPNOTSUPP` in each acknowledgement: `NET_SCHED` is not built,
  so rtnetlink has no handler for them; anything else, or no
  acknowledgement, sets its bit 64. Decided: the sysctl probe sends them,
  not a probe of its own, because it is the one service the test init lets
  hold `CAP_NET_ADMIN`, and without that capability rtnetlink answers
  `EPERM` before it looks for a handler, which would prove nothing.
  `EOPNOTSUPP` and nothing else, because a kernel with traffic control
  would refuse these kindless requests too, with `EINVAL` or `ENOENT`.
- **K11.** Nothing turns a CPU mitigation off: no word outside the
  allowlist in the command line, every `MITIGATION_*` in `policy.toml` set,
  and on cloud targets no file in `/sys/devices/system/cpu/vulnerabilities`
  starts with `Vulnerable` (S17).
- **K12.** KASLR is active: two boots of the same image print different
  kernel offsets, and the console never shows that KASLR was disabled.
- **K13.** The kernel never starts a user program on its own: the static
  usermode helper path is empty, and `/proc/sys/kernel/core_pattern` does
  not exist.
- **K14.** The resolved config passes kernel-hardening-checker with only
  the exceptions in `hardening-exceptions.toml`.
- **K15.** On a machine where the platform lets the guest load microcode
  (bare metal, M6), the revision in `/proc/cpuinfo` is at least the pinned
  package's for that CPU, before PID 1 starts.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| A point release or a line change alters a default | The resolved config diff fails CI until someone updates it in the pull request | The change is reviewed instead of shipped silently |
| A fragment option does not land (missing dependency, renamed upstream, as `CFI_CLANG` became `CFI`) | CI check 2 fails | A dropped hardening option is found at build time, not by an attacker |
| The tarball's signature or hash does not match | The build fails closed | S4 |
| A service needs something compiled out (wasmtime wanting `userfaultfd`, say) | The traced five-minute qemu run of every real service shows the error, before merge | The fix is a reviewed config change with a reason, or a change to the service, never a quiet re-enable |
| A kernel bug a service can reach | The service's uid becomes root on that machine (T16) | Accepted in [0001](../decisions/0001-linux-kernel.md). This page shrinks what is reachable; it cannot make what remains bug-free. A compromised machine is replaced (S25). |
| An oops, a UBSAN trap, a CFI violation, a detected list or page table corruption | Panic, panic log on the console, reboot after 10 s | Running on with a corrupted kernel is worse than losing one machine; the cluster tolerates that (T64) |
| A kCFI false positive in a driver's indirect call | The same panic, on every machine that reaches it | The qemu boot and service runs reach the common paths before merge. Permissive mode would turn CFI into a log line, so it stays off. |
| A `WARN` | Logged, the machine keeps running | See `panic_on_warn` above: a cluster-wide reboot on one shared bug is the worse outcome |
| The init's loop hangs | The watchdog resets the machine; `NOWAYOUT` means nothing can disarm it first | The init design's watchdog row |
| aarch64 boots without a KASLR seed | The console says so and the K12 test fails | The target is fixed (virtio-rng, firmware RNG) before it ships |
| A CPU feature is missing (IBT, MTE, pointer authentication) | The kernel boots without it; kCFI still checks indirect calls | Recorded by the boot test so the protection level on each target is known |
| A cloud host lacks a mitigation's microcode | `vulnerabilities` reports `Vulnerable`, the S17 boot test fails, the target does not ship | S17. Accepting it needs a decision record. |
| Kernel security release while a bump is in review | The next release supersedes it; the advisory job opens a new pull request | S9's clock runs from the upstream fix, not from our pull request |
| A hardening option costs Felix more than N1's noise band | N1 fails on the change that introduced it | The default is that security wins; keeping a cost or removing an option needs a decision record with the measurement |

## Security

**Runs as:** the kernel. It reaches everything and is the trusted base for
every other boundary (B2, B3).

**Trusts:** the hardware, firmware and hypervisor
([threat model](../threat-model.md#what-we-trust)); kernel.org's stable
maintainers' keys; upstream commits (T38, accepted); the pinned Clang.

**What an unprivileged service can still reach** after this config and
before its own seccomp filter narrows it: the system call core, VFS,
ext4, erofs reads, tmpfs, procfs and sysfs reads (narrowed by `hidepid` and Landlock),
`AF_UNIX`, UDP and TCP over IPv4 and IPv6, `NETLINK_ROUTE` reads, classic
BPF socket filters, futexes, memory management, signals, pidfds, epoll, and
the cgroup files it owns. That is the residual surface. A holder of
`CAP_NET_ADMIN` adds nf_tables (only the loader) and rtnetlink address and
route changes; a holder of `CAP_NET_RAW` adds packet sockets; a holder of
`CAP_SYS_TIME` adds clock setting.

**Requirements met:** S2 (all of it), S17 (the kernel side; microcode
packaging with the image), the kernel side of S6 (the sandboxing features
exist and the bypasses do not), S7 and S18 (the packet filter exists and
cannot be rewritten after boot), S24 (no core pattern to abuse, read-only
`/proc/sys`, no user namespaces to regain capabilities), S3 (no kernel
interface writes the root), N2. The netfilter/tc rule in S2 or S7, pending.

**Threats answered:**

| Threat | What this page does |
|---|---|
| T16 (root from a service through the kernel) | Shrinks reachable kernel code to the list above; no modules, no namespaces, no BPF, no io_uring, no userfaultfd; memory hardening; lockdown. A bug in what remains still wins. |
| T17, T67 (reading another service or PID 1) | Yama 3, non-dumpable processes, no kallsyms |
| T18, T70 (calling out, rewriting traffic) | nftables only, nfnetlink only for the loader, no tc, no tunnels, tap or xfrm |
| T22 (secrets in crash dumps) | No memory dumps exist; what survives a panic is the log |
| T47 (command line changes) | CI's exact command line; signed from M4 |
| T54 (hostile devices) | No USB or hotplug buses, strict IOMMU where one exists |
| T56 (CPU flaws) | All mitigations, PTI forced, TSX off, early microcode |
| T64 (repeated crashes) | Oops panics and reboots; accepted |

### What the hardening costs

Estimates, all to be measured by N1 on the same cloud machines
([#58](https://github.com/GetFelix/ninelives/issues/58)). Debian 13's stock
kernel, the N1 baseline, also runs with CPU mitigations on, so those are not
a NineLives-only cost; the rest are, to the extent the baseline does not
enable them.

| Setting | Where Felix pays | Expectation |
|---|---|---|
| `init_on_free` | Every page evicted from the page cache is zeroed. A broker that streams segments through the cache evicts constantly. | Probably the largest single cost. Upstream's Kconfig help says 3 to 5% typical, up to 8%. |
| `init_on_alloc` | Every page cache page is zeroed before the read that fills it | Upstream says under 1% typical, up to 7% |
| `pti=on` on CPUs that do not need it | Every system call and interrupt switches page tables. QUIC is syscall heavy; GSO and GRO batching (N2) is what keeps the count down. | Small on CPUs with PCID, noticeable on older ones |
| `KSTACK_ERASE` | Every system call | A few percent on syscall-heavy loads |
| CPU mitigations | Every system call and context switch | Large on some CPU generations; shared with the baseline |
| Hardened usercopy, slab hardening, `slab_nomerge`, random kmalloc caches | Copies, allocation; memory overhead for unmerged caches | Small |
| kCFI or FineIBT | Indirect calls in the network and filesystem paths | Small |
| No tc | No `fq` or `fq_codel` | Unknown; measured, see above |
| No io_uring | Felix's optional io_uring flusher is unavailable | Already its own N1 cell |
| Strict IOMMU | DMA unmaps on NVMe and NICs, bare metal only | Measured in M6 |
| No SVE on aarch64 | Only code with an SVE path, such as glibc's string functions, falls back to NEON on Graviton 3 and 4 | Small: Felix, felixd and wasmtime use no SVE; an N1 cell boots an SVE image to check |

The perf check: when an N1 cell falls outside the band, a diagnostic run
boots the same image with one setting changed at a time (`init_on_free=0`,
`init_on_alloc=0`, `pti=auto`, and Debian's kernel version with our config)
to name the cause. Diagnostic images are never shipped. What happens next
is a decision record, and by the rule in [requirements](../requirements.md)
the hardening stays unless that record accepts a measured cost and says why.

## Test plan

CI checks run on every pull request that touches `kernel/` or the image
build. qemu tests boot the CI image: x86_64 is the `boot` job, aarch64 waits
for its image ([#99](https://github.com/GetFelix/ninelives/issues/99)). Tests that read
kernel state use the test image's `nl-inspect` service ([init
design](init.md#test-plan)); tests that try forbidden calls use a test
service whose seccomp filter allows them, so the refusal is the kernel's.
The host side of every qemu test captures the serial console.

Decided: the test image mounts no securityfs. The inspector reads the LSMs
that run with `lsm_list_modules` (Linux 6.8) and Landlock's ABI with
`landlock_create_ruleset`, so K8 needs no mount the production image
lacks, and the test image's root stays the production root's mounts.
K1 needs none either. Lockdown prints `Kernel is locked down from Kernel
configuration` at boot, which says the level was set by the config and
not raised later, and the config says confidentiality (K4). On x86_64 the
inspector then asks lockdown directly: a `perf_event_open` for its own
user time opens, and the same call asking for the registers at each sample
(`PERF_SAMPLE_REGS_INTR`) gets `EPERM`, with lockdown's `unsafe use of perf
is restricted` on the console. That reason is above integrity, so only
confidentiality refuses it. aarch64 has no perf events, so there the boot
line and the config are the check.

| Test | Kind | Proves |
|---|---|---|
| Regenerate the config and compare with the committed resolved config | CI | resolved config matches |
| Every fragment line is in the resolved config as written; every line has a reason; seeded with a misspelt option to see it fail | CI | fragment lines landed |
| `policy.toml` must-set and must-unset lists, seeded with `CONFIG_IO_URING=y` to see it fail | CI | the removed surface stays removed |
| kernel-hardening-checker on config, command line and sysctls | CI | K14 |
| The UKI's command line contains every required word for its architecture and nothing outside the allowlist; seeded with one missing word and one unlisted word to see it fail | CI | K5 (build side), K11 (command line) |
| Read `/sys/kernel/security/lockdown`; try `/proc/kcore`, `/dev/mem`, `/dev/port`, `/sys/kernel/debug` | qemu. *Built:* without securityfs (above). Every boot that reaches ready must say `Kernel is locked down from Kernel configuration` once and from nowhere else. The inspector needs each of the four paths to be absent (`ENOENT`), and on x86_64 a `PERF_SAMPLE_REGS_INTR` open to get `EPERM` where the same open without it succeeds, and the x86_64 test boot must show lockdown's line for that refusal. On aarch64 both opens must get `ENOSYS`. Any failure sets the inspector's kernel bit (16) | K1 |
| `init_module`, `finit_module`, `kexec_load`, `kexec_file_load`; `/proc/modules` | qemu. *Built:* the test image's `probe-nosys` makes each call, under the seccomp program that allows every call, and needs `ENOSYS` from each; `/proc/modules` must not exist | K2 |
| Each call in K3 from the permissive test service; list `/proc/self/ns` and `/dev` | qemu. *Built:* `probe-nosys` again, with K3's calls for the architecture it runs on. It looks up `net`, `ipc`, `uts`, `time` and `user` under `/proc/self/ns`, and `/dev/userfaultfd`, and needs each to be absent. Every call gets integers and null pointers only, so a kernel that had one would fail it or do nothing harmful, and the probe reports it | K3 |
| `/proc/config.gz` against the resolved config | qemu | K4 |
| `/proc/cmdline` against `policy.toml` | qemu. *Built:* every qemu boot that reaches ready runs check 5 on the command line the kernel echoes (`Kernel command line:`, the same string as `/proc/cmdline`), against `policy.toml` for the architecture booted, so a word firmware or a boot loader added or dropped fails it. That it equals the image's line byte for byte stays the image design's check | K5 |
| Read every `policy.toml` sysctl; write each from the inspector and from a test service holding `CAP_NET_ADMIN` | qemu | K6 |
| `ptrace(PTRACE_ATTACH)`, `process_vm_readv` and a `/proc/<pid>/mem` write between two test processes of the same uid, and against PID 1; a `/proc/self/mem` write to the caller's own text | qemu. *Built:* `probe-trace`; it opens the other process's `/proc/<pid>/mem` for reading, which the kernel checks as an attach just as it does a write | K7 |
| Read the LSMs that run and compare as a set; query the Landlock ABI | qemu. *Built:* the inspector (`nl-inspect`) reads them with `lsm_list_modules`, compares them as a set with capability, landlock, lockdown and yama, and needs Landlock ABI 6 or later; either failing sets its kernel bit (16) | K8 |
| From each service's real profile, open `NETLINK_NETFILTER`; hash `nft list ruleset` (test image) after loading and at the end of the run | qemu | K9 |
| From a test service with `CAP_NET_ADMIN`, send `RTM_NEWQDISC`, `RTM_NEWTFILTER`, `RTM_NEWACTION` | qemu | K10 |
| Read `/sys/devices/system/cpu/vulnerabilities/*` | qemu (reported), cloud boot test (fails on `Vulnerable`, M6). *Built:* the qemu half. The inspector prints one line per file, cut to its first line and 200 bytes, and a count of those that start with `Vulnerable`, into its output; only a directory it cannot read fails it. qemu's CPU is not a machine NineLives ships on, so a `Vulnerable` line there fails nothing | K11, S17 |
| Two boots that panic; compare the printed kernel offsets; search the console for KASLR being disabled | qemu. *Built:* every qemu boot fails on a `KASLR disabled` line, and an aarch64 boot also fails unless the kernel says `KASLR enabled`, which arm64 prints only when the image was placed with a seed. qemu gets a `virtio-rng-pci` device, which seeds the pool and serves AAVMF's EFI RNG protocol. The two panicking boots are the image's two corrupted boots (image.md, "Boot test"), on both architectures: dm-verity's panic runs the architecture's panic notifier, which prints `Kernel Offset: 0x… from 0x…` or `Kernel Offset: disabled`. Each must print one offset, and the second must differ from the first. An offset of 0 is a slot like any other: with KASLR off the panic says `disabled`. No forced-panic service is needed, and the test image's boots stay clean. On x86_64 the offset is one of about 500 2 MiB slots in the 1 GiB image range, so about one run in 500 fails by chance; a rerun settles it, and two equal offsets in a row are a real failure | K12 |
| Read `/sys/kernel/security/`, `/proc/sys/kernel/core_pattern`; crash a test service and check nothing was run and no file was written | qemu. *Built so far:* the inspector fails its kernel bit (16) unless opening `/proc/sys/kernel/core_pattern` gives `ENOENT`. The test image's `probe-dump` checks it is dumpable and aborts; its next instance must find nothing but its note in its working directory, and the boot test wants exactly one exit, by `SIGABRT`, before the stop. That the crash ran nothing rests on `core_pattern` being absent and the inspector finding every process in a service's cgroup; the inspector runs before the crash, so a helper started by the crash is not looked for | K13 |
| Microcode revision against the pinned package | bare metal (M6) | K15 |
| `UDP_SEGMENT` and `UDP_GRO` on the image's UDP sockets | qemu | N2 |
| Every real service under its real profile for five minutes, traced with `strace` in the trace test image; fail on any call that returned one of the errors listed under [How the config is produced](#how-the-config-is-produced) and is not listed as expected, or `EKEYREJECTED`, the seccomp deny errno ([init design](init.md#the-config)) | qemu | nothing a service needs is compiled out or denied |
| Hash every built-in AMD microcode patch against the pinned tree's table | CI | the built-in AMD microcode loads |
| Felix's own test binaries (`felix-storage`, `felix-broker`, the QUIC tests) on the built kernel | qemu | nothing Felix needs is compiled out, including paths a service run does not reach |
| Mount the data partition with `prjquota`; take and release a `flock` on a directory | qemu | `QFMT_V2`, `FILE_LOCKING` |
| qemu `system_powerdown` on both architectures reaches PID 1 as `KEY_POWER` | qemu | the ACPI power button, with the empty helper path |
| The durability tests from [0001](../decisions/0001-linux-kernel.md) on every line change | qemu, fault | Felix's storage assumptions still hold |
| N1 matrix, and the diagnostic runs above when a cell fails | cloud (M2) | the cost of the hardening is known |

## Open questions

| Question | Proposal | Decides | Needed by |
|---|---|---|---|
| **S11 asks for kernel crash dumps holding memory.** With kexec compiled out that is impossible on the machine. | S11 changes to "the kernel's panic log", kept through pstore (ramoops on qemu, EFI variables where the platform keeps them) and copied to the data partition by the init before the drop. That needs `PSTORE`, `PSTORE_RAM`, `PSTORE_CONSOLE` and `PSTORE_ZONE=n` in the config, `EFI_VARS_PSTORE` where the platform keeps EFI variables, and on qemu a ramoops region on the command line (`ramoops.mem_address`, `ramoops.mem_size`, `ramoops.console_size`) that the image design reserves in memory. Memory dumps are taken from the hypervisor in test environments only. | S11 design, requirement change | M1 |
| Kernel audit (`CONFIG_AUDIT`) for Landlock and seccomp denials. Landlock ABI 7's denial logging needs it. | Off in M0, so 6.18 is not chosen for that logging. If the S6 profile work needs denial records, audit comes in with that design, in every image, not only test images. | S6 profile design | M1 |
| Host shutdown requests that go through `orderly_poweroff` (Hyper-V `hv_utils`, Xen) do nothing with the empty helper path | Each M6 target on those hypervisors shows how its stop request arrives; if it is not the ACPI button, that target needs a decision (a helper is not the answer) | M6 design | M6 |
| `KSTACK_ERASE` with Clang needs a newer compiler feature than Debian 13's Clang may have | Check the resolved config at the first build; if it does not land, list it as an exception until a pinned toolchain supports it | #3 | M0 |
| Whether felixd asks for speculative store bypass and branch predictor isolation for its WebAssembly workloads | felixd's choice, filed upstream; the kernel leaves the `prctl` controls available | felixd, threat model | M2 |
| `nosmt` on bare metal | Measured and decided with the first bare metal target | M6 design | M6 |
| A queue discipline (`fq`, `fq_codel`) if N1 shows it matters | `NET_SCHED` with that one qdisc and no classifiers or actions, by decision record | Network design | M2 |
| `panic_on_warn` | Off, as above; revisit with WARN counts from the M2 clusters | NineLives maintainers | M2 review of 0001 |
| IPE (run only from the dm-verity root) and `CONFIG_KEYS` for S16's sealed key | Evaluate both with verified boot and encryption at rest; turning keys on also means choosing the seccomp deny errno again | M4 designs ([#9](https://github.com/GetFelix/ninelives/issues/9), [#60](https://github.com/GetFelix/ninelives/issues/60)) | M4 |
| TPM drivers for M4 unsealing | `TCG_TPM`, `TCG_TIS` and `TCG_CRB` are built in on both architectures for the attested join ([#268](https://github.com/GetFelix/ninelives/issues/268), table above). Still open: `TCG_FTPM_TEE` for an aarch64 target whose TPM is firmware in TrustZone, and `TCG_TPM2_HMAC` once the kernel seals or unseals. Added with S16's design | M4 designs ([#9](https://github.com/GetFelix/ninelives/issues/9)) | M4 |
| When to move to the next long-term line | By the rule above: listed as longterm, three months of point releases, and before twelve months from 6.18's end of life | NineLives maintainers | Late 2027 at the latest |

How `io.weight` takes effect and who reads the kernel log are settled in
[init.md](init.md#boot-as-root): the init enables iocost before writing
`io.weight` (step 6) and reads `/dev/kmsg` from an fd opened before the
drop (step 8).
