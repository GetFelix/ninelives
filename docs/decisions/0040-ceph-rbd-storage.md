# 0040: Ceph RBD volumes run in jailed per-volume storage daemons confined by phase-0 cgroup-connect eBPF

**Status:** Accepted, 2027-01-01. Closes the Ceph sandboxing and fencing design
blocker left open in [storage-box.md](../components/storage-box.md#on-a-machine)
and [#586](https://github.com/GetFelix/ninelives/issues/586). The full component
design lives in [storage-ceph.md](../components/storage-ceph.md).

## Context

[volumes-and-networks.md](../components/volumes-and-networks.md#storage-on-another-box)
and [#586](https://github.com/GetFelix/ninelives/issues/586) plan support for
three kinds of external storage that operators already run: NFS, iSCSI, and
Ceph RBD.

For NFS and iSCSI, [storage-box.md](../components/storage-box.md) replaced the
original per-volume QEMU storage daemon plan with a small safe-Rust service
(`nl-storage-box`) that speaks both protocols directly. That works because
NFSv3 file I/O and iSCSI block I/O are small, fixed-port protocols (TCP 111,
635, 892, 2049, 3260, 20048) that can be written in safe Rust without pulling C
network parsers into the compute image.

Ceph RBD is different:

1. **Protocol size.** Ceph's msgr2 transport, CephX authentication, CRUSH
   placement, OSD peering, and RBD v2 striping, watch/notify, exclusive-lock,
   and snapshot/clone state machines live in `librados2` and `librbd1` (hundreds
   of thousands of lines of C++ already depended on by Debian's pinned
   `qemu-block-extra` package). Reimplementing them in Rust is out of scope.
2. **Dynamic OSD addresses and wide port range.** A Ceph client connects to
   monitors on TCP `3300` (msgr2) and then, guided by the cluster's OSDMap,
   connects directly to every OSD host on high ports (`6800–7300` by default,
   up to `7568`). Port-only Landlock and nftables rules are not enough to
   confine a large third-party C++ daemon: a compromised `librbd` process or a
   malicious OSDMap could probe arbitrary LAN hosts, reach a second Ceph
   cluster belonging to another tenant, or talk to non-Ceph services in the
   `6800–7568` range.
3. **No root, no namespaces, no keys on disk.** The compute kernel compiles out
   `CONFIG_USER_NS`, `CONFIG_NET_NS`, and `CONFIG_KEYS`
   ([policy.toml](../../kernel/policy.toml)), PID 1 drops root before any
   service starts ([0038](0038-init-scope-and-boundaries.md), S24), and
   credentials must stay in memory only — never on a command line, in the
   environment, or on a disk
   ([0034](0034-credentials-are-sealed-to-the-core-machines.md)).
4. **Synchronous single-writer fencing.** A compute machine that loses contact
   with Felix while keeping its path to the Ceph OSDs must be fenced at the
   Ceph cluster itself before another machine opens the volume for `vm-ha`
   ([0013](0013-actuation-contract.md), [0039](0039-actuation-and-signed-responses.md),
   S26).

## Decision

**External Ceph RBD volumes are served by a dedicated compute service,
`nl-storage-ceph`, which drives two jailed child pools ([0017](0017-jailed-child-pools.md))
— one per-volume pool of `qemu-storage-daemon` processes for the NBD-to-RBD
data path and one small short-lived pool of `nl-ceph-ctl` processes linking the
same `librbd1`/`librados2` shared libraries for atomic epoch fencing, RADOS
blocklisting, image create/delete, and native RBD snapshots/clones — behind an
isolated `ceph-relay` (`nl-disk-relay`) process. Every child slot is confined
to its own volume's Ceph monitors and operator-declared `osd_cidrs` by a
single build-time-compiled eBPF cgroup-connect program loaded in phase 0
(reusing [0023](0023-vm-firewall-rules.md)'s compute-profile eBPF boundary),
with `nl-storage-ceph` holding only the BPF map descriptor and zero
capabilities.**

### Core rules

1. **Four-layer per-slot confinement (no `NET_NS`, no `USER_NS`, no post-drop
   root).**
   - **Phase-0 cgroup-connect eBPF (Layer 1, per-slot IP + port + protocol):**
     On the compute profile only, phase 0 loads one small, build-time-compiled
     eBPF program attached to `<storage-ceph>/children` on
     `BPF_CGROUP_INET4_CONNECT`, `BPF_CGROUP_INET6_CONNECT`,
     `BPF_CGROUP_UDP4_SENDMSG`, `BPF_CGROUP_UDP6_SENDMSG`, and
     `BPF_CGROUP_INET{4,6}_BIND`. Keyed by `bpf_get_current_cgroup_id()`, it
     allows TCP `connect` only to that slot's configured monitor `SocketAddr`s
     (msgr2 TCP `3300`) and `osd_cidrs` on its bounded `osd_ports` range
     (default `6800..=7300`, ceiling `6800..=7568`), and denies all UDP, all
     IP `bind`/`listen`, loopback, link-local, multicast, and any slot with no
     map entry (fail-closed, `-EACCES`). `nl-storage-ceph` receives only the
     map descriptor from phase 0 and cannot load or attach BPF programs.
   - **Landlock ABI 4 (Layer 2):** read-only `/usr/lib`, `/lib`, and
     `/etc/ld.so.cache`; no access to `/var/lib/ninelives`, `/run`, `/etc/ceph`,
     or `/proc/net`; TCP connect restricted to `3300` and `6800..=7568`; TCP
     bind empty.
   - **Seccomp BPF (Layer 3):** dedicated `storage-ceph-slot.bpf` denying
     `execve` after start, `AF_INET`/`AF_INET6` `bind`/`listen`, `SOCK_RAW`,
     `SOCK_DGRAM` on inet families, `io_uring`, `ptrace`, `mount`, and
     namespaces.
   - **Host nftables floor (Layer 4):** static boot-time rules drop traffic
     from the `storage-ceph` child uid ranges to loopback, `guest.subnets`,
     and cluster ports (`5000`, `7439`, `8443`, `9444`).
2. **In-memory CephX delivery only.** `nl-storage-ceph` fetches the cluster's
   CephX key from `nl-credentials` under `Target::Ceph(monitors)`
   ([0034](0034-credentials-are-sealed-to-the-core-machines.md)). For
   `qemu-storage-daemon`, the key and generated minimal config are delivered
   over a pre-connected `AF_UNIX` QMP `socketpair` (`object-add` `secret` +
   sealed read-only `memfd` via `add-fd` for `ms_client_mode = secure` and
   `rbd_blacklist_on_break_lock = true`). For `nl-ceph-ctl`, the key is passed
   over an `AF_UNIX` `socketpair` or sealed `memfd`. No CephX key or
   `ceph.conf` ever touches a disk, argv, or environment variable.
3. **Atomic epoch CAS + RADOS blocklisting for single-writer fencing.**
   Before `nl-storage-ceph` opens a volume at monotonic `start = k`, a
   short-lived `nl-ceph-ctl` slot executes a single atomic RADOS transaction on
   the RBD header object (`rbd_header.<id>`) comparing and raising omap key
   `ninelives.start`:
   - If stored `ninelives.start > k`, refuse with `Fail::Fenced`.
   - If stored `ninelives.start < k`, atomically write `k`, inspect existing
     lockers via `rbd_list_lockers`, issue `osd blocklist add` for any prior
     locker entity address (permitted under Ceph's least-privilege
     `mon 'profile rbd'` cap), and break the exclusive lock.
   - `qemu-storage-daemon` then opens the image with `RBD_FEATURE_EXCLUSIVE_LOCK`
     and `rbd_blacklist_on_break_lock = true`. Any partitioned old holder whose
     writes arrive after OSDMap commit is synchronously rejected by the OSDs
     with `-EBLACKLISTED` (`-ESHUTDOWN`), drops its NBD handle, and stops its
     stale VM.
4. **Separate `ceph-relay` (`nl-disk-relay`) and unchanged VM driver contract.**
   `ceph-relay` reuses the exact `nl-disk-relay` binary and attach socket
   protocol already used by `disk-relay` (`storage-replicated`) and `box-relay`
   (`storage-box`), holding a VM's NBD connection across `qemu-storage-daemon`
   restarts, credential rotations, and transient Ceph monitor/OSD outages.
5. **External Ceph only; msgr2 secure by default.** `ninelives:storage-ceph`
   connects only to an existing external Ceph cluster using msgr2 (`3300`) and
   CephX. On-wire encryption (`ms_client_mode = secure`) is the default;
   plaintext (`crc`) requires explicit opt-in in `storage/add@1`. NineLives
   does not run or manage Ceph MON/OSD daemons.

## Options considered

- **Reimplement Ceph msgr2 + CephX + RADOS + RBD in safe Rust (as `storage-box`
  did for NFS and iSCSI).** Lost: the protocol surface (CRUSH map calculation,
  OSD peering/PG redirects, msgr2.1 encryption frames, RBD v2 striping,
  exclusive-lock state machine, watch/notify, object-map, fast-diff, clones) is
  two orders of magnitude larger than NFSv3/iSCSI, and maintaining protocol
  compatibility across Ceph releases (Reef, Squid, Tentacle) would become an
  ongoing project of its own.
- **Kernel `rbd.ko` (`krbd`).** Lost: pulls tens of thousands of lines of C
  network/protocol parsing (`libceph` + `rbd`) into kernel ring 0 (T16,
  [0001](0001-linux-kernel.md)), requires `CONFIG_KEYS` (explicitly unset in
  `kernel/policy.toml` so seccomp's `EKEYREJECTED` stays unambiguous), and
  requires privileged `/sys/bus/rbd` writes after boot (violates S24).
- **`SECCOMP_RET_USER_NOTIF` connect supervisor (no `CONFIG_BPF_SYSCALL`).**
  Lost: validating a user-space `sockaddr` pointer and replying
  `SECCOMP_USER_NOTIF_FLAG_CONTINUE` is vulnerable to a multi-threaded TOCTOU
  race on the `sockaddr` buffer; replacing the socket via
  `SECCOMP_IOCTL_NOTIF_ADDFD` breaks `librados`'s `AsyncMessenger` because
  Linux `epoll` binds to the original `struct file`, not the fd number, so
  swapping the fd silently detaches non-blocking sockets from `epoll`.
- **Per-volume network namespaces (`CONFIG_NET_NS`) + nftables.** Lost:
  re-enables `CONFIG_NET_NS` in the compute kernel, requires `CAP_NET_ADMIN`
  to create veth pairs and per-namespace filters after boot (violates S24 and
  [0023](0023-vm-firewall-rules.md)'s G1), and adds a veth copy on every disk
  I/O packet.
- **Port-only Landlock + nftables (like `storage-box`).** Lost: `nl-storage-box`
  is safe Rust we control and connects only to fixed ports (`111`, `2049`,
  `3260`). A compromised C++ `librbd` daemon allowed TCP `6800–7568` to any IP
  could pivot across LAN hosts or reach another tenant's Ceph cluster on the
  same compute machine.
- **Shipping `ceph-common` (`rbd` CLI) for control operations.** Lost: Debian's
  `ceph-common` pulls Python 3 and over 150 MiB of packages into the read-only
  compute rootfs. Linking `nl-ceph-ctl` directly against `librbd1` and
  `librados2` (already required by `qemu-block-extra`) adds zero extra runtime
  packages and keeps every control operation inside the same `0017` + BPF
  sandbox.
- **Running `librbd` inside the VM's own QEMU process.** Lost: gives a guest
  that escapes QEMU direct access to the CephX key, the Ceph network, and
  every other volume in the pool (T126). Isolating `qemu-storage-daemon` in its
  own slot behind `ceph-relay` keeps the guest QEMU networkless and keyless.

## Consequences

- **Compute kernel profile only.** Base, core, storage, and issuer kernels
  remain unchanged (`CONFIG_BPF_SYSCALL` stays unset there). The compute kernel
  profile gains `CONFIG_CGROUP_BPF=y` alongside [0023](0023-vm-firewall-rules.md)'s
  `CONFIG_BPF_SYSCALL=y` and `CONFIG_BPF_JIT=y`.
- **Init stays within [0038](0038-init-scope-and-boundaries.md).** Phase 0 only
  validates and loads one build-time-compiled cgroup-connect BPF object and
  passes its map fd to `nl-storage-ceph` before dropping root — the exact
  pre-drop map-delegation boundary already established by [0023](0023-vm-firewall-rules.md).
- **Compute image size.** Adds `qemu-block-extra` (`block-rbd.so`, `librbd1`,
  `librados2`, ~15–20 MiB stripped of unused block drivers) and the small Rust
  binaries `nl-storage-ceph` and `nl-ceph-ctl`. No Python, no `ceph-common`,
  and no kernel modules.
- **Operator requirement: explicit `osd_cidrs`.** Adding a Ceph cluster via
  `fx storage add --ceph` requires declaring the CIDR(s) where its OSDs live so
  the kernel eBPF hook can enforce destination-IP confinement even if a
  compromised monitor or OSDMap returns an unexpected address (T128).
- **Native Ceph snapshots, clones, and live migration.** Because `nl-ceph-ctl`
  and `qemu-storage-daemon` speak native RBD, Ceph volumes support instant CoW
  snapshots/rollbacks/clones and shared-disk live migration ([#337](https://github.com/GetFelix/ninelives/issues/337))
  without copying volume bytes between compute machines.
- **Threat model.** Adds threats `T125`–`T128` in
  [threat-model.md](../threat-model.md) covering compromised `librbd` lateral
  movement, cross-slot CephX key access, partitioned-host write fencing, and
  rogue OSDMap redirection.

## Reopen when

- Landlock gains destination-IP/CIDR filtering for `LANDLOCK_ACCESS_NET_CONNECT_TCP`
  in our pinned Linux kernel series, allowing per-slot IP confinement without
  `CONFIG_CGROUP_BPF`.
- A mature, audited, pure-Rust Ceph msgr2 + RBD client exists with feature
  parity (msgr2.1 secure, CephX, exclusive-lock, blocklisting, snapshots) so
  `librbd1`/`librados2` and `qemu-storage-daemon` can be removed from the
  compute image.
- Operators require running Ceph's own MON/OSD daemons on NineLives storage
  machines rather than connecting to an external Ceph cluster.
