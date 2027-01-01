# 0038: Keep our own init, acknowledge its actual scope, and freeze what belongs in PID 1

**Status:** Accepted, 2026-12-31. Supersedes [0002](0002-our-own-init.md)
([#272](https://github.com/GetFelix/ninelives/issues/272)). Holds through M5,
when supervision decisions move onto the log.

## Context

[0002](0002-our-own-init.md) chose a small Rust init for PID 1 with a
seven-item scope (early mounts, reaping, role-based service supervision,
backoff restarts, ordered stop requests, ordered `syncfs` shutdown, and
service-state reporting), and set a reopen condition if that scope could not
be met without growing the init into a general service manager.

The init outgrew 0002's original sketch. Measured directly across `init/`:

| Part of `init/` | Files | Lines |
|---|---:|---:|
| Core production code (`init/src/`, excluding `probe/`, `fault/`, and tests) | 84 | 28,637 |
| Test-image probes & fault injection (`probe/`, `fault/`, `--features test-image` only) | 29 | 7,885 |
| Total non-test code in `init/src/` | 113 | 36,522 |
| Unit tests (`init/src/**/tests.rs` + inline test blocks) | 77 | 26,555 |
| Integration tests (`init/tests/*.rs`) | 5 | 3,569 |

Breaking down the 28,637 core production lines shows where the growth went:

| Subsystem | Modules | Lines |
|---|---|---:|
| Boot orchestration & supervision loop | `boot`, `host`, `machine`, `service`, `phases`, `phase0`, `event_loop`, `boot_plan`, `select`, `provisioning`, `watchdog`, `power`, `signals`, `runtime`, `banner`, `approval`, `brokers`, `request`, `console`, `main` | 8,602 |
| Launchers, privilege drop & sandbox | `launcher`, `launch`, `start`, `sandbox`, `privilege`, `own_filter`, `cgroups`, `filters`, `service_filter` | 4,386 |
| Config parser, accounts & build-time CLI | `config` (incl. 386 lines in `config/pool.rs`), `accounts`, `cli` | 3,926 |
| Storage, sealing & quotas | `volumes`, `data`, `sealed`, `config_partition`, `devices`, `mounts`, `iocost` | 3,800 |
| Firewall, guest/tunnel/LAN rules & links | `firewall`, `lan`, `link` | 2,301 |
| Records, state & output capture | `record`, `output`, `backlog`, `state` | 1,813 |
| Jailed child pools ([0017](0017-jailed-child-pools.md)) | `slot`, `relay` (+ 386 lines in `config/pool.rs` = 1,907 total) | 1,521 |
| Isolated `unsafe` syscall wrappers ([0005](0005-rust-and-unsafe.md)) | `sys` | 1,382 |
| TPM handoff & clock watch | `tpm`, `clock_watch`, `ptp`, `clock` | 906 |

The growth did not turn `init/` into a general-purpose service manager: it
has no runtime unit loading, no dynamic dependency solver, no socket
activation, and no IPC bus. Almost every addition beyond 0002's seven items
exists for one reason — preserving **S24 (no root after early boot)** by
performing root-only setup once before the drop so that no long-running
service needs `CAP_SYS_ADMIN`, `CAP_SETUID`, `CAP_NET_ADMIN`, or raw block
device access:

- **Sealing, partition growth, XFS volumes, ext4 project quotas, and iocost**
  ([0033](0033-vm-volumes-on-xfs.md), [0037](0037-encryption-at-rest.md)):
  `dm-crypt`/`dm-integrity` setup and filesystem preparation before root is
  dropped.
- **Guest, tunnel, and LAN packet filter rules** (`firewall/`): compiled at
  build time (`init filters`) into nfnetlink batches loaded once in phase 0
  and verified against `nft` (`init/tests/firewall.rs`).
- **Three classic-BPF assemblers** (`own_filter`, `service_filter`,
  `sandbox`): compiled at build time (`init filters`) and verified against
  both `libseccomp` and the real Linux kernel (`init/tests/seccomp.rs`,
  `#271`).
- **Jailed child pools** ([0017](0017-jailed-child-pools.md)): pre-forked slot
  launchers at build-time uid ranges so QEMU and Wasm workers run under
  distinct uids without `CAP_SETUID` or user namespaces after boot (1,907
  lines, within 0017's 2,500-line ceiling).
- **TPM handoff and clock watch** (`tpm`, `clock_watch`, `ptp`): opening
  `/dev/tpmrm0` and its event log before the drop and watching kernel clock
  sync for Felix/felixd lease safety.
- **Boot ledger, approval banner, and output capture** (`record`, `state`,
  `output`, `banner`, `approval`): structured boot records and service logs
  without a separate logging daemon.

Meanwhile, the three operational prerequisites raised in
[#272](https://github.com/GetFelix/ninelives/issues/272) are now in place:

1. **Per-service profiles in production:** Felix, felixd, `nl-join`, and the
   other production and compute services run under `init` with 23 dedicated
   seccomp profiles (`images/seccomp/*.toml`) and per-service Landlock rules
   rather than sharing one `test-allow.bpf`.
2. **Build-time filter compilation:** `init filters` compiles `own.bpf`,
   `launcher.bpf`, `service.bpf`, `pool-launcher.bpf`, `slot-launcher.bpf`,
   and `firewall-*.batch` at image build time; PID 1, launchers, and the
   phase-0 firewall loader only validate and load reviewed bytes.
3. **Landlock network rights:** `sandbox::ports` enforces Landlock ABI 4 TCP
   `bind` and `connect` rights (`HANDLED_NET`) per service as a second layer
   behind the nftables packet filter.

Keeping 0002 unmodified while the codebase stands at 28.6k core production
lines would leave the decision record out of step with reality. This record
re-decides 0002 openly and freezes clear boundaries going forward.

## Decision

**NineLives keeps its own Rust init in `init/` as PID 1, formally accepts the
pre-drop and supervision scope listed above, and freezes new runtime scope
behind an explicit PID 1 vs. helper-service boundary.**

### What belongs in `init/` (and nowhere else)

1. **Pre-drop machine bring-up (runs once as root, then drops forever):**
   - Mounting `/proc`, `/sys`, `/dev`, cgroup v2, and image-declared
     filesystems; remounting `/proc/sys` read-only.
   - Partition growth, `dm-crypt`/`dm-integrity` sealing ([0037](0037-encryption-at-rest.md)),
     XFS/ext4 formatting from image templates, ext4 project quotas, and
     `iocost` setup.
   - Opening the TPM device and event log for handoff to `join`/`nl-tpm`, and
     starting the phase-0 firewall loader before any network service runs.
   - Creating the static cgroup v2 hierarchy (including pre-declared child
     pool slot trees under [0017](0017-jailed-child-pools.md)) and forking
     per-service and per-slot launchers at their final uids.
   - Dropping root to the init uid, locking securebits and the bounding set
     to `CAP_KILL` and `CAP_SYS_BOOT`, setting `no_new_privs`, and loading
     the precompiled `own.bpf` seccomp filter across all threads.
2. **Post-drop PID 1 event loop (non-root, under `own.bpf`):**
   - Reaping orphaned processes.
   - Starting, ordering by phase, backing off, and stopping the image's
     declared services through their pre-forked launchers.
   - Watching the hardware watchdog, kernel clock synchronization, power
     button, and local shutdown/restart FIFOs.
   - Executing the ordered shutdown durability path (`SIGTERM` -> per-service
     deadline -> `cgroup.kill` -> `syncfs` -> power off or reboot) and
     emitting structured boot/service records and `state.json`.
3. **Build-time CLI (`init check`, `init filters`, `init firewall print`):**
   - Offline config/account validation and compilation of BPF and nfnetlink
     filter artifacts during image builds and CI. Never invoked at runtime by
     PID 1 or any launcher.
4. **Test-image probes (`--features test-image`):**
   - Strictly gated behind the `test-image` Cargo feature so zero probe or
     fault-injection code compiles into production images.

### What belongs in helper services (and is frozen out of PID 1)

Anything that does not require root before the drop — or that speaks a
network protocol, holds cluster credentials, or implements cluster/workload
policy — lives in a separate, unprivileged (or narrowly scoped) service or
in a controller on the Felix log, never in `init/`:

- **Networking & time:** `nl-network` (DHCP/interface config), `chrony`
  (NTP), `nl-net-bridge` (guest bridges/taps/tunnels), `nl-guest-dhcp`
  (guest leases).
- **Cluster lifecycle & credentials:** `nl-join`, `nl-renew`, `nl-form`,
  `nl-trust`, `nl-tpm`, `nl-ops` (translating admitted reboot/poweroff
  decisions onto the local FIFO).
- **Workloads, VMs & storage:** `felix`, `felixd`, `nl-vm-driver`,
  `nl-vm-qemu`, `storage-local`, `storage-replicated`, `nl-web`, and all
  admission/placement/scheduling controllers.

Specifically forbidden in `init/` going forward:

- No network sockets, HTTP/TLS/DNS/DHCP clients, or remote APIs in PID 1.
- No dynamic unit loading, runtime config reload, or post-drop cgroup
  creation.
- No runtime compilation of BPF or nf_tables programs inside PID 1 or a
  launcher.
- No `unsafe` outside `init/src/sys.rs` ([0005](0005-rust-and-unsafe.md)).
- No new runtime subsystem in `init/` without a new decision record proving
  that moving it to a helper service would force a long-running process to
  keep a root-equivalent capability after boot.

## Options considered

| Option | Why not |
|---|---|
| Replace `init/` with systemd | Reverses S24: systemd keeps PID 1 as root with full capabilities, dynamic unit management, and a large privileged surface; it cannot drop PID 1 to a non-root uid with a tight seccomp allow-list, nor pre-fork uid-isolated launchers without `CAP_SETUID` after boot. |
| Replace `init/` with s6, runit, or dinit | Covers only the post-drop supervision loop (a fraction of `init/`). All pre-drop machinery (sealing, quotas, launchers, child pools, Landlock/seccomp stacking, Felix durability shutdown) would still have to be written and maintained beside it while adapting to a foreign supervision model. |
| Split pre-drop bring-up into a separate early-boot binary that `exec`s a tiny PID 1 | Worth reconsidering if `init/` keeps growing, because the binary running after the drop would not even map pre-drop code. Turned down for now: pre-drop setup must hold open file descriptors (`$DATA` for `syncfs`, launcher sockets, `cgroup.kill` fds, watchdog, power button) across the handoff, and PID 1's own seccomp filter (`own.bpf`) already makes pre-drop syscalls (`mount`, `ioctl`, `setuid`, `clone3`, `socket`, `quotactl`, `bpf`) unreachable after boot. |

## Consequences

- **Honest accounting:** The architecture records now match the actual ~28.6k
  core production lines (36.5k with `test-image`) rather than pretending
  PID 1 is still a 1k-line prototype.
- **Hard gate on growth:** New machine features default to separate helper
  services with their own seccomp and Landlock profiles; adding code to
  `init/` requires proving a pre-drop S24 necessity.
- **Build-time verification stays mandatory:** Every filter compiler in
  `init/` stays offline behind `init filters`, with CI verifying all three
  classic-BPF assemblers against `libseccomp` and the real kernel on both
  `x86_64` and `aarch64` (`#271`), and the nf_tables encoder against `nft`.
- **Single-crate auditability:** Keeping all `unsafe` inside `init/src/sys.rs`
  (1,382 lines) and enforcing `check_unsafe.py` keeps the unsafe surface
  bounded even as pure Rust state machines and tests grow.

## Reopen when

- Core production code in `init/src/` (excluding `probe/`, `fault/`, and
  tests) exceeds 35,000 lines, or any new feature enters `init/` that could
  run unprivileged in a helper service.
- Child pool code exceeds [0017](0017-jailed-child-pools.md)'s 2,500-line
  limit or needs any capability after the drop.
- M5 moves service supervision decisions onto the Felix log, changing PID 1's
  post-drop loop.
- A pre-drop vs. post-drop split (a separate early-boot helper that `exec`s a
  minimal non-root PID 1) becomes worth its fd-handoff complexity to reduce
  PID 1's mapped code size.
- A platform requirement needs a systemd capability with no small equivalent
  or forces breaking S24's non-root PID 1 invariant.
