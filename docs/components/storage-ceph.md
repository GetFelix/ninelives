# Volumes on Ceph (`ninelives:storage-ceph`)

Status: design ([#586](https://github.com/GetFelix/ninelives/issues/586)),
decided in [0040](../decisions/0040-ceph-rbd-storage.md), for
[volumes-and-networks.md](volumes-and-networks.md#storage-on-another-box).
Companion to [storage-box.md](storage-box.md) (NFS and iSCSI) and
[storage-replicated.md](storage-replicated.md) (two-copy cluster disks).
Credentials already support Ceph targets in
[credentials.md](credentials.md#the-first-user-a-storage-box) and
[`tools/fx/src/credential.rs`](../../tools/fx/src/credential.rs).

An operator who already runs a Ceph cluster can keep VM volumes in an RBD pool
there instead of on local compute disks. Every compute machine that reaches
that Ceph cluster can open any volume in the pool, so VMs fail over through
`vm-ha` and live-migrate ([#337](https://github.com/GetFelix/ninelives/issues/337))
without copying disk bytes between machines.

**External Ceph only.** NineLives connects as an RBD client to an existing
Ceph cluster (Reef / Squid / newer with msgr2 on port `3300` and CephX
enabled). NineLives does not run or manage Ceph monitors, managers, or OSDs.

## What a person does

1. Create a least-privilege CephX client on the Ceph cluster, scoped to one
   pool (and optionally one RADOS namespace):

   ```sh
   ceph auth get-or-create client.nl-vms \
     mon 'profile rbd' \
     osd 'profile rbd pool=vms'
   ```

   `mon 'profile rbd'` is the minimum monitor profile needed to read cluster
   maps and issue `osd blocklist add` during failover fencing. It grants no
   access to other pools, no `mgr` rights, and no cluster administration.

2. Store the CephX base64 secret in `nl-credentials`, bound to the monitor
   endpoints (already implemented in `fx`):

   ```sh
   fx credential set ceph-vms --for ceph=10.10.0.11:3300,10.10.0.12:3300,10.10.0.13:3300
   ```

3. Register the Ceph storage backend once by name, declaring its monitors, its
   OSD subnet(s), pool, user, and credential:

   ```sh
   fx storage add ceph-prod \
     --ceph 10.10.0.11:3300,10.10.0.12:3300,10.10.0.13:3300 \
     --osd-cidr 10.10.0.0/24 \
     --pool vms \
     --user nl-vms \
     --credential ceph-vms
   ```

4. Create volumes and VMs on it using the exact same commands as NFS and iSCSI:

   ```sh
   fx volume create db --size 200GiB --storage ceph-prod
   fx vm create pg --vcpus 4 --memory 8GiB --disk db --network app
   fx volume snapshot create db before-upgrade
   fx volume clone db before-upgrade db-test
   ```

| Kind | A volume is | Made by | Deleted by | Snapshots & clones |
|---|---|---|---|---|
| `ceph` | One RBD v2 image, `nl-<cluster>-<id>`, in `pool` (and optional `rados_namespace`) with `layering` and `exclusive-lock` | Us, on first use (`nl-ceph-ctl`) | Us (`nl-ceph-ctl`), refused while snapshots/children remain unless deleted first | Native RBD CoW snapshots, rollback, and fast clones |

## Requests and admission

Extends `ninelives:storage/add@1`, `storage/remove@1`, `volume/create@1`, and
`vm/create@1` in `plugins/vm-placement` and `system/admission`:

| Type (`ninelives:…@1`) | Key | Grant | Body additions for `kind: "ceph"` |
|---|---|---|---|
| `storage/add` | Backend name | `storage.add`, and `credential.use` on `credential` | `kind: "ceph"`, `monitors`, `osd_cidrs`, `pool`, `user`, `credential`, optional `rados_namespace`, optional `osd_ports`, optional `encryption` |
| `storage/remove` | Backend name | `storage.remove` | Nothing. Refused while any volume uses this backend |
| `volume/create` / VM disk | Volume name | `volume.create` + `storage.use` on backend | `storage: {"name": "ceph-prod"}` (no `lun`) |

### `storage/add@1` body for `kind: "ceph"`

```json
{
  "kind": "ceph",
  "monitors": ["10.10.0.11:3300", "10.10.0.12:3300", "10.10.0.13:3300"],
  "osd_cidrs": ["10.10.0.0/24"],
  "osd_ports": {"min": 6800, "max": 7300},
  "pool": "vms",
  "rados_namespace": "prod",
  "user": "nl-vms",
  "credential": "ceph-vms",
  "encryption": "secure"
}
```

Validation rules enforced by `vm-placement` and admission (all strict,
`deny_unknown_fields`):

- **`monitors`**: 1 to 5 literal IPv4 or IPv6 `SocketAddr`s (port defaults to
  `3300` if omitted in CLI; wire form carries explicit port, allowed range
  `3300..=3300` or `6789` only when `msgr1` is explicitly refused — msgr2 TCP
  `3300` is required). No hostnames (prevents DNS rebinding of storage targets,
  matching [storage-box.md](storage-box.md#requests)). Rejects duplicates,
  loopback, unspecified, link-local, and multicast addresses.
- **`osd_cidrs`**: 1 to 8 literal IPv4 or IPv6 CIDRs where Ceph OSDs reside.
  Rejects `/0` wildcards, loopback (`127.0.0.0/8`, `::1/128`), link-local
  (`169.254.0.0/16`, `fe80::/10`), multicast, and prefix lengths shorter than
  `/8` (IPv4) or `/32` (IPv6). On compute hosts, `nl-storage-ceph` also refuses
  to program any CIDR overlapping the host's configured `guest.subnets` or
  `guest.machines` (unless explicitly opted in for a lab network), reporting a
  clear refusal on `obs.storage-ceph`.
- **`osd_ports`**: optional `{min, max}`, defaulting to `{min: 6800, max: 7300}`.
  Must satisfy `6800 <= min <= max <= 7568` (Ceph's standard
  `ms_bind_port_min..max` window; never overlaps privileged ports or NineLives
  cluster ports `5000`, `7439`, `8443`, `9444`).
- **`pool`**, **`rados_namespace`**, **`user`**: non-empty ASCII matching
  `[A-Za-z0-9._-]`, max 128 bytes, no control characters, no whitespace, no
  leading `-`. `user` is the bare client id without a `client.` prefix.
- **`credential`**: mandatory NineLives credential name (no unauthenticated
  Ceph). Must match a `ceph=<monitors>` target in `nl-credentials` whose sorted
  monitor list equals `monitors` exactly.
- **`encryption`**: `"secure"` (default; sets `ms_client_mode = secure` so
  msgr2.1 encrypts all monitor and OSD traffic on the wire) or `"crc"` (opt-in
  cleartext with CRC integrity; Mission Control warns when `"crc"` is chosen,
  just as it warns for cleartext NFS/iSCSI).

### Desired entries written by `vm-placement`

`vm-placement` writes two resource keys under provider `storage-ceph`, matching
`storage-box`'s exact shape:

| Entry | Holds |
|---|---|
| `storage-ceph.host.<machine>` | `{"format": 1, "volumes": ["v1f-d1", ...]}` |
| `storage-ceph.volume.<id>` | `host`, `length`, `at`, `start`, `vm`, `deleting`, and optional `snapshot_op` |

```json
{
  "format": 1,
  "host": "compute-1",
  "length": 214748364800,
  "at": {
    "kind": "ceph",
    "monitors": ["10.10.0.11:3300", "10.10.0.12:3300", "10.10.0.13:3300"],
    "osd_cidrs": ["10.10.0.0/24"],
    "osd_ports": [6800, 7300],
    "pool": "vms",
    "rados_namespace": "prod",
    "image": "nl-7f3a-v1f-d1",
    "user": "nl-vms",
    "credential": "ceph-vms",
    "encryption": "secure"
  },
  "start": 4,
  "vm": "pg"
}
```

## On a compute machine

Because `librbd1` and `librados2` are large C++ network/storage libraries,
NineLives never runs them inside the VM's QEMU process or inside a shared
multi-volume daemon. Instead, each compute machine runs three separated pieces:

```
  ┌─────────────────────────────────────────────────────────────────────┐
  │ vm-qemu (uid 1304) ──► QEMU slot (per-VM uid, no net, no Ceph key)  │
  └───────────────────────────────┬─────────────────────────────────────┘
                                  │ NBD over AF_UNIX (fd passed by relay)
  ┌───────────────────────────────▼─────────────────────────────────────┐
  │ ceph-relay (nl-disk-relay, uid 1325)                                │
  │ holds VM NBD sockets across qsd restarts & transient Ceph outages   │
  └───────────────────────────────┬─────────────────────────────────────┘
                                  │ AF_UNIX attach + per-volume socket
  ┌───────────────────────────────▼─────────────────────────────────────┐
  │ nl-storage-ceph (safe Rust supervisor, uid 1323, zero caps)         │
  │  • watches storage-ceph.host.<m> & storage-ceph.volume.<id>         │
  │  • fetches CephX key from nl-credentials into memory only           │
  │  • updates phase-0 cgroup-connect BPF map (map fd only)             │
  │  • drives two 0017 jailed child pools:                              │
  │      1) data slots  (64× qemu-storage-daemon, uid 202000..202063)   │
  │      2) ctl slots   ( 4× nl-ceph-ctl,         uid 202100..202103)   │
  └───────────────────────────────┬─────────────────────────────────────┘
                                  │ Phase-0 BPF_CGROUP_INET{4,6}_CONNECT
                                  │ + Landlock + seccomp + nftables floor
                                  ▼
                       External Ceph cluster
            (monitors TCP 3300 + osd_cidrs TCP 6800–7300)
```

### 1. `nl-storage-ceph` (supervisor service)

- Safe Rust binary using `nl-driver-host` (`felixd-driver`) and
  `machine-felix::credentials`.
- Own service identity, certificate, and Felix token renewed by
  `renew-storage-ceph` (`join.md`), granted read access to `vm-placement`'s
  `storage-ceph.*` views, write access to `obs.storage-ceph`, and
  `nl-credentials` asks for `Target::Ceph`.
- Connects only to Felix brokers (`udp/5000`); never connects to Ceph itself,
  never listens on any IP socket, holds zero capabilities.
- Receives one pre-opened BPF map descriptor from phase 0 (`NINELIVES_CEPH_EGRESS_MAP_FD`)
  and two `0017` pool-launcher `SOCK_SEQPACKET` sockets (data pool + ctl pool).

### 2. Data slots (`qemu-storage-daemon`, 64 slots)

- Runs `/usr/bin/qemu-storage-daemon` from Debian's pinned QEMU +
  `qemu-block-extra` (`block-rbd.so`, `librbd1`, `librados2`).
- Started with a minimal fixed command line containing **no secrets, no pool
  names, and no addresses**:
  ```
  qemu-storage-daemon --chardev socket,id=qmp,fd=3 --monitor chardev=qmp
  ```
- Everything else is pushed by `nl-storage-ceph` over the private QMP
  `socketpair` (fd 3) after launch:
  1. `add-fd` with a sealed read-only `memfd` containing the generated minimal
     Ceph config (no paths on disk):
     ```ini
     [global]
     ms_client_mode = secure
     ms_bind_msgr1 = false
     ms_bind_msgr2 = true
     rbd_default_features = 5
     rbd_blacklist_on_break_lock = true
     rbd_cache = false
     mon_client_hunt_interval_max_multiple = 2
     ```
     (`5 = RBD_FEATURE_LAYERING | RBD_FEATURE_EXCLUSIVE_LOCK`; `ms_client_mode`
     is `crc` only if the backend opted into `"encryption": "crc"`.)
  2. `object-add` `{"qom-type": "secret", "id": "ceph-key", "data": "<base64>"}`
     (in memory only, never on disk or argv).
  3. `blockdev-add` with `driver: "rbd"`, `pool`, `image`, optional
     `namespace`, `user`, `server: [{host, port}, ...]`,
     `auth-client-required: ["cephx"]`, `key-secret: "ceph-key"`,
     `conf: "/dev/fdset/1"`, and `cache: {direct: true, no-flush: false}`.
  4. `nbd-server-start` on a pre-bound `AF_UNIX` listener fd passed over
     `SCM_RIGHTS` (or `block-export-add` `type: "nbd"`) so `qsd` never needs
     TCP `bind`/`listen` or filesystem write permissions in `/run`.
- On volume resize (`desired.length > observed.length`), `nl-storage-ceph`
  issues QMP `block_resize` live without restarting the slot or VM.
- On volume detach, VM stop, or fencing, `nl-storage-ceph` sends QMP `quit`,
  waits up to 5 s, then kills the slot via `<slot>/run/cgroup.kill`, and
  **deletes the slot's BPF map entry before releasing the slot**.

### 3. Control slots (`nl-ceph-ctl`, 4 short-lived slots)

`qemu-storage-daemon` handles the entire async block I/O path, but QMP does not
expose atomic RADOS omap CAS, explicit `osd blocklist add`, RBD image deletion,
or native RBD snapshot/clone management. Rather than shipping `ceph-common`
(which pulls Python 3 and >150 MiB of packages), NineLives ships one small
Rust binary (`nl-ceph-ctl`, ~300 lines of narrow FFI isolated under
[0005](../decisions/0005-rust-and-unsafe.md)) linking the exact same `librbd1`
and `librados2` libraries already installed for `qemu-block-extra`.

Each invocation runs in a short-lived `0017` slot under the **same phase-0
cgroup-connect BPF map, Landlock ruleset, and seccomp filter**, receives its
JSON request + CephX key over a private `AF_UNIX` `socketpair` on fd 3, executes
one bounded operation (30 s deadline), writes a JSON result, and exits:

| Subcommand | What it does via `librados2` / `librbd1` |
|---|---|
| `fence` | Atomic RADOS omap CAS on `rbd_header.<id>` key `ninelives.start` (`>= k` refused as `Fail::Fenced`; `< k` raised to `k`), lists current RBD lockers (`rbd_list_lockers`), issues `osd blocklist add <addr> <ttl>` for any stale locker, and calls `rbd_break_lock` |
| `create` | Creates RBD v2 image `nl-<cluster>-<id>` (`layering,exclusive-lock`) if absent (idempotent on exact size; refuses shrinking), initializes `ninelives.start = 0` |
| `stat` | Reads image presence, byte size, and current `ninelives.start` |
| `remove` | Verifies `ninelives.start` matches desired epoch and deletes image (`rbd_remove`); reports `busy` if snapshots or clones depend on it |
| `snap-create` / `snap-rollback` / `snap-remove` / `clone` | Native RBD snapshot and CoW clone operations (`rbd_snap_create`, `rbd_snap_rollback`, `rbd_snap_remove`, `rbd_clone3`), all fenced by `ninelives.start` |

### 4. `ceph-relay` (`nl-disk-relay`)

Identical binary and config pattern to `disk-relay` (`storage-replicated`) and
`box-relay` (`storage-box`):

- Listens on `/run/ninelives/ceph-relay/attach` (reachable only by `vm-qemu`'s
  uid `1304` via group membership).
- `vm-driver` adds `CEPH = "/run/ninelives/ceph-relay/attach"` alongside
  `REPLICATED` and `BOXES` — zero changes to QEMU's disk attachment code or
  VM jail.
- Buffers/pauses guest NBD requests across `qsd` restarts (e.g., CephX key
  rotation or `nl-storage-ceph` restart) and transient Ceph outages, and drops
  the handle immediately when `nl-storage-ceph` signals `Fail::Fenced`.

## Per-slot egress confinement (phase-0 cgroup-connect eBPF)

This is the exact mechanism that closes the sandboxing blocker in
[storage-box.md](storage-box.md#on-a-machine). It reuses
[0023](../decisions/0023-vm-firewall-rules.md)'s compute-profile eBPF
architecture:

### BPF program and map layout

Compiled at image build time (`init filters`), validated and loaded once by
`init` in phase 0 (before dropping root), and attached to the cgroup
`/sys/fs/cgroup/ninelives/system/storage-ceph/children` with
`BPF_F_ALLOW_MULTI`:

- **Hooks attached:**
  - `BPF_CGROUP_INET4_CONNECT`
  - `BPF_CGROUP_INET6_CONNECT`
  - `BPF_CGROUP_UDP4_SENDMSG` → unconditional deny (`return 0`)
  - `BPF_CGROUP_UDP6_SENDMSG` → unconditional deny (`return 0`)
  - `BPF_CGROUP_INET4_BIND` → unconditional deny (`return 0`)
  - `BPF_CGROUP_INET6_BIND` → unconditional deny (`return 0`)
- **Map:** `BPF_MAP_TYPE_HASH`, max entries = 128 (64 data slots + 4 ctl slots +
  headroom), pinned nowhere on disk; its fd is inherited solely by
  `nl-storage-ceph`.
  - **Key:** `u64` cgroup id of `<slot>/run` (read by `nl-storage-ceph` via
    `statx` inode of `<slot>/run` on cgroupfs; matched in kernel via
    `bpf_get_current_cgroup_id()`).
  - **Value (`struct ceph_slot_policy`, fixed size, no pointers):**
    - `u8 mon_v4_count` (0..=5), `struct { __be32 ip; __be16 port; __u16 _pad; } mon_v4[5]`
    - `u8 mon_v6_count` (0..=5), `struct { __be32 ip[4]; __be16 port; __u16 _pad; } mon_v6[5]`
    - `u8 cidr_v4_count` (0..=8), `struct { __be32 net; __be32 mask; } cidr_v4[8]`
    - `u8 cidr_v6_count` (0..=8), `struct { __be32 net[4]; __be32 mask[4]; } cidr_v6[8]`
    - `__u16 osd_port_min`, `__u16 osd_port_max` (clamped in-kernel to `6800..=7568`
      as defense in depth even if `nl-storage-ceph` were compromised!)
- **Connect check (in-kernel, zero TOCTOU, transparent to `O_NONBLOCK` + `epoll`):**
  1. Look up `bpf_get_current_cgroup_id()` in the map. If absent → **deny**.
  2. Reject any socket type other than `SOCK_STREAM` (`ctx->type != SOCK_STREAM`).
  3. Normalize IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) to the IPv4 branch.
  4. Reject loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0`, `::`),
     link-local (`169.254.0.0/16`, `fe80::/10`), and multicast unconditionally.
  5. Allow iff `(dst_ip, dst_port)` matches one of `mon_v{4,6}` **or**
     `(dst_ip in cidr_v{4,6} && clamped_min <= dst_port <= clamped_max)`.
  6. Otherwise → **deny** (`-EACCES`).

### Why four layers together hold

| Layer | Enforces | Survives compromise of |
|---|---|---|
| 1. Phase-0 cgroup-connect eBPF | Per-slot monitor IPs + `osd_cidrs` + `6800..=7568` + TCP-only + no IP bind | Compromised `qsd`/`librbd` or rogue OSDMap (T125, T128) |
| 2. Landlock ABI 4 | No filesystem writes, no `/var/lib/ninelives` or `/run` reads, TCP connect `3300`/`6800..=7568` only, no TCP bind | Buggy `librbd` config/file traversal (T126) |
| 3. Seccomp BPF (`storage-ceph-slot.bpf`) | No `execve`, no `AF_INET*` `bind`/`listen`, no `SOCK_RAW`, no `io_uring`, no `ptrace`/namespaces | Arbitrary code execution in `qsd`/`nl-ceph-ctl` |
| 4. Host nftables floor | Static drop from `storage-ceph` uid ranges to loopback, `guest.subnets`, and cluster ports `5000`, `7439`, `8443`, `9444` | Even a bug in `nl-storage-ceph` writing a bad map entry |

## One holder, fencing, and failover (`vm-ha` & live migration)

Two compute machines must never both commit writes to one RBD image.

### Planned move and HA failover (`vm-ha`)

1. `vm-placement` assigns `storage-ceph.volume.<id>` to the new machine at
   strictly higher `start = k + 1` (same direct reassignment as `storage-box`
   when `vm-ha` declares the previous machine lost).
2. Before starting `qemu-storage-daemon`, the destination machine runs
   `nl-ceph-ctl fence --start (k + 1)`:
   - Atomically checks and raises `ninelives.start` in the RBD header omap. If
     an even newer epoch `> k + 1` is already recorded, returns `Fail::Fenced`
     and aborts without touching locks or data.
   - Calls `rbd_list_lockers`. For every active locker, extracts its RADOS
     entity address and issues `osd blocklist add <addr> 3600` to the Ceph
     monitors.
   - Once the monitor commits the blocklist (advancing the OSDMap epoch), calls
     `rbd_break_lock` so the exclusive lock is free.
3. The destination starts `qemu-storage-daemon`, which acquires
   `RBD_FEATURE_EXCLUSIVE_LOCK` at the new OSDMap epoch and opens the NBD
   export to `ceph-relay` → VM QEMU.
4. **If the old machine was only partitioned from Felix** and tries to flush
   in-flight or new writes to any OSD, every OSD at the new OSDMap epoch
   rejects the blocklisted entity synchronously with `-EBLACKLISTED`
   (`-ESHUTDOWN`). The old machine's `qemu-storage-daemon` reports an I/O
   error, `nl-storage-ceph` kills the slot and notifies `ceph-relay`
   (`Fail::Fenced`), and `vm-qemu` stops the stale VM without ever committing
   a post-failover write (T127).

### Planned live migration (`#337`)

During a clean live migration from Machine A (`start = k`) to Machine B
(`start = k + 1`):

- Machine B opens the volume in standby (`read-only` / inactive, no exclusive
  lock yet) while QEMU copies dirty guest RAM pages.
- At the final switchover pause, Machine A's QEMU flushes and closes its NBD
  handle, releasing the RBD exclusive lock cleanly (no blocklist needed on
  clean handoff).
- Machine B runs `nl-ceph-ctl fence --start (k + 1)` (advancing
  `ninelives.start`, verifying zero active lockers), promotes its `qsd` slot to
  read-write with exclusive lock, and resumes the VM.
- If Machine A hangs during switchover, Machine B's `fence` falls back to
  blocklisting Machine A and breaking the lock automatically.

## Credential lifecycle and transient outages

- **In-memory CephX key (`nl-credentials`, [0034](../decisions/0034-credentials-are-sealed-to-the-core-machines.md)):**
  - `nl-credentials` on core machines validates asks from `storage-ceph` by
    reading `storage-ceph.volume.<id>` in `vm-placement`'s view and checking
    that the asking machine holds the volume, the sorted `monitors` match
    `Target::Ceph(monitors)`, and the credential name matches.
  - Key rotation: operator adds the new key on Ceph, updates it in NineLives
    with `fx credential set ceph-vms --for ceph=...`. Existing open `qsd`
    sessions continue undisturbed; `nl-storage-ceph` notices the new credential
    version and uses it on the next reconnect or slot restart (held smoothly
    behind `ceph-relay` so the VM sees no disk error).
- **Ceph cluster temporarily unreachable:**
  - `qemu-storage-daemon` / `librados` reconnects with backoff while
    `ceph-relay` keeps the guest's NBD connection open (no guest disk I/O
    errors on transient MON/OSD blips).
  - `obs.storage-ceph` reports the structured wait state (`monitors_unreachable`,
    `auth_refused`, `pool_missing`, `fenced`, `osd_cidr_denied`) so Mission
    Control and `fx why` surface the exact cause.

## What to know

- **On-wire encryption is on by default (`ms_client_mode = secure`).** This
  requires Ceph Nautilus+ / Reef+ with msgr2 enabled on port `3300`. Legacy
  msgr1 (`6789`) is not supported.
- **Pool-level trust boundary.** One CephX key with `osd 'profile rbd pool=vms'`
  can read and write any RBD image in `vms`. For multi-tenant isolation on one
  Ceph cluster, create separate RADOS namespaces (or pools) with separate CephX
  users (`profile rbd pool=vms namespace=tenant-a`), register each as a
  separate `fx storage add` backend, and scope `storage.use` grants per tenant.
- **Dedicated storage network recommended.** As with NFS and iSCSI, put Ceph
  monitors and OSDs on a storage network separate from `guest.subnets`. Mission
  Control warns if `monitors` or `osd_cidrs` overlap a guest LAN.

## Test plan

| Check | Where |
|---|---|
| `storage/add` validation (`monitors`, `osd_cidrs`, `osd_ports`, `pool`, `rados_namespace`, `encryption`, rejecting loopback/wildcards/hostnames) | Unit (`plugins/vm-placement`) |
| BPF cgroup-connect program byte-for-byte & real-kernel probe: allows configured monitor `:3300` and `osd_cidrs:6800..=7300`; rejects loopback, `10.77.0.11:5000`, non-CIDR IP on `:6800`, port outside range, IPv4-mapped IPv6 bypass, UDP, IP `bind`, and empty map slot | `init/tests/` + QEMU compute boot test |
| `nl-ceph-ctl` epoch CAS (`ninelives.start`), `Fail::Fenced` on stale epoch, `osd blocklist add`, lock break, create/stat/remove, snapshot/rollback/clone against a real minimal Ceph container | CI (`plugins/storage-ceph-driver/tests/ceph.rs`) |
| Full VM data path: create volume, attach to VM on machine 1, write + fsync, detach, attach to VM on machine 2, verify bytes | CI QEMU 2-compute test |
| Split-brain / partitioned old holder: cut machine 1 from Felix while keeping Ceph reachable; `vm-ha` moves VM to machine 2; verify machine 1 is blocklisted by Ceph OSDs and commits zero post-failover writes | CI QEMU 2-compute fault test |
| Transient Ceph OSD/MON pause mid-write: VM pauses without guest I/O error, `obs.storage-ceph` reports waiting, I/O resumes cleanly when Ceph returns | CI |
| CephX key rotation & revocation via `nl-credentials` with a running VM; wrong-pool / insufficient-caps error reporting | CI |
| Egress escape probe: compromised binary in a `storage-ceph` slot attempts `connect` to cluster brokers, other LAN IPs, UDP, and `bind`; every attempt fails with `EACCES`/`EKEYREJECTED` | QEMU compute security probe |

## Order of building

1. **Compute kernel & phase-0 cgroup-connect BPF program** (shared compute
   profile eBPF foundation with [0023](../decisions/0023-vm-firewall-rules.md)):
   `CONFIG_CGROUP_BPF=y`, build-time BPF program + `init/tests/` verifier and
   QEMU escape probe.
2. **Control-plane schema & `nl-credentials` wiring**: add `Storage::Ceph` in
   `plugins/vm-placement`, admission grants, `fx storage add --ceph`, and
   `nl-credentials` `storage-ceph.volume.*` ask verification.
3. **`nl-ceph-ctl` & `qemu-storage-daemon` QMP harness**: atomic omap epoch
   CAS, `osd blocklist add` + lock break, image create/stat/remove/snapshot,
   and `qsd` QMP setup with `memfd` config + in-memory `secret` object.
4. **`nl-storage-ceph` supervisor, `ceph-relay`, and compute image packaging**:
   `qemu-block-extra` (RBD driver only, `librbd1`/`librados2`), `0017` child
   pools in `images/profiles/compute/production/init.toml`, `users.toml` uid
   ranges, `seccomp/storage-ceph*.toml`, `vm-driver` `CEPH` relay socket, and
   Mission Control UI form/status cards.
5. **End-to-end CI suite against a real containerized Ceph cluster**: failover
   blocklisting, OSD outage pause/resume, key rotation, snapshots/clones, and
   egress escape probe.
