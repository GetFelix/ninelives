# 0017: A service starts jailed children from a pool of uids its launcher holds

**Status:** Accepted, and built only after the first two items of
[#272](https://github.com/GetFelix/ninelives/issues/272), as
[below](#how-this-squares-with-272-and-0002). The VM jail
([#345](https://github.com/GetFelix/ninelives/issues/345)), so the VM
driver ([#264](https://github.com/GetFelix/ninelives/issues/264)), and
felixd running Wasm in sandboxed worker processes depend on it; the host
helpers in [#349](https://github.com/GetFelix/ninelives/issues/349) rely on
its rule that a child, not its service, opens `/dev/kvm`. It answers the
open question in [plugins.md](../plugins.md) ("How the init starts QEMU
under a per-VM uid") and is new init scope, so it is weighed against
[0002](0002-our-own-init.md) and the scope freeze in
[#272](https://github.com/GetFelix/ninelives/issues/272) below. The design
lives in [init.md](../components/init.md#child-pools).

## Context

Today the init starts each service once, as one fixed uid, in one cgroup
that root made before the drop ([init.md](../components/init.md#cgroups):
"Nobody can change a limit or create a group after boot"). That is the
whole isolation story for a NineLives machine, and it is what S6 and S24
ask for.

Two things on the roadmap need more than one process per service, each
isolated from the others:

- **VMs.** A compute machine runs one QEMU per guest. If every QEMU ran as
  the VM driver's uid in the driver's cgroup, a guest that escaped into its
  QEMU could read and write every other guest's memory and disks, and no
  guest could be limited on its own. Firecracker's jailer and libvirt both
  give each VM process a uid and a cgroup of its own for this reason.
- **Wasm workers.** felixd runs workloads in-process today. Running
  untrusted tenants' modules in separate worker processes, each with its
  own uid and limits, is what keeps a runtime bug in one module from
  reaching another tenant.

Starting a process under another uid needs `CAP_SETUID`, which is root in
all but name: 0002's launcher amendment exists because of it, and I17 and
I25 say no process holds it after the drop and nothing that needs a
capability is forked after it. The usual ways around that are user
namespaces (unprivileged `newuidmap` ranges) or a privileged helper. Both
put back what S24 took out.

## Decision

**A service may declare a child pool: a fixed number of slots, each a uid
from a range reserved for that service, with a cgroup and a profile root
fixes before the drop. Before the drop PID 1 forks one slot launcher per
slot, already at the slot's uid, exactly as it forks a service's launcher.
The service asks its own launcher to start a child in a slot; the launcher
checks the request and hands it to that slot's launcher, which starts the
child with the pool's fixed profile. No process gains a capability or a
uid after the drop, and no cgroup is created after it.**

### The pool

A pool is declared on its service in `init.toml` and reserved in
`users.toml`:

```toml
[service.children]
uids = { first = 200000, count = 64 }   # [[uid_range]] in users.toml
gid = 2100                              # the pool's group, in /etc/group
exec = "/usr/bin/qemu-system-x86_64"    # the only program a child runs
args_max = 128                          # per child; each printable, under 4 KiB
env = { }                               # fixed; nothing from the service
fds = ["block", "char 10:232", "unix", "tun"]  # kinds a start may pass, at most 16
seccomp = "/usr/lib/ninelives/seccomp/vm.bpf"
landlock = { execute = ["/usr"] }
rlimits = { nofile = 1024, core = 0 }
oom_score_adj = 500
ceiling = { memory_max = "192G", cpu_weight = 100, pids_max = 16384 }
```

- **A range, not named users.** `users.toml` gets `[[uid_range]]` entries:
  first uid, count, group, the service it belongs to and the requirement it
  serves. The image check refuses a named user inside any range and ranges
  that overlap; the range has no lines in `/etc/passwd`, since nothing looks
  a child up by name. A list of 64 named users says the same thing at 64
  times the length.
- **A fixed number of slots.** `count` is at most 256 and is the most
  children the service can have at once. VM density is bounded by memory
  long before that; felixd's workers by its own concurrency setting.
- **One program per pool.** `exec` is fixed; the service chooses only the
  arguments. A pool that needs two programs is two pools.

### Cgroups: delegated limits, no new groups

Root makes the whole pool's tree before the drop:

```
<service>/                memory pids [cpu io] in subtree_control
├── launcher/             the service's launcher, as today
├── run/                  the service, as today
└── children/             the pool's ceiling, root-owned limit files
    ├── 0/                one per slot
    │   ├── launcher/     the slot's launcher, idle
    │   └── run/          its child, while one runs
    ├── 1/
    └── …
```

- `children/`'s limit files hold the pool's `ceiling` and stay root's, so
  nothing after the drop can raise what the pool as a whole may use. The
  service's own limit moves from `<service>/` to `run/`, and `<service>/`
  carries the sum, so the pool never eats into the service's share.
- **Each slot's limit files belong to the service's uid.** This is cgroup
  v2 delegation as the kernel documents it, one level down: the service
  sets a slot's `memory.max`, `cpu.max`, `io.max` and `pids.max` before
  each start, and the hierarchy holds every slot under `children/`'s
  ceiling whatever it writes.
- **Nobody creates a group.** The slot directories are made by root before
  the drop, so "no group after boot" still holds everywhere; what changes is
  that, inside one pool, limits are no longer fixed at boot.
- Placement files follow the service pattern: `<slot>/cgroup.procs` and
  `<slot>/run/cgroup.procs` belong to the slot's uid, which
  `CLONE_INTO_CGROUP` needs; `<slot>/launcher/cgroup.procs` belongs to the
  init's uid; `<slot>/run/cgroup.kill` belongs to the service's uid, which
  is how the service stops a child. Moving out of a slot needs a write to
  `children/cgroup.procs`, which is root's.

### Starting a child

The service gets one more fd at `execve`, a `SOCK_SEQPACKET` socket to its
own launcher, and only a service with a pool gets it (a third exception to
I11). Each launcher of a slot is forked before the drop and does what a
service's launcher does (moves itself into `<slot>/launcher/`,
`oom_score_adj` -1000, securebits, bounding set empty, `setresuid` to the
slot's uid with the pool's gid, not dumpable, `no_new_privs`, the pool's
Landlock and seccomp widened only by the calls that start a child), then
waits on a socketpair whose other end the service's launcher holds.

| From | Message | Meaning |
|---|---|---|
| service | `start(id, slot, args)` with fds as `SCM_RIGHTS` | Start a child in that slot |
| launcher | `started(id, slot)` with the child's pidfd | The child's `execve` succeeded |
| launcher | `refused(id, reason)` | Slot busy or out of range, an argument or an fd refused, setup failed |
| launcher | `exited(slot, status)` | A child exited and its slot is free |
| service | `reset(slot)` | Empty the slot's state directory, before a slot changes hands |
| launcher | `reset(slot, refused)` | The answer to every `reset`: emptied, or why not ([amended](#amended-while-building-2026-12-23)) |
| launcher | `slots(busy…)` | Sent first on every connection, so a restarted service learns which children still run |

The service's launcher checks every `start` itself: the slot exists and is
free, the arguments fit `args_max` and are printable, there are at most 16
fds and each is a kind the pool lists, checked with `fstat` (a block
device; a character device by major and minor; a Unix socket; a tap from
`/dev/net/tun`). It never opens anything for the service. It passes the
request to the slot's launcher, which clones the child with `clone3` and
`CLONE_INTO_CGROUP` into `<slot>/run/`, puts the fds on 0 and then 3 upward in order
([amended](#amended-while-building-2026-12-23)),
opens the devices its profile lists (for a VM, `/dev/kvm`, so the driver
never holds it), sets the rlimits and `oom_score_adj`, applies Landlock and
then seccomp, and calls `execve`. The pidfd the service gets lets it wait
for the exit and nothing more: the child's uid differs from the service's,
so `pidfd_send_signal`, `pidfd_getfd` and `ptrace` all fail.

The slot's launcher is the child's parent, so it reaps it and reports the
exit; orphans the child leaves go to PID 1 as today. Children outlive a
restart of their service, since they are not in its `run/` group, and the
`slots` message is how the new instance picks them up. On an ordered
shutdown the service is told to stop in its phase as today and stops its
children itself (a VM's guest gets the power button); at its deadline,
PID 1's `cgroup.kill` on `<service>/` takes the children with it (I9). The
slot launchers send PID 1 one record per start and exit, rate-limited like
any service's records.

**A uid is reused, its files are not.** A slot keeps its uid for the life
of the image, so the next child in a slot runs as the same uid as the last.
That is safe because a child's inputs arrive as fds the service passes, not
files the uid owns. A pool may give each slot a state directory,
`$DATA/children/<service>/<slot>/`, owned by the slot's uid and made before
the drop; the service sends `reset` before it gives a slot to another VM or
tenant, and the slot's launcher empties it before the next `start` is
accepted. Which VM holds which slot is the service's record, and #345's
rule that a VM keeps its uid while its disks exist is the VM driver's to
keep.

### What stays forbidden

- **No namespaces.** The pool's seccomp program cannot allow `unshare`,
  `setns`, or `clone`/`clone3` with a `CLONE_NEW*` flag; the image build
  refuses one that does (built: `image_seccomp.py` refuses a pool's profile
  that allows `unshare`, `setns` or a mount call. `clone` and `clone3`
  stay, since threads need them, seccomp cannot read `clone3`'s flags, and
  a `CLONE_NEW*` flag needs `CAP_SYS_ADMIN`, which no child holds, with
  user namespaces off). Nothing in a pool needs `CAP_SYS_ADMIN`, and user
  namespaces stay off for every process.
- **No privilege.** A child's bounding, permitted and ambient sets are
  empty, `no_new_privs` is set, the securebits are locked, and the image
  has no setuid binaries (S24). A pool has no `ambient` key.
- **No reaching a sibling.** Every slot has its own uid, so a child cannot
  signal, ptrace or `prlimit` another child or its own slot's launcher
  (which is not dumpable and outside the child's Landlock domain), and
  `ptrace_scope` is 3.
- **No leaving its group.** The pool's Landlock rules may not include
  `/sys/fs/cgroup`, and the files a move needs above the slot are root's.
- **No growth after boot.** The number of slots, their uids, the program,
  the profile and the ceiling come from the config on the read-only root
  (I12). The service chooses which slot, the arguments, the fds and each
  slot's limits within the ceiling, and nothing else.

### How this squares with #272 and 0002

This is the kind of growth 0002 asks to be argued for, and #272 asks to
freeze new init scope until Felix, felixd and the join run under their own
profiles. The record's answer:

- **It is the same mechanism, not a service manager.** A slot launcher is
  the launcher the init already has, at a uid chosen at build time. There
  are no units declared at run time, no dependency graph, no restart policy
  for children (the service owns their lifecycle), and no privilege after
  the drop. The one new kind of authority is a service setting limits
  inside a ceiling root fixed.
- **The alternatives cost more of S24 than this costs of 0002.**
  `CAP_SETUID` in a helper, SafeSetID, or user namespaces each bring back
  something 0002 and S24 were written to remove (below).
- **Budget.** Most of it reuses the launcher, the sandbox and the cgroup
  setup. New code is the pool's config and checks, the slot tree, the
  relay and its fd checks, and the slot launcher's loop: an estimate of
  1.5k production lines. More than 2.5k, or any capability after the drop,
  reopens this record and 0002 with it.
- **Designed now, built after #272's first two items.** The VM jail's
  claims rest on per-program profiles and on filters compiled at build
  time, which is what #272 asks for before more scope. So pools are built
  once Felix, felixd and the join run under their own profiles and the
  filters are compiled at build time. #272's third item, Landlock network
  rights, is not a precondition: a pool's children get their sockets as
  fds and their seccomp program can deny `socket`.

### Test plan

Done when, as #344 asks, a test-image service with a pool of four slots
starts children that run `init probe child`, and the probe shows a child
cannot:

- write its slot's or the pool's limit files, or any `cgroup.procs` but its
  own;
- move itself out of `<slot>/run/`;
- signal, ptrace or `prlimit` another child or a slot's launcher;
- run under a uid or gid outside the range, or gain a capability through
  `execve`;
- call `unshare`, `setns`, `mount` or `clone3` with a namespace flag;
- open a path outside its Landlock rules.

The same test checks the launcher's side: a start in a busy slot, with a
seventeenth fd, with an fd of an unlisted kind, or with arguments over the
limit is refused and starts nothing; an exit is reported and frees the
slot; a service killed mid-start finds its running children in `slots`
when it comes back; and `reset` empties a slot's directory. Unit tests
cover the config checks: overlapping ranges, a named user in a range, a
pool with `ambient`, a namespace call allowed by the pool's program, and
Landlock rules on `/sys/fs/cgroup`.

### Amended while building, 2026-12-23

- **Regular files.** `fds` may list `file`, a regular file by `fstat`. A
  VM's disks and its UEFI variable store are files on the data partition
  ([0021](0021-vm-disks-are-files.md)), opened by the service in its own
  directory and passed like any other fd. A directory or a pipe is still
  never a kind a pool can list. An `O_PATH` fd to a regular file passes
  too, as `fstat` sees its file, and gives the child nothing it could not
  already reach: it cannot read or write through it, and opening the file
  again by path is checked against the child's own uid.
- **Where the fds go.** A start's first fd goes on the child's stdin, fd 0,
  in place of the slot launcher's `/dev/null`, and the rest on 3 upward,
  past stdout and stderr. The service gets its pool socket as its stdin
  too. A program can take fd 0 through its standard library, while an
  inherited fd 3 needs `unsafe` (`from_raw_fd`) or a crate that does it,
  and felixd, the first pool's service and the first pool's program,
  forbids `unsafe`. It is inetd's convention, so it surprises no one. A
  start with no fds leaves `/dev/null` on fd 0.
- **A start from an earlier instance.** A service restarted in the
  middle of a start never hears that start's `started` or `refused`,
  whose id is not its own. After a `refused` it gets `slots` again, since
  a slot `slots` called busy is free with no `exited`; a service takes
  `slots` at any time as the busy set from then on.
- **A slot is free only once `run/` is empty.** After the child exits,
  its slot's launcher kills what is left in `<slot>/run/` and waits for
  the group to empty before `exited`.
- **A child that confines itself.** Nothing the init adds in front of the
  pool's program refuses `seccomp`, the `landlock_*` calls or `prctl`:
  whether a child may make them is its pool's program's to say. A child
  that sandboxes itself at start, as felixd's workers do, needs `seccomp`
  with `SECCOMP_SET_MODE_FILTER`, `landlock_create_ruleset`,
  `landlock_add_rule`, `landlock_restrict_self`, and `prctl` with
  `PR_SET_NO_NEW_PRIVS` and `PR_SET_NAME`. A program for such a pool allows
  those and checks `seccomp`'s and `prctl`'s first argument. They can only
  narrow the child: `no_new_privs` is already set, Landlock and seccomp
  stack under the pool's, and a thread's name grants nothing.
- **Every `reset` is answered.** A `reset` of a busy, lost or unknown slot
  was dropped, so a service that sent one while the old tenant's child
  was still exiting could start the next tenant on a directory nobody
  emptied. Now each gets an answer: emptied, or refused with a reason
  (`busy`, `lost`, `no_slot`, `fd_kind` for a `reset` with fds, or
  `reset` with an errno when the directory would not empty, after which
  the slot is lost). At most four may wait unanswered per slot; one more
  is refused `busy`. A service gives a slot to a new tenant only after
  its `reset` came back emptied: the slot's socket keeps the order, so a
  `start` sent after that answer finds the directory empty.
- **Children go with their service.** `cgroup.kill` on `<service>/` was
  only PID 1's last kill at shutdown; a service's own kill at its
  deadline reaches only `<service>/run/`. Now PID 1 writes each slot's
  `run/cgroup.kill` (opened while root, before the drop) once its service
  is stopped, has failed for good or has lost its launcher, which holds
  the slots' sockets. A crash and restart keep the children, as before.
- **Limits are hard.** The pool's rlimits set the hard limit as well as
  the soft one, so a child cannot raise its own.
- **The slot notes are a log.** A slot's launcher writes one line per
  start, refusal, exit and `reset` to its service's output, as before.
  Its children share that output, so a child can write the same text:
  nothing reads those lines as the truth of a slot. What happened is in
  the replies on the pool socket.
- **Core scheduling per slot start (T56, #347).** Right after `setsid()`,
  and before loading the pool's seccomp filter and calling `execve`, each
  slot's child calls `prctl(PR_SCHED_CORE, PR_SCHED_CORE_CREATE, 0,
  PR_SCHED_CORE_SCOPE_PROCESS_GROUP, 0)`. Every child (and all threads it
  later spawns, including a VM's vCPU and I/O threads) inherits a unique
  core-scheduling cookie so sibling slots and host services never share an
  SMT core. Because the pool's filter (`qemu.toml`, `vm-escape.toml`) does
  not allow `PR_SCHED_CORE`, the child cannot clear or alter its cookie
  after `execve`. On kernels built without `CONFIG_SCHED_CORE`, `EINVAL`
  and `ENOSYS` are treated as unsupported so non-compute kernels and unit
  tests proceed without failing the start; on machines without SMT
  (`!sched_smt_present`, such as virtualized CPUs without SMT topology,
  non-SMT ARM64, or `nosmt`), `sched_core_share_pid` returns `ENODEV`,
  which is likewise ignored because no two tasks can share an SMT core.
- **`/dev/kvm` via `group_devices`, not fd passing (#345).** #345
  originally sketched `nl-vm-driver` passing `/dev/kvm` as an fd alongside
  disks and taps, while also requiring that the driver not hold `kvm`
  access so a compromised driver cannot run VMs. Those two pull against
  each other: a service without `/dev/kvm` access cannot open `/dev/kvm`
  to pass it. Instead, `[service.children]` lists `group_devices =
  ["/dev/kvm"]` (chowned to the pool's group, e.g. `vm-qemu-pool` gid
  1305) and `landlock.devices = ["/dev/kvm", "/dev/null"]`, so each QEMU
  child opens `/dev/kvm` directly while `nl-vm-driver` (uid/gid 1304, not
  in the pool's group and without `/dev/kvm` in its Landlock rules) can
  never open `/dev/kvm` or start a VM outside its pool.
- **UID slot reuse and pinning (#345).** A slot keeps its uid for the life
  of the image, and `nl-vm-driver` enforces #345's rule ("not reused while
  the VM's disks exist") by pinning each VM to its slot in
  `<run>/<vm>/slot`, reading pins back on `adopt`, excluding pinned slots
  from new picks, and releasing a VM's pin only once `drain` removes its
  disks.

## Options considered

**A slot launcher per uid, forked before the drop** (chosen). No
capability after the drop and no new kernel feature. The cost is one idle
process per slot, a few hundred KiB each with the binary shared, and a
fixed most-children-at-once per service.

**The service's launcher keeps `CAP_SETUID`, bounded by SafeSetID.**
SafeSetID lets a uid switch only to uids on a list, so the launcher could
start any child of the range on demand. Turned down: it breaks I17 and I25
as written, needs the LSM in the kernel and its policy written to
securityfs before the drop, and a bug in the launcher's loop would then
hold a live `CAP_SETUID`, where today the worst it holds is the service's
own uid. Reopen it if slots become expensive.

**User namespaces** (`newuidmap` ranges, as rootless containers do).
Turned down: unprivileged user namespaces are a large, often-exploited
kernel surface, they need `CAP_SYS_ADMIN` inside the namespace for most of
what they are used for, and S24's tests would have to reason about uids
that mean different things in different namespaces.

**Every child as the service's uid, in per-child cgroups only.** Simplest,
and enough to limit each child. Turned down: a guest that escapes into
QEMU could then ptrace, signal or read every other QEMU on the machine, and
a cgroup does not stop any of that.

**A fixed pool of named users in `users.toml`**, the other answer
plugins.md listed. The same isolation as a range; turned down only because
a range says it in one line and its check (no named user inside, no
overlap) is simpler than keeping 64 entries in step.

**A separate privileged spawner service**, like libvirt's daemon. Turned
down: a long-running root or `CAP_SETUID` process is what 0002's launcher
amendment exists to avoid.

## Consequences

- **The init grows.** About 1.5k lines, in the part of it that runs as
  root before the drop (the slot tree) and in the launchers. It goes in the
  0002 review #272 asks for, counted, not as a side effect.
- **Children are not services.** The init does not restart, order or
  report on them beyond a record per start and exit; the service that owns
  the pool does. That keeps the init out of VM lifecycle, which belongs on
  the log.
- **A pool's density is fixed in the image.** More slots means a new image,
  as every other change to what the init runs does (I12).
- **The service holds more.** It can now set limits inside the pool's
  ceiling and stop its children. A compromised VM driver can starve or
  stop its own VMs, but not raise the pool's total, start another program,
  or read a guest's memory.
- **I3, I11, I20 and S6 change** to name the pool: children run with the
  pool's uid, gid and profile; a service with a pool gets its launcher's
  socket as one more fd; a service's launcher holds its slots' sockets.
  A new invariant says no process runs at a pool uid outside its slot's
  `run/` group, and no pool uid runs a program other than the pool's.

## Reopen when

- The pool code passes 2.5k production lines, or a pool needs any
  capability after the drop.
- Idle slot launchers cost enough memory or boot time to matter, which is
  when SafeSetID's on-demand starts are worth their privilege.
- A pool needs more than one program, or children that start children.
- M4 moves supervision onto the log and children's lifecycle with it.
