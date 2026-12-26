# init

The NineLives init, PID 1, in Rust ([decision 0002](../docs/decisions/0002-our-own-init.md)).
The design is [docs/components/init.md](../docs/components/init.md). This is
its first slice ([#47](https://github.com/GetFelix/ninelives/issues/47)):
enough for the M0 image to boot, report that it is up, reap orphans and stop
cleanly. It starts the services `init.toml` lists for the machine's role; the
image's config lists none yet.

After early boot PID 1 is not root (S24, [#68](https://github.com/GetFelix/ninelives/issues/68)):
it is uid and gid 900 (`init` in `images/users.toml`) and keeps only
`CAP_KILL` and `CAP_SYS_BOOT`, permitted, under its own seccomp filter (step
8 below).

## What it does

The binary is `init`; the image installs it as `/usr/lib/ninelives/init`
and the kernel starts it with `init=`. In order:

1. Blocks every signal, so a stop request sent during boot is kept for the
   loop instead of being discarded.
2. Mounts `/dev` (devtmpfs, `nosuid,noexec`) and opens its own
   non-blocking handle on the console, `/dev/kmsg` if there is none. Fds 0
   to 2 are the console the kernel opened; any that is closed, on a machine
   with no console device, is filled so later descriptors cannot land there.
3. Mounts `/proc` (`hidepid=invisible,gid=902`, the `nl-inspect` group,
   which has no members in production), `/sys`, `/sys/fs/cgroup` (cgroup2,
   `nsdelegate,memory_recursiveprot`) and `/run` (`mode=0755,size=16m`),
   all `nosuid,nodev,noexec`. The first failure stops the mounts and the
   machine goes `emergency`.
   Then it reads `/usr/lib/ninelives/init.toml` (a regular file, not
   followed through a link, at most 64 KiB) and runs every check
   `init check` runs. A config it cannot read is `emergency` with the step
   `read config` and the errno; one that fails a check records its first
   problem under `check config` and is `emergency` with `EINVAL`. It then
   mounts the config's `[[mount]]` entries in order, failing closed the
   same way. The image's config, `images/init.toml`, mounts `/tmp`
   (`nosuid,nodev,noexec,size=64m,mode=1777`).
   Then it mounts the data partition (`data.rs`): the partition whose GPT
   name is `data_partition`, looked for only on the disk under the root's
   block device (the dm-verity device's data and hash partitions), read
   from `/sys/class/block` every 100 ms for up to `data_wait_s`, and
   mounted from `/dev` at `data_mount` (`/var/lib/ninelives`, a 0555 mount
   point in the image) with `nosuid,nodev,noexec,prjquota,resuid=<init_uid>`.
   It keeps `$DATA` open for the life of the machine. A root spread over
   two disks or on none, no match in time, two matches, or a failed mount
   or open is recorded while booting (`data partition: root disk`, `not
   found`, `two matches`, `mount` or `open`) and the machine comes up
   `degraded` with that reason instead of `up`; nothing is formatted and
   nothing retries.
   On a mounted partition it then makes or fixes init.md's step 5
   directories beneath `$DATA`, each opened with `openat2` (no links, not
   above `$DATA`, not across a mount) and changed only through its fd,
   owner before mode: `$DATA` (root, 0755), `init` (init, 0700), `join`
   (the join, group init, 2750), `credentials` (root, 0755), `trust` (the
   join, 0755), each service's `state_dir` (the service, 0700) and
   `credentials/<service>` (the join, group the service, 2770). The join is
   the `first_boot` service; with none its directories are root's. Each
   directory then gets its ext4 project id, FNV-1a of its path so it never
   changes between boots, with project inheritance on, and the project a
   hard quota through `quotactl_fd`: the `state_dir`'s config `quota`, the
   init's 8 MiB plus 32 MiB per service (I15), 16 MiB for `join` and
   `trust`, 1 MiB for `credentials`, 4 MiB for each service's credentials,
   and inodes at the partition's one per 16 KiB of quota. `$DATA` itself
   stays project 0, without inheritance, and project 0 gets 64 MiB, which
   bounds a file that leaves its service's project. These sizes are
   placeholders until M2 measures them. `init check` refuses a `quota`
   under 1M, since 0 would be no limit, and two directories whose project
   ids meet. The first that fails is recorded as `data dir /<path>`,
   `data project /<path>` or `data quota /<path>`, and the machine is
   `degraded`.
   With or without the data partition, it then makes `/run/ninelives`
   (root, 0755), `/run/ninelives/init` (init, 0755), the request FIFO
   `/run/ninelives/init/request` (init, group `nl-stop`, 0620) and
   `/run/resolv` (the service named `network`, 0755; root's without one),
   the same way: made if missing, opened with `openat2` and checked to be a
   directory or a FIFO, then changed through its fd. `nl-stop` is gid 901
   in `images/users.toml` with no members, and `init check` refuses a
   service in it. A failure is recorded as `run /run/<path>` and the
   machine is `degraded`.
   With the config and no failure so far, it first enables iocost on the
   one disk the root is on (`io.cost.qos` at the cgroup root, `iocost.rs`),
   recorded as `"step":"iocost"`; a failure is `degraded`, and PID 1 of a
   namespace leaves the host's disk alone (`not the machine's init`). Then
   it writes the cgroup tree from
   `cgroups.rs`: the controllers, a group for every service in the config
   (whatever the role, which a first boot does not know yet) with its
   limits and owners, the sums on the inner groups, and finally moves
   itself into `ninelives/init`. Groups must not exist yet, and nothing is
   followed through a link. The first step that fails stops the tree and
   is `emergency`, named `cgroup mkdir`, `cgroup write` or `cgroup chown`
   with the path. Then it sets the host name to the
   config's `hostname` and brings loopback up. A host name it cannot set is
   recorded (`"step":"host name"`) and boot goes on; loopback that does not
   come up is `emergency` with `loopback up`, since the services talk over
   it.
4. Bind-remounts `/proc/sys` read-only whenever `/proc` is mounted, even
   after a later mount failed, so no later process can change a sysctl. A
   failure here is also `emergency`.
5. Turns Ctrl-Alt-Del into `SIGINT` (`reboot(LINUX_REBOOT_CMD_CAD_OFF)`).
   Sets the soft and hard `RLIMIT_CORE` to 0, in an emergency too, and,
   with no failure so far, raises the hard `RLIMIT_NOFILE` to the largest
   `rlimits.nofile` any service asks for (never lowering it), so the
   launchers it will fork inherit it. A failed limit is recorded
   (`core limit`, `nofile limit`) and boot goes on: the kernel has no core
   dumps, and without the higher `nofile` only the services that ask for it
   fail at their own start.
6. Opens the power button: each `/dev/input/eventN`, in number order, that
   is on the host bus (`EVIOCGID`) and whose `EVIOCGBIT(EV_KEY)` bitmap has
   `KEY_POWER`, at most 8, read-only,
   non-blocking and close-on-exec. It records `"step":"power button"` with
   `watching`, `none found` or the errno. A failure does not stop boot: without
   the button a platform stop is a power cut, which costs less than refusing
   to boot. Skipped if `/dev` did not mount.
   Then, with the config and no emergency, degraded or not, it opens the
   request FIFO read-write (so it never hangs up and a writer's open never
   blocks), non-blocking and close-on-exec, beneath `/run` with `openat2`,
   and checks it is a FIFO. It records `"step":"request fifo"` with
   `watching` or the errno, and boot goes on.
   With the config and no failure so far, it then forks one launcher per
   service ([Launchers](../docs/components/init.md#launchers)), whatever the
   role, each with its end of a `SOCK_SEQPACKET` socketpair. The launcher
   moves itself into `<service>/launcher`, closes every fd but its socket,
   opens `/dev/null` as its fds 0 to 2, its `run/` group and its own
   `oom_score_adj`, sets that
   to -1000, then drops: securebits `NOROOT` and `NO_SETUID_FIXUP`, both
   locked; the bounding set cut to the service's `ambient` list;
   `setgroups([])`, `setresgid` and `setresuid` to the service's ids; `capset`
   with that list permitted and inheritable and nothing effective; not
   dumpable; `no_new_privs`. It reads all of that back, then builds its
   service's sandbox: a Landlock ruleset (ABI 6 or newer, else
   `EOPNOTSUPP`) handling every filesystem right and scoping signals and
   abstract unix sockets, with one rule per listed path, each opened from
   `/` with `openat2` refusing any symlink (`ELOOP`), and the compiled
   seccomp program, a regular file of whole BPF instructions, read into
   memory, and the two prefixes the image build compiled
   (`/usr/lib/ninelives/filters/launcher.bpf` and `service.bpf`), read the
   same way and checked (`filters.rs`, else `EINVAL`). It enters its own
   sandbox: that Landlock domain, then one seccomp filter made of the
   31-instruction launcher prefix, which allows what starting the service
   takes, followed by the service's program, so the two together fit in
   4096 instructions (else `E2BIG`). Then it sends PID 1
   `up`, or `up_failed` with the step and errno (`launcher: build sandbox` or
   `launcher: own sandbox`), and waits. PID 1 waits up to
   5 s for that message and records `"step":"launcher","result":"up"` with
   the service's name, or the failing step and errno, and boot goes on: a
   launcher that failed has exited, so nothing runs under its service's
   ids. It then serves `start` and `go` until PID 1's end closes (see
   [Launchers](../docs/components/init.md#launchers)). PID 1 sends each service its
   `start` once the machine is up.
7. Drops root ([Privilege](../docs/components/init.md#privilege)), in this
   order: securebits `NOROOT`, `NO_SETUID_FIXUP` and `NO_CAP_AMBIENT_RAISE`, each locked; the
   bounding set cut to `CAP_KILL` and `CAP_SYS_BOOT`; the ambient set
   emptied; `setgroups([])`, `setresgid` and `setresuid` to 900; `capset` with
   permitted `CAP_KILL` and `CAP_SYS_BOOT` and nothing else; not dumpable;
   `no_new_privs`. It then reads all of that back from the kernel and writes
   the drop record. Any failing step or any value the kernel does not
   confirm powers the machine off: nothing runs with a root PID 1. The drop
   happens in `emergency` too.
8. Opens a signalfd, starts the worker thread (after the drop, so it
   inherits it), then loads its own seccomp filter on both threads at once
   (`own_filter.rs`, the drop's last step), read from
   `/usr/lib/ninelives/filters/own.bpf`, where the image build compiled it,
   and checked first: an allow-list of the calls the
   loop and the worker make, with `kill` limited to `SIGKILL`,
   `pidfd_send_signal` to `SIGTERM`, `reboot` to restart and power off,
   `prctl` to naming the thread and no executable mapping, and everything
   else denied with `EKEYREJECTED`. It records `"step":"drop: seccomp","result":"loaded"`,
   or powers off if the load fails. Then it writes the ready line and enters
   the event loop.

The loop reaps every exited child on `SIGCHLD` (I2), records and ignores
signals it has no use for, and on a stop request runs the final steps of
the ordered shutdown: `sync()` on the worker thread, bounded at 30 s, then
`reboot(2)`. If no thread can run the sync, it is skipped and recorded
rather than run unbounded on the loop. `SIGTERM` and `SIGINT` reboot, `SIGUSR2` and a
`KEY_POWER` press (an `EV_KEY` event with value 1) power off, as do the
bytes `r` (reboot) and `p` (power off) on the request FIFO, read up to
4 × 64 bytes a wakeup with every other byte ignored and power off winning,
so a flood costs one bounded read and one record per wakeup. A failed read
drops the FIFO with a `"step":"request fifo","result":"lost"` record. A
request during shutdown can only turn a reboot into a power-off. In
`emergency` the machine runs nothing else, repeats the reason every 30 s,
and still reaps and stops. If the signalfd cannot be set up, the loop could
never hear a stop request, so it reports that and powers off.

PID 1 never exits (I1): the entry point has type `!`, the loop's only way
out is `reboot(2)`, a failed `reboot(2)` is recorded and retried, and the
build sets `panic = "abort"` with a hook that puts the message on the
console first and then ends PID 1 with `_exit(134)`, since the kernel
drops init's own `SIGABRT`. The one `exit` is for a binary started as anything but
PID 1, which refuses to run rather than mount over a host's `/dev`.

### The ready line

Records go to the console, one JSON object per line behind the prefix
`ninelives-init `. The qemu boot check
(the `boot` job in CI) waits for the first
line that starts with `ninelives-init {` and contains `"machine":"up"`:

```
ninelives-init {"v":1,"boot":"0f6c2a3e-6d3c-4c58-9c55-6a4b1f3e2d10","mono_ms":1234,"wall_ms":1763500000000,"machine":"up"}
```

A boot that could not mount the data partition writes `"machine":"degraded"`
with the step and error instead, which that check does not accept.

The fields are in [init.md](../docs/components/init.md#state-reports).

Just before it, the drop record, which the boot check reads. Its sets are
hex as `/proc/<pid>/status` prints them; `securebits` is the kernel's number
(207 is the three bits, each locked), which `status` does not show:

```
ninelives-init {"v":1,...,"machine":"booting","step":"drop root","result":"ok","uid":[900,900,900],"gid":[900,900,900],"groups":0,"cap_prm":"0000000000400020","cap_eff":"0000000000000000","cap_inh":"0000000000000000","cap_amb":"0000000000000000","cap_bnd":"0000000000400020","securebits":207,"no_new_privs":1,"dumpable":0,"fsuid":900,"fsgid":900}
```

`scripts/boot_image.py` fails the boot if the record is missing or any field
differs. The values come from the kernel by system calls; the inspector that
reads `/proc/1/status` as well is [#98](https://github.com/GetFelix/ninelives/issues/98).

## What it does not do yet

| Part of init.md | Where |
|---|---|
| Launchers, services, restart, phases, the ordered shutdown of services. The decisions (restart with backoff, crash-looping, permanent setup errors, the cgroup wait, the start and run bounds, `SIGTERM` then the kill, each phase's latest start under a budget) are in `service.rs`, and the order of phases at boot and shutdown in `phases.rs`, both tested, with no system calls. The machine runs them: services start once it is up, a stop request stops them from the highest phase down before the sync, a service that fails for good records the machine `degraded`, and each service state change is a record with the service's name. Which services run on this boot is `select.rs`: those for the machine's role, the join only on first boot, and on first boot nothing after the join until the role it wrote has been read and checked; a missing or invalid role starts no role-gated service and records the machine `degraded` (I24). The messages between PID 1 and a launcher, and both sides' checks on them, are in `launch.rs`, tested. The boot forks every launcher and each drops to its service's ids (step 6 above), builds and enters its own sandbox, and serves starts (`start.rs`). PID 1 runs phase 0 before the drop, giving the firewall its scope, and reads `$DATA/join/role` and `$DATA/join/env` and checks the env against the config, so a refused env leaves out every service that needs it and records the machine `degraded` (I12); it gives the machine this boot's services, sends each `start` and checks each `ready` (`link.rs`, `host/services.rs`). Each service's stdout and stderr reach PID 1 through one pipe, which it keeps reading; the worker thread writes it to `$DATA/init/output/<service>`, two files of 16 MiB rotated (`output.rs`). Every record also waits in a ring of 1024 until the worker writes it to `$DATA/init/records.jsonl`, two files of 4 MiB rotated (`record/journal.rs`). At shutdown the machine records whether every service exited on its own, the worker appends the `sync` `done` line after the sync and syncs it, and the next boot reads the end of the file and records `previous shutdown` as `clean`, `forced`, `unknown` or `none` (`record/previous.rs`). From step 8 on, PID 1 pets `/dev/watchdog` at a third of its timeout, from its boot waits and every round of the loop, up to `reboot(2)`; only the machine's own PID 1 opens it, never PID 1 of a namespace (`watchdog.rs`). The loop also reads `/dev/kmsg`, opened as root in step 8, into `$DATA/init/output/kernel` like a service's output. At shutdown, once every phase has stopped, PID 1 kills every service group the config names, launchers and orphans included, and records any group it could not kill (`group kill`); then the worker closes its files on `$DATA`, runs `syncfs` on the fd from step 4 and then `sync()`, and writes the `sync` `done` line only when `syncfs` returned 0, so a write-back error makes the next boot read `forced` ([#4](https://github.com/GetFelix/ninelives/issues/4)). After every iteration of the loop that changed the machine's state, a service's state or the longest iteration, PID 1 replaces `/run/ninelives/init/state.json` with write-and-rename (`state.rs`) | [#48](https://github.com/GetFelix/ninelives/issues/48) |

## `init check`

Run as anything but PID 1, the binary does one thing: `init check
<init.toml>` parses a config and runs the checks init.md gives `init check`.
It prints every problem, one per line with where it is, and exits 0 when
there are none, 1 when there are, and 2 on bad usage or a file it cannot
read (missing, not a regular file). Any other arguments get the usage line
and exit 2; the binary never mounts or reboots outside PID 1. The one other
command is `init firewall`, below. The test image's init, built with
`--features test-image`, also has `init probe` (`probe.rs`), the programs
of the test image's services: `exit <0-255>` exits at once with that
status, `deaf` blocks every signal and waits for `SIGKILL`, `fs` and
`creds <uid> <gid>` check S3 and the no-root rule from inside a service,
`inspect` looks at the whole machine from `nl-inspect`, and
`orphans <count>` leaves PID 1 that many orphans and checks that none stays
a zombie for 100 ms (I2), and `sysctl` opens every sysctl for writing with
`CAP_NET_ADMIN` and checks that `/proc/sys` refuses each (I19). Only a
test-image `init check` lets the service that runs it hold that capability.
A production build answers `probe` with the usage line.

```bash
cargo run --release -- check ../images/qemu-x86_64/init.toml   # once the image has one
```

What it checks, beyond the shape (unknown keys at every level, types, a
64 KiB cap, UTF-8):

- `version` is 1, and `init_uid` and `init_gid` equal the uid and gid the
  privilege drop uses (900).
- Paths are absolute with no empty, `.` or `..` component; no Landlock write
  rule is at, under or above `/proc` or `/sys/fs/cgroup`; Landlock devices
  are under `/dev`.
- No service uid or gid is 0, the init's, above 65533, or another
  service's, except a renewal helper's (`renews`), which must be its service's, on the same
  roles, with a Landlock write list of exactly that service's credential
  directory. A renewal helper and its service are long-running, and neither
  is the join. No service is in `nl-stop` (901), and only a service named
  `nl-inspect` with no ambient capabilities is in `nl-inspect` (902), the
  group that sees every process in `/proc`.
- `env` and `join_env` are disjoint, hold variable names only, never `LD_*`
  or another variable glibc drops for setuid programs, and `join_env` is refused on a service that holds a
  capability.
- No service sets one of S10's never-set Felix settings; a Felix listener's
  certificate comes with its client CA, the control plane's client CA with
  the subject binding set to `true`, metrics bind to loopback, and none of
  these comes from `join_env` (`config/felix.rs`).
- Only `firewall` (`once`, phase 0), `time` and `network` (phase 1) hold
  capabilities, and only those init.md's "What each service keeps" gives
  them. Service names `init`, `system`, `felix`, `launcher` and `run` are
  reserved.
- Phase 0 holds only `once` services; every `once` service has a
  `run_timeout_s` and no long-running one does; phases are 0 to 9.
- There is at most one `first_boot` service (the join), it is `once` and runs
  on every role, and every service that needs it (role-gated, `join_env`, or
  a renewal helper) runs in a later phase (I24).
- `oom_score_adj` -1000 is refused; cgroup weights are 1 to 10000;
  `pids_max` is at least 1; sizes are bytes or K, M, G, T; `memory_min`,
  `memory_low`, `memory_max` are in order; `rlimits.core` is 0 and
  `rlimits.nofile` at most 1048576 (`fs.nr_open`); a `state_dir`
  comes with a `quota`, belongs to one service, and is not the init's or the
  join's.
- `[[mount]]` targets and the data mount are not at, under or above `/dev`,
  `/proc`, `/sys`, `/run`, `/usr`, `/etc` or each other, appear once, and
  mount with `nosuid` and `nodev`.
- `connect` and `listen` ports are `tcp/N` or `udp/N`; phase 0 has none;
  only long-running services listen, never two on one port; only the join
  has `metadata = true`, and only with `machine.metadata` addresses, which
  are unicast ([firewall.md](../docs/components/firewall.md#the-config)).
- `[guest]`, on a machine that runs VMs, lists IPv4 networks as `10.20.0.0/16`,
  the guests' apart from the machines', and a lease of 60 to 86,400 seconds
  ([guest-network.md](../docs/components/guest-network.md#the-rules)).
- `[lan]` lists IPv4 networks too. On a machine with `[guest]`, each is a part of
  one of the machines' networks and not all of it
  ([guest-network.md](../docs/components/guest-network.md#on-the-machines-own-network)).

With the image's `/etc/passwd` and `/etc/group` after the config, `init
check <init.toml> <passwd> <group>` also compares the config with them
(`accounts.rs`), as the image build does on the sealed root
([image.md](../docs/components/image.md), "Checks"):

- `root` is 0:0, `init` is `init_uid`:`init_gid`, and the groups `root`,
  `init`, `nl-stop` (901) and `nl-inspect` (902) have those numbers.
- Each service runs as the user named for it (a renewal helper as its
  service's) with the config's uid and gid, and its gid is the group named
  for it, or `nl-stop` or `nl-inspect`.
- No other user or group is in either file.
- Each line is in the form the build writes: seven fields in `passwd`,
  four in `group` with no members, plain names, decimal numbers, no name or
  number twice.

## `init filters`

`init filters <init.toml> <dir>` checks the config as `init check` does and
compiles every filter the image loads into `dir`, which must exist, and
replaces no file already there: PID 1's own seccomp filter (`own.bpf`), the
launcher's and the service prefix (`launcher.bpf`, `service.bpf`), and a
packet filter batch for each scope the config can boot into
(`firewall-<scope>.batch`). The image build runs the init it installs on
the config it installs and puts the files in `/usr/lib/ninelives/filters/`
([init.md](../docs/components/init.md#filters-compiled-at-build-time)).
These compilers run only here and in `init firewall print`; on a machine
the init only reads the files back, checks them and loads them.

```bash
mkdir /tmp/filters && cargo run -- filters ../images/init.toml /tmp/filters
```

## `init firewall`

`init firewall print <init.toml> <scope>` checks the config as `init check`
does and prints the packet filter for a scope (`first-boot`, `core`,
`storage`, `worker` or `issuer`) as `nft list ruleset` shows it, with the
guests' table when the config has `[guest]`. `init
firewall load <dir> <scope>` reads the batch `init filters` wrote for that
scope from `dir`, checks it, sends it to the kernel in one nfnetlink
transaction and exits 0 only when every message was acknowledged; it needs
`CAP_NET_ADMIN`, and is what the phase 0 firewall service runs
([firewall.md](../docs/components/firewall.md)).

```bash
cargo run -- firewall print ../images/qemu-x86_64/init.toml core   # once the image has one
```

## Layout

| Module | What |
|---|---|
| `machine` | The decision logic: a pure state machine from events to actions. |
| `boot_plan` | The order of the boot steps and what a failure stops, over a `BootOps` trait. |
| `runtime` | The nodes step 5 makes on `/run`, their owners and modes; `runtime/linux.rs` makes them and opens the request FIFO for the loop. |
| `request` | What a read of the request FIFO asks for. Pure. |
| `probe` | `init probe`, in the test image's init only (the `test-image` feature): what each probe is, parsed purely, and running it. |
| `data` | Which partition is the data partition, the wait for it and what a failure is, over a `DataOps` trait; `data/linux.rs` reads sysfs and mounts. |
| `event_loop` | The loop, over an `Os` trait so it runs against a fake in tests. |
| `signals`, `power`, `mounts`, `record` | The signal table, which devices are the button and which input events a press, what one wakeup's reads come to, the mount table and the config's mounts, the record encoder, the sink state and the records ring. Pure. |
| `privilege` | The drop's steps, order and the state the kernel must confirm; `privilege/linux.rs` makes the calls. |
| `backlog` | What the console has no room for yet, held in order up to 64 KiB, and what is lost when it fails. Pure. |
| `boot`, `host`, `console`, `clock` | Linux only: the boot system calls, the real `Os`, the console and panic hook. |
| `select`, `phases`, `service` | Which services run on this boot, the order of phases at boot and shutdown, and each service's own states (pure). |
| `link` | PID 1's side of one launcher: the generation, what it waits to hear, and the order in which a start's events reach the machine (pure); `host/services.rs` reads the socket, checks the pidfd, sends `go`, reaps and kills. |
| `launch` | The messages between PID 1 and a launcher: their layouts, and the checks each side makes on what it receives (pure). |
| `sandbox` | The Landlock rights each `landlock` list grants, the checks on a seccomp program, the launcher's prefix and the stacking of a prefix and a program (pure); `sandbox/linux.rs` builds the ruleset, reads the program and the compiled prefixes and PID 1's own filter, and applies the launcher's sandbox. |
| `filters` | What `init filters` compiles for the image, where the init reads each file, and the check every compiled program passes before it is loaded (pure). |
| `start` | A launcher's starts: the order of `start` and `go`, the child's setup steps, its records on the error pipe, and its argv, env, directory and limits (pure); `start/linux.rs` is the loop, the `clone3` and the child. |
| `launcher` | A launcher's setup before its first `start`: the order of its steps, the ids and capabilities it drops to, and what the kernel must show afterwards (pure); `launcher/linux.rs` is the forked launcher itself and makes the calls. |
| `config`, `cli` | The config's parser and checks (pure), and `init check`, `init filters` and `init firewall`, all the binary does when it is not PID 1. |
| `firewall` | The packet filter: which services a scope covers, the ruleset, its text, its nfnetlink batch and the check on a batch file (pure); `firewall/linux.rs` sends the batch. |
| `sys` | Every `unsafe` in the crate: the C entry point, the signal mask, `signalfd`, the id reads, the `EVIOCGID` and `EVIOCGBIT` ioctls, the Landlock and seccomp calls, the launchers' `fork`, `close_range` and `_exit`, and a start's `clone3`, signal reset, `dup3` and `execve`. |

## Dependencies

- **rustix**: the system calls (mount, waitid, reboot, poll, eventfd, sync,
  and the netlink socket the packet filter is sent on)
  without `unsafe` in this crate, as [0005](../docs/decisions/0005-rust-and-unsafe.md) asks.
- **libc**: `sigfillset`, `pthread_sigmask`, `signalfd`, `getresuid`, `getresgid`, `setfsuid`, `setfsgid`, `fork`, `close_range` and `_exit`, which rustix
  does not wrap without its `runtime` feature. glibc's versions also keep the signals glibc reserves for
  its threads out of the blocked set.

Both are Linux-only dependencies; the pure modules build without them.

- **toml**, parser only (`parse`, `std`, `serde` features, no derive): the
  config format init.md chose. Without the derive no proc-macro crates are
  built; what ships is toml, toml_parser, toml_datetime, serde_core,
  serde_spanned and winnow, all MIT or Apache-2.0. It adds about 380 KB to
  the release binary.

## Build and test

```bash
cargo build --release          # Linux; the binary is target/release/init
cargo test                     # any OS: unit tests; on Linux also tests/pid1.rs and tests/firewall.rs
cargo clippy --all-targets -- -D warnings
cargo deny check
python3 ../scripts/check_unsafe.py .   # unsafe only in mod sys
```

The unit tests cover the signal table, the mount table (read against
init.md itself), the boot order and its fail-closed rules, the record
format, the privilege drop (every step fatal, every field checked), drop counting and torn lines, the capped panic line, the state
machine and the loop, including random event sequences that check I1, I2
and I10. On Linux, `tests/pid1.rs` runs the real binary as PID 1 of
new PID, mount, UTS and cgroup namespaces (and a network namespace where
the host's /sys is unmounted) through `sudo unshare` and checks the ready
line, the mounts and their options, the read-only `/proc/sys`, orphan
reaping, the exit through `reboot(2)` for each stop signal, a failed
mount that leaves the machine `emergency` with `/proc/sys` still locked,
that PID 1 is uid 900 with exactly the two capabilities in `/proc/<pid>/status`,
the host name, loopback and core limit, the cgroup tree with its limits
and owners, each launcher in its group at its service's ids and
capabilities, at -1000, not dumpable, under one seccomp filter, with only
its socket, `/dev/null` as fds 0 to 2, two files and its ruleset open, and a boot without a data partition: the test's root is not on a disk
that has one, so these boots wait 1 s, come up `degraded` with the reason
and mount nothing, and the qemu boot job is the one that sees `up`. Each
init's cgroup namespace is rooted at a new group under the
host's cgroup2 root, removed after the test, so these tests need a cgroup
v2 host whose root passes down `cpu`, `io`, `memory` and `pids`.
`tests/firewall.rs`, also through `sudo`, compiles the packet filter with
`init filters` and loads it in a network namespace of its own, compares it with `nft list ruleset` where
`nft` is installed, and connects over loopback as several uids to check
that only the listed ones get through.
Not yet tested end to end: the panic hook firing and the signalfd and worker
failures, which need the test image's fault hooks. Without
passwordless sudo or such a cgroup v2 host those tests skip; CI sets `NL_INIT_ROOT_TESTS=1` so they
fail instead. CI boots the image in qemu (the `boot` job) and waits for the ready line.
