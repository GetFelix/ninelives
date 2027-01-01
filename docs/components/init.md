# init (PID 1)

The scope is fixed by [0002](../decisions/0002-our-own-init.md). This page
says how the init meets it. The first slice,
[#47](https://github.com/GetFelix/ninelives/issues/47) (M0), is in
[`init/`](../../init/); its README lists which parts of this page it
implements. The services and shutdown are
[#48](https://github.com/GetFelix/ninelives/issues/48) (M1).

Paths below use `$DATA` for the data partition's mount point, which the
image config names. Requirement S24 (no root after early boot) and the
per-service capability list in S6 are being added with the threat model
([#56](https://github.com/GetFelix/ninelives/issues/56)); this page cites
them by those numbers.

## What it does

The init is the first process the kernel starts. While it still has the
uid 0 the kernel gave it, it mounts the kernel filesystems and the data
partition, builds the cgroup tree, creates the directories services need,
forks one launcher per service, each of which drops at once to that
service's uid, and has the firewall's launcher load the packet filter.
Then the init drops to its own unprivileged user for good, keeping only
`CAP_KILL` and `CAP_SYS_BOOT`, before any service runs. From then on no
process on the machine is root (S24). It reaps every orphan, has the
launchers start the services the machine's role needs in a fixed order
of phases, each in its own cgroup v2 group with its output captured, and
restarts a service that exits, with capped exponential backoff. On a reboot
or power-off request, including the platform's power button, it stops
services in reverse order within the platform's stop budget, giving Felix
priority over felixd, syncs the data partition and calls `reboot(2)`.
Throughout, it writes its own state and each service's state as records to
the console, to `/run` and to the data partition. It never talks to Felix.

## What it does not do

Each of these is left out on purpose. Adding one needs a change to 0002.

- **No dependency graph, socket activation or on-demand start.** Services
  start in numbered phases. That is enough for the handful of services a
  role has, and a graph solver in PID 1 is code that can be wrong at boot.
- **No readiness protocol.** A phase starts when the earlier phase's
  long-running services have been started, not when they are ready. Felix
  has no readiness signal (see [Open questions](#open-questions)), and
  felixd exits and is restarted when Felix is not up yet
  ([felixd-contract.md](../felixd-contract.md#starting)).
- **No health checks or liveness probes.** A service is restarted when it
  exits, nothing else. Deciding that a running process is unhealthy is
  policy, and policy belongs on the log (M4).
- **No reload, and no services added after boot.** The config is read once.
  A new config is a new image.
- **No cluster decisions.** The init never drains, reboots because a service
  is failing, or changes the machine's role. The one reboot it makes on its
  own follows a lost launcher ([Launchers](#launchers)), because without a
  launcher that service can never start again.
- **No Felix client.** PID 1 must not depend on what it starts. Shipping
  records to Felix is a later service's job.
- **No device management.** No udev, no hotplug, no module loading (there are
  none, [0007](../decisions/0007-kernel-from-upstream-source.md)). devtmpfs
  creates the device nodes.
- **No filesystem creation, checking or resizing, and no mounts after boot.**
  The init mounts a filesystem that exists, once, before it drops privilege.
  The image build writes the data partition's filesystem
  ([data partition design](data.md)), so nothing on the machine formats it.
  The init never formats anything, because formatting the wrong disk
  destroys Felix's data.
- **No unmount at shutdown.** `syncfs` and the filesystem's journal give the
  same durability without `CAP_SYS_ADMIN` (see
  [Ordered shutdown](#ordered-shutdown)).
- **No network configuration beyond loopback.** DHCP ([network.md](network.md))
  and time sync are services, and a separate loader sets the packet filter
  before the drop. The init reads no kernel command line for the network.
- **No login, getty, shell or user sessions, and no root shell anywhere**,
  including the emergency state and development images (S24). A development
  image that adds a serial shell runs it as an unprivileged service.
- **No sockets to the outside.** The init listens on nothing and connects to
  nothing. Its only sockets are the socketpairs to its own launchers.
- **No timers, cron, suspend, hibernate or kexec.**
- **No per-service mount or network namespaces.** Separate users, a
  read-only root, project quotas, Landlock and seccomp give the isolation S6
  asks for without mount propagation rules to get right. This is reopened if
  the threat model finds a case they miss.
- **No boot counting or A/B fallback.** That is M3
  ([#8](https://github.com/GetFelix/ninelives/issues/8)).
- **No kernel crash dumps.** S11's crash dumps need their own design.

## Interfaces

### Programs it starts

[0002](../decisions/0002-our-own-init.md) leaves the helper programs to this
design. Every one runs under its own non-zero uid from its first instruction
(S24).

| Service | Program | Roles | Phase | Why this program |
|---|---|---|---|---|
| firewall | the init binary, `init firewall load` ([firewall.md](firewall.md)) | all | 0, run once, before the drop | Loads the S7 and S18 ruleset, compiled from this config at image build, before any interface is configured, so no packet arrives unfiltered, and before the drop, so no running service needs netfilter access. No `nft` or its libraries in the image. |
| time | `chronyd` (Debian `chrony`) | all | 1 | Runs in the foreground (`-d`), starts non-root with only `CAP_SYS_TIME` (`-U`), ships its own seccomp filter (`-F 1`), opens no port (`port 0`, `cmdport 0`), and supports NTS. Its config, `images/chrony.conf`, has one source, the hypervisor's clock (`refclock PHC /dev/ptp0`), and no NTP or NTS server yet, so nothing on the network can move a qemu machine's clock. A physical machine has no hypervisor clock: until NTS servers are added for it, its clock is never synchronized and it cannot join ([#59](https://github.com/GetFelix/ninelives/issues/59)). The test image's qemu boot checks this: an NTP server on its network, at the gateway's address and an hour ahead, is never asked, its pushed packets are ignored, and the machine's wall clock stays with the host's, under KVM and under TCG (`boot_image.py --services --rogue-ntp`, CI's `boot-test` jobs). Two layers hold there, chronyd's config and the packet filter, which lets no service send to or receive on udp/123; the check does not say which. On the issuer image it runs on the issuer role. |
| time-host | `init host-clock` | all | 1 | In the time service's place where the hypervisor has no KVM clock and the host vouches for the RTC it gives ([The host's clock without KVM](#the-hosts-clock-without-kvm)). Non-root with only `CAP_SYS_TIME`; marks the clock synchronized at start and every hour, never sets it, and reads nothing: no file, no socket, no argument. |
| network, network-parse | `nl-network`, a small DHCPv4 client of our own in two services ([network.md](network.md)) | all | 1 | `network-parse` reads every frame from the network with no capability, no file and no socket but its listener at `/run/ninelives/network/parse`; `network`, the applier, holds `CAP_NET_ADMIN`, keeps one packet socket per NIC and drops `CAP_NET_RAW` once they are open, reads only the parser's typed answers, and applies a lease within fixed bounds by routing netlink, writing `/run/resolv/resolv.conf`. No hook script, so no shell is needed (S1). Every image runs both; the smoke test's machines lease their addresses from a DHCP server on the host's bridge, and the `--rogue-ntp` boot from qemu's (#265, #59). |
| renew-felixd, renew-broker, renew-controlplane, renew-felixd-system, renew-credentials, renew-links, renew-figures; on the compute image renew-storage-local, renew-guest-dhcp, renew-tunnel, renew-vm-qemu | `nl-renew` ([renew.md](renew.md)) | the roles of the service it renews | 3 | Renews one service's certificate at that service's uid, writing only that service's credential directory; all but the control plane's also look after their service's Felix tokens ([felix-tokens.md](felix-tokens.md)). The init starts it like any other long-running service. It starts after the join, so the first certificate is already there. |
| join | the join ([#5](https://github.com/GetFelix/ninelives/issues/5)) | all | 2, first boot only | The join's uid never runs again after it succeeds (T71). PID 1 starts it only when `$DATA/join/role` does not exist; the join writes that file last, after everything else it writes is synced. A machine with a broken join state is wiped and rejoins. |
| nl-tpm | `nl-tpm` ([attested-join.md](attested-join.md#renewal)) | core | 3 | Signs renewals with the cluster key for the renewal helpers' uids; the only process that opens the TPM after the join. |
| control-plane | Felix release | core | 3 | Raft over mutual TLS with the member's certificate, the API over TLS with the cluster's client CA, the bootstrap listener on loopback ([formation.md](formation.md)). |
| form | `nl-form` ([formation.md](formation.md#the-cluster-tenant)) | core | 4, once each boot | Makes the cluster tenant through its own control plane's bootstrap listener, once, and records that it has; every later boot it reads the record and exits 0 at once. Once formed, it records the cluster's choice for the bootstrap listener, `form/bootstrap-off`, which the control plane's `env_unless` names. Its own uid, `form`, not the control plane's (below). |
| broker, broker-storage | Felix release | core; storage | 4 | Needs the control plane. One program as two services, `broker` on core (internal-only) and its [role variant](#role-variants) `broker-storage` on storage (shards and clients), at one account; each advertises its machine's fixed address, which the issuer sends ([formation.md](formation.md#a-brokers-own-address)). |
| felixd | felixd release | all | 5 | Needs Felix ([felixd-contract.md](../felixd-contract.md#starting)). |
| felixd-system | felixd release | core | 5 | The felixd that runs the system programs, in the namespace `system` ([0019](../decisions/0019-system-programs-namespace.md)), at a uid of its own beside the other. |
| credentials | `nl-credentials` ([credentials.md](credentials.md)) | core | 5 | Keeps the stored passwords and keys, sealed to the core machines, and gives one to the service that needs it. Its own uid, since what it holds opens all of them; it listens on nothing, and reaches the brokers and its own control plane only. |
| links | `nl-links` ([vm-images.md](vm-images.md#signed-links-nl-links)) | storage | 5 | Signs links to the bucket, for people who upload an image and machines that read one. Its own uid, since it holds the bucket's key and the images key, in memory only; it listens on nothing and reaches the brokers only. |
| figures, figures-core, figures-storage | `nl-figures` ([figures.md](figures.md)) | worker; core; storage | 5 | Reports the machine's figures to `inputs.figures` every 10 seconds, from `/proc`, `/sys` and the metrics ports on its own machine: `felixd`'s on a worker, the broker's, the control plane's, `felixd`'s and `felixd-system`'s on a core machine, the broker's and `felixd`'s on a storage machine, which the role variants give in `NL_FIGURES_PORTS`. Its own uid; it listens on nothing and writes nothing on the machine. |

The Felix services are named for the directories the join writes their
certificates into, `credentials/control-plane`, `credentials/broker` and
`credentials/felixd`, because the init makes `credentials/<service>` for
each service in the config and nothing else; a role whose credential
directory had no service would fail its join. A role variant has no
directory of its own and uses its service's, so `broker-storage` reads
`credentials/broker`, which the join writes on a storage machine too. The production image's entries are in
`images/production/init.toml` (#6).

`nl-form` needs two things that are the control plane's on paper: the
bootstrap token and the seed. It runs at a uid of its own anyway, with no
exception to the rules that let only a renewal helper and a `state_of`
service share another service's uid ([The config](#the-config)). The token
comes in its environment from `join/env`, as the control plane's does
(`join_env`), so it needs no file of the control plane's; the join
installs the seed in `credentials/form`, which only `form`'s group reads,
because the control plane itself never reads it. Sharing the control
plane's uid would have given the one process that sends the bootstrap call
the control plane's keys and its Raft store as well, and let the control
plane rewrite `nl-form`'s record. Its `connect_local` reaches the
bootstrap port on loopback and nowhere else.

Phase 0 is part of early boot ([Boot, as root](#boot-as-root) step 10): its
services are `once`, run before the drop, and any result but exit 0 is
`emergency`, because a machine without its packet filter must run nothing.
`init check` allows only `once` services in phase 0. A role skips the phases
it has no service in.

**Role-gated services start after the join.** A service whose `roles` is
not every role needs the role, and the role comes from `$DATA/join/role`,
which the join writes. So `init check` rejects a role-gated service in a
phase at or below the join's. On a later boot PID 1 reads the role before
phase 0, because the packet filter is built for it. On first boot it reads it when the join exits 0, then starts the
next phase. If the file is missing, fails the checks in the failure table or names
an unknown role, PID 1 fails closed: no role-gated service starts, the
reason is recorded, the machine stays up `degraded`, and it does not
reboot, because a reboot cannot fix a join that already ran.

A machine that is wiped and rejoins comes back as a new member with a new
node id, never as the old member resuming. That is the join's job, not the
init's, and the same rule as Kafka KRaft's directory id
([KIP-853](https://cwiki.apache.org/confluence/display/KAFKA/KIP-853%3A+KRaft+Controller+Membership+Changes)):
a disk that lost its state must not answer for state it no longer has.

### The config

One file, `/usr/lib/ninelives/init.toml`, on the read-only root. The image
build writes it, and it is covered by the root's dm-verity hash like
every other file (S13). TOML because the repo already uses it for
`components.toml` and its parser is a small, widely used pure-Rust crate.
Unknown keys are errors, so a typo cannot silently drop a limit.

```toml
version = 1

[machine]
init_uid = 900
init_gid = 900
data_partition = "ninelives-data"   # GPT partition name, on the root's disk only
data_fstype = "ext4"                # data.md; needs project quotas
data_mount = "/var/lib/ninelives"
data_wait_s = 60
hostname = "ninelives"
watchdog_s = 60
shutdown_budget_s = 0               # 0 = no platform limit; set per target
metadata = []                       # cloud metadata addresses; firewall.md
# role = "issuer"                   # only on an issuer image: a fixed role, no join

# [guest]                           # only on a machine that runs VMs; guest-network.md
# subnets = ["10.20.0.0/16"]        # where guests get their addresses
# machines = ["10.77.0.0/20"]       # the machines' own networks, which no guest reaches
# lease_s = 600                     # the guests' DHCP lease

# [lan]                             # in every image, if VMs may be on the machines' network
# guests = ["10.77.12.0/22"]        # the range set aside there for them

[[mount]]                           # anything beyond the fixed early mounts
target = "/tmp"
fstype = "tmpfs"
options = "nosuid,nodev,noexec,size=64m,mode=1777"

[[service]]
name = "felixd"
roles = ["core", "storage", "worker"]
phase = 5
kind = "long-running"               # or "once"
exec = ["/usr/lib/felixd/felixd", "agent"]
uid = 1105
gid = 1105
state_dir = "felixd"                # $DATA/felixd, 0700, owned by uid
env = { FELIX_AUTH_TOKEN_FILE = "/var/lib/ninelives/credentials/felixd/token", FELIX_CA_FILE = "/var/lib/ninelives/trust/cluster.pem", FELIX_CLIENT_CERT_FILE = "/var/lib/ninelives/credentials/felixd/client.pem", FELIX_CLIENT_KEY_FILE = "/var/lib/ninelives/credentials/felixd/client.key" }
join_env = ["FELIX_BROKERS", "FELIX_AUTH_TENANT", "FELIX_CONTROLPLANE_URL", "FELIX_SERVER_NAME", "FELIXD_NODE_ID"]
ambient = []                        # capabilities; non-empty only for firewall, time, network
connect = []                        # "tcp/N" or "udp/N" it may connect to; Felix's ports come with #6
listen = []                         # ports other machines may reach it on
seccomp = "/usr/lib/ninelives/seccomp/felixd.bpf"
landlock.read = ["/usr/lib", "/etc/ssl/certs", "/run/resolv", "/proc", "/var/lib/ninelives/credentials/felixd", "/var/lib/ninelives/trust/cluster.pem"]
landlock.execute = ["/usr/lib/felixd/felixd", "/usr/lib/x86_64-linux-gnu"]
landlock.write = []                 # felixd writes nothing locally
landlock.devices = ["/dev/null", "/dev/urandom"]
stop_timeout_s = 135
on_launcher_loss = "reboot"         # or "fail", the default; I23
rlimits = { nofile = 65536 }
oom_score_adj = 0                   # the default; -1000 is refused
cgroup = { cpu_weight = 100, memory_min = "0", memory_low = "0", memory_max = "2G", io_weight = 100, pids_max = 1024 }
quota = "1G"                        # project quota on state_dir
```

What each part is for:

- `uid` and `gid` are numbers. The init does not parse `/etc/passwd` or use
  NSS, and the image build checks that the numbers match the users it
  creates. No service uid or gid may be 0, `init_uid`, or another service's,
  except a renewal helper's: `renews = "felixd"` runs it at that service's
  uid and gid, and `init check` allows it only with a Landlock write list of
  exactly that service's credential directory, and that service's restart
  FIFO after it where the service has one. The other exception is
  `state_of`, the one service that works in the `config_partition`
  service's state ([Serving the provisioned state](#serving-the-provisioned-state)),
  and a role variant, which is another service on other roles
  ([Role variants](#role-variants)).
- `run_dir = { mode = 0o750, gid = N }` asks for `/run/ninelives/<name>`, the
  service's own directory for its sockets, made at step 5 with the others in
  `/run`: owned by the service's uid, with group `gid` and mode `mode`. The
  group is who besides the service may enter it, such as the one peer a
  socket serves, whose uid the service checks again with `SO_PEERCRED`.
  `mode` is `0o700`, `0o750` or `0o755`; `gid` is not 0, `init_gid`,
  `nl-stop`'s or `nl-inspect`'s; and `tpm` and `network`, whose directories
  the init makes by name, may not ask for one.
- `groups = [N, ...]` gives the service up to four supplementary groups, each
  the group of another service's `run_dir`, so it can enter that directory:
  the VM driver and the guest DHCP responder in the group of net-bridge's,
  for its taps socket. A `run_dir` that others enter has a group of its own,
  not its service's gid, so the peers get only the directory and never
  what that gid is given, such as a device. The launcher sets them in step
  6 and refuses to go on unless the kernel reads back exactly those; `init
  check` refuses 0, `init_gid`, `nl-stop`'s, `nl-inspect`'s, the service's
  own gid, one listed twice, more than four, and a gid no other service's
  `run_dir` has. A pool's slots get none.
- `group_devices = ["/dev/net/tun"]`, on a service or its
  `[service.children]`, lists devices the kernel makes `root:root 0600`
  that the service, or each child of its pool, opens: `/dev/kvm` for the VM
  driver's pool, so each QEMU opens it in its slot and the driver never
  holds it (0017), and `/dev/net/tun` for net-bridge. PID 1 gives each to
  the service's gid, or the pool's, `root` still the owner, 0660, at step
  5. Only `/dev/kvm`, `/dev/net/tun`, `/dev/vhost-net` and
  `/dev/vhost-vsock` can be given; `init check` refuses any other, one
  listed twice, one the same sandbox's Landlock `devices` does not list,
  a device given to two groups, and one whose group another service has in
  its `groups`.
- `restart_fifo = true` asks for `/run/ninelives/init/restart-<name>`, a
  FIFO on which any byte asks the init to restart the running service
  ([Signals and stop requests](#signals-and-stop-requests)), for a service
  that reads a certificate only at start, so its renewal helper can have it
  load the new one ([renewal helper](renew.md#the-services-restart)). It is
  made at step 5 with the request FIFO, the init's, with the service's gid,
  0620, so only the service and its renewal helper can write it. A role
  variant's is named after the service it varies, so all of one program's
  forms share one; `init check` allows it only on a long-running service
  that is not a renewal helper, the join or the console, and on every form
  of a service or none.
- `volumes_dir = true` asks for `/var/lib/ninelives-volumes/<name>`, the
  service's own directory on the volumes partition, 0700 and the service's,
  made at step 5 once the partition is mounted and grown. An image with no
  volumes partition makes none, and the service finds its directory missing.
- `env` names files, not secrets. felixd presents the client certificate that
  `FELIX_CLIENT_CERT_FILE` and `FELIX_CLIENT_KEY_FILE` name
  ([contract](../felixd-contract.md#running-it)).
- `join_env` names values the join learns (brokers, tenant, control plane,
  node id) and writes to `$DATA/join/env`. They cannot be in the image. The
  init passes **only** the names listed here, and only to this service. See
  [Config integrity](#config-integrity) for why this is not config from
  writable state. `init check` requires `env` and `join_env` to be disjoint,
  rejects `LD_*` and `GLIBC_TUNABLES` in either, and rejects `join_env` on a
  service with a non-empty `ambient` list, so a value from writable state
  never reaches a process that holds a capability.
- `seccomp` is a compiled BPF program built and reviewed at image build. The
  init loads it and never compiles a filter
  ([Filters compiled at build time](#filters-compiled-at-build-time)). Whatever else a filter allows,
  it allows `prlimit64` only with pid 0, `setpriority` only with
  `PRIO_PROCESS` and who 0, `ioprio_set` only with `IOPRIO_WHO_PROCESS` and
  who 0, and `sched_setattr`, `sched_setscheduler`, `sched_setparam` and
  `sched_setaffinity` only with pid 0. The kernel allows those calls between
  any two processes with the same uid, and a service shares its uid with its
  launcher, so without these rules a service could set its launcher's
  `RLIMIT_CPU` to 0 and kill it. The filter allows only pid 0, which means
  the calling thread, so a thread can still set its own affinity or policy.
  glibc's `pthread_setaffinity_np` and `pthread_setschedparam` pass the
  thread's tid instead, and a filter cannot tell a tid of the caller's own
  from its launcher's pid, so those calls are refused; a service sets a
  thread's affinity from that thread with pid 0. Felix already does, with
  `sched_setaffinity(0, ...)` in
  [`core_shards.rs`](https://github.com/GetFelix/felix/blob/main/services/felix-broker-service/src/serving/core_shards.rs).
  Every filter also refuses `FS_IOC_SETFLAGS` (and its 32-bit number),
  `FS_IOC_FSSETXATTR` and `file_setattr`, so a service cannot clear project
  inheritance or change a project id to escape its quota, and refuses
  another architecture and x32's numbers. The image build checks every
  profile against a syscall trace recorded from the qemu boot, failing on a
  traced call the profile does not allow.

  Decided: the launcher puts these rules in front of the service's compiled
  program, as it puts its start calls in front of its own filter, rather
  than the image build writing them into each profile and checking that it
  did. The rules are fixed, not compiled from config: `init filters`
  compiles them once into `service.bpf` at image build
  (`service_filter.rs`), and the launcher reads that file, checks it and
  stacks the service's program after it, so the init compiles no filter at
  boot; no profile can leave them out; and they use the init's own syscall
  numbers for its architecture, so there is no second table to drift. A call a rule lets through goes on to the
  service's program unchanged, which still decides it. The launcher's own
  filter does not carry them: it makes none of these calls on another
  process, and its fault hook checks that the drop alone refuses them.

  Decided ([#85](https://github.com/GetFelix/ninelives/issues/85)): every
  filter the image loads, PID 1's, each launcher's and each service's,
  denies with `SECCOMP_RET_ERRNO` and `EKEYREJECTED` (129 on x86_64 and
  aarch64), never `ENOSYS`, `EPERM` or a kill. Only the kernel's keys code
  returns that errno, and it is compiled out (`CONFIG_KEYS=n`), so a trace
  or a console line can tell a seccomp denial from an option compiled out
  (`ENOSYS`) or a permission check (`EPERM`). The image build fails on a
  filter whose default action is anything else. Not a kill, because a kill
  ends a traced run at the first denied call, so one trace shows one gap
  instead of all of them, and PID 1 killed by its own filter would panic
  the kernel. The cost: a library that falls back to an older
  call on `ENOSYS`, as glibc does from `clone3` to `clone`, no longer falls
  back, so a profile allows the call the program actually makes, which the
  trace shows. A filter a program loads for itself, such as chronyd's, keeps
  its own action. If `CONFIG_KEYS` is ever turned on (M3, S16's sealed key),
  this errno is chosen again.
- `oom_score_adj` is the service's OOM score, 0 unless set. `init check`
  refuses -1000.
- `landlock` lists exactly what the program needs. Every path not listed,
  including `/dev`, `/sys/fs/cgroup`, `/run/ninelives` and the rest of
  `$DATA`, is denied. The profile test below runs the real program under its
  real profile, because a missing path shows only as a crash loop.
  `init check` refuses a write rule at, under or above `/proc` or
  `/sys/fs/cgroup`.
- `ambient` is the only way a service gets a capability, and only the
  firewall, time and network services have one
  ([What each service keeps](#what-each-service-keeps)). The one
  exception is in the test image's init only (the `test-image` feature):
  a `once` service named `probe-sysctl` whose `exec` is exactly
  `/usr/lib/ninelives/init probe sysctl` may hold `CAP_NET_ADMIN` alone,
  to show `/proc/sys` refuses even that ([Test plan](#test-plan), I19),
  and that the kernel has no traffic control for it to change
  ([kernel.md](kernel.md), K10). A production init refuses it like any
  other.
- `connect`, `listen` and `metadata` (true only on the join) are the
  service's lines in the packet filter, and `machine.metadata` the cloud
  metadata addresses only the join may reach. The firewall service builds
  its ruleset from them ([firewall.md](firewall.md)), and from `[guest]` and `[lan]` what
  a VM's network card may send
  ([guest-network.md](guest-network.md#the-rules)). `init check` refuses
  a config with net-bridge (by its name, or by a service whose program is
  `nl-net-bridge`) and no `[guest]`: the devices it makes carry guests'
  frames, and only those rules hold them. `listen_local` lists
  ports a service binds for this machine alone, such as a metrics
  listener on `127.0.0.1`: the packet filter opens nothing for them, since
  it accepts loopback already. `connect_local` lists TCP ports a service
  connects to on this machine alone: its packet filter line names the
  output interface `lo`, so no other machine is reached on them, as
  `nl-form` reaches the control plane's bootstrap listener. The TCP ports among all four are also the
  service's Landlock network rules ([Service
  profiles](#service-profiles)).
- `on_launcher_loss = "reboot"` marks the services whose lost launcher
  reboots the machine, within I23's limit: Felix, felixd and their renewal
  helpers ([A launcher that dies cannot be
  replaced](#a-launcher-that-dies-cannot-be-replaced)). `init check` allows
  it only on a long-running service with no `ambient`, in a phase after the
  join's, so the time, network and firewall services and the join can never
  reboot a machine. The default, `fail`, leaves the service `failed`.
- `console = true` gives the service the kernel console as stdin, stdout
  and stderr instead of `/dev/null` and an output pipe. It exists for the
  development image's serial shell (image.md, "Variants"; S24): the
  launcher opens `/dev/console` with `O_NOCTTY` before its drop, and the
  child takes it as its controlling terminal after `setsid`, so the shell
  gets Ctrl-C and job control. Its output never reaches `$DATA/init`.
  `init check` allows at most one, only long-running, never in phase 0 or
  on the join, and never with `ambient`, `join_env` or
  `on_launcher_loss = "reboot"`: a person's shell holds no capability, no
  value from writable state, and cannot reboot the machine by exiting. The
  image build refuses it in production and test images.
- `quota` is an ext4 project quota on the state directory, so one service
  filling the disk cannot starve Felix or the init's records.
- `kind = "once"` is for the firewall (phase 0), the join and `nl-form`:
  each must exit 0 before the next phase starts, and any other exit starts
  it again after the usual backoff. The join also has
  `first_boot = true`, which makes PID 1 skip it once `$DATA/join/role`
  exists. The join's exit 78 means a permanent failure: PID 1 marks it
  `failed` and does not restart it.
- `machine.role` fixes the machine's role in the image instead of the
  join, and only `issuer` may be fixed: the join never assigns it, and an
  issuer is provisioned, not joined
  ([issuer design](issuer.md#where-it-runs)). On such a machine PID 1 never reads
  `$DATA/join/role`; the role is known before phase 0, the firewall is
  loaded for it, and every service starts in its phase with no join to
  wait for ([A fixed role](#a-fixed-role)).
- `config_partition = "<file>"` gives a provisioning partition to a
  service other than the join: an issuer's `nl-issuer provision`
  ([issuer design](issuer.md#provisioning-an-issuer)), which holds it on
  fd 3 while `$DATA/<file>` is absent, as the join does while
  `join/role` is ([The config partition for provisioning](#the-config-partition-for-provisioning)).
  `partition_label = "<GPT name>"` says which: `ninelives-config`, the
  default, or `ninelives-people` for an issuer's `nl-people provision`.
- `state_of = "<service>"` lets one long-running service work in a
  `config_partition` service's `state_dir` at its uid and gid, in a later
  phase: an issuer's `nl-issuer serve` and `nl-people serve`
  ([Serving the provisioned state](#serving-the-provisioned-state)).
- `role_variant_of = "<service>"` makes a service that service on other
  roles, with its own env, ports and `state_dir` but the service's account,
  credential directory and renewal helper: the production image's
  `broker-storage` ([Role variants](#role-variants)).
- `env_unless = { file = "<path>", drop = ["NAME", ...] }` leaves the
  `drop` names out of every start of the service on a boot that finds
  `file`: the production image's control plane starts without its
  bootstrap listener once `nl-form` has written `form/bootstrap-off`
  ([formation.md](formation.md#the-bootstrap-listener-after-formation)).
  `init check` holds `file` to a plain path in a service's `state_dir` on
  the data partition, so only that service and the init can make it, and
  each name to one the service sets in `env` or `join_env`, once, and no
  S10 setting (leaving out a client CA would leave a listener without
  one). It is refused on phase 0 and on the join. PID 1 looks for the file
  once a boot, as root, at step 9 before it forks the service's launcher,
  beneath `$DATA` the way it reads the join's files, and counts only a
  regular file; the launcher is told, and leaves the names out of each
  start's environment, from `env` and the join's values alike. Once a
  boot, not at each start, because PID 1's loop never waits on the disk:
  a file written during a boot counts from the next one.

CI runs `init check` (the same binary, not as PID 1) against every image's
config, so a malformed config fails the build rather than a boot.

The image build also hands it the sealed root's `/etc/passwd` and
`/etc/group` (`init check <init.toml> <passwd> <group>`), and it compares
the config with them ([image.md](image.md#checks), "Only allowed users and
groups"). `root` is 0:0 and `init` is `init_uid`:`init_gid`; the groups
`root`, `init`, `nl-stop` (901) and `nl-inspect` (902) have those numbers.
Each service runs as the user named for it, a renewal helper as its
service's, a `state_of` service as its provisioning service's and a role
variant as the service's it varies, with the config's uid and gid, and its gid is the group named for
it or one of the two fixed groups. An account that no service runs as is
refused, so the image names exactly the users its config needs. The files
must be in the form the build writes: seven fields in `passwd`, four in
`group` with no members (a service's `groups` are the init's to set, not
the files'), plain
names, decimal numbers, and no name or number twice.

Decided: the comparison reads the sealed root's files, not
`images/users.toml`, because the image checks run on what boots, and the
build's own check already holds those files to `users.toml` byte for byte.
A user named for its service makes `ps` and the records name the same
thing; the renewal helper shares its service's uid (it writes that
service's credentials), so it shares the account too.

Beyond the rules above, `init check` holds the config to these limits: at
most 64 KiB; phases 0 to 9; every `once` service has a `run_timeout_s` and
no long-running one does; at most one `first_boot` service, which runs on
every role; at most one `config_partition` service on each partition
label, none beside a `first_boot` one, each `once`, not in phase 0, not the join, without
`ambient`, `join_env` or `console`, and with a `state_dir` that its file
lies under as `<state_dir>/` and plain components (relative, no empty,
`.` or `..` component; `partition_label` only on a `config_partition`
service and only `ninelives-config` or `ninelives-people`; every path is absolute with no empty, `.` or `..` component;
Landlock devices are under `/dev`; `rlimits` names only `nofile`, `nproc`,
`memlock`, `core`, `stack` and `fsize`, `core` is 0, and `nofile` is at
most 1048576, the kernel's default `fs.nr_open`, which the image keeps; a `state_dir` comes
with a `quota`, is used by one service, and is not `init`, `join`,
`credentials`, `trust`, `children` or `tpm`; uids and gids are at most 65533; `memory_min`,
`memory_low` and `memory_max` are in that order; `env` refuses glibc's
unsafe variables as well as `LD_*`; a `[[mount]]` target or the data mount
is never at, under or above `/dev`, `/proc`, `/sys`, `/run`, `/usr` or
`/etc`, and mount options include `nosuid` and `nodev` and name no other
mount flag (`ro`, `exec`, `noatime`, `bind` and the like), because the init
sets only `nosuid`, `nodev` and `noexec` and passes the rest to the
filesystem, which would refuse a flag at boot; no Landlock write
rule is at, under or above `/proc` or `/sys/fs/cgroup`; `firewall` is `once` in phase 0 and
`time` and `network` are in phase 1, so a capability is held only where
"What each service keeps" puts it; a renewal helper and its service are
long-running; anything that needs the join (role-gated services,
`join_env`, renewal helpers) starts in a later phase than the join; the
join's `exec` ends with exactly `--data <data_mount>` and, when any
service lists `join_env`, `--join-env` with every such name once, in byte
order, joined by commas, the names the join lets the issuer set
([join design](join.md#files-the-join-writes)); and
ports, `connect`, `connect_local`, `listen`, `listen_local`, `metadata` and `machine.metadata` follow the rules in
[firewall.md](firewall.md#the-config); and the Felix settings S10 lists
([requirements](../requirements.md#s10-settings)) hold in every service's
`env`: none of the never-set settings appears at any value, in `env` or
`join_env`; a listener's certificate (`FELIX_INTERNAL_TLS_CERT`,
`FELIX_RAFT_TLS_CERT`, `FELIX_BOOTSTRAP_TLS_CERT`,
`FELIX_CONTROLPLANE_TLS_CERT`) comes with its client CA; a control-plane
client CA comes with `FELIX_CONTROLPLANE_TLS_CLIENT_CERT_BIND_SUBJECT =
"true"`, and that setting is never anything else; the two metrics binds are
a loopback address and a port other than 0; and none of these settings is
in `join_env`, whose values are writable state.
Service names `init`, `system`, `felix`, `launcher` and `run` are reserved.

Decided with the S10 settings check ([#48](https://github.com/GetFelix/ninelives/issues/48)):
the check reads `env` and `join_env` on every service, not only on the
ones that run Felix, so a setting cannot reach Felix through a service
named something else, and PID 1 runs it too, so a config with one starts
no service. It rules on what is set. A Felix listener the config gives no
TLS settings at all is not caught yet, because which listeners a Felix
program opens depends on the program and its version: that check comes
with the Felix services in the image, and until then the image runs none.

Decided: `init.toml` is capped at 64 KiB. PID 1 parses it before anything
else is up, so its input is bounded like every other early parser in the
design: Felix's pre-auth frames are at most 64 KiB (T8) and the join parses
at most 4 KiB of config. A real `init.toml` is a few KiB.

### Kernel command line and arguments

The kernel names the init with `init=`. The init ignores its own `argv` and
environment when it runs as PID 1: the kernel passes unrecognised command
line words to init as arguments and environment, and nothing on the command
line may change what the init does. The image's command line sets
`panic=10` and `oops=panic`, so a kernel panic, including one caused by PID 1
dying, reboots the machine after 10 s with the panic on the console. In M3
the command line is part of the signed kernel image.

### Boot, as root

Everything in this section runs before the privilege drop, in this order,
and reads only the kernel, the read-only root and directory entries on
`$DATA` in directories no service can write.

1. Mount, failing closed on any error:

   | Target | Type | Options | Why |
   |---|---|---|---|
   | `/proc` | proc | `nosuid,nodev,noexec,hidepid=invisible,gid=nl-inspect` | Services cannot see each other's processes. The `nl-inspect` group (902, fixed in `images/users.toml` and the init, since `/proc` is mounted before the config is read) has no members in production; the test image adds an inspector to it. `init check` refuses gid 902 for any service but one named `nl-inspect` with no ambient capabilities. |
   | `/sys` | sysfs | `nosuid,nodev,noexec` | |
   | `/dev` | devtmpfs | `nosuid,noexec` | `CONFIG_DEVTMPFS_MOUNT` is off, so PID 1 mounts it. |
   | `/sys/fs/cgroup` | cgroup2 | `nosuid,nodev,noexec,nsdelegate,memory_recursiveprot` | |
   | `/run` | tmpfs | `nosuid,nodev,noexec,mode=0755,size=16m` | The root is read-only (S3). |

   `/dev` is mounted first: the root has no device nodes, so nothing can
   reach the console until it exists.

2. Read and check the config. It is on the read-only root and no service has
   run yet, so nothing untrusted can have written it. It has to be read as
   root because the mounts, directories and cgroups below come from it.
   The init opens it without following a link and reads it only if it is a
   regular file. A config it cannot read, or one that fails any check
   `init check` runs, is `emergency`: the first problem is recorded so the
   console says why.
3. The config's `[[mount]]` entries, in order, failing closed like step 1.
4. The data partition: poll `/sys/class/block/*/uevent` for a partition
   whose `PARTNAME` matches `data_partition` **on the same disk as the root
   partition** (the disk under the dm-verity device), up to
   `data_wait_s`, and mount it at `data_mount` with
   `nosuid,nodev,noexec,prjquota,resuid=<init_uid>`, so the init can still
   write its records into the reserved blocks once services fill the disk
   ([data partition design](data.md#the-filesystem)). Any other disk, including one attached
   later, is never considered, and there is no retry after the drop because
   the init can no longer mount. Two matches on the root's disk mean neither
   is mounted. The init then opens `$DATA` itself (`O_DIRECTORY`) and keeps
   that fd for the life of the machine, for the shutdown `syncfs`
   ([Ordered shutdown](#ordered-shutdown)). Nothing on the data partition is executed: workload modules
   live in Felix.
   Where it is the disk's last partition and there is room behind it, the
   init then grows it and its filesystem to the disk
   ([Growing](data.md#growing)): `data partition: grow` `grown`. A failure is
   recorded and boot goes on.
   On a first boot, when the config has a `first_boot` service, the data
   partition is mounted and `$DATA/join/role` is absent, the init also opens
   the config partition for the join ([join design](join.md#reading-it-without-root)),
   and on an issuer the same for the `config_partition` service while its
   file is absent ([below](#the-config-partition-for-provisioning)):
   the one partition named `ninelives-config` on the root's disk, found the
   same way, opened `O_RDWR | O_CLOEXEC`. It then checks the open fd, not
   the name: `fstat`'s `st_rdev` must be the partition's sysfs `dev` and
   `BLKGETSIZE64` exactly 1 MiB; and from sysfs, the partition must be
   exactly 2048 sectors, start at or after LBA 34, end before the disk's
   last 33 sectors, and overlap no other partition on that disk. Decided:
   "within the GPT's first and last usable LBA" is checked as those two
   bounds, the smallest a GPT with the usual 128 entries of 128 bytes
   leaves at each end of a 512-byte-sector disk, since the init does not
   parse the GPT header; a partition table that keeps more at either end
   still has its headers and entries outside them. No match, two matches,
   or any failed check closes the fd and is recorded with the check's step
   (`config partition: not found`, `two matches`, `not that device`,
   `size`, `place`, `overlap` and the like); boot goes on, neither
   `degraded` nor an emergency, and the join, given no fd 3, fails closed.
   Success is recorded as `config partition`, `opened`. The init never
   reads the fd. It keeps it only until it forks the holder's launcher in
   step 9, then closes its own copy; that launcher puts it on fd 3, keeps
   it through its `close_range` and passes it to every start of its
   service, and closes it once the service exits 0, when PID 1 lets go of
   that launcher's socket and the launcher exits at the end of file. A
   role present, readable or not, means the join has run: nothing is
   opened. The file is looked up as the role is, beneath the `$DATA` fd
   with no links: only "no such file" opens the partition, and anything
   else there, a link included, keeps it shut.
5. Directories, each opened with `openat2(RESOLVE_NO_SYMLINKS |
   RESOLVE_BENEATH | RESOLVE_NO_XDEV)` and changed through the fd: `$DATA`
   (root, 0755), `$DATA/init` (init, 0700), `$DATA/init/output` (init,
   0700, a project of its own), `$DATA/join` (`nl-join`, group
   init, 2750), `$DATA/credentials` (root, 0755), `$DATA/trust` (`nl-join`,
   0755), `$DATA/tpm` (`nl-join`, group `nl-tpm`, 2750: the cluster key's
   blob the join leaves for `nl-tpm`, [attested join](attested-join.md);
   root's group while the config has no `nl-tpm`), and per service `$DATA/<state_dir>` (service, 0700; the
   `config_partition` service's is group init, 2750, as `join` is) and
   `$DATA/credentials/<service>` (`nl-join`, group service, 2770). The
   setgid bit gives every file created there the directory's group, so
   PID 1 can read `join/env` and `join/role`, an issuer's provisioning
   block, and each service its own credentials; without it the join's files would get group `nl-join` and
   only the join could read them. The group write bit is for the renewal
   helper, which runs at the service's uid; Landlock keeps the service
   itself from writing there. A config with no join still gets these
   directories, owned by root and without the group write bit (2750), since
   nothing writes there and a root-owned directory its group could write
   would break I19. Each
   directory gets its project id, with inheritance, and its project a hard
   quota in bytes and in inodes (one per 16 KiB, the partition's ratio, so
   empty files cannot use up the inodes); project 0, which holds `$DATA`
   itself and anything outside these directories, gets a small quota of its
   own, so a file that leaves its service's project is still bounded. A
   project id is a hash of the directory's path (FNV-1a), so it is the same
   on every boot and every image, and files made on an earlier boot still
   count against the right quota; `init check` refuses a config where two
   meet or one is 0, and a `quota` under 1M, since 0 is no limit. Every parent
   here is root-owned, but `init/output`'s, which only PID 1 can write, so no service can swap an entry the init opens, and
   the init changes only the directory itself, never what is in it.
   `nl-join` is the `first_boot` service's uid; a config with no join
   still gets its directories, owned by root. The first directory that
   cannot be made, opened or changed is recorded and the machine is
   `degraded`, as for a missing data partition, and the rest are not tried.
   `/run/ninelives/init` (init, 0755) with the request FIFO in it (init,
   group `nl-stop`, 0620) and each `restart_fifo` service's restart FIFO
   (init, group the service's gid, 0620), `/run/resolv` (the network
   service, 0755), and,
   with an `nl-tpm` in the config, `/run/ninelives/tpm` (`nl-tpm`, 0755,
   for its socket), and with a `network-parse`, `/run/ninelives/network`
   (`network-parse`, 0755, for its socket), are created the same way. The FIFO gets its group here because `fchown` to a
   group PID 1 is not in needs `CAP_CHOWN`, which it gives up.
   Once `$DATA/join` is made, `/dev/tpmrm0` goes, 0660, on a first boot
   with a join to the join's gid with `nl-tpm`'s uid as owner (root's with
   no `nl-tpm`), and on any other boot to `nl-tpm`'s gid; on a
   first boot the firmware's event log is copied to `$DATA/join/eventlog`;
   each is recorded (`tpm device`, `event log`) and neither stops boot or
   makes it `degraded`
   ([attested-join.md](attested-join.md#how-the-join-reaches-the-tpm)).
   Then the volumes partition, on an image whose profile has one (the
   compute image): the partition named `ninelives-volumes` on the root's
   disk, opened with `O_EXCL`. Its first block and `$DATA/init/volumes-made`
   decide ([volumes-partition.md](volumes-partition.md#on-the-machine)):
   with the marker and no `made`, the partition and the one behind it are
   first grown to the end of the disk, if there is room
   (`volumes: partition table` if that fails); then the marker is written
   over from the largest template in
   `/usr/lib/ninelives/volumes` that fits, in V2's order, then `made` is
   written and synced; a good XFS superblock gets `made` if it lacks it.
   On an image that seals ([volumes-partition.md](volumes-partition.md#sealed-0037),
   0037), or a machine with a key, `$DATA/init/disk-keys`, the encryption
   comes first: on a new partition the key is written if there is none and
   the two mappings are made through
   `/dev/mapper/control` (the checksums, `nl-volumes-sums`, then the
   encryption, `nl-volumes`), and the template is written into the
   encrypted device; on one made before, the mappings are opened
   with the key (`volumes: sums`, `volumes: keys` and
   `volumes: device mapper` if a step fails). Then it is mounted at
   `/var/lib/ninelives-volumes` (`xfs`, `nosuid`,
   `nodev`, `noexec`) and grown to the partition with
   `XFS_IOC_FSGROWFSDATA`. The record says `made`, `mounted`, whether
   it grew, and `sealed` when it is. Anything else (the marker after `made`, the marker with
   `$DATA` unreadable, any other first block, a partition under 512 MiB, a
   bad template, a failed write, mount or grow) leaves the disk as it is,
   is recorded with its step (`volumes: ...`) and makes the machine
   `degraded`. A disk with no such partition records nothing. Once it is
   mounted and grown, each `volumes_dir` service gets its directory there,
   made if missing beneath the mount without following a link, then given
   to the service, 0700 (`volumes: directory`, `degraded` if it fails). Each
   `run_dir` service's directory in `/run` is made with the init's own
   there, as they are.
   With a `time` service in the config, and with or without the data
   partition, `/dev/ptp0` goes to the time service's group, `root` owner,
   0440, when sysfs names it the KVM clock (`KVM virtual PTP`) and its
   device number is the one sysfs gives; another PTP clock stays
   `root:root 0600`. It is recorded (`ptp device`: `given`, `absent` or
   `not the KVM clock`) and never stops boot or makes it `degraded`: where
   the clock was not given, a service whose Landlock `devices` name it is
   not started, since its sandbox could not be built and chronyd has no
   other source. It gets no launcher (its record says why), the clock is
   never marked synchronized, and the join waits, fail closed (S15,
   [#59](https://github.com/GetFelix/ninelives/issues/59)).
   With no `/dev/ptp0` at all, and a `time-host` service in the config, the
   init looks for the host's voucher, a block device with the serial
   `ninelives-host-clock` (`host clock`: `vouched for` or `not offered`),
   and starts `time-host` only where it is there
   ([The host's clock without KVM](#the-hosts-clock-without-kvm)).
   Each device a service or a pool lists in `group_devices` goes to its
   group, with or without the data partition: opened `O_PATH` without
   following a link, checked to be the character device with the number
   the kernel gives it (KVM 10:232, tun 10:200, vhost-net 10:238,
   vhost-vsock 10:241), its group set while its mode is still 0600, then
   0660. Each is recorded (`device`, the path as `action`: `given` or
   `absent`) and none stops boot or makes it `degraded`: a machine with no
   KVM has no `/dev/kvm`, and a child whose sandbox names it fails to start.
6. The cgroup tree, every limit written, ownership set
   ([cgroups](#cgroups)), and the init moved into `ninelives/init`. Before
   the limits, the init enables the iocost controller on the root's disk
   (`io.cost.qos` at the cgroup root, `enable=1`), because `io.weight` does
   nothing without it; the kernel builds it in (`BLK_CGROUP_IOCOST`). If that
   write fails the machine boots `degraded` with the reason recorded, since
   only the I/O weights are lost.
   Any other step of the tree that fails is `emergency`, and the steps
   after it are not tried: a service outside its group would run without
   its limits, and PID 1 could not tell its processes from another
   service's. Every service in the config gets its group, whatever the
   role, because on a first boot the role is not known until the join has
   run. Every group is new: one that already exists is an error.
7. Kernel settings that must not change later: host name from `hostname`,
   loopback up, `reboot(LINUX_REBOOT_CMD_CAD_OFF)` so Ctrl-Alt-Del arrives
   as `SIGINT`, and the hard `RLIMIT_CORE` to 0 and `RLIMIT_NOFILE` to the
   largest any service needs. PID 1 writes no sysctls: `fs.suid_dumpable = 0`
   and `kernel.yama.ptrace_scope = 3` (no process may ptrace another, and the
   value cannot be lowered until reboot) come from `sysctl.*` parameters on
   the kernel command line. PID 1 only bind-remounts `/proc/sys` read-only,
   so no later process can change a sysctl, whatever capabilities it holds.
   The remount needs `CAP_SYS_ADMIN`, which PID 1 still holds because the
   drop is step 11. There is no `core_pattern` to set: the kernel is built without core dumps
   ([kernel.md](https://github.com/GetFelix/ninelives/blob/docs/kernel-config/docs/components/kernel.md#core-dumps)).
   Of these, only loopback failing is `emergency`, since the services talk
   to each other over it. A host name that cannot be set changes only what
   the logs show, Ctrl-Alt-Del left on costs only a sync, a core limit that
   cannot be set loses nothing on a kernel without core dumps, and without
   the higher `nofile` only the services that ask for it fail, each at its
   own start; each is recorded with its errno and boot goes on. The
   `nofile` limit is only ever raised: PID 1 needs its own descriptors too.
   On a machine whose config has both `[lan]` and `[guest]`, so one whose
   guests may be on the machines' own network
   ([volumes-and-networks.md](volumes-and-networks.md#lan-how)), PID 1
   then makes the bridge `nll0` over routing netlink, before any service
   could lease an address: with the NIC's MAC and at most 4096 learned
   forwarding entries, as net-bridge's own bridges, and STP off. The NIC is
   the lowest-numbered link that `nl-network --nic any` would take (an
   Ethernet link with a MAC on a device, made by no link driver and nobody's
   port); it gets no IPv6 address of its own, becomes the bridge's port,
   and both come up. The network service then leases on `nll0`, with the
   MAC the NIC had, so the machine keeps its address; another NIC keeps its
   own lease. A step that fails deletes the bridge and gives the NIC back
   its IPv6 address, so the machine boots with its address on the NIC as
   any other does, and is `degraded` with the step recorded: only guests on
   the LAN are lost. It is recorded as `lan bridge`, `made`, with the NIC's
   name as the action. No service could make it later: the network
   service's `CAP_NET_ADMIN` is for its own addresses, and net-bridge only
   looks `nll0` up.
8. Open, close-on-exec: the console, `/dev/kmsg` write-only (the fallback
   when the console fails; only root can open it for writing, so it cannot
   be opened after the drop), `/dev/kmsg` again read-only and non-blocking
   for the kernel log (with `dmesg_restrict` the open needs `CAP_SYSLOG`,
   which nothing holds after the drop), `/dev/watchdog` if present, and each
   `/dev/input/eventN` on the host bus that reports `KEY_POWER`.
9. Fork the launchers ([Launchers](#launchers)), before any thread exists.
   Each sends `up` once the kernel has confirmed its drop, or `up_failed`
   with the step and errno, and PID 1 waits up to 5 s for it. A launcher
   that fails, says nothing in time or sends anything else is recorded
   with its service's name and boot goes on: it has exited or is killed,
   so nothing runs under its service's ids, and the service has no
   launcher when it next needs a start (see "A launcher that dies cannot
   be replaced" below). Refusing to boot would cost every other service
   for one; nothing is gained by it. Just before a service's launcher is
   forked, PID 1 looks for its `env_unless` file, if it has one, and
   records `env_unless` with the service's name when it finds it; the
   launcher is told and holds that for the boot.
10. Run phase 0: send `start` to the firewall's launcher and wait up to 30 s
    for the loader to exit 0. Anything else is `emergency`. The launcher
    runs the service's `exec` with one more argument, the scope: the role
    read and checked from `$DATA/join/role`, or `first-boot` when there is
    no such role ([firewall.md](firewall.md#first-boot)). On a later boot
    the role is therefore read here, as root. A loader still running at
    30 s is killed through its `run/cgroup.kill`. The launcher exits
    after. Loading the ruleset as part of early boot means no process
    holds netfilter access once services run: the DHCP applier's
    `CAP_NET_ADMIN` reaches only routing netlink
    ([What each service keeps](#what-each-service-keeps)).
11. Drop privilege ([Privilege](#privilege)), then start the worker thread,
    with every signal already blocked. The order is this way round because
    Linux keeps ids, capabilities, securebits and `no_new_privs` per thread:
    a thread started before the drop would keep root's, and a thread started
    after it inherits the dropped state.

The host name is the image's fixed one. The machine's identity is
`FELIXD_NODE_ID`; deriving the host name from the join's output would mean
reading service-written data as root.

### Launchers

A process that can start other processes under several uids can become any
uid, including 0, and with uid 0 it can rewrite root-owned files. So PID 1
never holds
`CAP_SETUID` or `CAP_SETGID` after boot. Instead, before the drop, it forks
one launcher per service, and each launcher, once it has moved itself into
its service's `launcher/` group so that everything it does is counted
against that service:

1. closes every fd except its end of the socketpair and its service's pipe
   write ends, and for the join's launcher on a first boot the config
   partition, which it has moved to fd 3 (`close_range`; [step
   4](#boot-as-root)), so it holds nothing PID 1 opened for itself
   or for another service: the console, `/dev/kmsg`, the watchdog, input
   devices, the `$DATA` fd, other launchers' sockets and other services'
   pipes;
2. opens `/dev/null` three times, as its own fds 0, 1 and 2, then its
   service's `run/` cgroup directory and its own
   `/proc/self/oom_score_adj` for writing, the only files it needs later;
3. sets its `oom_score_adj` to -1000 while still uid 0, so the OOM killer
   never picks it over its service (this must precede step 6; see
   "The OOM score" below);
4. sets securebits `NOROOT` and `NO_SETUID_FIXUP` with both locks (S24), so
   nothing it starts gains capabilities from uid 0, and the uid change below
   leaves the capability sets for step 6 to narrow;
5. limits its bounding set to the service's `ambient` list;
6. `setgroups` to the service's `groups` (none for most), `setresgid` and
   `setresuid` to the service's ids, then
   `capset` with permitted and inheritable equal to the `ambient` list and
   effective empty;
7. sets `PR_SET_DUMPABLE` to 0 and `PR_SET_NO_NEW_PRIVS`;
8. builds the service's Landlock ruleset and loads its seccomp program into
   memory, once, so no start needs to open a path;
9. applies its own Landlock ruleset and seccomp filter: the service's,
   widened only by what starting it takes. Its own loop adds `recvmsg`,
   `sendmsg`, `pipe2`, `clone3`, `read`, `write`, `close`, `brk`, `mmap`,
   `munmap` and `exit_group`. The child adds `rt_sigprocmask`,
   `rt_sigaction`, `setsid`, `dup3`, `close_range`, `chdir`, `prlimit64`
   (pid 0 only), `prctl`, `capset`, `landlock_restrict_self`, `seccomp` and
   `execve`. Filters and Landlock domains stack, so the service still ends
   with exactly its own profile, and the service's domain nests inside the
   launcher's, so the service cannot signal or ptrace it;
10. waits on its end of a `SOCK_SEQPACKET` socketpair PID 1 created.

Between steps 7 and 8 the launcher reads its ids, capability sets,
securebits, `no_new_privs` and dumpable flag back from the kernel, as PID 1
does after its own drop, and starts nothing if any of them is not what the
steps asked for. It also maps its service's `ambient` names to capability
numbers itself and refuses uid or gid 0 and any capability `init check`
would not allow, so it never relies on the check alone.

Decided in the first slice of step 8 ([#48](https://github.com/GetFelix/ninelives/issues/48)):
the ruleset needs Landlock ABI 6 (Linux 6.12) for the two scopes, and a
launcher on an older kernel fails with `EOPNOTSUPP` rather than sandbox a
service with less. It handles every filesystem right of that ABI and no
network right; the packet filter bounds the network
([firewall.md](firewall.md)). Each list grants:

| List | Rights |
|---|---|
| `read` | read files, list directories |
| `execute` | `read`, and execute |
| `write` | `read`, and write, truncate, make and remove regular files, directories, sockets and FIFOs, and rename within the write rules (`REFER`). Never devices or symlinks. |
| `devices` | read, write and ioctl; each must be a file, not a directory |

A path in several lists gets their union. A rule on a file keeps only the
rights that apply to files. Each path is opened from `/` with `openat2`
and `RESOLVE_NO_SYMLINKS`, so a symlink anywhere on it fails the launcher
(`ELOOP`) instead of pointing a rule elsewhere. A path that is not there
fails it too (`ENOENT`), except `/dev/tpmrm0` in `devices`: a machine with
no TPM has none, so the launcher leaves that rule out and the service starts
without it. The seccomp program is read
the same way, non-blocking, and must be a regular file of whole
instructions; the image build checks what it does. A failure is the
launcher's `up_failed` with step `launcher: build sandbox` and the errno,
at boot rather than at the first start.

Decided in the second slice of step 8 and step 9 ([#48](https://github.com/GetFelix/ninelives/issues/48)):
the launcher makes its own filter from the service's program at boot,
rather than the image build compiling a second program per service. It is
a fixed prefix of 32 instructions followed by the service's program,
unchanged. The prefix is compiled once at image build, into `launcher.bpf`
([Filters compiled at build time](#filters-compiled-at-build-time)); the
launcher reads and checks it and only stacks the two. On the image's own architecture the prefix allows the calls in
step 9, and `prlimit64` only with pid 0, and sends every other call into
the service's program. Another architecture is denied in the prefix: the
service's program starts from the call's number and checks none
([#370](https://github.com/GetFelix/ninelives/issues/370); until then it
went on into the service's program). The service runs under
both filters and the kernel takes the most restrictive answer, so it ends
with exactly its own profile; the launcher gets its own calls and the
service's, no more. One program per service keeps one thing for the image
build to check and trace, and the prefix is tested once, in the init. The
cost is room: the service's program must leave space for the prefix within
`BPF_MAXINSNS` (4096), so at most 4064 instructions, or the launcher fails
with `E2BIG`. The launcher applies its Landlock domain first, then the
filter, before it sends `up`, so a kernel that refuses either is
`launcher: own sandbox` at boot, and `up` itself proves the filter lets the
launcher talk. From then on it uses `sendmsg` and `recvmsg`, never `send`
or `recv`, which are other system calls.

A launcher is the same binary as the init, so nothing new ships. It stays in
`<service>/launcher` in the cgroup tree for the life of the machine and is
idle except while starting its service. It runs at its service's uid, so
without step 9 a compromised service could ptrace it and run outside its own
filter; `PR_SET_DUMPABLE`, `ptrace_scope = 3` and Landlock each stop that on
their own. The service's filter stops the rest of what a same-uid process
can do to it (`prlimit64`, priorities, scheduling; see the `seccomp` item
under [The config](#the-config)).

Each message is one datagram of at most 8 KiB with a fixed layout per type;
only `start` has a variable part, the values:

| From | Message | Meaning |
|---|---|---|
| PID 1 | `start(generation, join_env values, scope)` | Start one instance. The scope is none except for a phase 0 service. |
| launcher | `ready(generation)`, with the child's pidfd as `SCM_RIGHTS` | The child finished its setup and waits before `execve`. |
| PID 1 | `go(generation)` | PID 1 has recorded the pid; the child may `execve`. |
| launcher | `started(generation)` | After `go`: the child's `execve` succeeded. |
| launcher | `setup_failed(generation, step, errno)` | The child exited before `execve`, or `execve` failed. |
| launcher | `up` | Sent once, first, at boot: the drop worked and the kernel confirmed it. |
| launcher | `up_failed(step, errno)` | Sent instead of `up`: the step it stopped at, which PID 1 records. The launcher exits. |
| launcher | `faults(errno per attempt, read-back)` | Test build only, just before `up`: what each of the launcher's fault hook attempts got, and its drop's read-back (Test plan). |

The launcher does not trust `start`. It was forked with the parsed config,
so it holds its service's `join_env` list itself, refuses a `start` whose
names differ from it or come in another order, and checks each value again
(printable ASCII, under 1 KiB). It also refuses a `start` whose generation
is not greater than the last one it accepted, so an old `start` cannot be
sent again. PID 1 refuses any reply that is not exactly one of the three
layouts, an unknown step, and an errno outside 0 to 4095; at boot it takes
only `up` or `up_failed`, at generation 0 (the test build also takes `faults` just before them). A step travels as a number, and
PID 1 records its own name for it, never text the launcher sent. `init check`
refuses a `join_env` list whose `start`, with every value at 1 KiB, would
not fit in one 8 KiB datagram. A compromised PID 1 can then pick only values the join could have
written, for names the image chose, and never for a service with a
capability (`init check`, above).

One value may be newer than the join's. With `brokers_file` in the service's
config, the launcher reads that file at each start and, if it holds
addresses with ports and nothing else, gives them as `FELIX_BROKERS` in the
place of the join's ([renew.md](renew.md#the-brokers)). The service's own
renewal helper writes it, at the same uid, in the service's credential
directory; `init check` refuses any other place, and a service that doesn't
list `FELIX_BROKERS`. PID 1 reads nothing of it, and a file that is missing,
long, a link or anything else leaves the join's value.

The launcher creates each instance with `clone3(CLONE_PARENT |
CLONE_INTO_CGROUP | CLONE_PIDFD)`. `CLONE_PARENT` makes the service PID 1's
child, not the launcher's, so PID 1 gets its `SIGCHLD` and its exit status
from the kernel, not from a message, and PID 1's pid-reuse argument below
still holds. Since every service is PID 1's child, being a child proves
nothing about which service a process belongs to. So PID 1 takes the pid
from the pidfd's fdinfo, checks it with `waitid(P_PIDFD, fd, WEXITED |
WNOHANG | WNOWAIT)`, and requires it in that service's `run/cgroup.procs`,
which no process can enter except through that launcher's
`CLONE_INTO_CGROUP`. The pidfd names the process the launcher created, not a
number it typed.

**The OOM score.** A child inherits its launcher's -1000, which would make
every service unkillable by the OOM killer. So around each `clone3` the
launcher writes the service's `oom_score_adj` through the fd from step 2,
and -1000 again straight after. Step 3 must come before the drop: setting
-1000 while still uid 0 also sets the launcher's `oom_score_adj_min` to
-1000, and that is what lets it write -1000 again after each `clone3`
without `CAP_SYS_RESOURCE`. The launcher writes for the child because the
child cannot reach its own file: Landlock rules attach to inodes, and the
child's `/proc` entry did not exist when the launcher's ruleset was built.
The child inherits that minimum, so the kernel would let a service set its
own score to -1000 without a capability. Only Landlock stops it: no
service's ruleset allows a write under `/proc`.

Decided in the third slice of step 9 ([#48](https://github.com/GetFelix/ninelives/issues/48)):
the launcher's side of a start. For an accepted `start` it makes two
close-on-exec pipes, one for the child's records and one for `go`, writes
the service's OOM score, clones, and writes -1000 back; if that write
fails it exits rather than run on killable. The child closes the
launcher's ends of both pipes, then, in this order: resets its signal mask
and every handler to the default (step `signals`), `setsid`, makes stderr
a copy of stdout, both the service's output pipe since the seventh slice
(`stdio`), marks every fd from 3 on close-on-exec, or from 4 for the join
or the `config_partition` service holding the config partition on fd 3
(`close_range`),
changes to `$DATA/<state_dir>`, or `/` without one (`chdir`), sets each
configured soft rlimit under the hard limit it inherited (`rlimits`), raises
its `ambient` capabilities (`capabilities`), and enters the service's
Landlock domain and seccomp filter. A failed step goes to the launcher as
that step and errno, and the child exits 127; otherwise it reports ready
and blocks on the `go` pipe. The launcher sends `ready` with the pidfd, and
on `go` writes one byte and closes its end; the child calls `execve` with
the config's `exec`, its `env` in name order and then the `join_env`
values. A failed `execve` comes back the same way, and a clean one closes
the record pipe. A newer `start` while a child waits abandons that child:
the launcher closes its `go` pipe, which the child reads as end of file
and exits 127 before `execve`. PID 1 only sends one after giving up on the
attempt, and a launcher that refused the retry would be lost for good. Any
other message out of turn, such as `go` for another generation, ends the
launcher. The launcher holds `/dev/null` as fds 0 to 2 so that every child
inherits them and nothing else it opens can take those numbers. The one
`console` service's launcher holds the kernel console there instead (below).

Decided in the fourth slice of step 9 ([#48](https://github.com/GetFelix/ninelives/issues/48)):
PID 1's side of a start. After `go` the launcher answers once more,
`started` when the record pipe closes or `setup_failed` when `execve`
failed, so PID 1 can tell an `execve` failure from a program that exits 127
on its own. The service is `running` only on `started`. While a start is
unanswered, the instance's exit and its group emptying are held and handed
to the service's state machine after the answer, since the launcher relays
the child's record after the kernel may already have reported its exit; an
`execve` failure's own exit is not reported as one. A `kill` hands on what
was held, and a later answer for that start is ignored. On `ready` PID 1
reads the pid from the pidfd's fdinfo, checks with `waitid(P_PIDFD,
WEXITED | WNOHANG | WNOWAIT)` that it is a live child of PID 1, and that the
service's `run/cgroup.procs` lists it, before it sends `go`. A reply out of
turn, a message cut short, any control data but one pidfd with `ready`, or
a failed check makes PID 1 close the socket, kill the launcher and treat it
as lost. PID 1 sends with `MSG_DONTWAIT`, so a launcher that stops reading
cannot block the loop. After each `cgroup.kill` PID 1 reads `populated` at
once, because an empty group sends no notification. PID 1 reaps with
`waitpid(-1)`: a service's main process has called `setsid`, so a wait for
PID 1's own process group would never see it. On this boot PID 1 runs the
services `select` picks for the role in `$DATA/join/role`, read beneath
`$DATA` without following links (before phase 0 since the sixth slice); without the data partition
only `time` and `network`. The launchers of services that do not run this
boot are closed and exit.

Decided in the fifth slice of step 9 ([#48](https://github.com/GetFelix/ninelives/issues/48)):
`$DATA/join/env`. PID 1 reads it with the role, from the same place and
with the same opening rules: on a boot after the join, in the boot after
the drop, before the loop runs; on first boot, on the worker thread once
the join has exited 0, and the machine hears the env before the role. The
file is `NAME=value` lines, each ending in a newline, at most 4 KiB. It is
refused whole when a line is not `NAME=value`, a name is in no service's
`join_env`, is one glibc trusts (`LD_*`, `GLIBC_TUNABLES`) or comes twice,
a value is not printable ASCII under 1 KiB, or a service that runs on this
role lists a name the file does not give; a name only another role's
service lists may be there, unused. A missing file is refused the same way
when any service of this role needs a value. When the file is refused,
every service with a `join_env` list is left out of this boot, with a
`join env` record naming the reason, and the machine is `degraded`; the
other services run. The values stay in PID 1's memory and go only into each
service's `start`, in its `join_env` order; a unit without every value it
needs never sends a `start` and treats its launcher as lost.

Decided in the sixth slice of step 9 ([#48](https://github.com/GetFelix/ninelives/issues/48)):
phase 0, step 10. PID 1 reads `$DATA/join/role` before the drop, as root,
because the scope has to be known before the firewall runs and nothing
after the drop could load another ruleset. Reading as root is safe enough
here: on a boot after the join only root can have written the file (T71),
it is opened beneath `$DATA` with the same rules as before on a `nodev`
partition, and what PID 1 takes from it is a role or a fixed reason, never
its bytes. `start` carries the scope as one byte after the values (0 none,
1 `first-boot`, 2 to 4 the roles), and only a phase 0 launcher accepts a
scope other than none, so no other service can be handed one. The scope is
`first-boot` when the file is missing, unreadable or invalid, or there is
no data partition: an invalid role starts no role-gated service (I24) and
the join does not run on a later boot, so the wider ruleset opens rules
only for uids that do not run. PID 1 starts each phase 0 service in turn
through the same unit as any service and waits on its socket and pidfd for
up to 30 s, then kills its group. Exit 0 is recorded `exited 0` with step
`phase 0`; a non-zero exit with its `code`, a signal with its `signal`, a
failed setup with its step and errno, a lost launcher or the deadline is
`emergency`, as is a phase 0 service with no launcher. The launcher is used
up either way. Phase 0 is skipped on a boot that is already an emergency.

Decided in the seventh slice of step 9 ([#48](https://github.com/GetFelix/ninelives/issues/48)):
the output pipes. PID 1 makes one pipe per service just before it forks
the launcher, both ends close-on-exec. The launcher keeps the write end
through its `close_range` and puts it on its fds 1 and 2, with
`/dev/null` on 0, so every instance inherits it; the child's `stdio` step
makes stderr a copy of stdout, so a service's two streams arrive in the
order it wrote them, as one stream. PID 1 holds the read end,
non-blocking, and polls it with the service's socket and group: each
wakeup reads at most 4 times 16 KiB per pipe, so a service that never
stops writing cannot hold up the loop, and its pipe stays readable for the
next wakeup. A pipe is read until its write end has closed, which is only
once the launcher and every instance are gone. Until the sink on
`$DATA/init/output` exists, which is the next slice, PID 1 holds the first
64 KiB of each service's output and counts what it drops; the first loss
is one record with step `output` and result `held output full`. Phase 0's
loader is read the same way while PID 1 waits for it, so it cannot block
on a full pipe; its output is not kept.

Decided in the eighth slice of step 9 ([#48](https://github.com/GetFelix/ninelives/issues/48)):
the output files. `$DATA/init/output` is made in step 5 like the other
directories, owned by the init, mode 0700, with a project of its own: 32
MiB for each service and for the kernel log, so output that fills its
quota cannot keep the init's records in `$DATA/init`, now 8 MiB on their
own, from landing. The worker thread writes the files, never the loop
(I14): after each wakeup the loop hands each service's held output to the
worker while less than 1 MiB is waiting to be written across all
services; when the disk is slow or a sync holds the worker, output waits
in the 64 KiB hold and then is dropped and counted. Because the sync runs
on the same thread, output handed over before a stop is written before
the sync. Each chunk is appended to `$DATA/init/output/<service>`, opened
beneath `$DATA/init/output` without links, created mode 0600; before a
chunk would take the file past 16 MiB it is renamed to `<service>.1`,
replacing the older one, so a service holds at most two files and 32 MiB
plus one chunk each. After a loss the next chunk starts with a line of the
init's own, `ninelives-init: dropped N bytes of output`, so the gap shows
where it happened. A write that fails drops its chunk, is recorded once
with step `output write` and its errno until a write for that service
works again, and the file is opened afresh for the next chunk. Without the
data partition the output stays held as before.

Decided in the ninth slice of step 9 ([#48](https://github.com/GetFelix/ninelives/issues/48)):
the records file. Every record the console sink is given also waits in a
ring of 1024, from the first instruction, so the file has the records from
before `/dev` and `$DATA` were mounted that the console could not show. A
record waits as it was made and is encoded when it leaves, so each line in
the file carries the boot id, even one from before `/proc` was mounted.
The lines are the console's without the `ninelives-init ` prefix. At the
start of every loop round, before the poll can sleep, the loop hands the
waiting records to the worker thread ahead of any output, as many as fit
in the same 1 MiB of pending writes; before the sync it hands all of them,
so the sync covers every record up to the stop. When the ring is full the
oldest record is dropped, and the next line in the file says how many
were lost (I16). The worker appends to `$DATA/init/records.jsonl`, opened
the way the output files are, and renames it to `records.jsonl.1` before a
write would take it past 4 MiB less 64 KiB: two files then stay under the
8 MiB of I15 with room for the directory's and the files' own blocks, so
the quota never refuses the last lines. A write that fails loses its lines,
counted on the next line that is written, and is recorded once with step
`records write` until a write works again. The records after the sync are
not written before `reboot(2)`, but for the `sync` `done` line, which the
tenth slice has the worker write.

Decided in the tenth slice of step 9 ([#48](https://github.com/GetFelix/ninelives/issues/48)):
the shutdown record and `previous_shutdown`. When every service is down the
machine records `"step":"shutdown"` with `"result":"clean"`, or `"forced"`
if a service was killed at its deadline or left `stuck` during the stop.
The record carries no list: each service's end is already in its own
record just before it, and the time taken is the difference of `mono_ms`
between the stop's record and this one. It goes to the records file
ahead of the sync, so the sync covers it. After the sync returns, the
worker itself appends the `"step":"sync","result":"done"` line, made when
the sync returned, and `fsync`s the file, all inside the sync's bound
(final steps 2 and 5). The first job the worker runs on a boot with
`$DATA` reads the last 64 KiB of `records.jsonl`, before this boot appends
to it, and the init records `"step":"previous shutdown"` with the result:
`clean`, `forced` or `unknown` as above, judged from the lines of the last
boot id in the file, or `none` when the file does not exist, as on a
machine's first boot. A line counts only if it is whole and in the
encoder's form (printable ASCII, starting `{"v":1,"boot":`, ending `}`), so
a torn line or one written by anyone else cannot make a boot read
`clean`; inside a string the encoder escapes every `"`, so a field can only
match where the encoder put it. If the file ends in a torn line, the first
line this boot writes starts on a new one. A read that fails records
`unknown` with the errno. Without `$DATA` there is no history and no such
record.

Decided with I23 ([#48](https://github.com/GetFelix/ninelives/issues/48)):
the same job reads `records.jsonl.1` and `records.jsonl` whole, at most
8 MiB each, and counts the earlier boots' launcher-loss reboots from them
(below). The `previous shutdown` record carries this boot's
`boot_count`, so the count is in the file before any reboot the machine
could allow on it.

Decided in the eleventh slice of step 8 ([#48](https://github.com/GetFelix/ninelives/issues/48)):
the watchdog. Step 8 opens `/dev/watchdog` from a mounted `/dev`, in an
emergency too, sets its timeout to `machine.watchdog_s`, or 60 s without a
config, and records `"step":"watchdog"` with `petting`, `absent`, or the
errno of an open that failed; boot goes on in each case, as with the
button. A timeout the driver refuses is recorded as `petting at the
driver's timeout` with the errno, and the init then pets every second,
inside any driver's default. Otherwise it pets every third of the timeout
the driver took, at most every 10 s, so two pets can be lost before it
fires. A pet is one zero byte, never `V`. `watchdog_s` must be 10 to 3600:
in boot nothing but PID 1's own waits can pet, so the watchdog is petted
before each launcher, whose 5 s wait must fit well inside the timeout, and
from phase 0's wait, which wakes for each pet. After the drop every round
of the loop pets it if a pet is due, and the loop's poll wakes for the next
one; while the worker blocks in the shutdown sync the loop keeps waiting,
so it keeps petting until `reboot(2)`. A failed pet is recorded once, with
step `watchdog` and `pet failed`, until one works again. Only the machine's
own PID 1 opens the device: PID 1 of a PID namespace, as the root tests run
the init, mounts the host's devtmpfs, where opening the host's watchdog
would reset the host once the namespace ended. The init tells the two apart
by `/proc/2/stat`, which on the machine is always `kthreadd` with parent 0,
and in a namespace is absent or a process whose parent is not 0. Anywhere
else the device is left alone and the record says `not the machine's init`.

Decided in the twelfth slice of step 8 ([#48](https://github.com/GetFelix/ninelives/issues/48)):
the kernel log. Step 8 opens `/dev/kmsg` read-only, non-blocking and
close-on-exec from a mounted `/dev`, in an emergency too, and records
`"step":"kernel log"` with `reading` or the errno; boot goes on either way.
The loop polls it with the pipes and reads one record per read, at most 64
a wakeup, into a 64 KiB hold of its own, which the worker writes to
`$DATA/init/output/kernel` exactly as a service's output: same quota,
rotation, loss line and `output write` record. Until the loop runs the
kernel keeps the records in its own ring, so nothing from boot is lost
unless the ring wraps. When it has wrapped, the read skips ahead and the
file gets the line `ninelives-init: kernel log records were overwritten
before they were read` where the gap is. The records are kept as the
kernel writes them, prefix and all, never parsed. A hold that fills is
recorded once as `held output full`; a read that fails in any other way
would fail again, so it is recorded as `stopped` and the kernel log is no
longer read. `kernel` is a reserved name, so no service's output can share
its file.

Decided with the data partition ([#4](https://github.com/GetFelix/ninelives/issues/4)):
the shutdown `syncfs`. The sync job on the worker closes the worker's own
files on `$DATA` (final step 3), runs `syncfs` on the fd from boot step 4,
then `sync()` (step 4), and appends the `sync` `done` line and `fsync`s it
only if `syncfs` returned 0 (step 5). A `syncfs` that fails is recorded on
the console as `"step":"syncfs"` with its errno, before the `sync` `done`
record and `reboot(2)`; with no line in the file the next boot reads this
one as `forced`. Records and output handed to the worker after the sync
are written by opening the files again, and are not synced. Without
`$DATA` the job is `sync()` alone.

Decided with step 6 ([#48](https://github.com/GetFelix/ninelives/issues/48)):
iocost. Before the first cgroup step the init finds the one disk the root
is on, as step 4 does (under the dm-verity device's slaves), reads its
device number from `/sys/class/block/<disk>/dev` and writes
`<major>:<minor> enable=1` to `io.cost.qos` at the cgroup root. Only the
controller is turned on; the kernel keeps its own cost model and QoS
defaults for the device, which nothing here has measured better. The
record is `"step":"iocost"` with `enabled` or the errno; a root on two
disks or none is `ENODEV`. A failure is `degraded`, as the step says, and
the tree is still written. PID 1 of a PID namespace, as the root tests
run the init, sees a cgroup root that is not the machine's and a disk
that is the host's, so it leaves both alone and records `not the
machine's init`, told apart by `/proc/2/stat` as for the watchdog.

Decided with final step 1 ([#48](https://github.com/GetFelix/ninelives/issues/48)):
the kill of every service group. Once every phase has stopped, PID 1
writes `1` to the `cgroup.kill` of the group of every service the config
names, whatever this boot's role, so the launchers, a launcher no spec
took, and every orphan any service left go with them. It owns those files
after the drop (step 6), opens each at shutdown and does not wait for the
groups to empty: `SIGKILL` cannot be caught, the reaping goes on in the
loop, and a process stuck in the kernel would hold up a wait as it holds
up nothing else here. A group that was never made, as in an emergency
before step 6, has nothing to kill. A write that fails any other way is
recorded as `"step":"group kill"` with the service and the errno, ahead of
the shutdown record, and the shutdown goes on. From here the machine no
longer hears its services, so a launcher that exits leaves its service
`stopped`, never `launcher lost`.

Every restart writes `run/cgroup.kill`. Kernels with
[b69bb476dee9](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=b69bb476dee9)
and without its fix
[8e3599202166](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=8e359920216689b3b79e0fe8961a77fe312a511f)
("cgroup: fix spurious SIGKILL of CLONE_INTO_CGROUP children", in 6.18.59)
kill every later `CLONE_INTO_CGROUP` child of a group that was killed
once, so a service could never restart. The pinned 6.18.64 has the fix; a
kernel bump must not go below 6.18.59 on this line.

The child waits for `go` because a service that exits right after `execve`
could otherwise be reaped before its pid reached PID 1, which would count it
as an orphan, lose its exit status and leave the service in `starting`.
Driving exits from `populated 0` alone would also lose the exit status, which
the records and `crash-looping` need; the hold costs one round trip per
start. If a start produces neither `ready` nor `setup_failed`, `populated 0`
after it ends the attempt, and an attempt still unresolved after 10 s is
killed through `cgroup.kill` and retried with backoff, so a silent launcher
cannot hang a service in `starting`.

A killed process leaves its `run` group before it can be reaped, so
`populated 0` can come before PID 1 hears its exit. When the main process
was alive at the kill (a deadline, a kill at a latest time, a run timeout),
the service waits for both, so its `exited` record always comes before
`stopped` or the restart. A group that is empty with no exit 5 s after the
kill goes on without one; with the loop reaping every child, that is not
expected.

**A launcher that dies cannot be replaced**: re-forking it at the service's
uid would need `CAP_SETUID`. PID 1 sees it from `SIGCHLD` and the socket's
end of file. During an ordered shutdown that is expected and recorded as
`stopped`. At any other time PID 1 records `launcher lost`, and the machine
goes `degraded` at once with the service named as the reason. A running
instance keeps running, is reaped by PID 1, and is still stopped at
shutdown through `CAP_KILL` and `cgroup.kill`. What happens when the
service next needs a start depends on the service:

- **Felix services, felixd and their renewal helpers: ordered shutdown,
  then reboot.** A machine that can never restart its broker or felixd
  would sit in the cluster degraded forever, and one that cannot renew a
  certificate loses it within 24 h. A reboot brings fresh launchers and
  recovers without an operator; a power-off would need one. PID 1 first
  writes a `launcher-loss-reboot` record to `$DATA/init` and `fsync`s it,
  and does not reboot if that fails.
- **The reboot is rate limited across boots.** At most 2
  `launcher-loss-reboot`s in any 24 hours. Each boot's `previous shutdown`
  record carries a boot counter, `boot_count`, one more than the previous
  boot's, and every record
  carries `CLOCK_MONOTONIC` uptime, and PID 1 also writes an uptime record
  every hour. PID 1 measures the last 24 hours by
  summing uptime back through the boots in its records, taking each earlier
  boot's uptime from its last record, which never overstates it. After a panic or power cut the last record is at
  most an hour old, so the sum is at most an hour short. It errs toward
  undercounting, which can only make PID 1 refuse a reboot it could have
  made; refusing leaves the node up and `degraded`, while overcounting
  could allow a reboot loop. Wall time
  plays no part, because the clock can be set. If 2 such reboots fall in
  that window, a further loss does not reboot: the service is `failed`, the
  machine stays up and `degraded`, and the reason says so. If the records
  cannot show the count (a record is torn, a boot in the counter sequence
  has none, or they reach neither 24 hours back nor the first boot), PID 1
  does not reboot either. A launcher lost to a bug would be lost again, a
  machine rebooting in a loop flaps in and out of the cluster, and a
  process that can kill a launcher must not be able to reboot every node
  forever.
- **Every other service: `failed`, machine `degraded`.** It is never
  restarted. Losing time sync or DHCP renewal leaves the machine useful, and
  both show in the records.

Decided with I23 ([#48](https://github.com/GetFelix/ninelives/issues/48)):

- **Which services.** Those with `on_launcher_loss = "reboot"` in
  `init.toml`, which `init check` allows only on a long-running service
  with no capability that starts after the join. The machine acts when such
  a service records `failed` with `launcher lost`, which is when it needs a
  start it cannot have.
- **The records.** Within the limit PID 1 records
  `{"service":S,"action":"reboot","step":"launcher-loss-reboot"}`, hands
  every record so far to the worker, and has it `fsync` the records file
  and then `$DATA/init`, so a rotation's rename is on the disk too. Only
  then does the ordered shutdown begin, with the stop record
  `"action":"reboot","step":"launcher lost"`. Only the first record is
  counted. If the sync fails, or a records write failed before it, PID 1
  records the same step with `"result":"record not written"` and the
  errno, and does not reboot; the first record may still be on the disk and
  be counted, which can only refuse a later reboot. Outside the limit the
  record is the same step with `"result":"limit reached"` or
  `"result":"count unknown"`, and the service stays `failed`. A reboot
  recorded this boot counts at once. A second loss while a reboot's record
  is syncing adds nothing, as that reboot is on its way.
- **Where the count is.** A boot writes its count on its `previous
  shutdown` record and again on the later records that are about the
  machine and not a service: the hourly `uptime` record, `up`, `degraded`
  and `emergency`, and the steps of an ordered shutdown, such as `power
  button` and `shutdown`. A boot that writes more than both records files
  hold rotates its `previous shutdown` record out, and its later records
  still carry the count
  ([#255](https://github.com/GetFelix/ninelives/issues/255)). The count is
  lost only when a boot writes more than both files hold after its last
  record that carries it, and then ends without another: an ordered
  shutdown's own steps carry it, so this takes a power cut, a panic or a
  hang within the hour after such a flood. The next boot then starts again
  at 1, as below, which refuses launcher-loss reboots until the new count
  covers 24 hours.
- **Reading the count.** Lines are grouped by boot id across
  `records.jsonl.1` then `records.jsonl`. A boot's uptime is its last
  record's `mono_ms`. Walking back from the newest boot, the walk stops at a
  boot whose `boot_count` is not the next one down, or that has a torn line
  between two of its records, a line without a boot id, a `mono_ms` that
  goes back, two counts, or an id that shows up again after another boot's.
  A torn line at the end of a boot is not a torn record: a power cut leaves
  one, and a counted record is synced before any shutdown begins, so a torn
  last line never held one. More than one torn line between two boots is
  not a power cut, and stops the walk. When the newest earlier boot has no
  count (a power cut before its `previous shutdown` record, or an init that
  wrote none), this boot starts a new count at 1, and a reboot waits until
  the new count covers 24 hours of uptime: the walk cannot pass the boot
  with no count, so it reaches the first boot only on a machine whose
  records start at count 1.

Nothing kills a launcher but a bug, PID 1 at shutdown, or a process with its
uid, and its service cannot (see [Escalation](#escalation-through-the-init)).

### Privilege

PID 1's drop, after the launchers exist:

1. Set securebits `NOROOT`, `NO_SETUID_FIXUP` and `NO_CAP_AMBIENT_RAISE`,
   each with its lock (S24). Locked, they cannot be cleared, so uid 0 would
   grant no capability even to a process that regained it. The third stops
   PID 1 raising `CAP_KILL` or `CAP_SYS_BOOT` into the ambient set, where it
   would pass to whatever PID 1 executes; it matters until PID 1's seccomp
   filter (step 6) is loaded and stays as a second layer after.
2. Limit the bounding set to `CAP_KILL` and `CAP_SYS_BOOT`, and clear the
   ambient set.
3. `setgroups([])`, `setresgid(init_gid × 3)`, `setresuid(init_uid × 3)`.
   The filesystem uids follow. With `NO_SETUID_FIXUP` the capability sets
   are left for step 4 to narrow.
4. `capset`: permitted `CAP_KILL` and `CAP_SYS_BOOT`, inheritable and
   effective empty. Set `PR_SET_DUMPABLE` to 0 so no process can ptrace
   PID 1 or read its memory through `/proc`.
5. `PR_SET_NO_NEW_PRIVS`.
6. Load PID 1's own seccomp filter, an allow-list of what its event loop and
   worker use, compiled at image build into `own.bpf` and read and checked
   here ([Filters compiled at build time](#filters-compiled-at-build-time)). The `setuid` family, `setgroups`, `mount` and the new mount
   API, `ptrace`, `bpf`, `kexec_load`, `init_module`, `quotactl` and `clone`
   are not on it; the launchers do the cloning. `capset` is on it, because
   PID 1 raises its two capabilities to effective around their calls.
   Seccomp cannot read the struct `capset` points to, so the filter cannot
   limit it; the kernel does, refusing anything outside the permitted set.

If any step fails, PID 1 reports the step and errno on the console and
powers off ([Failure modes](#failure-modes)). The drop also happens when boot
ended in `emergency`.

After step 5 PID 1 reads the result back from the kernel (`getresuid`,
`getresgid`, the filesystem ids with `setfsuid(-1)` and `setfsgid(-1)`,
`getgroups`, `capget`, `PR_CAPBSET_READ`, `PR_CAP_AMBIENT`,
`PR_GET_SECUREBITS`, `PR_GET_NO_NEW_PRIVS`, `PR_GET_DUMPABLE`) and powers off unless every value
is exactly what the steps asked for; the failure record's `step` names the
field (`drop: verify securebits`). It then writes one record, `"step":"drop root"`,
with the ids, the five capability sets as hex (as `/proc/<pid>/status` prints
them), the securebits and `no_new_privs`, so a test can read them off the
console without a shell in the image. `/proc/<pid>/status` has no securebits
field, so this record is also the only place they show without a fault hook.

Decided with step 6 ([#68](https://github.com/GetFelix/ninelives/issues/68)):
the filter is loaded once the loop's worker thread runs, with
`SECCOMP_FILTER_FLAG_TSYNC`, so one load holds both threads to it. Between
the drop and the load PID 1 runs only the rest of boot, as its own uid with
`no_new_privs` and nothing effective. No thread can be made after the load,
since `clone` and `clone3` are denied and seccomp cannot read `clone3`'s
flags: a worker that died stays gone, and what it would have written is
recorded as lost, as when it never started. The list comes from an audit of
every call the loop and the worker make, in the code and in Rust's std and
glibc beneath it, on x86_64 and aarch64; `own_filter.rs` holds it, with
the reason for each. Where an argument is a plain number that says what a
call does, the filter checks it too: `kill` only sends `SIGKILL`,
`pidfd_send_signal` only `SIGTERM`, `reboot` only restarts or powers off
(never halt, `kexec` or ctrl-alt-del), `prctl` only names a thread,
`fcntl` only asks `F_GETFD` (Rust's debug builds ask it when an fd is
dropped), `tgkill` only sends the abort's `SIGABRT`, and `mmap` and
`mprotect` never make memory executable. There is no `ioctl` at all: the
watchdog is petted with `write`, and every other `ioctl` is in boot. Another
architecture, and on x86_64 every x32 number, is denied outright. The load
writes `"step":"drop: seccomp","result":"loaded"`; a failed load is that
step with its errno, and the machine powers off. So is a filter file that
cannot be read, or that fails the check (`EINVAL`).

Before `reboot(2)` PID 1 raises `CAP_SYS_BOOT` to effective with `capset`,
and lowers it again if the call returns. If it cannot be lowered, PID 1
powers off at once rather than run on holding it effective.

| Kept | The operation that needs it |
|---|---|
| `CAP_KILL` | `SIGTERM` to a service's main process, which runs as another uid. A stop has to work even if that service's launcher is gone, so asking the launcher to send it is not enough. `SIGKILL` goes through `cgroup.kill`, which needs only write access to that file. |
| `CAP_SYS_BOOT` | `reboot(2)` at the end of shutdown. |

Both are in the permitted set only, raised to effective around the one call
and lowered straight after.

**Why nothing else.** `CAP_SETUID` and `CAP_SETGID` moved to the launchers,
which cannot use them because each has only its own service's ambient
list. `CAP_SYS_ADMIN` is not needed: every mount happens before the drop,
and shutdown uses `syncfs` instead of an unmount. Keeping it would make PID 1
root in all but name for the life of the machine, to save a journal replay
at the next mount.

What PID 1 could do if compromised after the drop: signal any process, kill
any service cgroup, and reboot. It cannot become uid 0 or a service's uid,
mount, change a sysctl (read-only `/proc/sys`), write a root-owned file,
load code into the kernel, or read raw disks (`/dev` block nodes are root
0600). The test plan checks that `setresuid(0)` from PID 1 fails.

**No root-owned file is writable after boot.** Outside `/proc`, `/sys` and
`/dev`, every root-owned file and directory is on the read-only root or was
created by the init before the drop with no write permission for any other
uid. The one exception is a sticky directory such as `/tmp`'s root (mode
1777): every uid may add entries there, which is what it is for, but none
can remove or rename another uid's, and nothing root-owned relies on it.
The inspector test walks every writable mount and fails on any other
root-owned file writable by anyone, and the image build fails on any setuid
or setgid file or file capability (S24).

**The residual.** From the kernel's `execve` of the init to the end of the
drop, the init is uid 0 with every capability. That window runs only the
boot steps above: mounts, the config parse, the data partition wait (at
most `data_wait_s`), directory and cgroup setup, a few sysctls, opening a
few devices, forking the launchers and the packet filter loader's run,
which itself is at the firewall's uid with only `CAP_NET_ADMIN`. Its inputs are the kernel, the
read-only root, sysfs, and directory entries in root-owned directories on
`$DATA`. No service has run in this boot, but earlier boots' services wrote
`$DATA`, which is why every open there refuses links and stays beneath its
root. An attacker who can rewrite the data partition offline reaches the
kernel's ext4 parser in this window; that is an
[open question](#open-questions) for the threat model.

### Signals and stop requests

The init blocks every signal before it starts its worker thread, so the
thread inherits the mask, reads them from a `signalfd`, and handles them in
its single-threaded event loop. Nothing runs in a signal handler.

| Source | Meaning | Action |
|---|---|---|
| `SIGCHLD` | a child exited | `waitpid(-1, WNOHANG)` until nothing is left. A pid that is a service's main process or a launcher updates that service; any other pid is an orphan, reaped and counted. |
| `SIGINT` | Ctrl-Alt-Del, from the kernel | ordered shutdown, then reboot |
| `SIGTERM` | reboot request | ordered shutdown, then reboot |
| `SIGUSR2` | power-off request | ordered shutdown, then power off |
| `KEY_POWER` press on an input device | the platform's power button: an ACPI button (GED) on both x86_64 and aarch64 | ordered shutdown, then power off |
| a byte on `/run/ninelives/init/request` | `r` reboot, `p` power off; anything else ignored | as above |
| a byte on `/run/ninelives/init/restart-<service>` | restart that service, once its instance has run 60 s | `SIGTERM`, its `stop_timeout_s`, the kill at the deadline, the group emptied, then a start at once (below) |
| any other signal | | queued in the `signalfd`, recorded and ignored |

The four signals have three meanings, following the sysvinit and busybox
convention. After the drop only the kernel can send them: no other process
has the init's uid or `CAP_KILL`. The request FIFO is owned by the init,
group `nl-stop`, mode 0620, set in boot step 5; the group has no members in production, so it
exists for a development image's unprivileged shell, the one `console`
service, which is the only service `init check` lets have gid 901. Input events are read
as fixed-size `struct input_event` records and only `EV_KEY`, `KEY_POWER`,
value 1 counts.

Decided in the first slice of the button ([#86](https://github.com/GetFelix/ninelives/issues/86)):
the init watches at most 8 input devices, taken in `eventN` number order,
opened read-only, non-blocking and close-on-exec, and only from a mounted
`/dev`. It keeps only a device on the host bus (`EVIOCGID` says `BUS_HOST`)
that can report `KEY_POWER`. The ACPI button and the GED button on aarch64
are host devices; a keyboard on USB, serio or virtio can report `KEY_POWER`
too, and taking it would let anyone at a keyboard or with a virtual one stop
the machine, so it is never watched. It reads the devices present at boot
and does not watch for new ones, because the ACPI button exists before PID 1
starts and a device added later, such as one made with `uinput`, must not be
trusted. Opening the button can fail without
stopping boot, since a missing button costs a hard power cut on stop, not a
broken machine; the boot record says `watching`, `none found` or the errno.
A device that errors or hangs up later leaves the poll set, so the loop
cannot spin on it, and is recorded once as `device lost`; a press read
before the error still stops the machine. A record's size
comes from the target's `struct input_event`, and its fields are read from
its end, so the parser is the same with a 32-bit or 64-bit `time_t`.

A service with `restart_fifo` has a FIFO of its own, made beside the
request FIFO in step 5 and opened with it in step 8: the init's, group the
service's gid, 0620, so the service and its renewal helper, which runs at
its uid and gid, can ask for its restart and nothing else can. It is not
the request FIFO because a FIFO does not say who wrote: whoever may write
that one may reboot the machine. The init reads each one as it reads the
request FIFO, read and write so it never hangs up, at most `MAX_READS`
reads of 64 bytes a wakeup, and the bytes of one wakeup are one request.
One that fails is recorded as `restart fifo` `lost` and dropped; one that
step 8 cannot open is recorded and boot goes on, and its service simply
loads new files at its next start.

Decided with the broker's restart (renew.md slice 6): a request restarts a
`running` instance that has run 60 s, as a stop would stop it (`SIGTERM`,
`stop_timeout_s`, the kill at the deadline, I4's empty group) but followed
by a start at once, with no backoff and not counted as a restart (I5); the
count starts over, as it would at an exit after 60 s. Its record is
`restarting`. A request to an instance that is starting or has run less is
owed, recorded as `deferred`, and carried out once it has run 60 s, so a
renewal that lands just as the service starts is not lost and a writer
that loops on the FIFO restarts the service at most once a minute; a new
instance owes nothing, since it reads the files anew. In any other state,
and from the shutdown on, a request is ignored, recorded at most once a
minute with no state. A stop, the kill at a phase's latest time or a
retire during a requested restart wins, and the instance stays down.

The power button is part of handling a stop request (0002 item 5): it is how
qemu's `system_powerdown` and every cloud's stop reach a guest, and without
it every cloud stop in the M2 runs would be a hard power cut.

A request during shutdown changes only the final action, and only from
reboot to power-off, the more conservative of the two. There is no "force
now" request: every step is already bounded.

### Starting a service

PID 1 sends `start` to the service's launcher. The launcher is
single-threaded. It built the Landlock ruleset and the seccomp program at
fork, and builds the rest the child needs (argv, environment, a
close-on-exec error pipe, the service's OOM score) before the clone, so the
child only makes system calls. The
child is in the service's `run` cgroup from its first instruction, then:

1. Clears its signal mask and resets every disposition. The init's blocked
   mask reached the launcher, and a blocked mask survives `execve`, so
   skipping this would make the service deaf to `SIGTERM`.
2. `setsid`.
3. stdin from `/dev/null`, stdout and stderr to pipes whose read ends PID 1
   holds (passed to the launcher once, at fork); for the `console` service,
   the kernel console as all three, taken as its controlling terminal
   (`TIOCSCTTY`); then
   `close_range(3, ~0, CLOSE_RANGE_CLOEXEC)`, or from 4 for the join or
   the `config_partition` service when its launcher holds the config
   partition on fd 3, which the service then inherits. That marks every other fd close-on-exec instead of closing
   it, so the Landlock fd and the error pipe survive until `execve`.
4. `chdir` to the state directory, sets the soft rlimits.
5. Raises each `ambient` capability into the ambient set. Across `execve` a
   non-root process without file capabilities keeps only its ambient set,
   so the service ends with exactly its list.
6. `landlock_restrict_self` with the service's ruleset, including
   `LANDLOCK_SCOPE_SIGNAL` and `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`, so it
   can signal or connect to nothing outside its own domain, its launcher
   included. `no_new_privs` is inherited from the launcher.
7. Loads the service's seccomp filter, last, so it can forbid everything
   steps 1 to 6 used.
8. Waits for one byte on a close-on-exec pipe, which the launcher writes
   when PID 1 sends `go`. End of file instead means `_exit`.
9. `execve` with an environment built from nothing: the config's `env`, then
   the `join_env` values the launcher checked, less the `env_unless` names
   on a boot that found its file.

Any failing step makes the child `_exit(127)` before `execve`, after writing
the step and errno to the error pipe. The launcher reports it, and the
service never runs with half its restrictions.

PID 1 sends `SIGTERM` to the main process to stop it, and kills by writing
`1` to the service's `run/cgroup.kill`, which takes every process in it,
including any the service forked.

### cgroups

```
/sys/fs/cgroup/                    controllers cpu memory io pids enabled
└── ninelives/                     memory.min and memory.low = sum of children
    ├── init/                      PID 1
    ├── system/
    │   └── firewall/ time/ network/ join/ renew-*/    one service group each
    ├── felix/                     the reservation for the log
    │   └── controlplane/ broker/
    └── felixd/
```

A service's group comes from its name: `felix-<x>` is `felix/<x>`,
`felixd` is `felixd/`, and every other service is under `system/`. The
reserved names keep these apart. `system/` and `felix/` exist only when a
service is in them.

Each service group `<service>/` has two leaves, `launcher/` and `run/`, and
`memory pids` in its `cgroup.subtree_control`, which forbids processes in
`<service>/` itself. The limits sit on `<service>/`, so they cover the
service and its idle launcher together; `memory.oom.group = 1` sits on
`run/`, so an OOM kill takes the whole service and the init sees it exit.

Root writes every limit before the drop, and the files that control
placement and killing get exactly the owners that need them:

| File | Owner | Why |
|---|---|---|
| every limit file, and every directory | root | Nobody can change a limit or create a group after boot, the init included. |
| `<service>/cgroup.procs`, `run/cgroup.procs` | the service's uid | `CLONE_INTO_CGROUP` from `launcher/` to `run/` needs write access to the destination's and the common ancestor's `cgroup.procs`. |
| `launcher/cgroup.procs` | the init's uid | Nothing writes it after boot, so the service cannot move itself next to its launcher. |
| `run/cgroup.kill`, `<service>/cgroup.kill` | the init's uid | PID 1 kills a service, or at shutdown the whole group. |

A service can therefore only stay in `run/`: `<service>/` refuses
processes, `launcher/` is not writable to it, and leaving `<service>/` needs
`ninelives/` files that root owns.

Ownership does not stop a service moving its launcher into `run/`, where a
`cgroup.kill` or an OOM kill would take it: the service's uid owns both files
that move needs. Landlock does, because no service's ruleset includes
`/sys/fs/cgroup`, and `init check` refuses a Landlock write rule at, under or
above it, so a config cannot give one. Decided: only write rules are
refused there. Moving a process takes a write to a `cgroup.procs`, and a
read rule cannot grant one.

A child's `memory.min` and `memory.low` protect only as much as every
ancestor's do, so `ninelives/`, `system/` and `felix/` get the sums of their
children (a child with `max` makes the sum `max`).
Felix gets the reservation (`memory.min`, a high `cpu.weight`); that is
what N4 measures, and the numbers come from that measurement (N3), not from
this page. The image build checks that the sum of every `memory.max` leaves
room for the kernel and the init.

### Restart with backoff

- The n-th consecutive restart waits `min(1 s × 2^(n-1), 30 s)`, with ±25%
  jitter so a cluster-wide cold start does not have every felixd retry the
  same brokers at once. 1 s keeps the felixd-before-Felix race short. 30 s
  bounds how long a recovered dependency waits for its dependents to retry.
- The count resets once the service has run for 60 s, twice the cap, so a
  service that dies at the cap never looks healthy.
- After 5 consecutive restarts the service is reported `crash-looping`. It
  keeps being restarted.
- **Long-running services never give up.** A service usually fails because
  something else is down (Felix's quorum, the network), and it should come
  back when that does without an operator. A machine that stopped trying is
  useless and no easier to diagnose.
- **What gives up:** a start that fails for a reason a retry cannot change.
  The permanent errors are `ENOENT`, `EACCES`, `ENOEXEC` and `ELIBBAD` from
  `execve`, `EINVAL` or `EPERM` from Landlock, seccomp or raising an ambient
  capability (the config asked for something the kernel refuses), `ENOSYS`
  or `EOPNOTSUPP` from Landlock, and a lost launcher. The service is marked
  `failed`, the machine `degraded`, and the rest keep running. Every other
  error, `EAGAIN` and `ENOMEM` from `clone3` included, is retried with
  backoff: a wrong retry costs a few attempts, a wrong give-up costs the
  service until reboot.
- A `once` service that exits non-zero is retried with the same backoff,
  and the next phase waits. Its run is bounded by `run_timeout_s` (the join:
  300 s), after which it is killed and retried.
- A long-running service exiting 0 is treated as a failure, because nothing
  long-running should exit on its own.
- When a service's main process exits, PID 1 writes `run/cgroup.kill` at
  once, so a daemon it left behind cannot keep the cgroup alive. PID 1
  watches `run/cgroup.events` in its event loop, and asks for a new instance
  only after it reports `populated 0`. Two brokers on one data directory must
  never overlap. A cgroup still populated 5 s after the kill (a process in
  uninterruptible sleep) is reported `stuck`, and the restart waits for it.
  The backoff counts from the exit, so a slow empty does not add to it.

### Ordered shutdown

On a request at time R, the init stops starting and restarting anything,
then stops phases from the highest to the lowest. Within a phase, services
stop in parallel. felixd goes first because it deletes its leases and node
entry in Felix, so Felix and the network must still be up; the network goes
last for the same reason.

For each service: `SIGTERM`, wait for exit up to `stop_timeout_s`, then
`run/cgroup.kill`, then wait up to 5 s for the cgroup to empty. A process
that cannot die is reported and shutdown goes on. A service still starting
has no main process to signal yet, so its `run` group is killed at once, and
one waiting out a backoff is not started again. A service in a lower phase
that crashes while it waits for its turn is not restarted (I7); one that is
starting finishes and is stopped with its phase.

**The platform budget comes first.** Many platforms give a guest a fixed
time after the power button before cutting power. With a budget B, each
phase p gets a latest start time:

```
latest(p) = R + B - 35 s - sum over running phases q <= p of (largest stop_timeout_s in q + 5 s)
```

35 s is the final steps below. Phase p receives `SIGTERM` when every later
phase has finished, or at `latest(p)`, whichever is first; at that moment
anything still running in a later phase is killed. So Felix's deadline is
counted from the request, not from felixd's exit, and a felixd that ignores
`SIGTERM` cannot push Felix past the budget. **Felix wins over felixd**: cut
short, felixd's leases expire on their TTL elsewhere (about 10 s of delay),
while a Felix killed before it closes its logs means crash recovery, and
under `Periodic` or `None` fsync, lost acknowledged records. If B is too
small for even Felix's deadlines, every phase whose latest time has passed
starts at R.

Then the final steps:

1. Kill every service group, launchers included. A launcher that exits from
   here on is recorded `stopped`, never `launcher lost`. An orphan stays in
   the cgroup of the service that created it, because cgroup membership
   survives reparenting, so this takes every orphan too; the init only reaps
   them.
2. Write the shutdown record (see below) and `fsync` it.
3. Close every fd the init holds on `$DATA` except the one from boot step 4.
4. `syncfs` on that fd, then `sync()`, bounded at 30 s together.
5. If `syncfs` returned 0, append a `synced` record, `fsync` it, close it.
6. The final record on the console, then raise `CAP_SYS_BOOT` and call
   `reboot(2)` with `RB_AUTOBOOT` or `RB_POWER_OFF`.

Steps 2 to 5 can block in the kernel. They run on the worker thread while the
main loop keeps petting the watchdog and enforcing the bounds; if a bound
passes, the init records it on the console and calls `reboot(2)` anyway. A
machine left half shut down is worse than one that looks like it lost
power, which Felix recovers from.

Why no unmount: once no process but the init has the filesystem open and
`syncfs` has returned 0, every write is on the device. `syncfs` reports a
writeback error (Linux 5.8 and later) only if it happened after its fd was
opened, because the kernel samples the filesystem's error sequence at open,
so the fd opened right after the mount is the one that sees every error of
this boot. The ext4 journal replays committed transactions at the next
mount, which loses nothing. An unmount would add a clean superblock flag and
save that replay, but it fails with `EBUSY` while a stuck process holds a
file, and it needs `CAP_SYS_ADMIN` in PID 1.

| Service | Deadline | Why |
|---|---|---|
| felixd | 135 s | felixd's worst case is about `2 s × 64 workloads + 2 s` = 130 s ([felixd-contract.md](../felixd-contract.md#stopping)), plus 5 s for the process to exit. |
| felix-broker | 30 s, proposed | Felix documents no stop bound. Open question. |
| felix-controlplane | 30 s, proposed | Same. |
| join, network, time, renewal helpers | 5 s each | They hold no state that must be written; a renewal cut short keeps the old certificate. |

With no platform budget the worst case from request to `reboot(2)` is the
deadline plus the 5 s kill wait of each phase with a running service, plus
the final steps: felixd 140, broker 35, control plane 35, join 10 (first
boot only), time and network 10, final 35, so 265 s.

| Platform | Budget B | Source |
|---|---|---|
| qemu in CI | none; the harness waits for power-off | ours |
| Each cloud target | measured before that target's first M2 run | open question |
| Bare metal | none, unless the operator's tooling sets one | |

### How shutdown shows Felix flushed

What the init can establish, in order:

1. Each Felix service exited on its own with status 0 after `SIGTERM`,
   before its deadline, rather than being killed.
2. No Felix process remains: the service's cgroup is empty.
3. `syncfs` on `$DATA` returned 0 after that.

Once a Felix process is gone, everything it wrote is in the kernel; Felix's
own [durability docs](https://github.com/GetFelix/felix/blob/v0.7.2/docs/durable-storage.md#durability-policies)
note that even `FsyncMode::None` data survives a process crash because the
page cache belongs to the kernel. Steps 2 and 3 move that to the device. So
the chain holds if and only if Felix, on `SIGTERM`, writes everything it has
acknowledged and closes its logs before exiting 0. Felix does not document
that today, so step 1 is evidence, not proof. Closing that gap needs a
Felix contract page like [felixd-contract.md](../felixd-contract.md); see
[Open questions](#open-questions).

The independent check is end to end. A test publisher writes records to a
Felix stream and keeps every acknowledged one; the harness requests power-off
while it is still publishing. After the next boot a consumer reads the stream
back, and the test fails if any acknowledged record is missing or the boot
doesn't call the shutdown `clean`. It is part of the formation test
(`scripts/formation_test.py`), on a storage machine of the production image,
whose brokers run with `FELIX_DURABLE_FSYNC_MODE = on_commit`; a stream with
`Periodic` fsync, the widest loss window, would test the chain harder, and
waits for a way to choose it per stream from `felixctl`. A check that only
looks for a torn tail would pass even with the sync skipped, because ext4
can drop unsynced appends without leaving one. Felix's own recovery plan
(`felixctl data inspect segments`, run from outside the VM on the powered-off
disk so the tool stays off the image, S1) is a second check that nothing
needed repair.

The shutdown record says whether every service exited on its own; each
service's `exited(status)` or `killed-at-deadline`, and the time taken, are
in the records before it (the tenth slice, under [Launchers](#launchers),
says why). On the next boot the init reads the
previous boot's records and reports `previous_shutdown`:

- `clean`: a shutdown record in which every service exited on its own,
  followed by `synced`.
- `forced`: a shutdown record, but a service was killed, a bound passed, or
  `synced` is missing.
- `unknown`: no shutdown record (power was lost). A torn last line counts as
  missing.

### Watchdog and panics

- If `/dev/watchdog` exists, the init sets `watchdog_s` (60 s; 10 to 3600)
  and pets it every 10 s, or every third of a shorter timeout, from the main
  loop, through shutdown, up to `reboot(2)`, and in boot from its own waits
  (see the eleventh slice under [Launchers](#launchers)). If the loop
  hangs, the machine resets. The kernel config builds in `softdog` as a
  fallback where there is no hardware watchdog (qemu has i6300esb). The
  watchdog proves the init's loop runs, nothing about services.
- The init is built with `panic = "abort"`. A panic hook writes the message
  to the console, then PID 1 ends with `_exit(134)`, the kernel panics
  ("Attempted to kill init! exitcode=0x00008600") and reboots after 10 s.
  Not an abort: the kernel drops a signal with no handler sent to init,
  its own `SIGABRT` included, so glibc's `abort` falls through to `hlt` and
  init dies of a general protection fault in libc. The fault test showed
  it; the reboot was the same, but the console read as two bugs. The code rules
  ([0005](../decisions/0005-rust-and-unsafe.md)) are what keep panics out.

### Console banner

When the console opens, before the first record, the init prints what it is
booting, in one line:

```text
ninelives  production 4fdc0fde32d3  linux 6.18.64  x86_64
```

The fields are `VARIANT_ID` and `BUILD_ID` from `/usr/lib/os-release`, and the
kernel release and machine from `uname`. A missing field prints `unknown`.
Each field is cut to a fixed length (12, 12, 24 and 8) and any byte that is not
printable ASCII becomes `?`, so the line is at most 78 columns and nothing
read from a file can put an escape code in it. It never starts with `ninelives-init`, so it cannot be
mistaken for a record. The boot test requires it exactly once, before the
first record ([image design](image.md#boot-test)).

On a colour console the name is Felix teal ("nine" bold) and the build id
amber ([brand](../brand/README.md#boot)). The colour codes go around those two
fields only, so with them taken out (`ESC [` digits and `;` then `m`) the line
is the plain one byte for byte; the boot test reads it that way. Colour needs
both: the console is a terminal (`isatty`), and `TERM` is set and not `dumb`.
Otherwise, on `/dev/kmsg`, a pipe in tests, or `TERM=dumb`, the line is plain
ASCII. The mark is not drawn on the console: the machine's consoles are serial,
many serial consoles cannot draw braille, and the boot splash shows the mark
on a screen.

`TERM` is the one thing the init reads from its environment. The kernel sets
it to `linux` for PID 1, and the command line can change it. It can only
turn the colour off; nothing else depends on it. In practice a serial console
is a terminal and the kernel always sets `TERM=linux`, so every serial
console gets the coloured line. A console that ignores colour codes shows a
few stray characters around the name and the build id, and the line still
reads. The image's command line is fixed and checked, so turning the colour
off for a target is a change to its command line in the build.

A panic in PID 1 panics the kernel, so the banner cannot panic or block:

- The banner is rendered into a fixed 3 KiB buffer that drops what does not
  fit. The rendering has no indexing, unwrap or unchecked arithmetic, which
  the crate's lints enforce.
- `os-release` is opened non-blocking, without following links, must be a
  regular file, and at most 4 KiB is read in at most 8 reads. Any error
  leaves the fields `unknown`.
- The console is non-blocking. What of the banner the console has no
  room for waits in the console's backlog with the records
  ([state reports](#state-reports)), and only what does not fit there is
  dropped. If only part of it went out, the next record starts on a new line, after `ESC [ 0 m` when the banner
  was in colour, so a cut inside an escape code cannot swallow the record's
  first letter or leave the console coloured.

### State reports

Records are JSON lines, one per state change, each with a format version,
`CLOCK_MONOTONIC` and wall time, and a boot id. Machine states: `booting`,
`up`, `degraded`, `emergency`, `stopping`. Service states: `starting`,
`running`, `exited`, `backoff`, `crash-looping`, `failed`, `stuck`,
`stopping`, `stopped`, `killed-at-deadline`, `restarting`.

| Where | When | Why |
|---|---|---|
| `/dev/console`, prefixed `ninelives-init ` | from the first instruction | The only channel before `/run` and `$DATA` exist, and what CI reads on the serial port. The `up` record is the ready line the CI `boot` job waits for. |
| `/run/ninelives/init/state.json` | after `/run` is mounted | A snapshot of current state, replaced with write-and-rename, readable by the diagnostics service (S11). Includes the longest main loop iteration so far. |
| `$DATA/init/records.jsonl` | after `$DATA` is mounted | The history that survives a reboot (S11). Two files of 4 MiB, rotated. Records from before the mount wait in a 1024-record ring. |

Decided with `state.json` ([#48](https://github.com/GetFelix/ninelives/issues/48)):
the snapshot is one JSON object, `{"v":1,"boot":…,"mono_ms":…,"wall_ms":…,"machine":…,"longest_iteration_us":…,"services":{"<name>":"<state>",…}}`,
with each service in the order its first record named it. The loop writes
it at the end of an iteration in which the machine's state, a service's
state, or the longest iteration by a whole millisecond changed, so a quiet
machine never rewrites it. An iteration is measured from the wakeup to the
last action, without the wait, and without the write of the snapshot
itself. The file is written as `state.json.new`, mode 0644, beneath an fd
of `/run/ninelives/init` with no links, `..` or mount crossings, then
renamed over `state.json`. `/run` is a tmpfs, so the write never waits for
a disk (I14). The directory is opened at the first iteration of the loop;
where step 5 made none, as in an emergency before it, there is no snapshot
and nothing is recorded. A failed write is recorded once on the console as
`state file` with its errno, and retried at the next iteration; the record
does not change the snapshot, since it is about the snapshot.

Each service's stdout and stderr go to `$DATA/init/output/<service>`, two
files of 16 MiB each, rotated, written by the init. Before `$DATA` is
mounted, output is held in a 64 KiB buffer per service. The kernel log,
read from the `/dev/kmsg` fd opened in boot step 8, is kept the same way in
`$DATA/init/output/kernel`, since no process can read it after the drop.
Service output never
goes to the console, because a busy service would drown the console that
shows why a boot failed. What the init shows for a service is a core
join's key fingerprint and an issuer's provisioning block, each read from
a file, not from its output
([below](#the-fingerprint-on-the-console)).

The console is opened non-blocking. When the console, the disk or a pipe
cannot keep up, the init drops what does not fit and counts it per sink, and
the next record that gets through carries the count. It always keeps
reading the pipes, because a Felix broker blocked on writing a log line is a
stalled log.

Decided with the image's users check ([#48](https://github.com/GetFelix/ninelives/issues/48)):
the console holds what it has no room for. A boot makes records faster
than a 115200 baud serial console takes them for a moment (the launchers,
the drop, and in the test image the fault hooks), more than the terminal's
own buffer holds, and the boot test saw `"dropped":8` hide a service's
`running` and `exited`. So a record or banner text the terminal returns
`EAGAIN` for waits, in order, in a 64 KiB backlog, and the main loop sends
it as the terminal drains: it writes what waits before each poll and after
each wakeup, and while anything waits the poll also wakes when the console
has room. A new record goes out only after what waits, so order holds.
Only a record that does not fit in the backlog is dropped and counted
(I16). A write that fails for any other reason clears the backlog and
counts its lines as dropped, so a broken console never holds records or
the loop. The loop still never waits on the console (I14); the one wait is
just before `reboot(2)`, when nothing else runs, for at most 1 s (about
11 KiB at 115200 baud) so the last records reach the console. The test
image's fault fire waits the same way, but for the whole backlog (about
5.7 s at that speed), since it follows the machine coming up at once and
the console can still be seconds behind the boot. 64 KiB is
several seconds of the console at that speed, far more than a boot's burst,
and is a fixed bound like the other holds.

A non-blocking write can still cost its writer time: a serial console
under qemu with KVM took about 20 µs a byte in CI before the write
returned, so a record cost PID 1 about 4.4 ms. When every test service
started and exited at once, 29 records in one round held the loop for
126 ms, and a child that exited early in that stretch stayed a zombie past
I2's 100 ms. So a round of the loop writes to the console for at most
20 ms (`backlog::ROUND_WRITES`), the flush before its next poll included,
and a terminal is written 256 bytes at a time, so the round overshoots by
at most one write. What is left waits in the backlog for the next round,
and since the poll also wakes when the console has room, a busy console
gives rounds that each reap and then write for 20 ms. `/dev/kmsg` has no
such bound: it takes each write as one message and refuses one over 1 KiB,
and it never polls as writable, so nothing may wait for it, and it is used
only where no console device is there to be slow. Before the loop's first
round, where nothing waits to be reaped, writes are not bounded, and the
wait before `reboot(2)` writes for its whole limit.

The init's records and output have their own project quota on `$DATA/init`.
The filesystem's reserved blocks belong to the init's uid (the `resuid`
mount option, [data partition design](data.md#the-filesystem)), so records still land when a service has filled
everything else, and the fill is visible.

Each console line is `ninelives-init `, then one JSON object on one line,
ASCII only (any other byte is escaped). Its fields come in a fixed order:
`v` (the format version, 1), `boot` (the kernel's boot id, `null` until
`/proc` is mounted), `mono_ms`, `wall_ms`, `machine`, then whichever of
`service`, `state`, `signal`, `action`, `step`, `result`, `error`, `code`,
`delay_ms`, `orphans_reaped`, `boot_count`, `bytes`, `files`, `fingerprint`, `line`, `block` and `dropped` apply (`bytes` and `files` only on the test image's usage records, Test plan). A service's record names
the service as `init.toml` does and gives its state; an exit carries `code`
or `signal`, a setup failure its `step` and `error`, a backoff `delay_ms`,
and an end with neither a `result` (`exited before ready`,
`start bound passed`, `run timeout passed`, `launcher lost`). When no
role-gated service can start (I24), a record gives the step `role` and the
reason as its `result` (`role file too large`, `role file not printable`,
`unknown role`, or why the file could not be read), before the machine's
`degraded` record. New fields
leave the format version at 1, since none changes the meaning of another. The panic hook's line carries only `v`, `mono_ms` and
`panic`. The ready line is the first that starts with
`ninelives-init {` and contains `"machine":"up"`:

```
ninelives-init {"v":1,"boot":"0f6c2a3e-6d3c-4c58-9c55-6a4b1f3e2d10","mono_ms":1234,"wall_ms":1763500000000,"machine":"up"}
```

None of this needs Felix, which is how state is reported before Felix is
up. Publishing records to Felix is M4.

#### The fingerprint on the console

In production a core join waits for an operator, who approves it at the
issuer only if the key fingerprint there matches the one on the machine's
console ([join design](join.md#the-exchange-with-the-issuer), "Core joins
wait for an operator"). The join's output goes to its file like any
service's, so while it waits the join also writes that one line to
`$DATA/join/fingerprint`, and the init shows it:

- After each run of the join that exits 75, while the machine is up, the
  worker thread reads `$DATA/join/fingerprint` as it reads `join/role`:
  beneath the `$DATA` fd, no links, non-blocking, a regular file, at most
  64 bytes.
- The file is shown only if it is exactly eight groups of four lowercase
  hex digits, one space apart, with at most a trailing newline. It is shown
  as a record for the join with the step `approval` and a `fingerprint`
  field, on the console and in the records file.
- Anything else is recorded with the step `approval` and a `result`
  (`fingerprint malformed`, `fingerprint not a regular file`,
  `fingerprint unreadable`), and nothing from the file is shown. No file
  means the run was retried for another reason, and nothing is recorded.
- Nothing else follows from it: the machine is not `degraded`, and the
  join is retried as its config says.

Decided: the init reads a fixed-form file instead of passing the join's
output to the console. The join is as hostile as any service (T71), and
this way the most it can put on the console is a wrong fingerprint. It
already holds this machine's keys, so that gains it nothing. Every retry
shows the line again, so an operator who opens the console late still
finds it.

#### A fixed role

An issuer machine has no join to write `$DATA/join/role`, so its image
says what it is: `machine.role = "issuer"`. With it:

- PID 1 never opens `$DATA/join/role`. The role is the config's from the
  first boot on, phase 0 loads the firewall for it (the launcher's scope
  byte 5, `issuer`), and phases 1 up run every service that lists it.
- `init check` requires every service to list exactly that role, and
  refuses a `first_boot` service, `join_env` and `renews`, since each
  waits on something only the join writes. The rule that a role-gated
  service must start after the join does not apply: there is no join, and
  the role is already known.
- Without `machine.role`, a service that lists `issuer` is refused, and
  `issuer` in `$DATA/join/role` is an unknown role: a join that wrote it
  starts nothing role-gated (I24), so a joined machine can never take the
  issuer's services.

Decided: the fixed role is the image's, not the data partition's. The
image is verified (S13) and the data partition is not, and an issuer's
role is set when its image is chosen, at the ceremony; nothing on the
machine should be able to turn a cluster machine into an issuer or the
reverse. Decided: `issuer` is not one of the joined roles, so a service
that lists core, storage and worker still runs on every joined machine
and never on an issuer, and the two kinds of config cannot share a
service by accident. Decided: only `issuer` can be fixed for now.
issuer.md's development image runs the issuer beside the join on
`core-dev`, which needs the join's role and the issuer's together; that is
decided with the development image.

An issuer's provisioning and serving services both act as `nl-issuer` on
`$DATA/issuer/` (issuer.md, the files table); `state_of` lets them
([Serving the provisioned state](#serving-the-provisioned-state)).

#### The config partition for provisioning

An issuer is provisioned, not joined: `nl-issuer provision` reads the
ceremony's request and later its answer from the config partition
([issuer design](issuer.md#provisioning-an-issuer)), and `nl-people
provision`, the People CA beside it, reads its own from a second
partition, `ninelives-people`
([issuer design](issuer.md#nl-people-beside-the-issuer)). Each service
names the file whose presence means it is done, `config_partition =
"issuer/registry"` and `config_partition = "people/config"`, and the
partition it holds, `partition_label = "ninelives-config"` (the default)
and `partition_label = "ninelives-people"`. The init treats each as it
treats the join:

- In step 4, with the data partition mounted, each service's
  `$DATA/<file>` is looked up beneath the `$DATA` fd with no links. Only
  when there is no such file is that service's partition opened, by its
  own GPT name, with the join's checks, and recorded the same way, the
  record naming the service it is for. Each partition is opened as if it
  were alone: one that is missing, has a duplicate name or fails a check
  is recorded under its service (`config partition: not found`, `two
  matches` and so on), that service gets no fd 3 and fails closed, and
  the other service's partition is opened as before.
- That service's launcher alone gets its partition, on fd 3, and passes
  it to every start; no launcher ever gets a partition by another
  service's label. PID 1 lets go of each holder's launcher once that
  service is done after exit 0, and its partition closes with it. A later
  boot finds the file and opens nothing for that service.
- Unlike the join, the service is not skipped once its file exists: it
  runs every boot, without fd 3, since provisioning is also what lets the
  long-running issuer start. So `nl-issuer provision` has to look for its
  registry before it reads fd 3, and an answer a power cut left on the
  partition after the registry was made stays there, which issuer.md's
  zeroing on a later run assumed it could reach
  ([issuer design](issuer.md#changes-this-design-needs-elsewhere)).

`init check` holds each to the join's shape: at most one such service for
each partition label, and none in a config that has a `first_boot`
service, so one partition has one holder; `once`; not in phase 0, which
is the firewall's; not the join itself; no `ambient`, `join_env` or
`console`; and a `state_dir`, with the file a plain relative path under
it. `partition_label` is allowed only on a `config_partition` service and
only with one of the provisioning partitions the init knows,
`ninelives-config` and `ninelives-people`, so no config can have boot open
the data partition, a root slot, the ESP or a compute image's
`ninelives-volumes` and `ninelives-volumes-sums` read and write and hand it
to a service. The volumes partition is found by its own name in boot step 5
and only ever written and mounted by PID 1 itself.

What the init cannot see is what a partition holds: PID 1 never reads one.
A ceremony that wrote the two partitions the wrong way round hands each
service the other's request; each refuses the other's magic by name
(`nl-issuer`: "the config partition holds nl-people's provisioning",
`nl-people`: "the partition holds the issuer's provisioning"), exits 78
without reading or zeroing it, and is retried, so the console shows both
exiting 78 and then `crash-looping`, and no block, and the reason is in
each service's output.

Decided: the file lies in the service's own `state_dir`. That directory is
the service's, under its own quota, so no other service can make or remove
the file to open or keep shut the one block device a service gets, and the
init's own directories are out of reach. The service could remove its own
file and get the partition again on the next boot, which is the join's
position with `join/role` too.

Decided: a config holds either a join or `config_partition` services, not
both. Two holders would mean two launchers with one block device, and
neither format can tell which service a partition was written for.
issuer.md's development image runs both on `core-dev`; how those two share
or split the partition is decided with that image.

Decided, for `nl-people`: a second partition with its own label for the
service that names it, not a shared one. One partition, one holder, as
before; the ceremony writes two. Turned down: two `config_partition`
services holding one partition in turn, each while its own file is absent,
which breaks the one-holder rule above and makes the ceremony come back
between the two; and `nl-issuer provision` passing `nl-people`'s public
files across through a directory the init shares between the two uids,
which keeps the keys apart but puts the public keys `nl-people` shows on
the console through `nl-issuer`, which could swap them. Decided: the
labels the init opens are a fixed list in the init, not any name a config
gives, because a GPT name is all that finds a partition, and the list is
what keeps the data partition and the root out of a service's reach.

#### Serving the provisioned state

Provisioning and serving are two services on an issuer: `nl-issuer
provision`, `once`, holding the config partition, and `nl-issuer serve`,
long-running, starting only once provisioning has exited 0. Both read and
write `$DATA/issuer/` as `nl-issuer` (issuer.md, the files table). The
serving service says so with `state_of = "<provisioning service>"`, and
`init check` allows it only like this:

- it names the `config_partition` service, and only one service names any
  one service;
- it runs at that service's uid and gid, on exactly its roles, and in a
  later phase, so PID 1 starts it only after provisioning has exited 0
  (I6);
- it is long-running, has no `state_dir` or `quota` of its own, and has
  no `config_partition`, `first_boot`, `renews`, `console`, `ambient` or
  `join_env`.

It is then the one service besides a renewal helper that shares a uid.
Its Landlock write list names `$DATA/<state_dir>` itself; the directory is
the provisioning service's, made 0700 at that uid, under its quota, and
its working directory is `/`.

Decided: one account for both, not two with shared group access. The
registry, the keys and the CAs are written by provisioning and read and
rewritten by the issuer for the life of the machine (rotation writes new
keys there), so a second uid would need group-writable key files, and a
key the group can write is a key either can replace. Decided: two
services, not one that provisions and then serves. Provisioning holds the
config partition and exits 75 to be retried while it waits; folding it
into the long-running issuer would give the partition to a service that
never exits, and the launcher could never let it go. Decided: the
sharing is named in the config, as `renews` is, rather than allowed for
any two services with the same `state_dir`, so a typo that gives two
services one uid is still refused.

#### Role variants

One init service has one `env`, one port list and one set of Landlock rules
on every role it runs on. When a program must run differently on two roles,
as Felix's broker does (internal-only on core, serving clients on storage:
[formation](formation.md#a-brokers-own-address)), the second form is a
role variant: `role_variant_of = "<service>"`. `init check` allows it only
like this:

- it names a service that is not itself a role variant, a renewal helper, a
  `state_of` service, the `first_boot` service or the `config_partition`
  one;
- it runs that service's `exec` under its `seccomp`, with its `kind` and
  `phase`, at its uid and gid;
- its roles meet neither the service's nor any other variant's of it, so no
  machine runs two of them, and a uid, a port and a credential directory
  are still one service's on any one machine;
- it has no `first_boot`, `config_partition`, `renews`, `state_of`,
  `console`, `children` or `ambient`.

What it shares: the account (it runs as the user named for the service,
and has none of its own), the credential directory, which the init makes
only for the service and the join writes under the service's name, and the
service's renewal helper, which renews the service, never a variant, and
runs on every role any of them runs on. A variant and its service may list
the same `listen` port, since only one of them is on a machine. What is its
own: `env`, `join_env`, the port lists, Landlock rules, `state_dir`,
`quota`, rlimits and cgroup limits. PID 1 needs nothing new for it: on a
role it is the one service of that name and uid that runs, and the packet
filter's ruleset for the role holds only its ports.

Decided: a variant, not one service with settings per role. Per-role
settings would put a choice into every field PID 1, the packet filter and
the image checks read; a variant is a whole service like any other, checked
by the same rules, and the only new thing is what it shares. Decided: the
same program and filter, kind and phase, because what the variant shares
is an account, and an account shared by two different programs would let
either rewrite what the other keeps. Decided: named in the config, as
`renews` and `state_of` are, so a typo that gives two services one uid is
still refused.

#### The provisioning block on the console

While `nl-issuer provision` waits for the ceremony's answer it exits 75,
and before each such exit it writes the block the ceremony needs, the
public keys, the one-time code and a fingerprint, to `block` in its
`state_dir` ([issuer design](issuer.md#provisioning-an-issuer));
`nl-people provision` does the same in its own. Their output goes to their
files like any service's, so the init shows each block as it shows the
join's fingerprint:

- After each run of a `config_partition` service that exits 75, while
  the machine is up, the worker thread reads `$DATA/<state_dir>/block` as
  it reads `join/role`: beneath the `$DATA` fd, no links, non-blocking, a
  regular file, at most 1 KiB. PID 1 has dropped to `init` by then, so
  that service's `state_dir` is made as `join` is, the service's with
  group init and setgid, 2750, and `nl-issuer` writes `block` 0640; its
  keys, request and registry are 0600, the issuer's alone. Decided after
  the issuer image's first boot, where a 0700 directory left PID 1 unable
  to look in and every read was `block unreadable`.
- The file is shown only in the exact form the program for that service's
  partition writes: the line `nl-issuer provisioning block v1` for the
  holder of `ninelives-config`, `nl-people provisioning block v1` for the
  holder of `ninelives-people`, and no other; one or more lines of base64url
  (`A`-`Z`, `a`-`z`, `0`-`9`, `-`, `_`, no `=`), each of 64 characters but
  the last, which has 1 to 64 and never leaves one character over a group
  of four; then `fingerprint ` and eight groups of four lowercase hex
  digits joined by `-`. Every line ends in a newline, the last included.
- It is shown as one record a line, in order, for that service with the
  step `provisioning`, a `line` field (1 for the header) and a `block`
  field with the line's text, on the console and in the records file.
- Anything else is recorded once with the step `provisioning` and a
  `result` (`block malformed`, `block not a regular file`, `block
  unreadable`), and nothing from the file is shown. No file records
  nothing. The machine is not `degraded` by it, and the service is retried
  as its config says.

Decided: the block is read from the service's own `state_dir`, not a fixed
path, so only that service's writes can appear under its name, and only
under its own partition's header, so neither service can put a block in
the other's form on the console. Decided: a
record a line, not one record for the block. A line of the block is at
most 64 characters, so each record stays short on a serial console and in
a photo of it, and the `line` field shows a record the console dropped
(I16) as a gap. The fingerprint line is the last, so a reader knows the
block is whole. As with the fingerprint, a hostile service can at worst put
a wrong block on the console, which the ceremony's check of the
fingerprint against its own reading refuses.

### Filters compiled at build time

Decided ([#272](https://github.com/GetFelix/ninelives/issues/272), its
second item): every filter the image loads is compiled when the image is
built, and PID 1, the launchers and the firewall service only read the
bytes back, check them and load them. What the image holds is then what
was reviewed and compared, and no compiler runs on a machine.

`init filters <init.toml> <dir>` compiles, from the image's own config:

| File in `/usr/lib/ninelives/filters/` | What it is | Loaded by |
|---|---|---|
| `own.bpf` | PID 1's own filter (`own_filter.rs`) | PID 1, step 6 of the drop |
| `launcher.bpf` | The prefix of every launcher's own filter: its start calls and `prlimit64` on pid 0 (`sandbox.rs`) | Each launcher, in front of its service's program |
| `service.bpf` | The prefix of every service's filter: the rules each service keeps (`service_filter.rs`) | Each launcher, in front of its service's program, for the child |
| `pool-launcher.bpf`, `slot-launcher.bpf` | The prefixes of a pool service's launcher and of a slot's launcher ([Child pools](#child-pools)), written only for a config with a pool | That launcher, in front of its program |
| `firewall-<scope>.batch` | The packet filter for that scope, one nfnetlink batch (`firewall.rs`, [firewall.md](firewall.md)) | The firewall service, for the scope PID 1 passes it |

A batch is written for every scope PID 1 can pass on a machine with that
config: the fixed role alone where `machine.role` fixes one, otherwise
`first-boot`, `core`, `storage` and `worker`. Only the programs depend
on the architecture, through the syscall numbers; the batches depend only
on the config.

The image build runs the init it installs on the config it installs
(`image_stage.py`), as the image check runs it for `init check`, and writes
each file 0444 with an origin and its SHA-256, so the inventory lists it,
the image check holds the root to it, and image-compare holds a rebuild to
the same bytes. The services' own programs are compiled at image build too,
by the image build itself; this section is about what the init used to
compile.

Before it loads one, each reader checks what it read. A program is read as
a service's is (from `/` with no symlink, a regular file of whole
instructions within `BPF_MAXINSNS`) and must use only the instructions the
init's compilers write: word loads inside `struct seccomp_data`, `jeq`,
`jset` and `ja`, and returns that allow or deny with `EKEYREJECTED`, never a
kill, a trap or another errno. Its jumps must land inside it; a prefix's may
also land just past its end, on the first instruction of the program
stacked after it, and no further. Each must also be the program its
reader expects, as its compiler always writes it
([#370](https://github.com/GetFelix/ninelives/issues/370)): the
architecture loaded and tested first, another architecture going to a
deny inside the file, a whole program ending in that deny, and every call
its compiler names (PID 1's list, a launcher's start calls and
`prlimit64` with what a pool's adds, the service prefix's rules) tested by
number. A launcher's prefix must also test none of the calls that only a
wider one does, a slot's being the widest. So a file cut
short, a lone allow, or one program in another's place fails. What each
allows beyond that is held by the image check, which runs the image's own
init's `init filters` on the image's own config again and requires the
files in the root to be exactly what it writes, byte for byte, and no
others. The test image's `probe-refused` runs under felixd's real profile
and requires a Unix socket, `mount` and `unshare` to fail with
`EKEYREJECTED` and a UDP socket to go through (`boot-test`, both
architectures), and the init's unit tests also run on aarch64
(`init-aarch64`), where the call numbers are aarch64's. A batch must be whole netlink messages
with consecutive sequence numbers, the batch's begin and end around nf_tables
messages of family `inet` that only make, delete, or add chains and rules to
table `ninelives`, each asking for an acknowledgement. A file that fails is
the step's failure with `EINVAL` for a program (PID 1 powers off; a
launcher is `up_failed`), and the firewall service exits 1.

Decided: the compilers stay in the binary, reached only from `init filters`
and `init firewall print`, which the image build and CI run, and never from
PID 1's boot or a launcher. Moving them to a second binary would take
little more off a machine than never calling them does, and would add a
build artifact to every image job, for about a thousand lines of code. Decided: the
prefixes stay prefixes, stacked at boot, rather than the image build
writing a whole launcher and service filter for every service. Stacking
is a copy of two checked arrays, and one file per prefix keeps the rules
every service keeps in one place to review. Decided: the checks are
structural, not a digest compiled into the init. The init would have to
carry the expected bytes, which is the compiler's output, so the digest
would only move the compiler; the image's integrity is the sealed root's,
and the check makes sure a wrong file cannot reach past what it is stacked
on or end a call in any way but the two the design allows.

`init firewall print <init.toml> <scope>` still prints a scope's ruleset as
text from the config, for review, with the same compiler `init filters`
uses.

### Child pools

Built: the config and its checks, the pool's cgroup tree and the slots'
directories, the slot launchers, the relay and its checks, and the test
image's pool, which `boot_image.py --services` runs. Decided in [0017](../decisions/0017-jailed-child-pools.md)
([#344](https://github.com/GetFelix/ninelives/issues/344)). The parts that
start children land only after [#272](https://github.com/GetFelix/ninelives/issues/272)'s
first two items (Felix, felixd and the join under their own profiles;
filters compiled at build time), which are both built
([Filters compiled at build time](#filters-compiled-at-build-time)); the
config and its checks need neither.

The tree, made as root in boot step 6 with every other group
(`init/src/cgroups.rs`), for a service with a pool:

| Group | Limits | Owned files |
|---|---|---|
| `<service>/` | the service's own plus the ceiling (`memory.max`, `pids.max`); `+cpu +memory +io +pids` passed down | `cgroup.procs` the service's, `cgroup.kill` the init's, as without a pool |
| `<service>/run/` | the service's own `memory.min`, `memory.low`, `memory.max` and `pids.max`, moved here from `<service>/` | as without a pool |
| `<service>/children/` | the ceiling: `cpu.weight`, `memory.max`, `pids.max`; every controller passed down | none: its limit files stay root's |
| `children/<slot>/` | none written; the service sets them before each start | `memory.max`, `cpu.max`, `io.max`, `pids.max` the service's; `cgroup.procs` the slot uid's |
| `children/<slot>/launcher/` | | `cgroup.procs` the init's |
| `children/<slot>/run/` | `memory.oom.group` 1 | `cgroup.procs` the slot uid's, `cgroup.kill` the service's |

A slot's `cpu.max` exists only when the kernel builds `CFS_BANDWIDTH`,
and its `io.max` only with `BLK_DEV_THROTTLING`; on a kernel without one,
the `chown` of that file in step 6 fails and the boot stops in
`emergency`, as for any group the init cannot set up. Decided: the image
check does not hold each image's pools against its kernel. Every image of
a target boots that target's one kernel, `kernel/policy.toml` requires
both options, and `scripts/tests/test_cgroup_kernel.py` ties every cgroup
file the init names to the options that make it exist, so a kernel without
one fails CI's kernel check before any image is built from it.

The slots' directories, made in boot step 5 when the pool sets
`state_quota`: `$DATA/children/` and `$DATA/children/<service>/`, root's
and 0755, then `$DATA/children/<service>/<slot>/`, the slot uid's with the
pool's group, 0700, each its own project with that quota.

How a child is started (`init/src/slot`, `init/src/relay.rs`):

- **Slot launchers.** Before its drop PID 1 forks one launcher per slot,
  before the service's own, and waits for each `up`; a slot that fails
  fails the service's launcher, and the slots forked so far are killed. A
  slot launcher joins `<slot>/launcher/`, drops as a service's launcher
  does to the slot's uid and the pool's group with no capability, and
  enters the pool's Landlock rules (with read and write on its slot's
  directory, if any) and the pool's program behind `slot-launcher.bpf`,
  which adds to a launcher's calls only `ppoll`, `fstat`, `getsockopt`,
  `fcntl`, `socketpair`, `waitid`, `getdents64`, `openat`, `unlinkat` and
  `lseek`. Its stdio is the service's output pipe, which each child
  inherits, and it writes one line there per start, refusal, exit and
  `reset`. A child can write the same text, so those lines are a log and
  nothing reads them as what happened; the replies on the pool socket
  are.
- **The service's side.** The service's launcher holds the slots'
  sockets, and gives each instance of its service a new `SOCK_SEQPACKET`
  pool socket as its stdin, fd 0, in place of `/dev/null`, sending `slots`
  on it first. A program takes fd 0 through its standard library, with no
  `unsafe`. Its own filter is `pool-launcher.bpf`: a launcher's calls
  and `ppoll`, `fstat`, `getsockopt`, `fcntl` and `socketpair`. The two
  `.bpf` files are written only for a config with a pool. A pool's service
  may have one Landlock write rule under `/sys/fs/cgroup`: exactly its own
  `children/` group, where ownership still leaves it only its slots'
  limit files and `run/cgroup.kill`.
- **The relay.** Messages are fixed layouts in one datagram of at most
  64 KiB (`relay.rs`). The service's launcher checks each `start` (slot in
  the pool and free, at most `args_max` printable arguments under 4 KiB,
  at most 16 fds, each of a kind the pool lists, by `fstat` and
  `SO_DOMAIN`) and passes it on; the slot's launcher checks it again
  against its own slot. A slot whose launcher ends, breaks the layout or
  answers out of turn is lost until the next boot, and a start in flight
  there is refused. A service that breaks the layout is cut off until its
  next start. A start in flight belongs to the instance that made it: a
  new instance never hears an earlier one's `started` or `refused`, whose
  ids are not its own. The slot stays busy after such a `started`, as
  `slots` said, and its `exited` goes to the new instance; after such a
  `refused` the slot is free with no exit to say so, and the new instance
  gets `slots` again. A service takes `slots` at any time as the busy set
  from then on. Every `reset` is answered: refused by the service's
  launcher for a busy, lost or unknown slot, for one sent with fds, or
  past four waiting in one slot; otherwise answered by the slot's
  launcher once the directory is empty, or refused `reset` with the errno
  when it will not empty, after which the slot is lost. A `start` sent
  after an emptied answer finds the directory empty.
- **The child.** Cloned with `clone3` into `<slot>/run/` at the pool's
  `oom_score_adj`, as the slot launcher's own child (no `CLONE_PARENT`, so
  it can reap it through the pidfd); signals reset; a new session; stderr a copy of stdout;
  the start's first fd on its stdin, fd 0, and the rest on 3 upward, in
  order (with none, stdin stays `/dev/null`), everything above
  close-on-exec;
  the pool's rlimits, hard and soft alike so it cannot raise its own; the pool's Landlock ruleset and its program behind
  the service prefix; then `execve` of the pool's program with the start's
  arguments and only the pool's `env`. A failure before `execve` comes
  back on a close-on-exec pipe as `refused` with the step's errno. When
  it exits, the slot's launcher kills whatever is left in `<slot>/run/`
  and waits for `populated 0`, killing again each second, through
  `run/cgroup.kill` and `run/cgroup.events`, which it opened while root;
  only then does `exited` go out and the slot become free, so nothing one
  tenant forked shares the uid with the next. `reset` empties the slot's
  directory, never following a link, and only while no child runs. It
  walks the tree one directory at a time with one fd, making each `0700`
  first, so no mode or depth a child leaves can keep the slot out of use.
- **Children go with their service.** A crash and restart of the service
  keep its children, which the new instance finds in `slots`. Once the
  service is stopped, has failed for good or has lost its launcher, PID 1
  writes each slot's `run/cgroup.kill`, opened while root before the
  drop: a service's own kill at its deadline reaches only its `run/`.
- **A child that confines itself.** The service prefix in front of the
  pool's program refuses none of `seccomp`, the `landlock_*` calls and
  `prctl`, so the pool's program decides. One for children that sandbox
  themselves at start, such as felixd's workers, allows `seccomp` with
  `SECCOMP_SET_MODE_FILTER` only, the three `landlock_*` calls, and
  `prctl` with `PR_SET_NO_NEW_PRIVS` and `PR_SET_NAME` only, all of which
  only narrow the child.

What `init check` holds a pool to (`init/src/config/pool.rs`):

- **Slots and uids.** `uids = { first, count }`, 1 to 256 slots, all
  within 65536 to 2^31 - 1: above every named user (whose ids are at most
  65533), past `nobody` and 65535, and clear of -1 to `setresuid` and of
  ids that read as negative. No two pools share a uid.
- **The group.** `gid` is 1 to 65533, the pool's own: not its service's,
  another service's, the init's or another pool's. `/etc/group` holds it
  as `<service>-pool`, and `/etc/passwd` holds no user among the pool's
  uids. `users.toml` has one `[[uid_range]]` per pool (`first`, `count`,
  `gid`, `service`, `requirement`) with the pool's numbers, no named user
  inside and no overlap, checked by the image check.
- **The service.** Only a long-running service with no ambient capability,
  and not the console's shell.
- **The child's program and profile.** `exec` and `seccomp` are plain
  absolute paths; `args_max` is 1 to 512; `env` follows a service's rules
  and nothing of the service's reaches a child; `fds` lists at most 16
  kinds, each once, from `block`, `char MAJOR:MINOR`, `unix`, `tun` and
  `file` (a regular file);
  `rlimits.core` is 0; `oom_score_adj` is -999 to 1000. No Landlock rule
  of any kind is at, under or above `/sys/fs/cgroup`, no write rule
  touches `/proc`, and devices are files under `/dev`. There is no
  `ambient` key. The image build compiles the pool's own profile with the
  services' (`image_seccomp.py`) and refuses one that allows `unshare`,
  `setns`, `mount` or another mount call.
- **The ceiling.** `memory_max` is a size, never `max`; `cpu_weight` is 1
  to 10000; `pids_max` is at least twice the number of slots, since each slot's launcher is a task under `children/` too.
- **Slot state.** `state_quota = "64M"` gives each slot a directory,
  `$DATA/children/<service>/<slot>/`, owned by the slot's uid, as an ext4
  project of its own with that quota, at least 1M. Without it a pool's
  slots have no state. `children` is a reserved state directory name.

A service may declare `[service.children]`: a uid range reserved in
`users.toml`, the pool's group, one program, the most arguments and fds a
start may pass, a fixed profile (seccomp, Landlock, rlimits,
`oom_score_adj`) and a ceiling. Before the drop PID 1 makes
`<service>/children/<slot>/{launcher,run}/` for every slot, with
`children/`'s limit files holding the ceiling and staying root's and each
slot's limit files the service's, and forks one slot launcher per slot at
that slot's uid, set up as a service's launcher is. The service asks its
own launcher, on one more socket, to start a child in a slot; the launcher
checks the slot, the arguments and every fd's kind, and the slot's launcher
clones the child into `<slot>/run/` with `CLONE_INTO_CGROUP`, applies the
pool's profile and execs the pool's program. No group is created and no
capability or uid is gained after the drop. Children are the service's to
stop (`<slot>/run/cgroup.kill`), survive a restart of their service, and are
taken by `<service>/`'s `cgroup.kill` at its shutdown deadline (I9).

When built, I3, I11 and I20 name the pool, and a new invariant says no
process runs at a pool uid outside its slot's `run/` group or runs any
program but the pool's.

### Implementation constraints

- One thread runs the event loop (`signalfd`, the pipes, `/dev/kmsg`, the
  launcher sockets, the power button, the request FIFO, each service's
  `cgroup.events`, a timeout from the nearest deadline). One worker thread
  runs the calls that can block in the kernel (`syncfs`, `sync`, `fsync`,
  and reading `$DATA/join/env`, `$DATA/join/role`, the join's fingerprint,
  the provisioning block and the previous boot's records), started after the launchers are forked and the signal mask is
  set.
- Deadlines use `CLOCK_MONOTONIC`. A clock step from time sync changes no
  decision.
- The decision logic is a pure state machine over events (signal, child
  exit, launcher message, timer, output, cgroup event) and returns actions.
  The system call layer executes them. This is what makes most invariants
  testable without a VM.
- `unsafe` lives in `mod sys` ([0005](../decisions/0005-rust-and-unsafe.md)):
  `clone3` and the child's setup, the seccomp loads, `capset`, and whatever
  rustix does not cover. Dependencies: rustix, libc for the signal mask
  and `signalfd` (rustix wraps neither), serde and toml for the config.
  Records are written by a small encoder of our own, so the panic hook can
  build one without the heap. Each dependency gets its sentence in the pull
  request that adds it.
- The binary is `no_main`. Rust's usual entry opens `/dev/null` on any of
  fds 0 to 2 that is closed and aborts if it cannot. The kernel opens the
  console on them from its built-in rootfs, so they are closed only on a
  machine with no console device; there our root has no `/dev/null` until
  PID 1 mounts `/dev`, and the abort would panic the kernel before the init
  ran. After the `/dev` attempt the init fills any closed one (the console,
  else `/dev/null`, else an `O_PATH` handle) so later descriptors never land
  on 0 to 2, and marks all three close-on-exec.

## Invariants

- **I1.** The init never calls `exit` and never returns from `main`. Its only
  way out is `reboot(2)`.
- **I2.** Every `SIGCHLD` the loop reads is followed in the same iteration by
  `waitpid` until no exited child is left, and no zombie child of PID 1 lives
  longer than 100 ms on a machine that is not overloaded.
- **I3.** Every service process runs, from its first instruction, in its
  service's `run` cgroup, with its configured uid and gid and exactly its
  `groups` as supplementary groups (none unless its config lists some), and
  from `execve` on with permitted, effective and
  ambient sets equal to its `ambient` list, `no_new_privs`, its Landlock
  ruleset with signal and socket scoping, and its seccomp filter. A child
  whose setup fails at any step never reaches `execve`.
- **I4.** At most one instance of a service exists. A new one starts only
  after the old one's `run` cgroup reports `populated 0`.
- **I5.** The n-th consecutive restart of a service waits within ±25% of
  `min(2^(n-1), 30)` seconds, and the count resets only after 60 s of
  continuous running.
- **I6.** No service in phase p starts before every long-running service in
  earlier phases has been started and every `once` service in them has
  exited 0.
- **I7.** After a stop request no service is started or restarted.
- **I8.** A service in phase p receives `SIGTERM` only once every service in
  later phases has exited or been killed, and no later than `latest(p)`.
- **I9.** A service is killed no earlier than its `stop_timeout_s` after its
  `SIGTERM` unless an earlier phase's `latest()` forces it, and the init
  reaches `reboot(2)` within the platform budget, or within 265 s without
  one.
- **I10.** `reboot(2)` follows a `syncfs` attempt on the `$DATA` fd opened at
  mount, made after every
  service cgroup was empty or reported stuck, except where a bound passed or
  no thread could be started to run it, either of which is recorded on the
  console first.
- **I11.** A service's environment contains exactly its `env` and its
  listed `join_env` names, and it inherits no file descriptor besides 0, 1
  and 2, with two exceptions, each the config partition as fd 3 ([step
  4](#boot-as-root)): the join on a first boot, and on an issuer the
  `config_partition` service until its file exists. A config has at most
  one of the two.
- **I12.** What the init runs, as whom, with what privilege, is decided only
  by the config on the read-only root. Nothing on `$DATA`, the command line,
  a signal, a launcher message or the request FIFO changes it. A missing or
  malformed config starts no service.
- **I13.** The init never opens a file under `$DATA/credentials/` or
  `$DATA/trust/`, and no record or output it writes contains a value from
  `join_env`.
- **I14.** No main loop iteration waits on the console, a service pipe or the
  data partition; the longest iteration stays under 100 ms. What does not fit
  is dropped and counted. The one wait on the console is at most 1 s just
  before `reboot(2)`, after the loop's last iteration.
- **I15.** The init's files on `$DATA` never exceed 8 MiB of records plus
  32 MiB of output per service, and no service writes more than its quota.
- **I16.** Every state change of the machine or a service produces one
  record on each sink, or is counted as dropped on that sink. Records that
  reach a sink are in order.
- **I17.** After the drop no process on the machine, PID 1 included, has a
  real, effective, saved or filesystem uid of 0. PID 1's permitted set is
  exactly `CAP_KILL` and `CAP_SYS_BOOT`, and its effective set is empty
  outside the two calls that use them. Each launcher and service holds only
  its `ambient` list. Securebits `NOROOT` and `NO_SETUID_FIXUP` are set and
  locked on every process, and PID 1's also `NO_CAP_AMBIENT_RAISE`.
- **I18.** No service starts unless every step of PID 1's drop and its
  launcher's drop succeeded.
- **I19.** After boot, no sysctl changes, and no root-owned file outside
  `/proc`, `/sys` and `/dev` is writable.
- **I20.** A launcher holds no fd but its socket, its service's pipe write
  ends, `/dev/null`, its `run/` directory, its own `oom_score_adj` and its
  Landlock ruleset (which it applies to each service before `execve`), and,
  for the join's launcher on a first boot only, or the `config_partition`
  service's launcher until its file exists, the config partition on fd 3
  until that service exits 0 ([step 4](#boot-as-root)), and
  runs under a seccomp filter and Landlock ruleset no wider than its
  service's plus the calls that start it. Its `oom_score_adj` is -1000
  between starts; every service's is its configured value.
- **I22.** No service can change another process's resource limits,
  priority, I/O priority or scheduling, its launcher's included.
- **I23.** Lost launchers reboot the machine at most 2 times in any 24
  hours of uptime summed across boots from the records, never by wall time,
  only for Felix, felixd and their renewal helpers, and only after the
  reboot's record is on disk. A torn or missing record that the count needs
  means no reboot. A launcher that exits during an ordered shutdown is never
  counted as lost.
- **I21.** Every exit of a service's main process is attributed to that
  service, never counted as an orphan, and no start stays unresolved longer
  than 10 s.
- **I24.** No role-gated service starts before PID 1 has read a valid role
  from `$DATA/join/role`, and on first boot not before the join has exited
  0. A missing or invalid role starts no role-gated service and never
  causes a reboot. On a machine whose image fixes its role
  (`machine.role`), the role is the config's and the file is never read.
- **I25.** Nothing that needs a capability is forked from PID 1 after its drop.
  Every launcher is forked in step 9, before the drop, and is never re-forked
  (a lost launcher is not replaced). PID 1's securebits, which include
  `NO_CAP_AMBIENT_RAISE`, its bounding set of `CAP_KILL` and `CAP_SYS_BOOT`
  and `no_new_privs` are inherited by anything it forks later, and such a
  child could not be given any other capability.

## Failure modes

PID 1 exiting panics the kernel, which reboots after 10 s. The rows marked
"no" end that way or in a reset; every other row leaves the init running.

| Failure | Detection | Action | Survivable |
|---|---|---|---|
| A service crashes or exits | `SIGCHLD`, `waitpid` | Kill its `run` cgroup, restart with backoff; `crash-looping` after 5 | yes |
| A service hangs without exiting | Not detected | Nothing until a stop request (non-goal: health checks). felixd's leases still expire elsewhere if it stops renewing. | yes |
| A service ignores `SIGTERM` | Deadline or `latest()` passes | `cgroup.kill`, recorded as `killed-at-deadline`, shutdown continues | yes |
| A service process stuck in uninterruptible sleep | cgroup populated 5 s after kill | `stuck`; restart waits; at shutdown, recorded and `reboot(2)` ends it | yes |
| A service leaves a daemon or forks a bomb | `cgroup.events`; `pids.max` | Contained by `pids.max`; all of it killed with the main process | yes |
| A service floods its output | Rotation and drop counters | Rotated, then dropped and counted; the service never blocks | yes |
| A service exhausts memory | `memory.max`, `memory.oom.group` on `run/` | The kernel kills the whole service, never the launcher, and the service restarts | yes |
| A service fills the disk | Its project quota | It gets `EDQUOT`; Felix and the init's records keep their space | yes |
| A Felix, felixd or renewal launcher dies | `SIGCHLD`, socket end of file | `degraded` at once, the service keeps running; when it next needs a start, ordered shutdown and reboot. A third loss within 24 h of summed uptime, a torn or missing record the count needs, or a failed record write: `failed`, `degraded`, no reboot | no, rebooted on purpose; yes once the limit is reached |
| Any other launcher dies | `SIGCHLD`, socket end of file | `launcher lost`, machine `degraded`; a running instance is left to run and still stopped at shutdown; `failed` and no restart until reboot | yes, without that service |
| A service tries to kill or starve its launcher with `prlimit64`, `setpriority`, `ioprio_set` or `sched_set*` | Its seccomp filter | Refused: each is allowed only on the caller itself | yes |
| A launcher sends a malformed or unexpected message, a wrong pidfd or extra fds | Bounded sizes, fixed layouts, generation numbers, one pidfd checked with `waitid` and against that service's `run/cgroup.procs`, any other fd closed | Ignored and recorded; the service's state follows the kernel's `SIGCHLD` and `cgroup.events`, not the message | yes |
| A launcher never answers a `start` | 10 s bound | `cgroup.kill` on `run/`, retried with backoff | yes |
| A permanent setup error (binary, Landlock, seccomp, ambient raise) | `setup_failed` | `failed`, machine `degraded`, others keep running | yes |
| A transient start error (`EAGAIN`, `ENOMEM`) | `setup_failed` or `clone3` error | Retried with backoff | yes |
| felixd starts before Felix answers | felixd exits 1 | Ordinary restart with backoff | yes |
| The join never succeeds | Non-zero exits or `run_timeout_s` | Retried forever with backoff; role services never start; reported | yes |
| `$DATA/join/role` missing or invalid when the role is needed (after the join exits 0, or on a later boot) | Read on the worker thread, checks as in the hostile-file row, role not in the config | No role-gated service starts; reason recorded; `degraded`; no reboot and no rerun of the join in this boot | yes, without role services |
| The packet filter loader fails or times out | Exit status, 30 s bound | `emergency`, as below: nothing runs without the S7 ruleset | yes, does nothing else |
| A fixed early mount fails | `mount` error | `emergency`: the drop still happens, no service starts, the error repeats on the console every 30 s, stop requests and reaping still work | yes, does nothing else |
| Config missing, unreadable or malformed | Read or parse error | Fail closed: `emergency`, as above. Never a default config. | yes, does nothing else |
| **Any step of PID 1's drop fails** | The call's error | No `start` is ever sent. PID 1 kills every launcher, reports the step and errno on the console, `syncfs`s `$DATA` and powers off. Staying up is not an option, because S24 forbids a running machine with a root PID 1; power off rather than reboot because a broken drop would fail again. | no, powered off on purpose |
| A launcher's drop fails | It exits before its socket is ready | As a lost launcher: a rate-limited reboot for Felix, felixd and renewal helpers, otherwise that service `failed`, machine `degraded` | depends on the service |
| Data partition missing, duplicated or unmountable | Not found within `data_wait_s`, two matches, `mount` error | `degraded`: firewall, time and network run, nothing else; never formatted; no retry, a reboot retries | yes |
| Data partition full despite quotas | Write errors | Dropped and counted on the console | yes |
| Console blocked or absent | `EAGAIN`, open failure | Held in order in a 64 KiB backlog and sent as the console drains; what does not fit is dropped and counted; `/dev/kmsg`, opened in boot step 8, used if the console cannot be opened | yes |
| Disk hangs during shutdown | `syncfs` bound passes | Recorded on the console, `reboot(2)` anyway; `previous_shutdown` reads `forced` | yes |
| No thread can be started to run the sync (the worker is gone and one more spawn fails) | The spawn's error | The sync is not run on the loop's thread, where it could block without bound. A `sync` record with `"result":"not run"` and the error goes out, then `reboot(2)`; `previous_shutdown` reads `forced` | yes |
| Power cut during shutdown | Next boot reads `previous_shutdown: unknown` | Felix recovers as after any crash | yes (the next boot) |
| Platform cuts power before the budget we assumed | Same as a power cut | Same; the budget table is wrong and is fixed | yes (the next boot) |
| Clock stepped by time sync | Not needed | Deadlines are monotonic | yes |
| The init's loop hangs (a bug) | Watchdog not petted | Hardware or softdog reset after 60 s | no, reset |
| The init panics | Panic hook | Message on the console, `_exit(134)`, kernel panic, reboot after 10 s | no |
| An allocation in the init fails | Rust aborts | As a panic. The init's memory is bounded by its fixed buffers, and the kernel never OOM-kills PID 1. | no |
| Kernel oops | `oops=panic` | Reboot after 10 s | no |
| Hostile `$DATA/join/env` or `$DATA/join/role`: unknown names, `LD_PRELOAD`, huge file, binary bytes, a symlink, a FIFO or device | Opened on the worker thread with `O_NONBLOCK \| O_NOFOLLOW`, beneath the `$DATA` fd; `fstat` must show a regular file of at most 4 KiB; per-service allowlist, value checks | Values must be printable ASCII under 1 KiB; `LD_*` and `GLIBC_TUNABLES` are refused even if listed; anything else rejects the whole file, the service does not start, `degraded` | yes |
| Hostile symlink planted in a state directory | Not followed: the init opens only the directory itself, beneath root-owned parents, without following links | Nothing outside is touched | yes |
| A service signals or ptraces PID 1, its launcher or another service | Kernel permission checks, Landlock scoping, `ptrace_scope = 3`, non-dumpable launchers and PID 1 | Refused | yes |
| A service writes the request FIFO | File permissions | Refused: not in `nl-stop` | yes |
| A service writes another service's restart FIFO | File permissions | Refused: not in that service's group | yes |
| A service or its renewal helper floods its own restart FIFO | Bounded reads per wakeup | One restart a minute at most; an ignored request recorded once a minute | yes |
| A restart FIFO fails, or step 8 cannot open it | `poll` error, or the open's errno | Recorded (`restart fifo`), dropped; its service loads new files at its next start | yes |
| A service tries to leave `run/`, join its launcher's group or change a limit | File ownership and the no-internal-process rule | Refused | yes |
| A service changes its directory's project id or clears project inheritance (`chattr -P`) to escape its quota | Its seccomp filter, and project 0's quota | `FS_IOC_SETFLAGS` and `FS_IOC_FSSETXATTR` are refused in every service's filter; a file that reached project 0 anyway is bounded by its quota | yes |
| PID 1, compromised, tries `setresuid(0)`, `mount` or a sysctl write | No capability, its own seccomp filter, read-only `/proc/sys` | Refused | yes |
| Hostile words on the kernel command line | Ignored | The init reads neither `argv` nor its environment as PID 1 | yes |
| A disk attached later, or a second disk, with a partition named `ninelives-data` | Only the root's disk is searched, only before the drop | Never mounted | yes |
| Malformed input events | Fixed-size reads, type and code check | Ignored | yes |
| The clock is changed outside the policy: a step over 60 s before the first sync once a service holding a certificate runs, steps adding up to over 1 s in an hour after it, or a rate over 1000 ppm off the raw clock across an hour | `timerfd` cancel-on-set, hourly clock comparison | Recorded as `clock`, then as a lost Felix launcher: ordered shutdown and reboot, rate limited; at the limit, time service `failed`, machine `degraded` | no, rebooted on purpose; yes once the limit is reached |
| A lease asks for anything outside one interface's address, default route, on-link static routes, MTU and DNS | The applier's lease check | Refused and recorded; the previous lease stays | yes |
| No power button found at boot, or opening `/dev/input` fails | Boot record `power button`: `none found` or the errno | Boot goes on; a platform stop is then a hard power cut, as without the button | yes |
| The power button device errors or hangs up | `poll` or `read` error | Leaves the poll set, recorded once as `device lost`; the rest as with no button | yes |
| A keyboard or virtual device reports `KEY_POWER` | `EVIOCGID` bus type | Not watched: only a host-bus device present at boot is the button | yes |

## Security

The threat model ([#56](https://github.com/GetFelix/ninelives/issues/56)) is
not written yet. This section states what it assumes, and each assumption
is listed under [Open questions](#open-questions). A NineLives machine is a
node in a cluster, so one compromised machine is a foothold into it, and one
compromised service must stay one compromised service.

**Prior art.** The closest model for the service rules is ChromeOS's
[sandboxing guide](https://www.chromium.org/chromium-os/developer-library/guides/development/sandboxing/):
a uid per service, the fewest capabilities, `no_new_privs`, seccomp, and a
test that enforces them. No OS we surveyed runs its host PID 1 without
root, so this design has no direct precedent to lean on.

### What the init runs as and can reach

uid 0 only until the drop ([Privilege](#privilege)), then its own uid with
`CAP_KILL` and `CAP_SYS_BOOT` permitted and nothing effective except around
their one call. No process on the machine is root after that (I17, S24).
PID 1 opens no socket to anything but its launchers, listens on nothing and
makes no network connection.

### Every input it reads

| Input | Who can write it | Validation |
|---|---|---|
| `/usr/lib/ninelives/init.toml` | The image build only. The root is read-only (S3), and dm-verity checked by the kernel (S13), against a signed kernel image from M3. | Parsed before the drop, when no service has run; unknown keys rejected, size capped, checked at image build. Missing or malformed: fail closed. |
| Kernel command line, `argv`, environment | The bootloader; signed from M3 | Ignored as PID 1, except `TERM`, which can only turn the [console banner](#console-banner)'s colour off. `panic=` and `oops=` are the kernel's. |
| Signals | The kernel; nobody else after the drop | Four signals, three meanings, all of them stop or reap. |
| Child exit status | The kernel, from `waitpid` | A pid that is not a service's main process or a launcher is an orphan, reaped and counted. |
| Launcher sockets | A launcher, at its service's uid, so hostile if that service is | `SOCK_SEQPACKET`, messages of at most 8 KiB with a fixed layout per type, a truncated message or control data refused, generation-checked; at most one fd, a pidfd checked with `waitid` and against that service's `run/cgroup.procs`, any other fd closed; a 10 s bound per start. State follows the kernel's events, so a lying launcher can only fail its own service. |
| Service stdout and stderr | The service, hostile by assumption | Non-blocking pipes read into fixed buffers; opaque bytes stored, size bounded, never parsed or acted on. |
| `/usr/lib/os-release` | The image build only, on the verity root | Read once, before the drop, for the [console banner](#console-banner): `O_NONBLOCK \| O_NOFOLLOW`, then `fstat`, which must show a regular file; at most 4 KiB in at most 8 reads. Any error prints `unknown`. Only `VARIANT_ID` and `BUILD_ID` are used, cut to 12 bytes each, every byte that is not printable ASCII shown as `?`. |
| `/dev/kmsg` | The kernel, including messages a service can trigger | Read non-blocking into fixed buffers; stored as opaque bytes, size bounded, never parsed or acted on. |
| `/sys/class/block/*/uevent` | The kernel, from partition tables anyone with the disk can write | Only `PARTNAME` on the root's disk, exact match, duplicates refused, before the drop only. |
| `cgroup.events` | The kernel | Only `populated`. |
| Power button input devices | The kernel, from the platform | Fixed-size events, only `KEY_POWER` press. |
| `/run/ninelives/init/request` | The init and `nl-stop` (empty in production; the development image's console shell) | Opened once at boot, read-write so it never hangs up, non-blocking, beneath `/run` with no links; at most 4 reads of 64 bytes a wakeup; only `r` and `p` count, the rest is ignored, and one wakeup's requests count once, power off winning. |
| `$DATA/join/env`, `$DATA/join/role` | The join, on first boot only | Read after the drop on the worker thread, through group `init` from the setgid directory: `O_NONBLOCK \| O_NOFOLLOW` beneath the `$DATA` fd, then `fstat`, which must show a regular file of at most 4 KiB, so a planted FIFO cannot block the open. Allowlisted, see the failure table. An unknown role starts no role service. |
| `$DATA/join/fingerprint` | The join, while a core join waits for an operator | Read after each run of the join that exits 75, the same way as `join/role`, at most 64 bytes. Shown only in its exact form ([The fingerprint on the console](#the-fingerprint-on-the-console)); anything else is recorded as malformed and never shown. |
| `$DATA/<state_dir>/block` | The `config_partition` service, while an issuer waits for its ceremony | Read after each run of that service that exits 75, the same way as `join/role`, at most 1 KiB. Shown only in its exact form, a record a line ([The provisioning block on the console](#the-provisioning-block-on-the-console)); anything else is recorded as malformed and never shown. |
| `$DATA/<file>` of `config_partition` | The `config_partition` service | Looked up before the drop, beneath the `$DATA` fd with no links; only "no such file" opens the config partition ([step 4](#boot-as-root)). Never read. |
| `$DATA/init/records.jsonl` (previous boot) | Only the init | Read after the drop, to report `previous_shutdown`; a line that does not parse counts as missing. |
| Directory entries on `$DATA` | Earlier boots' services, inside their own directories only | Opened before the drop beneath root-owned parents with `RESOLVE_NO_SYMLINKS \| RESOLVE_BENEATH \| RESOLVE_NO_XDEV`. |

### Config integrity

What runs, as whom and with what privilege comes only from the image (I12).
`$DATA/join/env` and `$DATA/join/role` are the only inputs from writable
state, and they are data, not config: they choose which of the image's role
lists applies and supply values for names the image already chose, for the
services the image named. They cannot add a service, change a uid, a
capability, a filter or a path. A compromised join could point felixd at
hostile brokers, but it could do that anyway through the credentials it
writes; the init adds no new power. Removing even this path needs felixd to
read these settings from a file itself, which 0.1.0 does not do.

### What each service keeps

These are the per-service capabilities S6 lists. A launcher holds the same
set as its service, in permitted and inheritable only.

| Service | uid | Capabilities | Why |
|---|---|---|---|
| firewall | own | `CAP_NET_ADMIN`, ambient, during early boot only | Loading the packet filter needs it. It runs once, before the drop, and exits before any other service starts. |
| time (chronyd) | `time` | `CAP_SYS_TIME`, ambient | Setting the clock has no unprivileged path. chronyd's `-U` lets it start non-root. Its one source, the hypervisor's clock `/dev/ptp0`, is its group's, read-only, from boot step 5. |
| time-host (`init host-clock`) | `time-host` | `CAP_SYS_TIME`, ambient | Marking the clock synchronized is a write to the kernel's clock state (`adjtimex`), which has no unprivileged path. Never runs beside chronyd. |
| net-bridge (compute image) | `net-bridge` | `CAP_NET_ADMIN`, ambient | Making bridges, VLANs, the tunnel's port and taps, and their forwarding entries, has no unprivileged path. It opens `/dev/net/tun` as its gid's (`group_devices`), holds no other capability, takes nothing from the join, and makes no IPv4 or IPv6 socket (its seccomp profile). |
| network-parse, the DHCP parser | `network-parse` (912) | none | It handles packets from the network, so it holds nothing. `init check` holds its `--caller`, the one uid it answers, to the applier's uid. |
| network, the DHCP applier | `network` (911) | `CAP_NET_ADMIN`, ambient; `CAP_NET_RAW` only until it has opened one packet socket per NIC, then dropped by the applier itself | Configuring addresses and routes needs `CAP_NET_ADMIN`, and sending before there is an address needs a packet socket. It keeps its packet sockets rather than passing them to the parser (network.md), and binds no port, so it needs no `CAP_NET_BIND_SERVICE`. |
| join | `nl-join` | none | |
| renewal helpers | the service's own | none | They connect out with the service's current certificate and write its credential directory. |
| felix-controlplane, felix-broker | own each | none | Their ports are above 1024. |
| felixd | own | none | [felixd-contract.md](../felixd-contract.md#running-it): needs no root and no capabilities. |

`CAP_NET_ADMIN` in the DHCP applier is the broadest grant on a running
machine, and with it a process could rewrite the packet filter. What it and
the time client's `CAP_SYS_TIME` can still do is bounded in
[Bounding the clock and the network helpers](#bounding-the-clock-and-the-network-helpers). Its seccomp
filter (`images/seccomp/network.toml`) allows `socket` only for
`AF_NETLINK` with `NETLINK_ROUTE`, `AF_UNIX` for its connection to the
parser, and `AF_PACKET`, which fails without `CAP_NET_RAW` once that is
dropped; it allows only the `SOL_SOCKET` options it sets and
`PACKET_AUXDATA`, so it cannot open `NETLINK_NETFILTER` or set an xtables
option, and it reads only the parser's fixed-format messages, never a
packet. The parser's (`images/seccomp/network-parse.toml`) allows one Unix
socket and no other family. [network.md](network.md) answers how the
client splits. No service gets
`CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_SYS_MODULE`, `CAP_DAC_OVERRIDE`,
`CAP_SETUID`, `CAP_SETGID` or `CAP_CHOWN`. Every service also gets
`no_new_privs`, its seccomp filter, its Landlock ruleset with signal and
socket scoping, its cgroup limits and quota, `/proc` with
`hidepid=invisible`, and a read-only root (S6). io_uring, which bypasses
seccomp, is compiled out of the kernel. The image has no setuid or setgid
file and no file capabilities, and the image build fails if one appears
(S24).

### Service profiles

Each program a service runs has its own seccomp profile in
[`images/seccomp/`](../../images/seccomp/): `felix-controlplane`,
`felix-broker`, `felixd`, `join`, `renew`, `tpm`, `form`, `credentials` and the
compute image's services' so far
([#272](https://github.com/GetFelix/ninelives/issues/272)). A profile lists
the calls the program may make by name, a few with conditions on their
arguments, and says for each group where the calls come from.
`scripts/image_seccomp.py` compiles every profile a variant's services name
into `/usr/lib/ninelives/seccomp/NAME.bpf` for the build's architecture,
with the numbers in `images/seccomp/syscalls.toml`. That table is generated
from linux-raw-sys 0.12.1, the version the init's rustix pins, and an init
unit test checks every number a profile uses against the libc crate on the
machine's own architecture. The program loads the call's number, tests it
against each allowed call in the profile's order (the busiest first),
returns `SECCOMP_RET_ALLOW` for a call allowed outright, jumps to its checks
for a conditional one, and ends in `SECCOMP_RET_ERRNO` with `EKEYREJECTED`.
The build refuses a program with any other return, a jump out of the
program or more than 3584 instructions. The launcher's fixed rules go in
front of it as before.

Because those programs are assembled by hand, jump offsets included, a
script test holds each one against libseccomp's program for the same
profile ([#271](https://github.com/GetFelix/ninelives/issues/271),
`scripts/tests/test_seccomp_libseccomp.py`). It builds libseccomp's with
one masked-equal rule per combination of allowed values, through the
system's `libseccomp.so.2` and ctypes, and runs both through one classic
BPF interpreter for every number in the architecture's table and a few
past it, and for each conditional call with each allowed value, its
neighbours, another high word and the bits outside the mask set. Every
verdict must match, on both architectures, and libseccomp's number for each
call by name must equal `syscalls.toml`'s. Each conditional call, and one unlisted
number, also runs with every call's allowed arguments and every call's
breaking values laid over them, since a jump that leaves one call's checks
lands in the next call's. Tests break a program on purpose (the first
call's test, the last test before the default deny, a false jump inside a
call's checks, a changed value) and each must be caught. CI's python job requires libseccomp to load. The launcher's fixed
rules and PID 1's own filter are the init's to compare once they are
compiled at build time (#366).

How they were made: Felix v0.8.0-preview.4 and felixd v0.2.0-preview.2 ran
on Debian 13's glibc as three machines in one network namespace, through
`smoke_cluster.py`'s own run (form the Raft group, finalize, submit the
counter, a producer, kill the lease holder's machine, takeover, `felixd
check`, stop), each process under `strace -f` and its smoke uid. The list
is what they called, plus what reading their dependencies shows a short
run does not reach (each such rule says so). Then the same run was
repeated with every process under its compiled program and the Landlock
ruleset below, applied by a small loader in place of the launcher: it
passed the same way and no call returned `EKEYREJECTED`. The join's was
recorded as far as a run gets without an issuer, a TLS handshake the
server's certificate fails, and the rest is from `join/src/data.rs` and
`sys.rs`.

`nl-renew` and `nl-tpm` were recorded whole, and the join again, as root
and the helper's uid on Ubuntu 24.04's glibc 2.39 (x86_64), not in an
image: the issuer crate's own serving code on loopback, a real `nl-join`
run against it from a config partition on a loop device, then `nl-renew
felixd` renewing for real (its install cut short at a rename by strace's
fault injection and resumed at the next start, not yet due, no issuer, no
`nl-tpm` socket, bad arguments), and `nl-tpm` loading a cluster key made
on swtpm, with `/dev/tpmrm0` a pty whose commands went to that swtpm, and
signing for an attested `nl-renew` while a stranger's uid was refused. To
make the renewal due, that issuer back-dated its certificates by 13.5
hours, and it trusted the cluster intermediate for clients as well as the
root, since `nl-renew` then presented its leaf without the intermediate and
the issuer's client roots are the three CA roots alone. That renewal bug is
fixed since (#524: the helper presents the leaf and its intermediate), and
the calls it makes are the same. Then each ran again under its
compiled program, loaded by a small loader in front of `execve`: the join
joined, the helper renewed, `nl-tpm` signed, and the only call refused was
`sched_getaffinity` (below).

`nl-form` was recorded the same way, against a fake bootstrap listener on
loopback that checks the token and answers as Felix 0.8.1 does: two 503s
then a 200, a start that finds its record, a 409, a 401, nothing listening
(cut short in its wait), a member that is not founding, a missing `$DATA`
and bad arguments. Each then ran again under the compiled program with the
same results, and again the only call refused was `sched_getaffinity`.

| Program | Calls, x86_64 / aarch64 | With conditions |
|---|---|---|
| felix-controlplane | 82 / 74 | `socket` IPv4 and IPv6 only; `socketpair` Unix only; `ioctl` `FIONBIO` only; `prctl` `PR_SET_NAME` and `PR_SET_VMA` |
| felix-broker | 91 / 82 | as the control plane, and `PR_SET_THP_DISABLE` (mimalloc) |
| felixd | 72 / 67 | as the control plane, and `PR_SET_DUMPABLE` for felixd#379 |
| join | 62 / 58 | `socket` IPv4 or IPv6 and `SOCK_STREAM` only; `pwrite64` and `fdatasync` on fd 3 only; `ioctl` `FIONBIO` only; `prctl` `PR_GET_AUXV` only; `clock_adjtime` on `CLOCK_REALTIME` only |
| renew | 57 / 53 | `socket` Unix, IPv4 or IPv6 and `SOCK_STREAM` only; `setsockopt` the two timeouts and `TCP_NODELAY` only; `getsockopt` `SO_ERROR` only; `ioctl` `FIONBIO` only; `clock_adjtime` on `CLOCK_REALTIME` only |
| tpm | 53 / 47 | `socket` Unix and `SOCK_STREAM` only; `getsockopt` `SO_PEERCRED` only; `setsockopt` the two timeouts only; `ioctl` `FIONBIO` only; `futex` `FUTEX_WAIT_BITSET_PRIVATE` only (`thread::park`) |
| form | 52 / 48 | `socket` IPv4 and `SOCK_STREAM` only; `setsockopt` the two timeouts only; `getsockopt` `SO_ERROR` only; `ioctl` `FIONBIO` only |

Decided:

- **One profile per program**, not per service. The test image's smoke
  services name the programs a production service will, so CI's `smoke`
  job runs Felix and felixd under their real profiles.
- **`clone3` is allowed without conditions** in the three long-running
  programs. glibc's `pthread_create` calls it, and with `EKEYREJECTED`
  rather than `ENOSYS` glibc does not fall back to `clone`, whose flags a
  filter could read. So a profile cannot tell a thread from a process.
  `clone` itself is refused, and so are `wait4`, `waitid`, `dup2`, `dup3`,
  `kill` and the pidfd calls, which a program needs to start and manage
  another. The join gets neither.
- **`execve` is in every profile**, since the launcher's own `execve`
  passes through the service's program. Landlock's execute rules decide
  what may run.
- **Both architectures from one list.** A profile names x86_64's older
  calls and aarch64's `*at` forms side by side (`open` and `openat`, `poll`
  and `ppoll`); the build leaves out what an architecture lacks and fails
  on a name neither has. Felix publishes no aarch64 server, so the aarch64
  test image runs the Felix services idle under these programs, which
  covers `init probe planted`'s start, not Felix.
- **`clock_gettime` and `gettimeofday` are allowed** though the vDSO
  answers them, because a clock source without vDSO support, as under TCG
  in CI, makes them real calls.
- **The join's `pread64` takes any fd.** join.md asked for fd 3 only, but
  the dynamic loader reads its libraries with `pread64` after the filter
  is loaded. `pwrite64` and `fdatasync` stay on fd 3. Its `ioctl` is
  `FIONBIO` only, which std's `connect_timeout` uses to connect with a
  deadline.
- **The clock's state is `clock_adjtime`.** The join and the helper read
  it with libc's `adjtimex`, which glibc makes as `clock_adjtime` on
  `CLOCK_REALTIME`, so that call is allowed on that clock alone and
  `adjtimex` not at all. The join's profile first listed `adjtimex`, and
  under it the join waited for the clock for good.
- **`sched_getaffinity` is refused.** glibc's `pthread_getattr_np`, which
  std calls at start for the main thread's stack guard, reads
  `/proc/self/maps` and then asks the affinity. The join, the helper and
  `nl-tpm` have no `/proc` in Landlock, so glibc stops at the first, and
  std goes on without the guard's bounds when either fails, as the runs
  under the programs showed.

The smoke services' Landlock rulesets are narrowed to match:

| | read | execute | write |
|---|---|---|---|
| smoke-controlplane, smoke-broker | `/etc/ld.so.cache`, `/proc` | `/usr/lib` | its state directory |
| smoke-felixd | `/etc/ld.so.cache`, `/proc`, its state directory | `/usr/lib` | nothing |

No devices. `/usr/lib` and not the program's own path, because one
`init.toml` serves both architectures and a missing path fails the
launcher: it holds the program, the init that `init probe planted` runs,
and the multiarch libraries with the dynamic loader. Dropped from the
earlier rules: `/usr` beyond `/usr/lib`, `/etc`, `/sys`, `/dev/null`,
`/dev/urandom`, and felixd's write rule. What the programs then cannot
read, they do without: felixd's cgroup memory files (it reads
`/proc/meminfo`), glibc's `/sys/devices/system/cpu/online` (it falls back
to `/proc/stat`), mimalloc's transparent huge page setting, and the
broker's run marks in `/dev/shm`, which the earlier rules already refused.

**TCP in Landlock ([#272](https://github.com/GetFelix/ninelives/issues/272)).**
Every service's ruleset handles `LANDLOCK_ACCESS_NET_BIND_TCP` and
`LANDLOCK_ACCESS_NET_CONNECT_TCP` (ABI 4; the launcher needs 6), and allows
a TCP `bind` only on a port in `listen` or `listen_local` and a `connect`
only to a port in `connect` or `connect_local`, or to the metadata port for the join. A
service with no TCP port can do neither. It is a second check behind the
packet filter, which still decides the addresses: Landlock sees only the
port. What it adds is that a compromised service cannot bind a listener
on any port it likes, loopback included, which the filter's loopback rule
would let through, and that an unlisted connection fails at once with
`EACCES` instead of waiting at the filter. The bind right does not cover a
`listen` on a socket that was never bound: the kernel then picks a free
port itself, and Landlock allows it (tried on 6.18). So the image build
refuses a service profile that allows `listen` for a service with no TCP
port in `listen` or `listen_local` (`image_seccomp.py`,
`listen_problems`); felixd's, the join's and the helper's profiles leave
it out, and only the Felix control plane and broker, which listen, have it,
and `nl-tpm`, whose only socket family is Unix, so it can listen on no
port at all. MPTCP sockets go round both rights and SMC carries TCP in a family of its own,
so `kernel/policy.toml` requires both off. A child pool lists no port, so its
children can do neither, whatever the service lists, and its profile may not
allow `listen` unless its sockets are Unix only. Landlock has no UDP rights, so
UDP rests on the packet filter alone. The test image's `probe-escalate`
lists no port, and a TCP `bind` and `connect` on loopback from it must
each fail with `EACCES`; it runs under the allow-all program, so its
unbound `listen` would go through, and `probe-refused`, under
`figures.bpf`, shows that call refused with `EKEYREJECTED`. The test image's Felix control plane, broker and felixd
list their metrics listeners in `listen_local`.

**felixd's workers ([felixd#379](https://github.com/GetFelix/felixd/blob/main/docs/proposals/379-credential-free-workers.md)).**
On NineLives a worker is a child of felixd's pool ([0017](../decisions/0017-jailed-child-pools.md)),
started by the slot's launcher, so the agent starts no process. What the
agent itself calls for it, and how `felixd.bpf` treats each:

| #379 needs | Call | felixd.bpf |
|---|---|---|
| A channel per worker | `socketpair(AF_UNIX, ...)` | allowed, Unix only |
| `start` with the channel as an fd, to its launcher | `sendmsg` with `SCM_RIGHTS` | allowed (QUIC already uses it) |
| `slots`, `started` with a pidfd, `exited` | `recvmsg` | allowed |
| Frames on each channel | `read`, `write`, `sendmsg`, `recvmsg`, epoll | allowed |
| Not dumpable, so a worker cannot read it | `prctl(PR_SET_DUMPABLE, 0)` | allowed |
| A slot's limits before each start, `cgroup.kill` to stop one | `openat` and `write` on its slot's files | allowed by seccomp; Landlock allows it once the agent's service has a pool, through its one write rule on its own `children/` group |
| Starting workers itself, plain Linux's backend | `clone`, `wait4` or `waitid`, `dup2` or `dup3`, `kill`, `PR_SET_PDEATHSIG` | refused: it would run every worker under the agent's own uid, which the pool exists to avoid, so `--workers on` without a pool fails with `EKEYREJECTED` rather than running unisolated |

Allowing the pool's calls costs nothing the agent does not already make.
The worker's own filter is #379's and stacks on the pool's profile, which
is 0017's; neither is in this directory yet.

Not tested here: Felix, the join, `nl-renew` and `nl-tpm` on aarch64;
`nl-tpm` on the kernel's resource manager rather than a pty; the helpers of
the broker and control plane, which make the same calls as felixd's; and
the image's own environment (the real launcher, `/proc` with `hidepid`, the image's `/sys` and `/dev`), which only CI's
`boot-test` and `smoke` jobs exercise. The production `init.toml` has no
Felix, felixd or join service yet; when they are added they name these
programs.

### Bounding the clock and the network helpers

Decided ([#69](https://github.com/GetFelix/ninelives/issues/69)): both
helpers keep their capability, because setting the clock and configuring
addresses have no unprivileged path, and what each can do with it is
bounded from outside the helper, by PID 1 and the kernel, not by the
helper's own config.

**The clock (T69).** A compromised time client can set any time, and on a
core machine the control plane then mints tokens that follow it. Seccomp
cannot stop that: `clock_adjtime` steps the clock through a mode bit in a
struct the filter cannot read. So PID 1 watches the clock and treats a
change outside the policy as a compromised time client.

- **How it sees a change.** PID 1 keeps a `timerfd` on `CLOCK_REALTIME`
  armed far ahead with `TFD_TIMER_CANCEL_ON_SET`, so any step, by
  `clock_settime`, `settimeofday` or `clock_adjtime` with `ADJ_SETOFFSET`,
  wakes the event loop at once with `ECANCELED`. It measures the step as the
  change in `CLOCK_REALTIME` minus `CLOCK_BOOTTIME`, which only a step
  moves. A slew (frequency, tick or an `adjtime` offset) changes the rate
  of `CLOCK_REALTIME`, `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME` alike, so
  that difference never shows it; at each hourly uptime record PID 1
  compares `CLOCK_MONOTONIC`'s advance with `CLOCK_MONOTONIC_RAW`'s, which
  no adjustment touches. Reading clocks and `adjtimex` without modes needs
  no capability.
- **The policy.** Until the kernel first reports the clock synchronized
  (`STA_UNSYNC` clear, read with `adjtimex`), a step is the first sync from
  the hypervisor clock or NTS. While no service that holds a certificate
  runs, as on a first boot, where the join waits for the sync, any such
  step is allowed. Once one runs, as on a later boot, where Felix starts
  before the sync, one step of at most 60 s is allowed before the sync, the
  same bound as the join's cross-check with the issuer: enough to correct
  an RTC read at boot, and a client that never reports a sync cannot step
  at will while the control plane mints. After the first sync, steps that
  add up to more than 1 s between two hourly records, counting each
  whichever way it went, are outside the policy, so a client cannot step a
  second over and over. The bound has 50 ms more for the reads: a step is
  measured from two clock reads, and a preemption between them makes an
  exact 1 s step read a little over or under, about a third of the time
  past 1 s. So is a rate over one hour that differs from the
  raw clock's by more than 1000 ppm (3.6 s), measured from the first sync,
  or from the first reading after a certificate holder starts if that
  comes first, so a client that never reports a sync cannot slew freely
  either. A span under a minute is not judged, and its mark is kept: over
  so little, one preemption between the monotonic and raw reads is more
  than 1000 ppm. The raw clock is the hardware's, uncorrected, so an honest
  client's correction of the crystal shows as rate too: the kernel holds a
  frequency correction to 500 ppm and chrony slews at most `maxslewrate`
  500 ppm on top, so the worst an honest client can do is the bound, and
  in practice a crystal is off by tens of ppm and an hour's slew after the
  sync is well under a second.
  A bare metal machine whose RTC is off by more than 60 s reboots once per
  boot until the limit; M5's bare metal design revisits the bound. The image's chrony
  config keeps an honest client inside it: `makestep 1 3` (steps only
  in its first three updates), and `maxslewrate 500`, which the image config
  check requires next to `rtcsync`. A leap second is a 1 s step and passes,
  once an hour.
- **The action.** A change outside the policy is recorded (`"step":"clock"`
  with the size and the state) and handled as a lost Felix launcher: an
  ordered shutdown and a reboot, under the same rate limit and the same
  `launcher-loss-reboot` count. PID 1 cannot put the clock back, since it
  has no `CAP_SYS_TIME`; a reboot reads the clock from the hypervisor or the
  RTC again and resyncs from an authenticated source (S15), and it stops
  the control plane minting tokens on the wrong clock within seconds. Once
  the limit is reached, the time service is `failed`, the machine stays up
  and `degraded`, and no time service runs until a reboot, so the clock
  only drifts.
- **What is left.** Tokens minted between the step and the shutdown, a few
  seconds' worth, follow the wrong clock. Felix bounds those only if a
  broker rejects a token whose `iat` is ahead of its own clock by more than
  the allowed skew; that is a requirement on Felix, tracked with the
  threat model. A slew under 1000 ppm is not caught: at most 3.6 s an hour,
  which the hourly check bounds to that much before it trips, and steps of
  up to 1.05 s an hour after the sync, so a turned client gains or loses at
  most about 4.65 s an hour unseen.
- **Built** ([#270](https://github.com/GetFelix/ninelives/issues/270)):
  the policy is `clock_watch.rs`, pure, and the machine applies it. The
  timer is made before the drop; PID 1's own filter allows
  `timerfd_settime` to arm it again after each wakeup, and `adjtimex` and
  `clock_adjtime`, which only read without `CAP_SYS_TIME`. The loop reads
  the clocks and `STA_UNSYNC` on its first wakeup, on every wakeup until
  the kernel first reports a sync, at each set clock and at each hourly
  `uptime` record. A step is judged by the sync state PID 1 had seen before
  it, since a client steps and then reports the sync, and both can land
  between two wakeups. A service holds a certificate if it renews one
  (`renews`) or another service renews its, and the 60 s bound applies
  once such a service has started this boot. A breach is recorded as
  `"step":"clock"` with `result` `step`, `step before sync` or `slew` and
  its size in `clock_ms`, then goes through the launcher-loss limit as the
  `time` service's. At the limit the time service is retired: its instance
  killed, `failed` with `result` `retired`, never started again this boot.
  A timer that cannot be armed is recorded as `clock watch`, `not armed`.

#### The host's clock without KVM

The KVM PTP clock is the one the images read, and not every hypervisor has
it: macOS's (hvf) hasn't, nor has qemu without KVM. What each of them does
give is an RTC, which on a virtual machine is the hypervisor's clock too:
qemu's follows the host's time, the host is already trusted with the
machine's memory, and the kernel sets the clock from it at boot
(`RTC_HCTOSYS`). What the machine can't tell from inside is whether an RTC
is a hypervisor's or a board's own battery clock, which nothing keeps
right. So it is the host that says so, by attaching a disk with the serial
`ninelives-host-clock` (`-device
virtio-blk-pci,serial=ninelives-host-clock`; the disk is never read). Then
the `time-host` service runs in the time service's place.

- **It only marks.** `init host-clock` clears `STA_UNSYNC` and sets the
  error bounds, at start and every hour, since the kernel calls a clock
  unsynchronized again once its bound passes 16 s. It never sets the clock,
  so a step is still outside the policy above, and at the reboot limit it is
  the service that is retired.
- **Who can vouch.** Whoever attaches disks to the machine: the host, or
  hands on the hardware. Either could set the RTC as well, so the voucher
  gives them nothing they lack. A machine with a PTP clock never looks for
  it. Nothing on the network can offer it, and a physical machine
  without it still never gets a synchronized clock, fail closed. The join's
  own check, 60 s against the issuer's clock, holds as before.
- **What it doesn't do.** Nothing corrects the clock after boot. A guest
  whose host slept wakes with a clock that is behind by the sleep, and
  needs a restart to read the RTC again. It is for a machine on a desk, not
  for a cluster in production, where the hypervisor should offer a clock
  that can be read.

**The network (T70).** The DHCP applier keeps `CAP_NET_ADMIN` with netlink
limited to `NETLINK_ROUTE`. What that reaches is narrower than the threat
model's row assumed:

- **No tc.** `NET_SCHED`, `NET_CLS` and `NET_CLS_ACT` are compiled out
  ([kernel design](kernel.md)), so there is no classifier or action to
  rewrite or redirect packets past the packet filter.
- **The packet filter holds after any route.** S7's input rules and S18's
  per-uid output rules are nftables hooks that run whatever route a packet
  takes, and the applier cannot change them (no `NETLINK_NETFILTER`, no
  xtables `setsockopt`). A route can send traffic to another next hop, not
  past the filter.
- **It changes only what a lease says.** The applier applies one interface's
  lease and nothing else: one IPv4 address and prefix, a default route
  through a gateway inside that prefix, classless static routes (option
  121) only through on-link gateways, an MTU from 576 to 9001, and DNS
  servers for `/run/resolv/resolv.conf`. It refuses any other field, and
  never touches loopback. This bounds what a parser bug can reach through
  the typed lease; it does not bound a compromised applier.
- **What is left.** A compromised applier can still send the machine's
  traffic to another next hop on the link, where TLS keeps it unreadable
  and the peers' certificates make it fail rather than talk to an impostor
  (T2), so the cost is availability. A bug in the kernel's route handling
  is still root. Configuring the network statically from the join instead
  would remove the applier, but the join itself needs the network, and
  cloud addresses can change across a stop and start, so DHCP stays.

### Escalation through the init

- **Signals and ptrace.** A service cannot signal or ptrace PID 1, another
  service, or its own launcher: PID 1 and the other services have other
  uids and it has no `CAP_KILL`, its launcher is outside its Landlock domain
  (which scopes signals and, in every Landlock domain, ptrace), PID 1 and
  the launchers are not dumpable, and `ptrace_scope = 3` forbids ptrace
  outright.
- **Limits and scheduling.** `prlimit64`, `setpriority`, `ioprio_set` and
  the `sched_set*` calls need only a matching uid, so a service could set
  its launcher's `RLIMIT_CPU` to 0 and kill it. Every service's filter
  allows them only on the caller (I22). Even so, a lost Felix or felixd
  launcher costs a reboot, not a powered-off machine, so a workload that
  found another way to do this on every node would cost each node at most
  2 reboots a day (I23), after which the node stays up and `degraded`
  instead of a powered-off cluster that needs an operator.
- **Pid reuse.** PID 1 signals only its own direct children by pid (every
  service is one, through `CLONE_PARENT`), and only before reaping them. A
  pid cannot be reused until its parent reaps it, and PID 1 is that parent,
  so a signal can never hit a recycled pid. PID 1 receives a pidfd from each
  start only to tell which service a child belongs to. Everything beyond the main process is killed through
  `cgroup.kill`, which names the cgroup, not a pid.
- **cgroups.** See the ownership table: a service can only stay in `run/`,
  and no one can change a limit.
- **The launcher.** Its only input is PID 1's socket; a compromised service
  cannot write to it (Landlock's abstract socket scoping does not apply to a
  socketpair, but the service holds no fd to it, since the child's fds are
  close-on-exec). A compromised launcher has its service's uid,
  capabilities, profile and fds, and nothing more: it closed PID 1's other
  fds at fork.
- **PID 1 itself.** No `CAP_SETUID`, `CAP_SETGID` or `CAP_SYS_ADMIN`, not
  dumpable, an allow-list seccomp filter, read-only `/proc/sys`, and a kernel
  without core dumps, so no `core_pattern` to point at a program. Even a
  compromised PID 1 has no path back to uid 0.
- **File descriptors.** Every init and launcher fd is `O_CLOEXEC`, each
  launcher closes all but its own at fork (I20), and the child marks
  everything above 2 close-on-exec (I11).
- **Environment.** Built from nothing per service (I11).
- **Files the init writes.** `$DATA/init` and `/run/ninelives/init` are the
  init's, mode 0700 and 0755, which no service can write.

### Secrets

The init never reads credentials and never holds one (I13, S8). Each
service's credential directory, `$DATA/credentials/<service>/`, is owned by
`nl-join` with the service's group, mode 2770. The join writes each file
there mode 0640 with write-and-rename, so it needs no capability, the file
takes the service's group from the setgid directory, the service reads it
through that group, and no other service can.

The join runs on first boot only (T71). After that, each service's
certificate is renewed by its renewal helper, which runs at the service's
uid, may write only that service's credential directory, and is otherwise
an ordinary phase 3 service to the init
([0008](https://github.com/GetFelix/ninelives/blob/docs/ca-decision/docs/decisions/0008-ca-keys-and-machine-certificates.md),
proposed). The group write bit on the directory is for the helper; the
service's own Landlock ruleset lists the directory as read-only.

**Trust bundles.** The roots live in `$DATA/trust/`, one file per
root, written once by the join and writable by no service or helper
afterwards, as [0008](../decisions/0008-ca-keys-and-machine-certificates.md)
step 5 lays out. Each service's Landlock ruleset reads only the roots it
needs. No renewal helper can change what a service trusts. The cost is the
one 0008 states: until a trust update path is designed, replacing the
cluster, internal or Raft root is a cluster rebuild, and the issuer root
rolls only by running old and new issuers side by side while every machine
is wiped and rejoined. Yearly intermediate replacement does not touch these
files. The layout and the reasons are in the
[join design](join.md#certificates-per-role).

Felix's broker listeners and Raft peer port require mTLS, so every Felix
client (felixd, and the Felix services toward each other) presents a
certificate bound to its token's subject. The control-plane API takes a client CA on Felix main, after v0.7.2
([felix#2811](https://github.com/GetFelix/felix/issues/2811)), so it runs
mutual TLS once the pinned Felix has it. The join obtains each certificate and key
with the token and writes them beside it: `token`, `client.pem` and
`client.key`, plus a broker's or control plane's own server certificate and
key. They get the token's permissions because a stolen key is as good as a
stolen token. felixd gets only paths from the image config,
`FELIX_AUTH_TOKEN_FILE`, `FELIX_CA_FILE`, `FELIX_CLIENT_CERT_FILE` and
`FELIX_CLIENT_KEY_FILE`, and reads the files itself
([felixd-contract.md](../felixd-contract.md#running-it)). The last two are
proposed names until felixd can present a certificate
([felixd#275](https://github.com/GetFelix/felixd/issues/275)).
So no token or key passes through the init, a launcher message, a command
line or an environment. Service output may contain whatever a service prints; keeping
secrets out of it is each service's obligation under S8, and the S8 test
checks it.

### Requirements

S3 (the init writes only `/run` and `$DATA`), S6 (the start sequence and the
per-service capability table), S7 (chronyd opens no port; the DHCP client's
port 68 goes in the image's port list), S8 (secrets), S11 in part (state and
output kept on `$DATA` with a size bound; the authenticated interface that
reads them and kernel crash dumps are separate), S24 (no root after the
drop), N3 and N4 (cgroup reservation, numbers from measurement).

## Test plan

Unit tests run the state machine with a fake clock and fake events, and
cover most invariants without a kernel. qemu tests boot the CI image
(the `boot` job runs the first, the ready line); tests that inspect
processes add an `nl-inspect` service with no capabilities, which the
production image lacks. Tests marked "test image" also add a service with
`CAP_KILL` or `CAP_NET_ADMIN`, or build the init with a fault hook that
production builds do not contain. Fault tests run on the schedule in
[#50](https://github.com/GetFelix/ninelives/issues/50): `scripts/fault_image.py`
boots a writable copy of the test image twice on one disk, injects the
fault in the first boot and judges the second by what it records, in CI's
`fault-test` job on every change to the image and daily, when the power cut
lands at a random point of the shutdown.

| Test | Kind | Proves |
|---|---|---|
| Event sequences never produce an exit action; every error path returns to the loop | unit, property | I1 |
| The banner: the identity line, the plain fallback with no escape codes, every line within 80 columns, the whole under 3 KiB, a tiny buffer truncates without a panic, hostile `os-release` values are cut and sanitised, missing fields print `unknown` | unit | console banner |
| Every boot shows the banner line once, before the first record, with the image's variant, a 12-digit build id, a kernel release and the booted architecture; the PID 1 test sees the line before the first record | qemu, root test | console banner |
| A static check that `std::process::exit` and a returning `main` appear only in the `init check` and local paths | CI | I1 |
| A `SIGCHLD` event always yields `waitpid` until empty in the same step | unit | I2 |
| A test service makes 1000 children that exit; the inspector polls `/proc` every 10 ms and sees no zombie of PID 1 older than 100 ms | qemu. *Built so far:* the test image's inspector (`nl-inspect`, `init probe inspect`, `boot-test`) watches PID 1's children for 2 s and fails on any zombie that lasts 100 ms, and the test image's `probe-orphans` (`init probe orphans 1000`, `boot-test`) leaves PID 1 1000 orphans, one at a time, and watches them itself every 10 ms: `hidepid` shows it its own uid's processes, which the orphans are, so it needs no `nl-inspect` and its watch covers the whole burst. It fails if an orphan stays PID 1's zombie for 100 ms or any is left 10 s after the last; the final `reboot` record must count at least 1000 `orphans_reaped` | I2 |
| Every process's `/proc/<pid>/status` (Uid, Gid with all four ids, Groups, CapPrm, CapEff, CapInh, CapAmb, NoNewPrivs, and `Seccomp: 2`, which shows only that a filter is loaded) and `/proc/<pid>/cgroup` match the config and the capability tables, PID 1 and launchers included | qemu. *Built so far:* PID 1's own read-back in its `drop root` record, checked by every boot; the test image's `probe-creds` service reading its own after `execve` (`init probe creds`, `boot-test`); and the inspector (`init probe inspect`, `boot-test`), which reads every process's `status` and `cgroup` once its zombie watch ends. It reads the image's `init.toml` and takes what each process should be from its cgroup: `ninelives/init` is PID 1 (uid and gid 900, `CAP_KILL` and `CAP_SYS_BOOT` permitted and bounding, effective only while it uses one, nothing inheritable or ambient), a service's `launcher/` its launcher (the service's ids and `ambient` permitted, inheritable and bounding, nothing effective or ambient), and its `run/` the service and everything it forked (the service's ids, `ambient` as the bounding set and at most that in the others, since a service may drop what it holds). Every one must have exactly its service's `groups` as supplementary groups (none for PID 1, a pool's slots and every service but `probe-deaf`, which is in the group of `probe-fs`'s `run_dir` to test them), `NoNewPrivs: 1` and `Seccomp: 2`, and any process in no group the init made fails the test. Kernel threads, pid 2 and its children, are left out; PID 1 must be among those checked | I3, I17, S6, S24 |
| `/proc/<pid>/status` has no securebits field, so a test-build fault hook makes PID 1 and every launcher call `prctl(PR_GET_SECUREBITS)` and write the result to the console, and each test service does the same: all show `NOROOT`, `NO_SETUID_FIXUP` and both locks; `kernel.yama.ptrace_scope` reads 3 | qemu (test image). *Built so far:* PID 1's `drop root` record, each launcher's `launcher drop` record in the test image (its read-back after the drop, sent to PID 1 in `faults`; `boot_image.py --services` checks the service's ids, no groups, empty capability sets, the launcher's four securebits, `no_new_privs` and not dumpable), `probe-creds`, which also finds `/proc/1` invisible and `setuid(0)` refused, and the inspector, which reads `ptrace_scope` 3 | I17, S24 |
| The inspector dumps `/proc/<launcher>/fd` for every launcher: only its socket, its service's pipe write ends, `/dev/null`, its `run/` directory and its `oom_score_adj` | qemu (test image). Each launcher, from its own sandbox before it reports `up`, walks its fd numbers up to its `RLIMIT_NOFILE` with `fstat` and sends in its `faults` message how many are open, how many are past fd 2 and not its socket, `run/` directory, `oom_score_adj` or Landlock ruleset, whether fd 0 is `/dev/null` (a character device 1:3) and whether fds 1 and 2 are one pipe; PID 1 writes these as three `launcher fds` records and `boot_image.py --services` fails unless every test service's launcher has no extra fd, `/dev/null` on fd 0 and one pipe on fds 1 and 2. Decided: the launcher counts its own fds rather than the inspector reading `/proc/<launcher>/fd`, because a launcher is not dumpable, so its `/proc/<pid>/fd` is root's and the inspector, which holds no `CAP_SYS_PTRACE`, cannot read it; giving it that would widen the inspector further than the check is worth. A launcher also holds its Landlock ruleset fd, which this row's list left out, so I20 now names it; an fd that `fstat` fails on with anything but `EBADF` counts as open and extra | I20 |
| A test-build fault hook makes each launcher, between starts, call what its filter denies (`ptrace`, `mount`, `setuid`, `socket` outside its service's families, `prlimit64` and `sched_setaffinity` on another pid): each fails; each test service does the same against its own filter | qemu (test image). *Built so far:* each launcher, from its own sandbox before it reports `up` (the state it serves every start from), tries `ptrace(PTRACE_SEIZE)`, `prlimit64` and `sched_setaffinity` on PID 1, a bind `mount`, `setresuid(0, 0, 0)` and an `AF_PACKET` raw socket, and sends what each got in a `faults` message that only the test build's PID 1 reads; `boot_image.py --services` fails unless every test service's launcher had all six refused with `EPERM`. The test services' filters allow every call, so this shows the drop holding on its own. `probe-refused`'s launcher runs under felixd's real filter, which must refuse five of the six with `EKEYREJECTED`; `prlimit64`, which the profile allows, is still refused with `EPERM` | I20, I3 |
| The inspector reads `/proc/<pid>/oom_score_adj`: -1000 for every launcher, the configured value for every service; a test service writing -1000 to its own is refused | qemu (test image). The inspector checks every live child of PID 1 outside a service's `run/` leaf, a launcher, at -1000 while it watches for zombies (services are PID 1's children too, through `CLONE_PARENT`), and every process in a service's `run/` leaf at that service's `oom_score_adj` in its check of every process; `nl-inspect` itself is set to 500 so the check sees a value the launcher had to write. `probe-creds` opens its own `/proc/self/oom_score_adj` for writing and must get `EACCES`. Decided: a launcher is not checked in the walk of every process, because around each `clone3` its score is briefly its service's, and the zombie watch already holds it to -1000 between starts. The `EACCES` shows the write is refused; when a service is not dumpable its `/proc` files are root's and their mode refuses it too, so it does not show that Landlock alone did | I20, OOM score |
| A test service calls `prlimit64` with its launcher's pid and `RLIMIT_CPU` 0, `setpriority` with `PRIO_USER` and `PRIO_PGRP`, `ioprio_set` with `IOPRIO_WHO_USER`, and each `sched_set*` call on its launcher: all refused, the launcher is still alive and starts the next instance; `sched_setaffinity` with pid 0 from a second thread succeeds, and `pthread_setaffinity_np` is refused | qemu. *Built so far:* `probe-limits` (test image) finds its launcher in its `launcher/`'s `cgroup.procs` and calls `prlimit64`, `setpriority`, `ioprio_set`, `sched_setattr`, `sched_setscheduler`, `sched_setparam` and `sched_setaffinity` on it, and `setpriority` with `PRIO_PGRP` and `PRIO_USER` and `ioprio_set` with `IOPRIO_WHO_USER`: each must fail with the filter's `EKEYREJECTED`, and the same calls on itself must work; a second thread sets its own affinity with pid 0, and setting it from the first thread by its tid, which is the call `pthread_setaffinity_np` makes, must be refused; afterwards its launcher is still in its `launcher/`. `boot_image.py --services` requires it to exit 0. Decided: each call asks for what the launcher already has (an unlimited CPU limit, nice 0, `SCHED_OTHER`, no I/O class, every CPU), because the filter decides on who is asked, not what, and a filter that let one through should be reported without killing the launcher. The test service is `once`, so the next start is not checked | I22 |
| Every filter the image loads is compiled at image build and only read, checked and loaded on the machine: PID 1's own, the launcher's and the service prefix, and a packet filter per scope | unit, CI, image build. *Built:* `filters/tests.rs` (each file is what its compiler makes, byte for byte, and passes its loader's check; the check refuses every return but allow and the deny, any instruction the compilers do not write, a load outside `struct seccomp_data` and a jump past where its shape allows; a fixed role gets its own scope alone), `firewall/tests.rs` (a batch file reads back as `encode` wrote it, and one cut short, out of sequence, for another table, family or subsystem, or without its acknowledgements is refused), `tests/check.rs` (`init filters` writes the seven files and replaces none; `init firewall load` refuses a file it did not write), `tests/firewall.rs` and `tests/pid1.rs` (as root, the kernel loads the batches and PID 1 and its launchers boot from the files `init filters` wrote), and `image_stage.py` installs what the image's own init compiles from the image's own config, each with an origin. Every qemu boot then runs on those files | #272 |
| A service that exits right after `execve`, started 1000 times: every exit is attributed to it, none to orphans, and it never stays `starting` | qemu | I21 |
| A test-image launcher sends a wrong generation, another service's pidfd, a pidfd of an unrelated process, extra fds, a truncated message, or nothing at all: each is ignored or times out, and state follows the kernel | qemu (test image) | I12 (launcher messages), I21 |
| A fault hook makes PID 1 send `start` with an unlisted name, `LD_PRELOAD` or a binary value: the launcher refuses it | qemu (test image). *Built so far:* during boot PID 1 forks a throwaway launcher for a copy of the first service that lists one `join_env` name, sends it one of the three starts and reaps it, once per start; `boot_image.py --services` fails unless each launcher exits 1 without a reply | launcher re-check |
| `init check` rejects `join_env` on a service with a non-empty `ambient` list, and a non-`once` service in phase 0 | unit | I12 |
| The packet filter loader made to fail: `emergency`, nothing else starts; on a normal boot the DHCP applier's attempt to open a `NETLINK_NETFILTER` socket is refused | qemu, fault | phase 0, S7 |
| A test service clears project inheritance on its state directory and tries to change its project id: both ioctls refused; a test-image service without those filter rules moves a file into project 0 and hits project 0's quota | qemu (test image). *Built so far:* `probe-limits` clears project inheritance on its state directory with `FS_IOC_SETFLAGS` and asks for project `u32::MAX` with `FS_IOC_FSSETXATTR` and with `file_setattr`: each must fail with `EKEYREJECTED`. The second half waits: the launcher now puts these rules in front of every service's program, so no test service runs without them | quota escape |
| First-boot traces: the renewal helpers and Felix services start only after the join exits 0 and the role is read; with the role file missing, oversized, a FIFO or naming an unknown role, none starts, the machine is `degraded` and no reboot is issued; `init check` rejects a role-gated service in phase 1 or 2 | unit | I24 |
| A first boot in qemu: `renew-felixd` is running after the join, and on the second boot it starts without the join | qemu | I24 |
| A fixed role: with `machine.role = "issuer"` the role file is never read, phase 0's scope is `issuer`, every issuer service runs from the first boot and nothing waits on a join; `init check` refuses any other fixed role, a joined role's service, `first_boot`, `join_env` or `renews` beside it, and `issuer` without it; `issuer` in `$DATA/join/role` is an unknown role; `init firewall print` for `issuer` opens only the issuer's port. *Built:* unit tests (config, select, phase 0, launch) and `tests/check.rs` | unit | I24 |
| An issuer image boots, provisions and serves with no join | qemu | I24 |
| The join exits 75: `$DATA/join/fingerprint` is read and shown as an `approval` record with its `fingerprint`; a malformed file is recorded and not shown, no file records nothing, and the join's other exits and another service's 75 read nothing. *Built:* unit tests of the form check, the record, the machine and the loop; the file read is the one `join/role` uses | unit | join.md J16 |
| After the join: `$DATA/join/env` has group init, and each credential file has its service's group and mode 0640; a second boot does not start the join | qemu | setgid directories, first boot only |
| felixd connects with its client certificate. Gated on [felixd#275](https://github.com/GetFelix/felixd/issues/275); until then the test checks the files are in place | qemu | mTLS handoff |
| A test program under the felixd renewal helper's profile replaces a file in felixd's credential directory; under felixd's profile the same write is refused, and neither can write `$DATA/trust` | qemu (test image) | renewal, Landlock |
| Unit traces: a launcher lost while its service runs gives `degraded` and no other action; the next start gives a record, its `fsync`, ordered shutdown and `reboot`; with record histories holding 2 such reboots in the last 24 h of summed uptime, spread over several boots, `failed` and no reboot; with 2 reboots just over 24 h of summed uptime back, a reboot; a wall clock set forward or back changes nothing; a torn record, a gap in the boot counter, or records reaching neither 24 h back nor the first boot give no reboot; a failed record write gives no reboot; launchers exiting after a stop request give `stopped` | unit | I23 |
| Unit traces for the clock policy ([#69](https://github.com/GetFelix/ninelives/issues/69)): before the first sync and with no certificate holder running, any step passes; with one running, one step of 60 s passes and a second step, or one of 61 s, gives `clock` and a lost-launcher reboot; after the sync a 1 s step passes and a 1.1 s step does not, nor do small steps that add up past 1 s in an hour; an hour 1000 ppm fast against the raw clock passes and one 1001 ppm fast does not, nor one far slow; before the sync the rate is checked from a holder's start; at the reboot limit, time service `failed` and no reboot | unit. *Built* ([#270](https://github.com/GetFelix/ninelives/issues/270)): `clock_watch/tests.rs` for the policy, and the machine's `t69_` traces for the record, the reboot, the retired time service at the limit, the holder, and the hourly reading. Not yet: a qemu test that steps the clock, which needs a test-image service with `CAP_SYS_TIME` | T69 |
| qemu: a test-image probe with `CAP_SYS_TIME` steps the clock 10 s after the first sync; PID 1 records `clock`, shuts down in order and reboots. A lease with a route through an off-link gateway or an extra interface is refused and the previous lease stays | qemu, test image | T69, T70 |
| A fault hook makes the broker's launcher exit: the broker keeps running and the machine reports `degraded`; then the broker exits: ordered shutdown and reboot. The same again reboots once more; a third time within the day: no reboot, `failed`, the reason reported. For the time service: `failed`, `degraded`, no reboot | qemu (test image) | I23, launcher rows |
| A normal power-off: no `launcher lost` record | qemu. *Built:* `boot_image.py` fails any record that names a lost launcher, as its step or its result, on every boot it powers off: the button (`--powerdown`), the test image's services and the development image's shell. A loss while up already showed as `degraded`; one during the stop passed as a plain stopping record | I23 |
| A fault hook makes PID 1 call `setresuid(0, 0, 0)`, `setresuid` to a service uid, and `mount` after the drop; each fails and the init keeps running | qemu (test image). *Built so far:* the hook runs after the drop (each refused with `EPERM`) and again after PID 1's filter loads (each refused with `EKEYREJECTED`, the filter's deny); `boot_image.py --services` checks all six records and that the boot goes on | I17 |
| Fault injected at each child setup step: the service never execs, the step and errno are reported | unit (sys mocked), qemu | I3, permanent and transient errors |
| Each real service runs under its real Landlock and seccomp profile against a single-node cluster in the image and stays `running` for 5 minutes; felixd appears in `nodes` | qemu. *Built so far:* the test image's `smoke-controlplane`, `smoke-broker` and `smoke-felixd` run Felix's control plane and broker and felixd under `felix-controlplane.bpf`, `felix-broker.bpf` and `felixd.bpf` and the narrowed Landlock rulesets in [Service profiles](#service-profiles), and CI's `smoke` job takes three of them through the counter, the lease holder's machine killed and `felixd check --complete`; `boot-test` (both architectures) starts them idle under the same. Still to come: the production config's own services, the join's profile in an image, and the five-minute single-node run | profiles are complete |
| The cgroup tree's groups, owners and modes are the plan's: every group and file root's but the `cgroup.procs` and `cgroup.kill` files given away, nothing writable by group or others, no group the init did not make | qemu (test image). *Built so far:* the inspector builds the init's own cgroup plan from the config and `lstat`s every group it makes and everything directly in one, and fails on a group or given file that is missing, a group the plan does not make, an owner other than root or the uid the plan gives, a group other than root's, or a mode writable by group or others. Decided: it reports on the inspector's first bit, which now reads as "a file is writable by someone it should not be" for both its walks, because an exit status has eight bits and the inspector uses all eight; the lines it prints say which walk found what. It checks the file owners alone, so it shows the ownership layer holds even though Landlock refuses a service's moves first | cgroup ownership |
| A service exits leaving a daemon; the daemon is killed and the next instance starts after `populated 0` | qemu (test image). *Built so far:* the test image's `probe-daemon` (`init probe daemon`, `boot-test`), uid 1914, long-running. Its first instance starts a child that blocks every signal, sees it in its own `run/`, notes its pid and the boot id in its state directory and exits 3. Its next instance, first thing, reads its `run/`'s `cgroup.procs`: it must list that instance alone, or it exits with a bit for each part that did not hold, and so does every instance after it. `boot_image.py --services` waits for the next instance to run before it presses the button, and requires exactly one exit before the stop, with code 3. Decided: the daemon is the init binary's own `probe deaf`, so the test image needs nothing new to run it, and blocking every signal means only `cgroup.kill` ends it; the check reads the group, not `/proc`, so a reused pid cannot hide a daemon that is still there | I4 |
| A test service tries to move itself into `<service>/`, `launcher/` and another service's group | qemu (test image). *Built so far:* the test image's `probe-cgroup` (`init probe cgroup probe-deaf`, `boot-test`), uid 1909, reads its own group from `/proc/self/cgroup`, finds its launcher in its `launcher/`'s `cgroup.procs` (`/proc` hides a launcher from its own service, because the launcher is not dumpable), with a Landlock read rule on `/sys/fs/cgroup` and no write rule, and writes to `cgroup.procs` to move itself into its service group, its `launcher/` and `probe-deaf`'s `run/`, and its launcher into its own `run/`. It fails if any write is accepted, if it or its launcher is not where it started afterwards, or if it finds no launcher. Decided: it does not ask which layer refused. Its Landlock ruleset has no rule on `/sys/fs/cgroup` (and `init check` refuses a write rule there), so Landlock refuses every one of these opens first with `EACCES`, the same error ownership gives; the probe shows the service stays put whatever refuses, and the launcher move is the one only Landlock stops. Checking each file's owner on its own is a separate check | cgroup ownership |
| Backoff schedule, jitter bounds and the 60 s reset | unit | I5 |
| A restart request: `SIGTERM`, the deadline, I4's empty group, then a start at once with no backoff and no count; deferred to 60 s of running, ignored in every other state and from the shutdown on, a stop, kill or retire during it wins; a role variant's family reaches only the variant that runs; a FIFO that fails is recorded. *Built:* `service`, `phases`, `machine` and `boot_plan` unit tests, and a root test (`a_byte_on_a_restart_fifo_restarts_its_service`) that writes the FIFO of a stand-in service and sees it restart a minute after `running` | unit, root test | I4, I5, I7 |
| A service cannot open another service's restart FIFO for writing. *Built:* the test image gives `probe-deaf` one, and `probe-escalate` must be refused it | qemu (test image) | escalation |
| A long-running service that exits at once is restarted after 1 s and then 2 s, each ±25% and counted from its exit; one waiting out its backoff when the stop comes is not started again, and the shutdown is `clean` | root test; qemu (test image: `probe-crash`, `boot-test`) | I5, I7, #48 |
| Phase order with a `once` service that fails twice | unit, qemu | I6 |
| A service crashes during shutdown and is not restarted | unit, qemu | I7 |
| Shutdown order and `SIGTERM` times against the config, with and without a budget; a felixd that ignores `SIGTERM` does not delay the broker's `SIGTERM` past `latest()` | unit, qemu | I8 |
| A service that ignores `SIGTERM` is killed no earlier than its deadline, and power-off lands within 265 s, or within B; the root test checks the deadline, the kill and a `forced` shutdown, and so does the test image's `probe-deaf` in qemu (`boot-test`), with the power button | root test, qemu (test image), fault | I9, #48 |
| Power-off with the data disk throttled to zero: `reboot(2)` after the bounds, next boot `forced` | fault | I10 |
| Event traces with services exiting, being killed and going `stuck` in every order: the `syncfs` action comes only after every service cgroup is empty or `stuck`, and `reboot` only after `syncfs` or a passed bound | unit | I10 ordering |
| A writeback error injected on the data disk (dm-flakey) before shutdown: `syncfs` reports it, no `synced` record, next boot `forced` | fault | I10, errseq |
| A test service dumps its environment and `/proc/self/fd` | qemu (test image). *Built so far:* the test image's `probe-env` (`init probe env NAME=VALUE ...`, `boot-test`), uid 1908 with an `env` table of two variables, one with a space in its value, reads its own environment and `/proc/self/fd` after its `execve` and fails if a variable is there that its config does not give, one it gives is missing or has another value, any fd above 2 is open, fd 0 is not `/dev/null` (a character device 1:3), or fds 1 and 2 are not one pipe. Its arguments repeat its `env` table, so it compares against what the config says, and a unit test keeps the two the same. Decided: the `join_env` half waits for the join's image entry, since the test image has no join and so no values to pass; the probe takes the expected pairs as arguments rather than reading the config, so it does not lean on the same parser whose result it checks | I11 |
| The config partition reaches the join as fd 3 on a first boot only, after its checks, and no other service or launcher holds it | Unit, built: `config_partition` picks the one `ninelives-config` on the root's disk and fails each check (none, two, a root on two disks, a refused open, another device behind the fd, the wrong size on the fd or in sysfs, before LBA 34, into the last 33 sectors, an overlap) with the fd closed; `boot_plan` opens it after the data partition and before the launchers only with a join and no `join/role`, and records a failure without degrading; `launcher::gaps` keeps a third fd; `phases` releases the join's launcher once, when the join is done after exit 0, and never another's. qemu waits for an image that runs the join: the test image has none, and adding one would need `nl-join` and a first-boot probe in it | I11, I20 |
| On an issuer each provisioning partition reaches the one `config_partition` service that names its label as fd 3 while that service's file is absent, and nothing else holds it | Unit, built: `config_partition` opens only a label on its list, each by its own name, and a missing, duplicated or overlapping `ninelives-people` fails for it alone with the fd closed; `keep` and `take` hand each launcher only its own label's fd, once; `boot_plan` opens each absent service's partition by its label and records each under its service, a failure for one leaving the other opened; `select` gives each service its own block's directory and header, and `provisioning` shows a block only under its own partition's header; `phases` releases each holder's launcher once; `init check` (unit and `tests/check.rs`) refuses two services on one label, by default or by name, a label off the list (the data partition, a root slot, the ESP, the volumes partitions), and `partition_label` without `config_partition`, and passes the issuer image's config with both. qemu: `boot_image.py --issuer` writes a request on each partition of a copy of the issuer image and asks for each partition opened for its own service and, with the hypervisor's clock, each block on the console. Before that row: `init check` refuses a second such service on one label, one beside a join, a long-running one, one in phase 0, one that is the join, one with `ambient`, `join_env` or `console`, one without a `state_dir`, and a file that is absolute, has an empty, `.` or `..` component, or lies outside `<state_dir>/`; the config names the file as the gate and that service, alone, as the holder; `boot_plan` looks the file up after the data partition and opens the partition before the launchers only when it is absent, and opens nothing when it is there; the lookup on a real directory counts only "no such file" as absent, not a link, a path out of `$DATA`, a directory or a socket; `phases` releases that service's launcher once, when it is done after exit 0. The launcher's side is the join's (the fd rows above). qemu waits for an issuer image | I11, I20 |
| `state_of`: the issuer's serving service runs at the provisioning service's uid and gid with no `state_dir` of its own; `init check` refuses it naming another service, no service, or itself, at another uid or gid, in the same or an earlier phase, `once`, with its own `state_dir`, with `ambient`, and a second service naming the same one; without it the shared uid is refused. *Built:* unit tests and `tests/check.rs` | unit | issuer.md, the files table |
| `role_variant_of`: a service's role variant runs its `exec` under its `seccomp`, kind and phase, at its uid and gid, on roles none of its other forms runs on, as the service's user, with the service's credential directory and renewal helper, and may share its `listen` ports; `init check` refuses one naming no service, itself, another variant, a renewal helper or the join, at another uid, program, filter or phase, on a role the service runs on, or with `ambient`, and a helper that renews a variant or runs on fewer roles than all of them; without it the shared uid and ports are refused. *Built:* unit tests, and the production config in `tests/check.rs` | unit | formation.md, "A broker's own address" |
| The `config_partition` service exits 75: `<state_dir>/block` is read and shown as `provisioning` records, a line each with its `line` and `block`; a block not in `nl-issuer`'s form, over 1 KiB, not a regular file or behind a link is recorded and not shown, no file records nothing, and its other exits and the join's 75 read nothing. *Built:* unit tests of the form check (the issuer's 755-byte layout, every short last line, each malformed variant), the read on a real directory, the record, the machine and the loop. qemu waits for an issuer image | issuer.md, provisioning |
| `$DATA/join/env` planted with `LD_PRELOAD`, `GLIBC_TUNABLES`, a symlink, a FIFO, an oversized file and binary bytes; with the FIFO the main loop keeps running (watchdog petted, stop requests handled) | qemu | I12, I14, hostile inputs |
| `init check` rejects overlapping `env` and `join_env`, `LD_*`, and uid 0 or a shared uid | unit | I12 |
| `init check` rejects each never-set Felix setting in `env` or `join_env`, a listener certificate without its client CA, a control-plane client CA without the subject binding, a metrics bind off loopback, and any of these settings in `join_env`; S10's own settings pass | unit | S10 |
| `init check` rejects a join `exec` whose `--data` is not `data_mount`, or whose `--join-env` misses, adds, repeats or reorders a name any service lists in `join_env` | unit | I12 |
| `init check` with the image's `passwd` and `group` rejects a service without its user or with other numbers, a gid that is another group's, an account no service runs as, a group with members, and lines in any other form; every image's own files pass | unit | S6, S24 |
| A symlink planted inside a state directory pointing at `/run/ninelives`; nothing outside changes | qemu. *Built so far:* a test-build fault hook plants it at boot step 5, as root, just before PID 1 makes `probe-links`' state directory: the directory root's with mode 0755 if it is not there, and in it `planted`, a link to `/run/ninelives`, as someone with the data disk could; its record (`fault hook: planted link`) must say `ok`. *Decided:* the init plants it rather than the boot test writing the data partition beforehand, because the boot runs in a container with qemu and no `e2fsprogs`, and a link planted before boot 5 is the same to the step that makes the directory. The test image's `probe-links` (`init probe links`, `boot-test`), uid 1912, then finds its state directory its own with mode 0700, the link still there and pointing at `/run/ninelives`, and `/run/ninelives` still root's with mode 0755. It cannot list through the link, open the request FIFO through it or make a file through it, make a symlink of its own (Landlock's `write` has no `MAKE_SYM`), or move its state directory; each must fail with `EACCES` or `EPERM`. `boot_image.py --services` requires it to exit 0 | qemu (test image) | hostile inputs |
| Known test credentials planted; console, records, output and `/run` searched | qemu (test image). *Built so far:* the test init's fault hook writes a value made for the test into `$DATA/credentials/probe-secret/token` once boot step 5 has made that directory, root's with the service's group and mode 0640, as the join would; one record says it did, without the value. The test image's `probe-secret` (`init probe secret`, `boot-test`), uid 1913, finds the file there as planted and holding that value, finds it can neither open it for writing nor make a file beside it, and finds every other service's credential directory refused to it; it never prints the value. `boot_image.py --services` requires the planting's record to say `ok` and fails if the value is anywhere on the console, which carries every record. Decided: the init plants it, at step 5 and in the test build only, because the boot container cannot write the data disk and the test image has no join; this is the one place a test init opens a file under `$DATA/credentials/`, and production builds have no such code. The probe's Landlock read list is the whole credentials directory, wider than any real service's, so the owner and mode alone keep it out of the others' (T17), and Landlock's own refusal is left to the renewal test. Still to come: a search of the output files and `/run`, which only PID 1 can read, and the `join_env` values once the test image has a join | I13, S8 |
| A service writes 1 GB to stdout while the console is throttled; `state.json` reports the longest iteration under 100 ms, and sinks returning `EAGAIN` never block the fake loop | qemu, unit | I14 |
| A service fills its quota and keeps writing; the init's records and Felix's directory still accept writes | fault. *Built so far:* the test image's `probe-fill` (`init probe fill 8`, uid 1918, an 8 MiB quota) writes 64 KiB chunks into its state directory until one is refused, which must be `EDQUOT` within 1 MiB of the quota and never `ENOSPC`, then tries 50 more writes, to the full file and to a new one, each of which must be refused with `EDQUOT`; it leaves the file full. `boot_image.py --services` requires it to exit 0 (`boot-test`, both arches). `fault_image.py`'s `disk-full` (`fault-test`) presses the button once it has exited, so the rest of the boot and the ordered shutdown write the init's records beside the full quota: the first boot must show no failed records write, and the next must read `forced` with `boot_count` 2. Decided: the quota is filled, not the partition, because the quota is what the design says stops a service; the root reserve that keeps the init's own writes going when the partition itself is full is the "Data partition full despite quotas" row's. Still to come: Felix's directory, once the image has Felix | I15, disk full |
| A service writes 1 GB of output and a fault hook makes the init emit records in a loop: `$DATA/init` never holds more than 8 MiB of records plus 32 MiB of output per service | qemu (test image). *Built so far:* the test image's `probe-flood` (`init probe flood 48`, uid 1919) writes 48 MiB of numbered 128-byte lines to its stdout, the first 16 as fast as the pipe takes them and the rest at 16 MiB a second so that a disk keeps up, and exits 0 only if every write went through. A test-build hook records at boot step 5 what `$DATA/init` holds, the bytes and files of the records and of each service's output (`fault hook: init usage`), and `boot_image.py --services` requires each to be at most two files within twice its file bound (`boot-test`, both arches). `fault_image.py`'s `flood` (`fault-test`) boots once with the fault switch, a read-only second disk whose first sector says `records-flood`: the init then writes 80,000 records to the records file alone while `probe-flood` runs. The button is pressed once both are done, and the next boot's usage records must show the records and `probe-flood`'s output each in exactly two files within the bound, so both rotated and rotation held them, and must read `forced` with `boot_count` 2: the flood rotates the first boot's own `previous shutdown` record out of both records files, and its shutdown's own steps carry the count on ("Where the count is"). *Found by the test:* the count was on `previous shutdown` alone, so a flood restarted it at 1 and a launcher-loss reboot from before the flood stopped counting ([#255](https://github.com/GetFelix/ninelives/issues/255)). Decided: 48 MiB, not 1 GB, since three times the output's 32 MiB bound proves the same rotation on a 128 MiB test partition in seconds; the switch is a disk because the test kernel has no `fw_cfg` in sysfs and no built-in command line, and the flood skips the console so the serial log stays readable; the usage is read at step 5, before this boot writes, so it is what the earlier boots left | I15 size bound |
| Every transition in the unit traces yields a record or a drop count per sink; console order matches | unit, qemu | I16 |
| A console that takes nothing, then part, then fails: what has no room waits and goes out in order, a held record is not counted as dropped, only what passes 64 KiB is dropped, and a failed write counts the lines it held | unit | I14, I16 |
| Image build scan for setuid, setgid and `security.capability` files, seeded with one to see it fail | CI | S24 |
| Each drop step, PID 1's and a launcher's, made to fail (fault hook): no service starts under that failure; PID 1's failure is reported and powers off, a launcher's leaves its service `failed`, or reboots, within the I23 limit, for Felix, felixd and renewal helpers | fault (test image). *Built so far:* the launcher's side. Right after the bad starts, the test init forks one more throwaway launcher for the first service per step of a launcher's drop (`close_range` to `no_new_privs`), its read-back and its two sandbox steps, fourteen in all, each told to fail that one step: it returns `ECANCELED`, which none of those calls returns by itself, without making the call. PID 1 takes each through the same code as any launcher at boot step 9, and records it (`fault hook: launcher step`, `action` the step): `stopped` when the launcher reported exactly that step with `ECANCELED`, `up` if it came up anyway, `other step` or `other error` otherwise. `boot_image.py --services` requires all fourteen `stopped` (`boot-test`, both arches). A launcher that reports a failure exits before it reads a start, and PID 1 kills it and leaves it to the loop, so nothing it could start ever starts. *Decided:* throwaway launchers, not the real ones, so every boot tests every step and the test image's services still come up; the failure is the launcher's own step returning an error rather than the kernel refusing the call, since nothing outside the launcher can make each of its calls fail one at a time, and what is under test is what the launcher and PID 1 do with a failure. PID 1's side: `fault_image.py`'s `drop-fail` (`fault-test`, x86_64) boots with the switch saying `drop-fail`, and the test init's drop fails at its last step, `no_new_privs`, the same way. The machine must never come up: no `drop root` record, the failure reported in an `emergency` record as `drop: no_new_privs` with `ECANCELED`, no service starting, and qemu powering off by itself after the ordered shutdown. The next boot must read `clean` with `boot_count` 2 and find no `probe-writer` block. *Found by the test:* a PID 1 whose drop failed before `no_new_privs` cannot load its own seccomp filter either, since it has neither `no_new_privs` nor `CAP_SYS_ADMIN`, and the filter's failure replaced the drop's as the one reported. A boot already powering off now keeps its own failure, and the filter's goes out first as its own record (`drop: seccomp`, `not loaded`). The same boot also showed that one which stops at once could sync its shutdown before the worker had read the previous boot, so the next boot found no `previous shutdown` record and no count. The shutdown sync now waits up to five seconds for that read and writes the count first. *Decided:* the last step, because there PID 1 is already its own uid with only `CAP_KILL` and `CAP_SYS_BOOT` permitted, the narrowest state it can power off from. An earlier step leaves it more privilege, not less, and the unit tests fail each step. Still to come: a lost or failed launcher's reboot for Felix, felixd and renewal helpers, once the image has them | I18 |
| `/proc/self/mountinfo` shows `/proc/sys` read-only; a test-image probe with `CAP_NET_ADMIN` tries to write every sysctl and is refused, by `EROFS` wherever its capability passes the permission check; the inspector walks every writable mount for root-owned writable files | qemu (test image). *Built so far:* the inspector reads `/proc/sys` read-only in its own mountinfo and walks every writable mount outside `/proc`, `/sys` and `/dev`, without following links or crossing mounts, failing on a root-owned path its group or others can write, a sticky directory such as `/tmp`'s root aside; a directory owned by another service's uid it cannot read is skipped and counted. The test image's `probe-sysctl` (`init probe sysctl`, `boot-test`), uid 1907 with `CAP_NET_ADMIN` alone, opens every file under `/proc/sys` for writing and writes nothing: any open that succeeds fails the test, as does any error but `EROFS` or `EACCES`, and every network sysctl whose owner may write it, which `CAP_NET_ADMIN` opens to it, must fail with `EROFS`; at least one must be found. Its launcher's read-back must show `CAP_NET_ADMIN` permitted, inheritable and bounding, and nothing effective or ambient. Decided: `CAP_NET_ADMIN` alone, not with `CAP_SYS_ADMIN` as first planned. A sysctl's permission check, for a process that is not uid 0, looks at the uid and the file's mode; `CAP_NET_ADMIN` is the one capability a service may hold that widens it (network sysctls), and no service holds `CAP_SYS_ADMIN`, so the test-image exception does not hand it out. Opening, not writing: the kernel asks the mount for write access when the file is opened, before Landlock's check, so `EROFS` at open is the mount's refusal, and a writable `/proc/sys` changes nothing | I19 |
| Services send every signal to PID 1, their launcher and each other, try `ptrace` on each, and write the request FIFO and cgroup files: all refused | qemu. *Built so far:* the test image's `probe-escalate` (`init probe escalate probe-deaf`, `boot-test`), uid 1911, finds its launcher, `probe-deaf`'s main process and `probe-deaf`'s launcher in their groups' `cgroup.procs` and sends each of them and PID 1 signal 0 and then every signal from 1 to 64, `SIGCONT` and the real-time ones included: each must fail with `EPERM`. Different uids refuse all but `SIGCONT` within one session, and Landlock's signal scope refuses that one too. *Decided:* if signal 0 to a target is allowed, the probe reports it and sends that target nothing more, so a broken rule fails the test instead of stopping PID 1 or another service. It then calls `ptrace(PTRACE_SEIZE)` on each (refused, `EPERM` or `EKEYREJECTED`), and opens for writing, never writes, the request FIFO and 15 cgroup files: its own group's, `run/`'s and `launcher/`'s `cgroup.kill`, its group's limits, `probe-deaf`'s `cgroup.kill` and `memory.max`, and the init's and the top's (each `EACCES` or `EPERM`; `ENOENT` fails, since then nothing was tried). Moves through `cgroup.procs` are `probe-cgroup`'s. `boot_image.py --services` requires it to exit 0 | escalation |
| A test-image service with `CAP_KILL` sends every signal but the four to PID 1, `SIGABRT` and `SIGSEGV` included; nothing changes | qemu (test image) | signal table |
| A fault hook panics the init: the message is on the console and the VM reboots within 15 s | fault (test image). *Built so far:* `fault_image.py`'s `panic` (`fault-test`, x86_64) boots once with the fault switch saying `init-panic`. Once the machine is up, the test init syncs its records, writes `fault hook: fire` (`action` `panic`) and panics with `fault hook: init panic`. The console must show that panic line and then the kernel's panic on the death of init with `exitcode=0x00008600`, and no general protection fault, and qemu must exit within 15 s of the fire record, `panic=10` and `-no-reboot` turning the reboot into an exit. The next boot must read `unknown` with `boot_count` 2. Decided: the fire waits for this boot's `previous shutdown` record and then a records sync, so the next boot's count shows what reached the disk, and a fire record that says the sync failed fails the test. Found by the test: when PID 1 dies the console can still hold its records, and the kernel's panic line cuts into one and ends it, so the boot checks now look for kernel failures inside a record that does not parse. Found later: the fire waited only 1 s for the console, and with the boot's records still about 2 s behind, the panic took the ready line down with the backlog and the run saw no ready line; the fire now waits for the whole backlog | panic row |
| The init loop made to hang (fault hook): the watchdog resets the VM | fault (test image). *Built so far:* `fault_image.py`'s `hang` (`fault-test`, x86_64): the switch says `loop-hang`, and after the same sync and a fire record (`action` `hang`) PID 1's loop stops for good, so nothing pets `/dev/watchdog` again. No panic may follow, and qemu must exit from the reset no sooner than half of `machine.watchdog_s` (60 s) after the fire record, or something else reset it, and no later than 90 s. The next boot must read `unknown` with `boot_count` 2. Decided: the hang is the main thread sleeping for good in `nanosleep` (std's sleep uses `clock_nanosleep`, which PID 1's own filter refuses), not a busy loop, so the reset can only come from the watchdog's timeout and not from a soft lockup; the test machine has no watchdog device of its own, so this is the kernel's `softdog` fallback, the one every qemu boot opens | watchdog row |
| Kernel command line with extra words and `KEY=VALUE` pairs boots identically | qemu | hostile inputs |
| A second disk, and a disk hot-attached after boot, with a partition named `ninelives-data`: never mounted | qemu | hostile inputs |
| Malformed and missing config: the build fails (`init check`); booted anyway, `emergency`, power-off still works | CI, qemu | fail closed |
| qemu `system_powerdown` on x86_64 and aarch64 produces an ordered shutdown | qemu | power button |
| Acknowledged records written under `Periodic` fsync up to the power-off request are all read back after the next boot; `felixctl data inspect segments` on the disk reports nothing to repair; `previous_shutdown: clean` | qemu | 0002's durability check |
| A test writer that, on `SIGTERM`, writes a known block and exits without `fsync`: the block is there after the next boot; with a fault hook that skips `syncfs` and `sync` the test must fail, which shows it can see a skipped sync even though Felix may fsync on close | qemu, fault (test image). *Built so far:* the test image's `probe-writer` (`init probe writer`, uid 1920, long-running) removes its old block and syncs its state directory at start, then waits on a signalfd; on `SIGTERM` it writes one 4 KiB block of numbered lines to a new file and exits 0 without `fsync`. At boot step 5, before it makes that directory and so before the writer starts, the test init reads what the last shutdown left (`fault hook: writer block`: `found`, `missing`, `wrong` with the bytes read, or `error`). `boot_image.py --services` requires the writer running at the press and exiting 0 by itself after it, and the block read as `found` or `missing`. `fault_image.py` requires `missing` on every first boot, `found` on the boot after `power-off`, `disk-full` and `flood`, and anything but `found` after `skip-sync` (`fault-test`): its switch word makes final step 4 leave out `syncfs`, `sync` and the `synced` line, with one record (`fault hook: skip sync`), and that next boot must read `forced` with `boot_count` 2, the shutdown record having its own `fsync`. Decided: the block is written a few seconds before the power-off, well inside the 30 s before the kernel writes dirty data back, and into a new file, which ext4 does not flush on close; the skip is the worker leaving out steps 4 and 5, so the console still shows the sync done and the record says why. Still to come: the acknowledged Felix records of the row above, once the image has Felix | I10, durability check is sensitive |
| Power cut during shutdown, then boot: `previous_shutdown: unknown`, Felix starts | fault. *Built so far:* `fault_image.py`'s `power-cut` (`fault-test`, x86_64): the first boot must read `none` with `boot_count` 1, a fresh disk; 40 s after its ready line, so the kernel has written back what the init wrote, and once `probe-deaf` runs, the power button is pressed and qemu is killed 1 s after the stop record (0 to 4 s on the daily run), before the shutdown record, which `probe-deaf`'s 5 s deadline holds back. The second boot must reach the ready line with no failure on the console and read `unknown` with `boot_count` 2. Decided: the cut is qemu killed with `SIGKILL`, which drops what the guest had not written, like a power cut; a cut that lands after the shutdown record, or a machine already off, fails the test as a fault that missed. Still to come: Felix starting, once the image has Felix | power loss row |
| Power-off by the button, then boot: the shutdown that killed `probe-deaf` reads `forced`, and the count goes on | fault. *Built so far:* `fault_image.py`'s `power-off` (`fault-test`, x86_64): the first boot is held to the power-down boot's checks, and the second must read `forced` with `boot_count` 2, so the shutdown record and its `sync` reached the disk and were read back. Decided: the test image's shutdown is `forced`, not `clean`, because `probe-deaf` is killed at its deadline; a `clean` boot pair waits for an image whose services all stop on `SIGTERM` | I9, I10, `previous_shutdown` |
| Three machines run Felix and felixd as services; the machine whose felixd agent holds a workload's lease is killed, and another agent takes the workload over with nothing lost or repeated | qemu (test image), three machines. *Built so far:* `scripts/smoke_cluster.py` (CI's `smoke` job, x86_64, #265) boots three copies of the test image on one host bridge, each running `smoke-controlplane`, `smoke-broker` and `smoke-felixd`, the Felix and felixd releases the image ships (images/components.toml), at uids 1931 to 1933. Each starts through `init probe planted`, which adds the per-machine values (node id, advertised addresses, Raft peer token) from a file the host wrote into its state directory before the first boot and execs the program; a missing file leaves it idle. The host forms the control plane's Raft group in a network namespace at the machines' addresses, initializes a development tenant, mints its tokens and copies each member's data onto its machine's disk with a CA and certificates, since Felix mints development tokens only on a loopback listener. It then submits felixd's counter workload with a producer, kills the holder's qemu with `SIGKILL`, and passes once another agent holds the lease, the output has grown by 30 and `felixd check --complete` finds no gap, duplicate or divergence. Decided: no join, and development credentials, as #265 asks: the control-plane API is plain HTTP on the test network and Raft peers authenticate by token alone; the services' names are the smoke test's own, so the base config can take the real ones; the producer runs each batch of 10 as a fresh `felixctl pub`, killed after 15 s, because a long-lived one stops publishing and never exits once the broker that owns its stream dies. The same failover also runs daily, and on a manual run with `felixd_main`, against felixd's main branch (CI's `felixd-main` jobs, #51): felixd and its counter workload are built from main, `tools/image.sh --felixd` puts that felixd in the test image in place of the release's (test variant only, never published, listed in the image's inventory as `main@COMMIT`), and a failure opens or comments on one tracking issue; those jobs are not part of CI ok | felixd and Felix together (#116) |
| A test-image service with a pool of four slots starts children running `init probe child`; no child can write its slot's or the pool's limit files or another `cgroup.procs`, leave `<slot>/run/`, signal, ptrace or `prlimit` another child or a slot launcher, run outside the range or gain a capability, call `unshare`, `setns`, `mount` or a namespace `clone3`, or open a path outside its rules; a busy slot, a seventeenth fd, an unlisted fd kind and oversized arguments are refused with nothing started; an exit frees the slot; a restarted service finds its children in `slots`; `reset` empties a slot's directory | qemu (test image). *Built so far:* `probe-pool` (`boot_image.py --services`), with four slots at uids 300000 to 300003: a sleeper in slot 3 and `init probe child check` in slots 0 to 2, each checking its ids and capabilities, that its slot's limit files, its launcher's and the pool's `cgroup.procs` and its service's group do not open for writing, that signal 0, `ptrace` and `prlimit` on its slot's launcher and on the sleeper are refused, that `unshare`, `setns` and `mount` fail, that paths outside its rules do not open, that a TCP bind and connect are refused with Landlock's `EACCES`, that the start's fd is its stdin and it holds nothing past stderr, and that it can write its slot's directory; a busy slot, a slot past the pool, nine arguments, seventeen fds and a pipe are refused for their own reasons; `reset` empties slot 0's directory; the second instance finds the sleeper in `slots` and stops it through its slot's `cgroup.kill`, and `nl-inspect` checks every slot launcher and child against its slot. Not yet: `clone3` with a namespace flag, checked by `unshare` alone, and a service killed in the middle of a start ([0017](../decisions/0017-jailed-child-pools.md), [#344](https://github.com/GetFelix/ninelives/issues/344)) | Child pools |
| A VM's jail without QEMU: a child under the VM child profile (its own uid, Landlock read and execute on `/usr` only, a Unix socket as its one fd, a filter with no socket, namespace, mount or ptrace call, and its slot's `pids.max`) cannot open a path or device outside `/usr`, write a file, make a socket of any family, reach another slot's directory, enter a namespace, mount, or start more processes than its limit | qemu (test image). *Built so far:* `probe-vm` (`boot_image.py --services`), a pool of two slots at uids 300100 and 300101 in its own group, with `images/seccomp/vm-escape.toml` as its program's filter. Its first instance writes 4 to slot 0's `pids.max` and starts `init probe child vm-escape` there with a socket pair's end on its stdin; the child checks its stdin is that socket and its own program opens, then tries `/etc/passwd`, `/proc`, `/sys/fs/cgroup`, `/dev/null`, `/dev/kvm`, `/run`, `/`, the data partition, the pool's and the other pool's slot directories, writes to `/tmp` and `/dev/shm`, `inet`, `inet6`, `unix` and `netlink` sockets and a socket pair, `unshare`, `mount` and `ptrace`, and forks until a fork fails, which must be the third with `EAGAIN`: the slot's launcher and the probe are the other two of the four. Every one must be refused, and a socket, namespace, mount or `ptrace` call by the filter's own `EKEYREJECTED`, and the service exits with the child's verdict. A refused socket is why Felix's ports and the cloud's metadata address are out of reach: no connection can start. Decided: the filter cannot deny `execve` as #345 asks, because a pool's program filter is loaded before the slot launcher's `execve` of the program (0017), so the program's own first call would be refused; a VM's QEMU denies its own later `execve` with `-sandbox spawn=deny`, the inner of #345's two layers. `kill` is not allowed either, so the probe's forks sleep and exit by themselves ([#345](https://github.com/GetFelix/ninelives/issues/345)) | Child pools |
| `nll0` (boot step 7): only a config with both `[lan]` and `[guest]` makes it, after loopback and before the launchers, recorded with its NIC; a failure is `degraded` and boot goes on; the NIC is the lowest-numbered one `--nic any` would take, never a link made in software or another's port; the requests byte for byte and the kernel's replies, mutated, never panic. On a real kernel in a network namespace, `init probe lan` on a veth: `nll0` has the NIC's MAC, both are up, the NIC is its port with no IPv6 address; with the name taken the NIC is left as it was. `nl-network`'s own test then leases on such a bridge with `--nic any` and puts nothing on its port. *Built:* `init/src/lan/tests.rs`, `init/src/boot_plan/tests.rs`, `init/tests/probe.rs`, `network/src/service/tests.rs` | unit, root in a network namespace | Boot step 7 |

## Open questions

| Question | Proposal | Decides | Needed by |
|---|---|---|---|
| **Felix's stop contract.** What Felix's broker and control plane guarantee on `SIGTERM` (everything acknowledged written and logs closed before exit 0, in every fsync mode, including the control plane's Raft store), and their worst-case stop time. Without it, a clean exit is evidence and the end-to-end test is the proof. | A `docs/felix-contract.md` page, like felixd's, backed by Felix docs or an issue filed in Felix; deadlines set from it | NineLives maintainers with Felix | M1 (#48) |
| Whether `felixctl` ships in the Felix release tarball, and whether anything inspects the control plane's store the same way | Check 0.7.2's artifact; file a Felix issue for what is missing | NineLives maintainers | M1 |
| A readiness signal from Felix, so felixd's early exits are not counted as restarts | Live without it; revisit if boot time suffers | NineLives maintainers | M2 |
| **Platform stop budgets.** How long each cloud waits after the power button before cutting power | Measure each target and fill the budget table; a target whose budget cannot cover Felix's deadlines is reported, not shipped silently | NineLives maintainers | Each cloud target's first M2 run |
| **Which DHCP client, and whether it splits.** It must run non-root with no hook script, as a parser with no capability and an applier whose only capability after start is `CAP_NET_ADMIN` and whose seccomp filter allows only `AF_NETLINK` with `NETLINK_ROUTE`. dhcpcd's privilege separation expects to start as root, and whether its pieces map onto this split is unverified. Decided in [network.md](network.md) (accepted 2026-12-25): a small client in Rust as two services, the applier keeping its packet sockets. | Try dhcpcd in qemu; if it cannot be split this way, a small DHCP client in Rust as two processes (not PID 1) | Network design | M1 |
| DNS: something must write `/run/resolv/resolv.conf` without a shell hook. Decided in [network.md](network.md): the client writes it directly | The DHCP client writes it directly. The join needs no DNS and records brokers and the control plane by address ([join design](join.md#the-config-partition)), so only the time client may still need names | Network design | M1 |
| How the seccomp and Landlock profiles are produced and reviewed | Recorded from qemu runs, minimised by hand, compiled at image build, reviewed on each component bump; the image build fails when a call in the recorded trace is outside its profile. *So far:* recorded with `strace` from the smoke workload on the host rather than in qemu, checked by running it again under the compiled programs, compiled at image build ([Service profiles](#service-profiles)); a Felix or felixd bump records again. The build's check against a qemu trace is not built | Image design | M1 |
| **Authenticated time.** Clouds' metadata NTP servers do not offer NTS. Without it an on-path attacker can step the clock: certificates then fail (forward) or expired ones pass (back). chronyd is limited to stepping during its first three updates (`makestep 1 3`) and refuses offsets over 1000 s after that (`maxchange`). Whether Felix and felixd leases depend on wall time is not documented. | NTS where the servers support it; otherwise the limits above, and the threat model decides | Threat model (#56) | M1 |
| Whether Felix waits for time sync, since certificate checks need a sane clock | No wait for Felix: the join already waits for a synchronized clock before any service that holds a certificate exists ([join design](join.md#time)); later boots have an RTC or the hypervisor clock | Threat model (#56) | M1 |
| **Data partition integrity.** Anyone who can rewrite the disk offline reaches the kernel's ext4 parser while the init is still root, and can plant or alter Felix's data and credentials. Integrity or encryption sealed to a TPM or vTPM would close that. | Treat it as a likely requirement; #56 decides, with M3's verified boot | Threat model (#56) | M3 at the latest |
| **Threat model assumptions** this page makes: the image is trusted once built and, from M3, verified; the data partition is not trusted for what runs but is trusted against offline tampering until the question above is settled; physical access is out of scope until M3; a compromised service is the main attacker. | Confirm or correct in #56 | Threat model (#56) | M1 |
| Whether `emergency` should reboot so M3's boot counting can fall back to the other image (a failed drop already powers off) | Stay up and report until M3; M3 decides | A/B design (#8) | M3 |
| cgroup numbers (`memory.min`, `cpu.weight`) and quotas | From the N4 measurement | NineLives maintainers | M2 |
