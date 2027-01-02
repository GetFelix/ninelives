# Threat model

Who attacks a NineLives cluster, what they start with, what they want, and
what stops them. Every component design cites the threats here that it
answers ([CONTRIBUTING.md](../CONTRIBUTING.md#component-designs)), and every
mitigation names the [requirement](requirements.md) that checks it.

It also covers the two programs people run on their own computers, `fx` and
Mission Control ([below](#the-computer-of-the-person)). The rest of
this page covers the image and the machine: the kernel, the init, the
services it starts, how a machine joins, how the image is built, signed,
booted and updated. Felix and felixd are in scope as components the image
ships and configures, at the versions pinned in
[`images/components.toml`](../images/components.toml) (Felix 0.8.1,
felixd 0.2.0-preview.6). Their own threat models are the source for how they behave:
Felix's [auth design](https://github.com/GetFelix/felix/blob/v0.8.1/docs/auth.md),
[internal threat model](https://github.com/GetFelix/felix/blob/v0.8.1/docs/threat-model-internal.md)
and [security page](https://github.com/GetFelix/felix/blob/v0.8.1/docs-site/src/content/docs/security/index.md),
and felixd's [grants](https://github.com/GetFelix/felixd/blob/v0.2.0-preview.6/docs/design.md#grants)
and [credentials](https://github.com/GetFelix/felixd/blob/v0.2.0-preview.6/docs/design.md#credentials).

**What is built.** The image builds and boots in qemu in CI (x86_64 and
aarch64), with the pinned kernel and our init as PID 1. The production image
runs the join, the renewal helpers, Felix and felixd, and CI forms a cluster
from it and the issuer image (`scripts/formation_test.py`); `felixd init` is
not run there yet. What a booted
machine runs today is in the [README](../README.md). Every NineLives
mitigation below is a requirement, and a threat counts as closed only once
that requirement's check passes. Where this page says Felix or felixd does something, that is in the
pinned release.

## How to read it

One compromised machine is a foothold into every other machine and into the
log. Attackers now include automated ones that find every reachable bug in a
parser and chain small holes faster than a person reviews them. So this page
assumes:

- **Any bug an attacker can reach will be found.** A defence that relies on
  nobody noticing a weakness counts as no defence.
- **Code execution in a service is followed by a kernel exploit.** The
  no-root rule ([below](#no-root-after-early-boot)) means a compromised
  service starts with only its own uid, but an attacker who finds a reachable
  kernel bug gets the whole machine. So each service is judged twice: what its
  own uid reaches, and what a fully compromised machine reaches.
- **Two independent checks beat one strong one.** Where a threat has a single
  mitigation, the table says so.

A threat is closed by a requirement, is a **gap** (no mitigation exists; the
row names the new requirement or upstream issue that would close it), or is
**accepted** with the reason. Upstream gaps are things only Felix or felixd
can fix; NineLives configures around them where it can and says so here.

## What we trust

These are assumptions, not threats we defend against:

- **Hardware, firmware and the hypervisor.** CPU, memory, disk controller,
  UEFI firmware, and on a cloud the provider's hypervisor and control plane.
  A cloud provider can read any machine it hosts.
- **The cryptography** in TLS 1.3, Ed25519, SHA-256 and the signature schemes
  named below, as implemented by rustls, ring and the kernel.
- **GitHub** as a host for source and releases, its Actions OIDC issuer, and
  Sigstore's Fulcio and Rekor for keyless signatures.
- **Debian's archive signing keys and kernel.org's stable maintainers' keys**,
  pinned as described in [0006](decisions/0006-debian-base.md) and
  [0007](decisions/0007-kernel-from-upstream-source.md).
- **The cluster's operators.** Whoever holds the control plane's admin
  credentials or the image signing keys can do anything. This page is about
  limiting what everyone else can do.

## Assets

| # | Asset | Where it lives | What an attacker wants with it |
|---|---|---|---|
| A1 | **The log**: every stream and cache of every tenant, including workload inputs, outputs, snapshots, specs and modules | Brokers' directories on the data partitions of core and storage machines, in plaintext ([Felix: not built](https://github.com/GetFelix/felix/blob/v0.8.1/docs-site/src/content/docs/security/index.md#not-built)) | Read it, append to it, erase history (trims), or stop it |
| A2 | **Control-plane metadata**: tenants, RBAC, shard placement, membership, and every tenant's Ed25519 signing-key seeds | The Raft store on every core machine's data partition. The seeds are stored as they are; whoever reads them can mint a token for any tenant ([Felix](https://github.com/GetFelix/felix/blob/v0.8.1/docs/metadata-raft-design.md)) | Mint credentials, change who may do what, replace the store |
| A3 | **Machine credentials**: join token, node tokens and refresh tokens, the broker's node credential, broker and Raft TLS keys, the bootstrap token, and the CA keys that issue certificates | Data partition (S8), except the join token, which arrives on a config partition or from cloud metadata, and the CA keys, whose home is not decided ([#16](https://github.com/GetFelix/ninelives/issues/16)) | Act as a machine, or as the control plane |
| A4 | **Node identity**: the node id felixd and the broker use, and the certificate names bound to it | Data partition, from the join | Pose as another machine, take its work |
| A5 | **Workload outputs and decisions**: what workloads write, which felixd keeps exactly once | Part of A1 | Forge or suppress results other systems act on |
| A6 | **The image and its signing chain**: this repository, `components.toml`, the Debian snapshot pin, kernel source and keys, CI, the build, and the image signing keys (from M4) | GitHub, CI runners, wherever signing keys are kept (S13) | Ship code that runs on every machine |
| A7 | **Availability**: a quorum of core machines, leases, the time source | Spread across the cluster | Stop work, or make failover churn |

## Attackers

| # | Attacker | Starts with | Typical goal |
|---|---|---|---|
| X1 | **Network attacker on the cluster network** | Can send, drop, delay and observe packets on the network the machines share. On a cloud this includes a neighbour on the same virtual network and anyone who reaches an exposed port. | Steal credentials in transit, impersonate a machine, exploit a listening parser |
| X2 | **Compromised workload** | A WebAssembly module running under felixd, submitted by a submitter or by someone holding a submitter's credential | Escape the sandbox, read or forge other workloads' data, exhaust the machine |
| X3 | **Compromised service** | Code execution as one service's user (broker, control plane, felixd, DHCP or time client, the join, the diagnostics interface), through a bug | Read other services' secrets, become root, call out |
| X4 | **Compromised machine or peer node** | Root on one machine, with all of its credentials. Also covers credentials stolen from a machine and used elsewhere. | Move to other machines and to the log |
| X5 | **Malicious upstream** | A release of Felix or felixd, a Debian package, the kernel source, a Rust crate, mkosi, a GitHub Action or CI tool | Get code into every image |
| X6 | **Compromised CI or release pipeline** | Control of a workflow, a runner, a maintainer's GitHub account, or (from M4) a signing key | Publish an image that machines accept |
| X7 | **Physical access** | The disk (stolen, decommissioned, or a cloud snapshot), the console, or a device port | Read the data partition, change what boots |
| X8 | **Hostile VM guest** | Root inside a VM, which its tenant controls by design, with the guest's virtual devices and its network | Escape to the host, reach other guests' disks and networks, the host's and Felix's ports, or another tenant's secrets through shared hardware |
| X9 | **Attacker from the web** | Can send HTTP/HTTPS requests to ports 80 and 443 on an edge machine's outer interface as a stranger, a signed-in app user, or a hostile web site a signed-in person visits in the same browser | Forge caller identity (`as`), hijack or cross-site replay a session, smuggle HTTP requests to VM web software, leak secrets or private keys to the log, or exhaust edge/log capacity |
| X10 | **Attacker on the person's computer** | Another account on the computer, the lost or stolen computer itself, or a file the person was sent, such as a module or a replaced copy of the app | Take the person's credentials, or have the person's own tools ask for something the person did not mean |

X2 is treated as X3 for felixd. A plugin's host part that is compromised is X3
at that part's uid, with the capabilities and devices its plugin needs. X3 is analysed at the service's own uid in
[No root after early boot](#no-root-after-early-boot), and as X4 for when it
also has a kernel exploit.

## Trust boundaries

| # | Boundary | Between | What enforces it |
|---|---|---|---|
| B1 | **Machine** | One machine and the network, and so every other machine | Ports open only as listed (S7); mutual TLS with certificates from the join on every Felix listener that takes a client CA, and client certificates bound to the token's subject on the client port (S10); per-machine, short-lived credentials (S19); limited egress (S18) |
| B2 | **Service** | Services on one machine, and each service and the kernel | Per-service user, cgroup, seccomp, Landlock, no capabilities beyond each service's listed ones (S6); no root after early boot (S24); hardened kernel without modules (S2); read-only root (S3) |
| B3 | **Workload sandbox** | A WebAssembly workload and felixd's process | felixd's Wasm runtime, fuel and memory limits; the only effect felixd itself performs is reading the time, and its shipped admission policy lets no workload bind one |
| B4 | **Felix tenant** | Tenants, and inside felixd's tenant the namespace and its `.sys` namespace | Felix tokens carry a tenant and permissions, checked by every broker; felixd's grants |
| B5 | **Control plane** | Who may mint credentials, change RBAC and membership, and place shards, versus everyone else | Mutual TLS between members, each certificate naming one member (S10); `felix-controlplane` audience tokens over mutual TLS, bound to the certificate's subject (S10); the join (S20) |
| B6 | **Build pipeline** | Source and upstream inputs, and the bytes a machine boots | Pinned and verified inputs (S4, S21, S23), reproducible builds (S5), signatures and verified boot (S13), authenticated updates (S22) |
| B7 | **Actuation** | The log and the world outside it: hypervisors, storage, network, BMCs and other services an effect or a driver calls | A fencing token on every call, checked at the target; callers authenticated by machine certificate and role; typed calls only; no secrets on the log (S26, [0013](decisions/0013-actuation-contract.md)). felixd can call executor services since 0.2.0-preview.5 and no image names one, so felixd itself serves only `time/now`, which acts on nothing. On workers, the compute image runs the drivers for VMs, volumes and guest networks, which act on that machine |
| B8 | **VM** | A guest and its host: QEMU's device model, KVM and the host kernel, the guest's disks and taps, and the guest network | Not built. Planned: QEMU at a uid of its own per VM from a reserved range, under its own seccomp sandbox and Landlock ([#345](https://github.com/GetFelix/ninelives/issues/345), [0017](decisions/0017-jailed-child-pools.md)); no host address on guest bridges and per-port anti-spoofing ([#346](https://github.com/GetFelix/ninelives/issues/346)); a compute kernel profile ([#347](https://github.com/GetFelix/ninelives/issues/347)); untrusted tenants only on workers labelled for them ([#348](https://github.com/GetFelix/ninelives/issues/348)) |
| B9 | **Edge web gateway** | Strangers and browsers on the outer network (`X9`) and the cluster's apps, log, identity provider, and VM `pages` ports | Dedicated `edge` profile running only `nl-web` and `nl-web-certs` (no VMs, no broker, no felixd; S7, S18); stateless authenticated OIDC session verification (`__Host-nl` sealed cookie bound to host + JWKS bearer tokens + `web/sign-out@1` watermarks); admission-enforced `web.open`/`web.close` grants and per-address targets (W2, W3, W7, W8); ACME key locality (W6); strict HTTP/1.1 parsing, body/rate limits, and rewritten VM passthrough with explicit unrecorded disclosure ([web-gateway.md](components/web-gateway.md), [0030](decisions/0030-web-software-in-a-vm.md), [#548](https://github.com/GetFelix/ninelives/issues/548)) |

```mermaid
flowchart LR
    subgraph build["B6: build pipeline"]
        src["source and pinned inputs"] --> ci["CI build, twice"] --> sign["signing (M4)"]
    end
    subgraph m["one machine (B1)"]
        subgraph svc["services (B2)"]
            fx["felixd"] --- wasm["workloads (B3)"]
            qemu["VM guests (B8, planned)"]
            br["broker"]
            cp["control plane (core only, B5)"]
        end
        data[("data partition")]
    end
    sign -->|image| m
    net(("cluster network (X1)")) <--> m
    br -->|"records of many tenants (B4)"| data
    cp -->|"signing keys, RBAC"| data
    fx -->|"effects, fenced (B7)"| world(("hypervisors, storage, BMCs"))
```

## What one compromised machine can do

This is the question every design here has to answer, so it gets its own
section. Without root, a compromised service reaches only its own row in
[What a compromised service still reaches](#what-a-compromised-service-still-reaches).
This section assumes the attacker also has a kernel exploit: X4, root on one
machine, with every credential on it. The attacker can reach other machines
only through the ports S7 lets them open, and only with the credentials this
machine holds.

**A core machine today is the whole cluster.** Its control-plane member holds
every tenant's signing-key seeds, so it can mint a Felix token for any tenant
carrying any permission, cluster scope included, and every broker accepts it.
Its member is part of the Raft group, and a member that speaks for the group
can change any metadata. It speaks only as itself, and no peer request
replaces the whole store
([Felix](https://github.com/GetFelix/felix/blob/v0.8.1/docs-site/src/content/docs/security/threat-model.md#4-control-plane-member-to-member)).
If the CA that issues broker certificates is kept on core machines, it can
also issue a certificate for any node id. Nothing in NineLives or Felix limits
this today (T24, T25).

| Role | Holds | Can do to other machines and the log | Cannot do |
|---|---|---|---|
| **core** | Everything a storage machine holds, plus the Raft store (signing-key seeds, RBAC, membership), the Raft TLS key, and while the cluster forms, the bootstrap token | Mint any token for any tenant; read, append to and trim any stream; change RBAC; change metadata; move shards; admit machines | Rewrite records already stored on honest replicas through replication, which compares bytes and refuses a conflict; make a follower that holds records discard them through bootstrap ([Felix](https://github.com/GetFelix/felix/blob/v0.8.1/docs/threat-model-internal.md)). Neither stops a forged token with trim rights. |
| **storage** | Broker TLS key and node credential (`node.view:cluster:*`), felixd's node token and refresh token, the plaintext records of the shards it holds | Read every record of every tenant on its shards; append records to shards it replicates, indistinguishable from the leader's; serve wrong data to readers that reach it; act with the rights of any client token presented to it, until the token expires (900 s by default) or is revoked, but only by forwarding requests to other brokers; the owner also checks the certificate chain, which the broker was shown with the token (T73); read cluster metadata | Mint tokens; touch shards it does not replicate; speak as another broker (certificates are bound to node ids); present a client's token on another broker's client port, which needs the certificate key bound to the token's subject; delegate it, since `/token/delegate` needs `token.delegate` and a `may_act` naming the caller; use a client's broker token against the control-plane API (audiences differ) |
| **worker** | felixd's node token and refresh token | Through the node grant in `default`: read every stream and cache in its own tenant namespace (`default`) and `default.sys`; take leases and write outputs for tenant workloads in `default`; overwrite shared archived snapshot chunks and `default` node entries; poison `default.sys/sys.facts` ([felixd grants](https://github.com/GetFelix/felixd/blob/v0.2.0-preview.6/docs/design.md#grants)) | Reach `system` or `system.sys` as a node, write `system` `leases`/`epochs`/`nodes`/`wl.*.out` or `sys.*` control streams, impersonate or update system programs, claim `role=core` placement, or hold system-only grants (`system.lease`, `admission.write`, `vm.place`, `storage.place`, `network.place`) ([0019](decisions/0019-system-programs-namespace.md), [#273](https://github.com/GetFelix/ninelives/issues/273)); write `sys.specs` or modules; change RBAC; reach other namespaces or tenants; mint tokens; rewrite records already written (trims need `--grant-trim`, which the image and `fx cluster` never pass, T28) |
| **edge** | Gateway Felix client certificate and token scoped only to accepted `web/open` targets (W3), the shared session sealing key, and this machine's local ACME account and host TLS private keys (W6) | Act as any person permitted on addresses open on this gateway towards those apps' call inputs, read their own answers and named live views, and intercept or forge traffic passing through to open VM `pages` ports (passwords for VM web software included) until revoked and the session key is rotated; every call it publishes is attributed on the log to this machine's principal | Run or reach VMs beyond open `pages` ports (W8), run a broker or felixd, read or write streams of apps not named in an accepted `web/open` (W3), sign in to Felix as a person, start or stop workloads, or read another edge machine's ACME/TLS private keys (W6) |

Every role can also attack other machines' listening services with crafted
input (T29), and every role can stop being a working member of the cluster.
The worker row is the floor: even the least privileged machine can forge a
tenant workload's output in `default`, but cannot reach or forge control
programs in `system` (T84, T124, [#273](https://github.com/GetFelix/ninelives/issues/273)). `felixd check --complete` finds outputs
that differ from a replay of their inputs, but not outputs produced from
inputs the attacker also forged.

What narrows each row:

- **Worker:** system programs are isolated in `system` on `core` machines only
  (`felixd-system`, `role:felixd.system.node`, `system/admission` `system_tenant`
  rules requiring `system.lease` + `role=core` placement, `fx cluster` zero-overlap
  RBAC policy audit, and `fx grant` refusal of system-only grants, [#273](https://github.com/GetFelix/ninelives/issues/273)).
  Within a namespace, per-lease tokens restrict stream writes to lease holders
  (production brokers configure `FELIX_LEASE_TOKEN_KEY_FILE`), while upstream
  cache-write hardening on `leases`/`epochs` remains tracked in
  [felixd#74](https://github.com/GetFelix/felixd/issues/74).
- **Storage:** signed records, so a reader can tell a broker's injected record
  from a producer's. Felix has none (T26).
- **Core:** signing keys held somewhere other than the Raft store of a machine
  that also runs a broker and workloads. Felix cannot do that (T24). Each
  member already has its own Raft certificate, which does not stop it changing
  metadata as a member (T25). Until then, the only lever is keeping
  workloads off them ([0018](decisions/0018-workloads-on-core-machines.md)).

## No root after early boot

Nothing on a NineLives machine runs as root once early boot is over, PID 1
included: the no-root rule (S24). The init drops to its own uid and keeps
only a few capabilities, each with a stated reason. There are no setuid
binaries, no file capabilities, no root login or root shell, and no service
gets a capability that amounts to root.

What that buys: getting root back after the drop takes a kernel bug. There is
no setuid program to exploit, no root daemon to send input to, and no file
that grants capabilities when executed.

Locked securebits (`NOROOT`, `NO_SETUID_FIXUP`) are not enough on their own.
They stop a process gaining capabilities when it executes a program, but uid
0 still matters: root-owned files and several `/proc/sys` checks key on the
effective uid. A PID 1 that kept `CAP_SETUID` could `setuid(0)`, write
`kernel.core_pattern` as a pipe to a program of its choosing, and the kernel
would run that program as full root on the next crash. So:

- **PID 1 keeps only `CAP_KILL` and `CAP_SYS_BOOT`.** Before the drop it
  forks one launcher per service, already running as that service's uid and
  holding only that service's listed capabilities. After the drop PID 1
  cannot change uid. A qemu test checks that its uids are not 0, its
  `CapPrm` has no `CAP_SETUID` and its securebits are locked; calling
  `setuid(0)` from PID 1 itself would need a test hook inside it.
- **Launchers are protected from their own services.** A launcher runs at its
  service's uid without the service's seccomp filter or Landlock rules, so the
  service could otherwise ptrace it. Yama's `ptrace_scope` is 3, so nothing
  can ptrace anything, and launchers are non-dumpable. A launcher takes no
  input from its service, and each service's seccomp filter allows
  `prlimit64`, `setpriority`, `ioprio_set` and the `sched_set*` calls only on
  the caller itself. PID 1 cannot fork a new launcher after the drop, so when a
  Felix or felixd launcher dies the init reboots the machine, at most twice in
  any 24 hours of uptime counted across boots; after that the machine stays
  up and degraded (T74).
- **Capabilities are listed per service** (S6). The DHCP applier and the
  time client get theirs as ambient capabilities from their launchers, since
  with no file capabilities that is the only way to hold one across `exec`.
  Every other service holds none, and each service's bounding set holds only
  its list, with `no_new_privs` set.
- **`CAP_NET_ADMIN` cannot change the packet filter's rules, but tc can get
  around them.** The packet filter is loaded before the drop. DHCP is split:
  an unprivileged parser reads replies from a packet socket the applier
  opened and handed to it, and passes a typed lease to the applier. The
  applier opens the socket with protocol 0, attaches a classic BPF filter
  that passes only DHCP and locks it with `SO_LOCK_FILTER`, and only then
  binds it to one interface and the protocol, so it never receives stray
  packets before the filter is on; the parser's
  seccomp filter denies `bind` and `setsockopt`, so it cannot widen what it
  receives. The applier's seccomp filter allows netlink sockets only for
  `NETLINK_ROUTE`, so `NETLINK_NETFILTER` is denied, and denies the xtables
  `setsockopt` options (`IPT_SO_SET_*`, `IP6T_SO_SET_*`, `EBT_SO_SET_*`,
  `ARPT_SO_SET_*`, `IP_VS_SO_SET_*`), which change rules without netlink; S2
  also leaves legacy xtables and IPVS out of the kernel. That does not cover tc: qdiscs, classifiers and
  actions such as `pedit`, `nat` and `mirred` are configured over
  `NETLINK_ROUTE`, and run before netfilter on ingress and after it on
  egress, so they can rewrite or redirect what S7 and S18 allow. S2 builds the
  kernel without the classifiers and actions NineLives does not use; what is
  left is open ([#69](https://github.com/GetFelix/ninelives/issues/69)).
  Unprivileged user namespaces are off (S2), so no service can gain
  `CAP_NET_ADMIN` in a namespace of its own and reach nf_tables or tc that
  way.
- **Nothing a root-owned check guards stays writable.** `/proc/sys` is
  read-only after boot, `kernel.core_pattern` is fixed on the kernel command
  line at build to a path, never a pipe, and no root-owned file is writable
  after the drop.
- **The image build fails** on any file with a setuid bit or a
  `security.capability` attribute.

### What a compromised service still reaches

Each row is X3: code execution as that service's uid, without a kernel bug.

| Service | Reaches without root | Cannot reach |
|---|---|---|
| Felix broker | Its data directory, so every record of the shards it holds, in plaintext; its TLS key and node credential; client tokens presented to it, usable only through forwarding (T73); the ports S18 allows. This is the storage row of the next section. | The control plane's store and Raft key, even on a core machine; felixd's token; the packet filter, the clock, other services' memory |
| Felix control plane (core) | The Raft store, so every tenant's signing-key seeds, and its member's Raft key. **This is the whole cluster** (T24, T25); the no-root rule does not narrow it. | Other services' files on the machine, which it does not need |
| felixd | Its node and refresh tokens, and the workloads it runs: the worker row of the next section | The broker's records on disk, the control plane's store |
| DHCP parser | A packet socket the applier handed it, bound to one interface with a locked filter that passes only DHCP: it can read DHCP replies, send forged frames on the local link, and feed the applier a lease. No capability, and no `bind` or `setsockopt`. | Routes, addresses, the packet filter, credentials, records, the clock |
| DHCP applier | `CAP_NET_ADMIN`, `CAP_NET_RAW` and `CAP_NET_BIND_SERVICE` (ambient, listed in S6), with netlink limited to `NETLINK_ROUTE`: addresses and routes, so it can send this machine's traffic anywhere; no tc, which is compiled out, and no path past the packet filter, whose hooks run after any route ([init design](components/init.md#bounding-the-clock-and-the-network-helpers)); raw sockets, so it can sniff and spoof on the machine's interfaces. TLS keeps the traffic unreadable (T2). A bug in route handling reached through it is a kernel bug (T70). | The packet filter's rules (no `NETLINK_NETFILTER`, no xtables `setsockopt`), credentials, records, the clock |
| Time client | `CAP_SYS_TIME` (ambient, listed in S6): the machine's clock. On a core machine, the control plane then mints tokens whose `iat` and `exp` follow that clock, and other brokers accept them until `exp` by their own clocks, so a clock set a day ahead yields tokens valid for a day. Revocation cutoffs move the same way. | Credentials, records, the packet filter |
| Join | The join token, and write access to every service's credential directory. That includes the CA bundles felixd and the broker trust, so it can install an attacker's CA and let a fake broker or control plane collect their tokens (T2). It never holds the Raft peer token or a Felix token ([join design](components/join.md)). **This is the machine's whole identity** (T71). | Running as another service's uid; it writes credentials without `CAP_DAC_OVERRIDE` or `CAP_CHOWN`, into directories made for it |
| Diagnostics interface | Every service's captured output, and kernel crash dumps, which hold credentials (T22) | Writing anything |
| `nl-web` (edge) | Ports 80 and 443 handed in by init, read-only access to this edge machine's TLS certificates/keys and site cache, the shared session sealing key, Felix calls/views scoped to open addresses (W3), the identity provider, and open VM `pages` ports (W8). No capabilities. | Writing TLS keys or ACME account keys (`0600` owned by `nl-web-certs`), reading or publishing to streams not named in an accepted `web/open` (W3), reaching other machines' services or unlisted guest ports (S18, W8) |
| `nl-web-certs` (edge) | Its own ACME account key (`0600`), writing `<host>.pem` certificates atomically (`0640`), outbound HTTPS (443) to the ACME authority, and publishing non-secret HTTP-01 challenge responses / certificate status observations. No inbound listening ports and no capabilities. | Inbound browser traffic, the session sealing key, Felix workload streams, VM guest networks, or other edge machines' private keys (W6) |
| PID 1, after the drop | `CAP_KILL` and `CAP_SYS_BOOT`: starting, stopping and signalling every service through its launcher; every service's captured output; the cgroup tree; reboot. Each launcher runs only its own service's program from the read-only root, with settings fixed before the drop, so PID 1 cannot run other code as a service's uid. If the init design cannot hold that, this row is the union of every row above, and on a core machine the cluster. | Root or any other uid: it has no `CAP_SETUID`, `CAP_SETGID` or `CAP_SYS_ADMIN` |

So the rule turns most service compromises into that service's reach and no
more. It does not help where the service's own reach is already large: the
control plane, the join, and PID 1 if its launchers take orders. Those must
take the least untrusted input, which is why the join config is parsed outside
PID 1 (T21) and the join runs only on first boot (T71). The network helpers
keep capabilities that cut into other requirements, bounded from outside
the helper ([init design](components/init.md#bounding-the-clock-and-the-network-helpers)): the DHCP applier's `CAP_NET_ADMIN` can
reroute traffic to another next hop but not past the packet filter, and a
clock change outside the policy is caught by PID 1 and ends in a reboot, so
`CAP_SYS_TIME` defeats S15 for seconds, not for a token's lifetime (T69, T70).

### From kernel exec to the drop

Between the kernel starting PID 1 and the drop, PID 1 is uid 0 with every
capability. Anything that subverts it in that window gets the machine with
nothing to escalate. What it handles there:

- **The kernel command line and the root.** Fixed by the image. Before M4
  nothing verifies them, but an attacker who can change them has already
  replaced the init itself (T46). From M4 they are signed and verified (S13).
- **The data partition**, which PID 1 mounts. The filesystem metadata is
  parsed by the kernel and can be crafted by anyone who wrote the disk offline
  (X7). S16 requires encryption over keyed checksums (0037), so a block
  changed offline is refused before the filesystem parses it, except in an
  area marked as recently written, which reads as an older copy of itself or
  as noise. That does not cover root on the
  running machine, which writes through the decrypted device (T19). Before
  the drop PID 1 reads one file from the data partition, the join's role
  file, as root, because the packet filter it loads depends on the role. It
  reads it beneath `$DATA` with no links or mount crossings, on a `nodev`
  partition, and takes from it only a role or a fixed reason, never the
  file's bytes ([init](components/init.md)).
- **Devices** as they appear. A hostile device attacks the kernel's driver,
  not PID 1 (T54).
- **Its own code.** A bug in the early-boot path runs as root. That path stays
  small, reads no network input and no join config, and starts no service
  before the drop.

The init design has to list everything PID 1 does before the drop and the
capabilities it keeps after it, and a qemu test checks `/proc/1/status` after
boot: no uid or gid 0 (real, effective, saved or filesystem), only the listed
capabilities effective and permitted, and securebits locked (T67, T68).

## Credentials: blast radius and rotation

Every machine credential, what stealing it gives, and how it is replaced and
revoked. "Not built" means NineLives has no code for it yet.

| Credential | Held by | Lifetime | Stolen, it gives | Rotation | Revocation |
|---|---|---|---|---|---|
| Join token | The config partition or cloud metadata, until used | Single use, short expiry (S20) | A machine's credentials for the role the token names. For a core role, the cluster. | One per machine | Refused once used or expired (S20). The issuer accepts it and issues certificates; Felix tokens are then exchanged from those certificates, never from the join token ([join design](components/join.md), [0009](decisions/0009-node-tokens-from-felix-exchange.md), proposed). The join and the issuer are built; the qemu refusal tests are not ([#64](https://github.com/GetFelix/ninelives/issues/64)). |
| felixd node token (broker audience) | Every machine | 900 s access token | The worker row above, until it expires | felixd re-reads the file on every use and refreshes it before expiry from the refresh token file the image names ([felixd#276](https://github.com/GetFelix/felixd/issues/276)). `renew-felixd` starts a new chain when that one is dead. | Felix revokes a principal and ends its broker streams, so revoking one machine needs one principal per machine (S19). On a broker that cannot reach the control plane, revocation fails open: a revoked token works until it expires, when its streams also end. |
| Refresh token | Every machine | 30 days, single use | A chain of fresh node tokens. Using it once revokes the chain when the genuine holder refreshes next, so theft is detected rather than silent, except within the 30 s reuse window | Every refresh replaces it | Ends with the principal's revocation |
| Broker node credential (`felix-controlplane` audience) | Core and storage | 900 s, refreshed by the broker | The cluster's catalog, nodes and placement: reconnaissance, not writes | Broker's own refresh loop | As above |
| Broker TLS certificate and key | Core and storage | At most 24 h, renewed at half its life (S19) | Speaking as that broker to peers and clients | Files re-read every 30 s | Felix documents no revocation list, so only expiry ends one. Short lifetimes are the only revocation (S19). |
| Client certificate and key (felixd and every service client) | Every machine | At most 24 h, renewed at half its life (S19) | Presenting that machine's tokens on a client port, where the broker binds the token's subject to the certificate. The join issues felixd's and the image points felixd at it. | felixd re-reads them for each connection. Felix 0.8.1 brokers read their control-plane client certificate only at start ([felix#2837](https://github.com/GetFelix/felix/issues/2837)), so `renew-broker` asks the init to restart the broker after each renewal ([renewal helper](components/renew.md#the-services-restart)) | Expiry only |
| Raft TLS certificate and key | Core | At most 24 h, renewed at half its life (S19) | Speaking as that one member: the certificate names it, and Felix refuses a message that speaks for another ([felix#2802](https://github.com/GetFelix/felix/issues/2802)). Broker replication certificates are bound to node ids the same way. | Files re-read every 30 s ([felix#2815](https://github.com/GetFelix/felix/issues/2815)) | Expiry, after renewal is refused (S25). Felix can also refuse one certificate (`FELIX_RAFT_TLS_REVOKED`), which the image does not set |
| Raft peer token | Nobody: the image sets none, and members authenticate by certificate | n/a | n/a | n/a | n/a |
| Tenant signing keys | The Raft store on every core machine | Until rotated | Any token for that tenant | Stage, activate, retire through the control plane ([Felix](https://github.com/GetFelix/felix/blob/v0.8.1/docs/auth.md#rotating-signing-keys)) | A retired key keeps verifying on a broker for about 10 minutes, and for up to 24 hours on a broker that cannot reach the control plane |
| Bootstrap token | The core machine forming the cluster | Static, while bootstrap is on | Initialising tenants; with dev tokens on, any token | Felix accepts a previous token alongside the current one | Turn bootstrap off (S20). The image leaves it on, on loopback, after the cluster has formed, by default; a cluster provisioned with `NINELIVES_BOOTSTRAP_LISTENER=off` starts each core machine's control plane without it, and without the token, from that machine's next boot after formation ([formation](components/formation.md#the-bootstrap-listener-after-formation)) |
| Admission token and control-plane token | The one machine running admission, and `felixd init` once | Per Felix token TTL | Admission: write `sys.specs` and `sys.revocations` (the tenant's revocations, which admission reads back), delete, patch or trim any workload stream (`stream.manage`), and read the tenant's grants and role assignments (`rbac.view`). Control plane: create streams and RBAC policy. | As for node tokens | As for node tokens |
| An operator's Felix tokens | fx's token directory on the operator's own computer ([formation](components/formation.md#operators-felix-access)) | 900 s access token, refresh chain 30 days | Tenant admin, and over `cluster:*` `tenant.manage`, `node.view`, `node.manage`, `rbac.policy.manage` and `rbac.assignment.manage`: it can grant any cluster-wide right to anyone, such as managing tenants or reading the audit log (accepted 2026-12-25 so operators can grant a storage machine joined after formation its node, [formation](components/formation.md#a-storage-machine-joined-after-formation)). Useless without the operator's client certificate key (S10) | fx refreshes; a narrow Felix right for node grants should replace the two RBAC rights | Removing the operator revokes `op/<name>` in Felix; rules and groupings it wrote stay until removed |
| Lease key | Every broker, shared, if lease tokens are turned on | Static | Minting lease tokens every broker accepts | Not used yet: felixd 0.2.0-preview.6 uses lease tokens when brokers have a key, and the image does not set one | n/a |
| CA keys (broker, Raft) | Not decided ([#16](https://github.com/GetFelix/ninelives/issues/16)) | Long | A certificate for any node id | Not designed | Not designed |
| Stored credentials (a box's password, a bucket's key, a web call's key) | Core machines can open all of them; a service holds those its work uses, in memory. Felix holds them sealed | Until replaced or ended | What that password opens, at somebody else's system | A person sets a new version, signed ([0034](decisions/0034-credentials-are-sealed-to-the-core-machines.md)). Not built | End the version here, and change the password at its source. After a core machine is taken over: all of them |
| Recovery key of the stored credentials | The operator, off the cluster | Long | With a copy of Felix's data, every stored credential | Not designed | Not designed |
| Image signing keys | Outside CI's reach (S13) | Long | Images every machine boots | Written down with S13; not designed | Through the firmware's key database; not designed |
| Web gateway session sealing key | Shared across `edge` machines (`nl-web`) | Until rotated | Minting or forging `__Host-nl` stateless OIDC session cookies for any open web address | Rotate across edge machines after any edge compromise ([web-gateway.md](components/web-gateway.md#security)); individual users can also be signed out immediately via `ninelives:web/sign-out@1` | Replacing the key invalidates all cookies immediately; revoking an edge machine stops it publishing to Felix (S19, S25) |
| Edge ACME account and host TLS keys | Local to each `edge` machine (`nl-web-certs` writes `0600`/`0640`; `nl-web` reads host keys only) | Fresh key on every certificate renewal (at 1/3 remaining life) | Serving TLS for open addresses on that edge machine or ordering renewals under that machine's ACME account; never reaches Felix or other edge machines (W6) | New key generated locally on each renewal (`web/src/certs/kept.rs`) | Reprovisioning the compromised edge machine discards its keys; no private key is ever written to the log (W6) |

**Certificates carry more weight than tokens here.** With mutual TLS on
every listener (S10) and subject binding on the client port, a stolen token is
useless without the certificate key it is bound to, and a stolen certificate
key is useful until the certificate expires. Felix checks no revocation list
on its client, broker or API listeners,
so the lifetime is the revocation: S19 sets it at 24 hours at most, renewed on
the machine when half its life has passed by presenting the current
certificate to the cluster's CA, and Felix picks up the renewed listener files
within 30 seconds without a restart. The exception is the broker's
control-plane client certificate, which needs a broker restart
([felix#2837](https://github.com/GetFelix/felix/issues/2837)), which the
broker's renewal helper asks the init for after each renewal. Renewal alone would let a key thief renew forever,
so the CA checks cluster membership on every renewal and refuses a revoked
principal or a machine that is no longer a member. The join issues the first certificate (S20). Where the CA keys live
and what does the issuing is not decided
([#16](https://github.com/GetFelix/ninelives/issues/16)), and that gates all
of it: a CA key on a machine that can be compromised turns every certificate
into one the attacker can issue.

S19 makes each machine's credentials its own and short-lived, and lists every
secret two machines share with how it is rotated. The image shares no Raft peer
token: members authenticate by their own certificates. The further goal, that one machine's credentials
let it do no more than its role needs, cannot be met or tested yet: it is
blocked upstream (T24, T25, T27), and the core role holds far more than its
job needs.

## Supply chain

From source to a booted machine, every input and what checks it.

| Step | Input | Checked by | What the check does not stop | Status |
|---|---|---|---|---|
| Source | This repository | `main` requires a pull request and `CI ok`, and squash merges | The ruleset requires zero approving reviews, and repository admins can bypass it through a pull request. CONTRIBUTING's independent review is a rule people follow, not one GitHub enforces, and enforcing it needs a second GitHub identity. | gap, decision open |
| CI tools | GitHub Actions, linters, Zola, mkosi, the runner image | `scripts/check_workflows.py` refuses an Action not pinned by commit, a job, service or `docker://` image not pinned by digest, a `curl` or `wget` download with no SHA-256 check, and a runner label with no version | GitHub rebuilds the image behind a runner label, and jobs use its tools (git, `gh`, Python, the container runtime). The script does not see what another tool downloads: the test jobs' Rust toolchain and `wasm-tools` are pinned by version, not by a hash kept here. Mission control's `dx` is told to download nothing, and its helpers are checked by hash (`mission-control.yml`); Chrome and ChromeDriver come with the runner image. | S21, partly |
| Components | Felix and felixd releases | Hash in `components.toml`, and the upstream's Sigstore signature where it signs (S4, [0004](decisions/0004-components-from-pinned-releases.md)) | felixd: a valid signature means felixd's release workflow ran at that tag, so whoever can push a felixd tag can ship a signed release. Felix 0.8.1 is verified the same way: its server `SHA256SUMS` is signed with Sigstore ([felix#2845](https://github.com/GetFelix/felix/pull/2845)) by its release workflow at that tag. A nightly is never pinned. Its release checks that the server archive builds the same twice ([felix#2799](https://github.com/GetFelix/felix/issues/2799)). A changed felixd pin, such as 0.2.0-preview.6, is rebuilt from its tag and compared (S23). Felix is not rebuilt. | S4, S23; Felix is a gap |
| Packages | Debian 13 from snapshot.debian.org at a pinned timestamp | The archive signature; the timestamp moves only in a reviewed pull request (S4, [0006](decisions/0006-debian-base.md)) | A malicious package or maintainer, or a compromised archive key | Accepted: we trust Debian, and S1 keeps the package list short |
| Kernel | An upstream LTS tarball | PGP signature against fingerprints pinned in `kernel/keys/` (S4, [0007](decisions/0007-kernel-from-upstream-source.md)) | A malicious commit that upstream accepted | Accepted: nobody reviews the kernel line by line, and S2 shrinks what is compiled in |
| Rust crates | NineLives' own dependencies | `Cargo.lock`, `cargo deny` for advisories and licenses, a sentence per new dependency ([0005](decisions/0005-rust-and-unsafe.md)) | A malicious release of a crate we already depend on | Accepted with few dependencies; no crates exist yet |
| Build | All of the above, in mkosi on a CI runner | Built twice, the second time clean, and compared (S5) | Anything common to both builds: the same mkosi, runner image, snapshot and components produce the same malicious bytes twice | S21 for the tools; the common-mode case is accepted until the first published image, then S12's provenance lets anyone rebuild elsewhere |
| Signing | The built image | Detached signature, keys outside CI (S13) | Theft of the key; a CI compromise that gets an unsigned malicious image booted on development machines | S13 from M4; before M4 no image is published |
| Publishing | Image, SBOM, provenance, GPL source | Release workflow fails if any is missing (S12) | | S12 |
| Boot and update | The signed image on a machine | Secure boot, dm-verity, minimum version (S13); authenticated, fresh updates (S22) | | M4 |

## Boot integrity

Before M4 there is none. Anyone who can write the disk (X7, the hypervisor, or
root on the machine with X4) can replace the kernel or the root, and the
machine boots it. The read-only root (S3) stops a service writing through the
mounted filesystem, not root writing the block device. That is accepted for
M1 and M2, which run development clusters and publish no images.

From M4 (S13): the firmware checks a signed unified kernel image, so the
kernel command line is signed too. The firmware's key database holds only
NineLives keys: a cloud's default database trusts the Microsoft UEFI CA, and
any shim it signed boots anything its distribution signed. The kernel then
checks the root against a dm-verity hash, and the machine refuses an image
older than its minimum version. The data partition is the one writable place, so S3 also requires
that nothing on it can be executed. That does not stop root on a running
machine (X4) from persisting through it: configs, CA bundles and the join's
output are read at every start, and crafted filesystem metadata is parsed
before the drop. Verified boot cannot tell a machine that had root from one
that did not, so a machine found compromised is replaced from outside: an
operator reprovisions it through the hypervisor or a reimage, never through
the machine itself, which a root attacker would ignore (S25). A production
machine refuses a development image, which carries a serial console shell
(S22). The minimum version has to live somewhere an attacker with the disk
cannot reset, which with S16 means sealed with the disk key. That is for the
verified boot design to settle ([#9](https://github.com/GetFelix/ninelives/issues/9)).

## Updates and rollback

Upgrades are not designed yet ([#8](https://github.com/GetFelix/ninelives/issues/8)).
The design must answer these, which S22 makes checkable:

- **A malicious image.** Only a signature from the image key is accepted.
- **Rollback.** An older image is refused below the minimum version (S13).
  Rolling back also must never land on an image whose Felix release cannot
  read the data partition, or an attacker who can force a rollback loses
  acknowledged records.
- **Freeze.** An attacker who withholds updates leaves machines running known
  holes with nothing failing. Update metadata expires, each machine reports
  its image version to the log, and a machine past the S9 deadline is
  reported.
- **Too many at once.** An update that restarts more core machines than the
  cluster can lose stops the log. The cluster never updates more machines at
  once than it can lose.

## Threat table

Each row: the threat, the attacker (X), the boundary it crosses (B), the
mitigation, and what checks it. Rows are numbered so designs can cite them.

### Network

| # | Threat | X | B | Mitigation | Check |
|---|---|---|---|---|---|
| T1 | Read or change traffic between machines | X1 | B1 | QUIC is always TLS 1.3. Felix's control-plane API, Raft peer port and bootstrap listener are plain HTTP unless configured; the image configures mutual TLS on the control-plane API ([felix#2811](https://github.com/GetFelix/felix/issues/2811)) and the Raft peer port, and keeps the bootstrap listener on loopback. | S10 |
| T2 | Pose as a broker to felixd and collect bearer tokens. Felix's default is a self-signed `localhost` certificate that clients cannot verify. | X1 | B1 | Brokers serve certificates from the cluster CA with `FELIX_TLS_REQUIRE_CERT=true`, and every client verifies them against that CA (`FELIX_CA_FILE` and `FELIX_SERVER_NAME` for felixd), with the CA's fingerprint from the join config. A fake broker without a certificate from that CA fails the handshake before any token is sent. | gap: S10, S20 |
| T3 | Pose as a peer broker and inject records through replication | X1 | B1 | Felix refuses to start without peer mTLS unless `FELIX_INTERNAL_ALLOW_UNAUTHENTICATED=true`; the image never sets it. Certificates are bound to node ids. | S10 |
| T4 | Pose as a control-plane member | X1 | B5 | The image configures Raft mutual TLS and no peer token. Each certificate names its member, and Felix refuses a message that speaks for another ([felix#2802](https://github.com/GetFelix/felix/issues/2802)). Broker replication binds peer certificates to node ids. | S10, S19 |
| T5 | Steal the join token, or answer a joining machine as a fake core machine | X1 | B1, B5 | Join token single use, short lived and bound to a role; the machine checks the issuer against the issuer root's fingerprint in its join config before sending it, and proves each key against a fresh nonce ([join design](components/join.md#the-exchange-with-the-issuer)) | gap: S20 |
| T6 | Spoof DHCP or DNS to redirect a machine's connections | X1 | B1 | TLS verification turns redirection into a failed connection (T2). Denial of service remains. | S10; DoS accepted on a hostile local network |
| T7 | Move a machine's clock: tokens accepted past expiry, revocations missed, leases expiring early | X1 | B1 | Time from an authenticated source only. Built for machines with a hypervisor clock: chronyd's one source is the KVM PTP clock and it has no network source, so nothing on the network can move it; the test image's qemu boot checks that an NTP server on its network, an hour ahead, is never asked and does not move the clock (`boot_image.py --rogue-ntp`). Under a hypervisor without that clock, the RTC it gives counts only where the host says so with a disk, and `init host-clock` marks it, never sets it ([init.md](components/init.md#the-hosts-clock-without-kvm)). A physical machine has no hypervisor clock, so until chronyd has NTS servers there it never gets a synchronized clock and its join waits for ever (fail closed, not unprotected) | gap: S15 on bare metal (NTS), [#59](https://github.com/GetFelix/ninelives/issues/59) |
| T8 | Exploit a parser that runs before authentication: QUIC and TLS handshakes, Felix's pre-auth frames, the control-plane HTTP API, the join, diagnostics | X1 | B1 | Only listed ports open; the service behind each is isolated and patched on deadline. Felix bounds pre-auth input (64 KiB frames, 16 streams per connection, 10 s to authenticate) and fuzzes its internal decoder. | S7, S6, S9 |
| T9 | Read unauthenticated metrics and health endpoints (Felix binds metrics on all interfaces by default; felixd's has no authentication) | X1 | B1 | Broker and control-plane metrics bind to loopback, and a scraper on the machine forwards them over mutual TLS. The control-plane API, JWKS included, requires a client certificate. | S10, S7 |
| T10 | Reach the bootstrap listener, or a production cluster with dev tokens on (dev tokens mint any token) | X1 | B5 | Bootstrap on loopback only, with a token only the join makes; dev tokens never in a production image. After formation the listener stays on by default; an operator turns it off for the cluster at provisioning (`NINELIVES_BOOTSTRAP_LISTENER=off`), effective from each core machine's next boot after formation, when the init starts the control plane without its bootstrap settings ([formation](components/formation.md#the-bootstrap-listener-after-formation)) | S20; partial: on by default, off by the operator's choice |

### Workloads

| # | Threat | X | B | Mitigation | Check |
|---|---|---|---|---|---|
| T11 | Escape the Wasm sandbox into felixd, which holds the node token | X2 | B3 | felixd runs isolated, so an escape gets felixd's user and nothing else on the machine; the runtime is patched on deadline. An escape still gets the worker row above. | S6, S9; upstream gap ([felixd#74](https://github.com/GetFelix/felixd/issues/74)) |
| T12 | Exhaust CPU or memory | X2 | B3, B2 | felixd's fuel and memory limits per workload; felixd's cgroup; Felix's reserved share on shared machines | S6, N4 |
| T13 | Reach the network, files or clock | X2 | B3 | A workload reaches the outside only through recorded requests for kinds its spec binds. The pinned `felixd` already supports recorded effect requests, responses, `time/now`, timers, and fenced executor services (such as `felixd-http`), while NineLives' shipped admission policy allows no external effect kinds unless explicitly bound in the workload spec. Every effect and executor threat is governed by [0013](decisions/0013-actuation-contract.md) and [0039](decisions/0039-actuation-and-signed-responses.md) under [Effects and actuation](#effects-and-actuation). | admission policy denies unbound effect kinds; S26, [0013](decisions/0013-actuation-contract.md), [0039](decisions/0039-actuation-and-signed-responses.md) |
| T14 | One submitter changes or stops another's workloads | X2 | B4 | felixd's admission records who owns each workload and rejects a change or stop from anyone else not listed as an operator. It needs admission running on brokers that record publishers, which the image does not set up yet | gap: join design ([#5](https://github.com/GetFelix/ninelives/issues/5)) |
| T15 | Native programs with a full Linux interface | X2 | B3 | Not built ([felixd#75](https://github.com/GetFelix/felixd/issues/75)). This page is revised before NineLives ships them. | accepted: not shipped |

### Effects and actuation

The pinned `felixd` supports recorded effect requests, responses, `time/now`,
timers, and fenced executor services (`felixd-http` for web calls, carrying
target, epoch fence, idempotency key, and deadline). The compute image also
acts directly on its own machine through host drivers for VMs, volumes, and
guest networks (`nl-driver-host`). Every executor and driver integration is
governed by [0013](decisions/0013-actuation-contract.md) and
[0039](decisions/0039-actuation-and-signed-responses.md), modeled in
[`specs/ActuationFence.tla`](../specs/ActuationFence.tla), and exercised by
[`plugins/driver-host/tests/fenced_actuation.rs`](../plugins/driver-host/tests/fenced_actuation.rs).

| # | Threat | X | B | Mitigation | Check |
|---|---|---|---|---|---|
| T75 | A lease holder frozen between deciding to act and acting (a pause, a `SIGSTOP`, a slow disk) wakes after the next holder took over and acts anyway: a second power-off, a second VM, a late write to a moved disk. It needs no attacker, and X4 can do it on purpose. | X4 | B7 | Every call carries a fencing token (workload or resource, epoch); the target refuses a lower epoch atomically; a new holder raises every bound target before it answers `unknown` or performs anything ([0013](decisions/0013-actuation-contract.md), [0039](decisions/0039-actuation-and-signed-responses.md)). The log's own fence only stops the stale answer, not the action. See also T122. | S26, [`specs/ActuationFence.tla`](../specs/ActuationFence.tla), [`plugins/driver-host/tests/fenced_actuation.rs`](../plugins/driver-host/tests/fenced_actuation.rs); upstream executor wiring ([felixd#71](https://github.com/GetFelix/felixd/issues/71)) |
| T76 | Forge a request, or a response such as "powered off: ok", so an executor acts on a decision no controller made, or the log records something that did not happen and every replay repeats it | X4 | B4, B7 | Per-lease tokens limit who writes a workload's streams (once brokers have a lease key); a target acts only on calls from an authenticated executor of the kind, not on a record because it is on the log. For response forgery specifically, [0039](decisions/0039-actuation-and-signed-responses.md) requires each executor to sign its response with its machine identity, naming its image measurement, engine version, and (for inference) model hash (see T121). Signing does not stop a compromised executor from signing a false outcome of its own. | [0039](decisions/0039-actuation-and-signed-responses.md), T121; upstream wire integration ([felixd#71](https://github.com/GetFelix/felixd/issues/71), [felixd#74](https://github.com/GetFelix/felixd/issues/74)) |
| T77 | Confused deputy: a well-formed request for a resource its workload may not touch (another tenant's VM, a core machine's BMC) | X2 | B7 | Kinds and credentials are bound in the spec and admission allows none by default ([felixd#97](https://github.com/GetFelix/felixd/issues/97)); a target checks the call's resource against what the token's domain may touch, and takes only the kind's typed body, never a command line | S26 |
| T78 | Fence out the real holder by raising a target with an invented high epoch, stalling the resource | X4 | B7 | Only authenticated callers whose role may run the kind can raise; a refused holder is visible in its outcomes and metrics. It is a stall, not a rollback or a second action. Checking the epoch against a Felix lease token needs the token to carry felixd's epoch. | accepted until Felix lease tokens carry the epoch |
| T79 | Put a secret (a disk key, a BMC password, a tenant token) in a request or response, where the replicated log keeps it for good | X2 | B4 | A request names a credential (1 to 64 bytes of `a-z`, `0-9` and `-`); the executor resolves it via `nl-credentials` ([0034](decisions/0034-credentials-are-sealed-to-the-core-machines.md)). Kind bodies are typed, and no kind's type has a field for a secret. | felixd's credential name check; `nl-credentials` no-plaintext-leak tests; review of each kind's type |
| T80 | Reissue after `unknown` under a new effect id, so a target that deduplicates cannot tell it is a repeat | X2 | B7 | A request carries a workload-chosen idempotency key derived from the resource and its intent; a reissue after `unknown` names the same key and the target deduplicates on `(domain, idempotency_key)` ([0013](decisions/0013-actuation-contract.md), [0039](decisions/0039-actuation-and-signed-responses.md)) | S26, [`specs/ActuationFence.tla`](../specs/ActuationFence.tla), [`plugins/driver-host/tests/fenced_actuation.rs`](../plugins/driver-host/tests/fenced_actuation.rs) |
| T81 | Hold a workload's executor with a slow or hung target, since it performs one request at a time | X4 | B7 | Every call has a deadline the target honours (`Outcome::Timeout` only when target confirms it never started); outstanding requests are bounded per workload. An executor's own bound and parallel calls are not built. | S26 for deadlines ([`plugins/driver-host/tests/fenced_actuation.rs`](../plugins/driver-host/tests/fenced_actuation.rs)); parallel executor calls upstream |
| T82 | Compromise one executor and reach every kind of hardware through the credentials it holds | X3 | B2, B7 | Each effect kind runs in its own isolated per-machine executor service (dedicated uid, cgroup, Landlock, seccomp) holding only its own `Service` identity and credentials ([0039](decisions/0039-actuation-and-signed-responses.md), [0034](decisions/0034-credentials-are-sealed-to-the-core-machines.md)), so an HTTP or BMC executor cannot obtain storage or backup secrets | [0039](decisions/0039-actuation-and-signed-responses.md), `nl-credentials` `Why::Service` tests; per-kind sandbox rollout with each new executor |
| T83 | An executor resolves a credential for a kind or resource the spec did not bind: a request names `bmc-core-1` from a workload bound only to `vm/driver` | X2, X4 | B7 | The executor resolves a credential only from the spec record the request's claim names, and only one bound there to the request's kind and target; `nl-credentials` also enforces work, namespace, service, and target bindings ([0034](decisions/0034-credentials-are-sealed-to-the-core-machines.md), [0039](decisions/0039-actuation-and-signed-responses.md)); an unbound name is refused before lookup and the refusal is the recorded outcome. See also T123. | S26, `nl-credentials` ask-rule tests; upstream shared executor resolution ([felixd#74](https://github.com/GetFelix/felixd/issues/74)) |
| T84 | A worker forges a control program's output (a placement decision, a desired state), and drivers and executors act on it because it is on the program's stream | X4 | B4, B7 | Control programs run exclusively in the `system` namespace of the cluster tenant on `core` control machines (`felixd-system`, `group:<iss>#felixd-core` -> `role:felixd.system.node`, `role:felixd.system.admission`), so workers hold zero write grants on `system`/`system.sys` streams, `leases`, `epochs`, `nodes` or `wl.*.out` ([0019](decisions/0019-system-programs-namespace.md), built). `nl-admission` (`system_tenant`) unconditionally rejects tenant impersonation of reserved system program IDs, `sys.*` stream attachment, system-only grants (`system.lease`, `admission.write`, `vm.place`, `storage.place`, `network.place`), non-core system placement, and missing `system.lease` authorization; `fx cluster` pins every system program to `--on role=core` and audits zero RBAC overlap between system and worker roles, `fx grant` refuses system-only grants and worker escalation into `system`, core machines default to `core_workloads = deny` (`FELIXD_CLAIMS=system`, [0018](decisions/0018-workloads-on-core-machines.md)), and targets authenticate callers and verify fences ([0039](decisions/0039-actuation-and-signed-responses.md)). Remaining upstream: `leases`/`epochs` cache-write hardening and per-lease protocol enforcement ([felixd#74](https://github.com/GetFelix/felixd/issues/74)) plus executor signed-replay verification. See also T124. | `system/admission/tests/rules.rs`, `tools/fx/src/cluster/tests.rs`, `tools/fx/src/grants/tests.rs`, `issuer/src/seed/tests.rs` ([#273](https://github.com/GetFelix/ninelives/issues/273)); upstream gap: `leases`/`epochs` cache-write hardening ([felixd#74](https://github.com/GetFelix/felixd/issues/74)) & signed-replay verification |
| T121 | A compromised lease holder writes a forged executor response ("powered off: ok", a made-up model answer) to `wl.<id>.resp`, and deterministic replay reproduces the forgery faithfully | X4 | B4, B7 | Each executor signs its response with its executing machine's ECDSA P-256 identity key over a canonical envelope naming the workload, effect id, idempotency key, epoch, target, outcome, response digest, node id, image measurement, engine version, and (for inference) model hash ([0039](decisions/0039-actuation-and-signed-responses.md), [inference-as-effect.md](inference-as-effect.md#how-model-identity-is-attested), [#262](https://github.com/GetFelix/ninelives/issues/262)). `fx check`, `fx why`, and audit readers reject unsigned or mismatched-node responses; a lease holder cannot forge an isolated executor's signature. | [0039](decisions/0039-actuation-and-signed-responses.md); gap: upstream response-envelope wire support ([felixd#71](https://github.com/GetFelix/felixd/issues/71), [felixd#74](https://github.com/GetFelix/felixd/issues/74)) |
| T122 | A frozen or network-partitioned lease holder acts on an external target after losing its lease, executing a duplicate or stale side effect after failover answered `unknown` | X4 | B7 | Every actuation carries a `(fence_domain, epoch)` token checked atomically by the target (`highest_epoch` compare-and-raise); the new holder fences every bound target on claim before answering `unknown` or performing anything, targets enforce request deadlines (`Outcome::Timeout`), and reissues after a pre-fence `unknown` carry a workload-derived idempotency key deduplicated at the target ([0013](decisions/0013-actuation-contract.md), [0039](decisions/0039-actuation-and-signed-responses.md), [#261](https://github.com/GetFelix/ninelives/issues/261)). | [`specs/ActuationFence.tla`](../specs/ActuationFence.tla), [`plugins/driver-host/tests/fenced_actuation.rs`](../plugins/driver-host/tests/fenced_actuation.rs); upstream executor fencing wiring ([felixd#71](https://github.com/GetFelix/felixd/issues/71)) |
| T123 | An executor resolves or uses a credential for an effect kind or target the workload's spec did not bind | X2, X3, X4 | B2, B7 | Spec-bound credential validation refuses any credential name not bound to the request's kind and target in the accepted workload spec before lookup; isolated per-kind executor services hold only their own `Service` identity, and `nl-credentials` enforces service, work, namespace, and target bindings before releasing any secret ([0034](decisions/0034-credentials-are-sealed-to-the-core-machines.md), [0039](decisions/0039-actuation-and-signed-responses.md), [#262](https://github.com/GetFelix/ninelives/issues/262)). | `nl-credentials` ask-rule & `nl-credential-file` service-target tests; upstream workload-spec binding in `felixd` ([felixd#74](https://github.com/GetFelix/felixd/issues/74)) |
| T124 | A compromised worker forges a control program's output so an executor or driver acts on a fake placement or actuation decision | X4 | B4, B7 | Control programs run exclusively in `system` on `core` control machines (`role:felixd.system.node`, `role:felixd.system.admission`, `--on role=core`), `nl-admission` enforces `system.lease` + control-node placement and blocks tenant impersonation of system programs/`sys.*` streams/system-only grants, `fx cluster` audits zero system/worker RBAC overlap, core machines isolate user workloads by default (`core_workloads = deny`, `FELIXD_CLAIMS=system`, [0018](decisions/0018-workloads-on-core-machines.md)), targets require authenticated callers and atomic epoch fences, and executor responses are signed with node identity ([0019](decisions/0019-system-programs-namespace.md), [0039](decisions/0039-actuation-and-signed-responses.md), [#273](https://github.com/GetFelix/ninelives/issues/273), [#262](https://github.com/GetFelix/ninelives/issues/262)). | `system/admission/tests/rules.rs`, `tools/fx/src/cluster/tests.rs`, `tools/fx/src/grants/tests.rs`, `issuer/src/seed/tests.rs` ([#273](https://github.com/GetFelix/ninelives/issues/273)); upstream gap: `leases`/`epochs` cache-write hardening & signed executor responses ([felixd#74](https://github.com/GetFelix/felixd/issues/74)) |
| T125 | A compromised `qemu-storage-daemon` or `librbd` slot pivots over the compute host's network to Felix brokers, another tenant's Ceph cluster, or LAN hosts on Ceph's `6800–7568` port range | X3, X8 | B2, B7 | Each Ceph volume runs in its own jailed `0017` slot (distinct uid and cgroup) behind a phase-0 cgroup-connect eBPF program (`BPF_CGROUP_INET{4,6}_CONNECT`) that allows TCP `connect` only to that slot's monitor `SocketAddr`s and operator-declared `osd_cidrs` on `osd_ports` (`6800..=7568`), denying UDP, IP `bind`/`listen`, loopback, and empty map slots (fail-closed); reinforced by Landlock ABI 4, seccomp, and static nftables drops to loopback, `guest.subnets`, and cluster ports ([0040](decisions/0040-ceph-rbd-storage.md), [storage-ceph.md](components/storage-ceph.md#per-slot-egress-confinement-phase-0-cgroup-connect-ebpf)). | Designed ([0040](decisions/0040-ceph-rbd-storage.md), [#586](https://github.com/GetFelix/ninelives/issues/586)); QEMU egress escape probe planned |
| T126 | A guest that escapes QEMU or a compromised `storage-ceph` slot reads a CephX key from disk, `/proc`, or another volume's slot | X3, X8 | B2, B7 | VM QEMU processes never load `librbd` or hold CephX keys (isolated behind `ceph-relay`); each `qemu-storage-daemon` and `nl-ceph-ctl` slot runs under its own uid and receives its CephX key in memory only over a private `AF_UNIX` QMP/`socketpair` fd from `nl-credentials`, never on argv, env, or disk; Landlock blocks `/var/lib/ninelives`, `/run`, and `/etc/ceph` ([0034](decisions/0034-credentials-are-sealed-to-the-core-machines.md), [0040](decisions/0040-ceph-rbd-storage.md)). Within one Ceph pool/user, blast radius is bounded by CephX pool/namespace caps (`profile rbd pool=<pool> namespace=<ns>`). | Designed ([0040](decisions/0040-ceph-rbd-storage.md), [#586](https://github.com/GetFelix/ninelives/issues/586)) |
| T127 | A compute machine cut off from Felix keeps writing to a Ceph RBD volume after `vm-ha` starts the VM on another machine | X1, X4 | B7 | Before opening a volume at monotonic `start = k`, the destination runs `nl-ceph-ctl fence` to atomically compare-and-raise omap key `ninelives.start` on `rbd_header.<id>`, issues `osd blocklist add` for any prior RBD locker, and breaks the exclusive lock; OSDs at the committed OSDMap epoch synchronously reject writes from the partitioned host (`-EBLACKLISTED`), causing it to drop the NBD handle and stop the stale VM ([0013](decisions/0013-actuation-contract.md), [0040](decisions/0040-ceph-rbd-storage.md)). | Designed ([0040](decisions/0040-ceph-rbd-storage.md), [#586](https://github.com/GetFelix/ninelives/issues/586)); split-brain QEMU test planned |
| T128 | A compromised Ceph monitor returns a malicious OSDMap pointing `librados` at internal cluster IPs (control plane, brokers, or another LAN host) | X1 | B1, B7 | `storage/add@1` requires explicit literal `osd_cidrs` (rejecting `/0`, loopback, link-local, multicast, and hostnames) and `nl-storage-ceph` refuses CIDRs overlapping `guest.subnets` or `guest.machines`; the phase-0 cgroup-connect eBPF program enforces `osd_cidrs` and `6800..=7568` in the kernel on every `connect(2)`, so an OSDMap entry outside those bounds fails with `-EACCES` ([0040](decisions/0040-ceph-rbd-storage.md), [storage-ceph.md](components/storage-ceph.md#requests-and-admission)). | Designed ([0040](decisions/0040-ceph-rbd-storage.md), [#586](https://github.com/GetFelix/ninelives/issues/586)) |

### Workloads, guests and plugins sharing a machine

Three of these rows are true today: felixd runs tenants' Wasm workloads in
one process, at one uid and in one cgroup, with the node token, so T85, and
the workload halves of T89 and T91, hold on every machine that runs
workloads. The VM and plugin rows are not reachable yet, since the image runs
no VM driver and no plugin host part; they are here so that work is built
against them ([0015](decisions/0015-plugins.md)).

| # | Threat | X | B | Mitigation | Check |
|---|---|---|---|---|---|
| T85 | One Wasm runtime escape reaches every workload on the machine: they share felixd's process, uid, cgroup and node token, so the escape can claim any lease in the namespace, and one OOM in felixd's cgroup stops every workload there | X2 | B3, B4 | Worker processes that hold no token, key or connection to Felix: the agent keeps those, sends the worker each step and checks every answer ([felixd#379](https://github.com/GetFelix/felixd/issues/379), [felixd#406](https://github.com/GetFelix/felixd/pull/406)); a uid and cgroup per worker are planned (felixd#379 step 5 and the child pools, [0017](decisions/0017-jailed-child-pools.md)); per-lease tokens ([felixd#74](https://github.com/GetFelix/felixd/issues/74)). The pinned felixd has worker processes behind `--workers on`, off by default, and the image does not set it; nor does it set the lease key per-lease tokens need. A worker is one per key, not one per workload: workloads with the same owner, module, effect kinds, credential names and inputs share one, so an escape there can read and forge the results of the workloads that share its worker, but takes no lease and reaches no other key's. Until the uid and cgroup land, it shares felixd's. The escape itself is T11 | gap: the image turns neither on; a uid and cgroup per worker are upstream |
| T86 | Escape a VM through QEMU's device model, into the host as QEMU's user | X8 | B8 | QEMU at a uid of its own per VM, with `-sandbox on`; its disks and tap handed in as open file descriptors, so its Landlock rule set allows only reading and executing under `/usr`; no capabilities, and no `/dev/kvm` for the driver that starts it ([#345](https://github.com/GetFelix/ninelives/issues/345), [#349](https://github.com/GetFelix/ninelives/issues/349)); an escape gets one VM's files | gap: #345, #349 |
| T87 | Escape a VM through KVM or vhost into the host kernel | X8 | B8, B2 | A compute kernel profile with only the KVM, vhost and bridge options VMs need, patched on deadline ([#347](https://github.com/GetFelix/ninelives/issues/347)); untrusted tenants only on workers labelled for them, enforced by `nl-admission` trust classes (`ninelives:trust/set@1` and `trust` setting) plus exclusive worker taints (`tenant=*`, `trust=*`, `dedicated=*`) in `vm-placement`, `volume-copies`, and `felixd` (`Claims::Labelled`), so an escape lands where nothing else of value runs ([#348](https://github.com/GetFelix/ninelives/issues/348)). A kernel bug still wins. | `system/admission/tests/trust.rs`, `plugins/vm-placement/src/pick/tests.rs`, `plugins/volume-copies/src/place/tests.rs`; gap: #347, multi-node QEMU cluster test for #348; kernel bugs accepted as T16 |
| T88 | From a guest, reach the host's services, Felix's ports, cloud metadata or another tenant's guests, or spoof another guest's address | X8 | B8, B1 | No host address on guest bridges; per-port rules pin each port's source MAC and address to its lease; tenant VLANs apart by default; Felix, management and metadata addresses dropped from guest bridges; the bridge holds each port to its VM's MAC, and boot-loaded rules learn its address from the guest DHCP responder's acknowledgements, so nothing writes the filter after boot ([guest-network.md](components/guest-network.md), [#346](https://github.com/GetFelix/ninelives/issues/346), [#330](https://github.com/GetFelix/ninelives/issues/330), [#331](https://github.com/GetFelix/ninelives/issues/331)) | `scripts/vm_network_security_test.py vlan-isolation`, `scripts/tests/test_vm_network_security_test.py` ([#346](https://github.com/GetFelix/ninelives/issues/346)) |
| T89 | Read another tenant's guest or workload memory through SMT or cache side channels | X8, X2 | B8 | Mitigations on (S17); SMT off or core scheduling on workers that host more than one tenant, decided in the compute profile ([#347](https://github.com/GetFelix/ninelives/issues/347)); trust classes keep untrusted tenants apart ([#348](https://github.com/GetFelix/ninelives/issues/348)) | gap: S17, #347 |
| T90 | A compromised plugin host part (a VM, storage or network driver) uses the capabilities and devices its plugin needs to reach another plugin's targets, every VM on the machine, the host's network or its disks | X3 | B2, B7 | Each host part at its own uid with only its declared ceiling; volumes are files made with no capability ([0021](decisions/0021-vm-disks-are-files.md)); the one privileged step left, creating a tap, in a small helper that takes typed requests, so the driver holds no `CAP_NET_ADMIN` ([#349](https://github.com/GetFelix/ninelives/issues/349)); a target checks the caller's fence and resource (T77) | gap: #349, S26 |
| T91 | A noisy neighbour: one workload, tenant or VM takes the machine's CPU, memory, I/O or log space from the others | X2, X8 | B2, B3, B4 | Per workload: fuel, memory limits and, with worker processes, a cgroup each ([felixd#379](https://github.com/GetFelix/felixd/issues/379)); per VM: its cgroup's CPU, memory and I/O limits from its spec ([#345](https://github.com/GetFelix/ninelives/issues/345)); per tenant: Felix's publish caps, with storage quotas missing (T58) | gap: felixd#379, #345; log quotas upstream (T58) |
| T92 | The machine that keeps a volume's second copy is compromised: it reads the disk, changes its copy, or answers for writes it did not keep, and the VM later restarts on that copy | X4 | B1, B8 | A volume's copies are placed only on machines its tenant may run on ([#348](https://github.com/GetFelix/ninelives/issues/348)), so the second machine is trusted as the first is. A machine that is replaced as compromised (S25) has its copies made again from the other one, never the reverse | accepted within that placement; [0022](decisions/0022-vm-disks-on-two-machines.md), not built |
| T93 | A machine that does not hold a volume, or no longer does, writes to a copy of it over the network | X4, X1 | B1, B7 | Mutual TLS with the machine's certificate (S10); the keeper takes a session only from the machine the record names as holder at that epoch, reads the record for an epoch it has not seen, and refuses anything below the highest it has seen; a new session ends the one before it | gap: S26, [0022](decisions/0022-vm-disks-on-two-machines.md), not built |
| T94 | Have a stale copy recorded as current, or a good one dropped, so a VM starts on an old disk | X4 | B4, B7 | Only the controller writes the record, from requests on a stream per machine, and it takes one only from the volume's holder at its epoch. A compromised machine can still lie about the volumes it holds. That the controller's own output cannot be forged is T84 | gap: [#273](https://github.com/GetFelix/ninelives/issues/273), [0022](decisions/0022-vm-disks-on-two-machines.md), not built |
| T95 | From a guest, through QEMU, send malformed requests to the service that writes the volumes, and through it reach every other replicated volume on the machine | X8 | B8, B2 | One socket per volume, checked against the uid of the VM's slot; a small, bounded, fuzzed parser in Rust with no `unsafe`; the service holds no capability and opens files only in its own directory. A break-in there still reaches the volumes that machine serves and keeps | gap: [0022](decisions/0022-vm-disks-on-two-machines.md), not built |
| T96 | From a guest, send malformed or endless frames up the app channel to `nl-guest`, to break into it or to starve the other guests on the machine | X8 | B8, B2 | A small, bounded, fuzzed reader with no `unsafe`; frames of at most 64 KiB; a rate per VM for log lines; a connection that breaks the rules is closed and tried again at most once a minute; the service holds no capability | gap: [#508](https://github.com/GetFelix/ninelives/issues/508), not built |
| T97 | A guest answers a question with a lie, or reports itself healthy when it is not, and programs on the log act on it | X8 | B8 | An answer is recorded as that program's own word, with who asked and when; nothing from a guest becomes a request to admission, a stream name, a key or a path; a program that asks treats the body as untrusted | gap: [#508](https://github.com/GetFelix/ninelives/issues/508), not built |
| T98 | A broker puts a value of its own under a stored credential's name, such as the backups' key, or brings back one that was ended | X4 | B4 | The person signs what they set; each core machine checks the signature, the certificate and the grant itself, and keeps its own book of versions; a version is used when more than half have it; answers are signed by a core machine | gap: [0034](decisions/0034-credentials-are-sealed-to-the-core-machines.md), not built |
| T99 | A machine asks for a stored credential that its work doesn't use, or for one of another namespace | X4 | B4, B7 | Given only for work that the accepted records place on that machine and that names it, to a key made for that ask. A broker and a worker taken over together can still get what any worker could be given | gap: [0034](decisions/0034-credentials-are-sealed-to-the-core-machines.md), not built |
| T100 | From the machines' network, read what guests on two machines send each other, or write a frame into their network as if it came from a machine | X1 | B1, B8 | A network without a VLAN goes between the machines in WireGuard, to keys the cluster's machines published under their own certificates ([tunnel.md](components/tunnel.md)); the packet filter takes VXLAN from WireGuard's interface alone ([net-bridge.md](components/net-bridge.md#the-tunnel), [guest-network.md](components/guest-network.md#tunnels)). A network in a VLAN has neither: who is on the wire can join it | net-bridge's and init's tunnel tests, the list's ([tunnel.md](components/tunnel.md#test-plan)), and `scripts/vm_network_security_test.py tunnel` ([#585](https://github.com/GetFelix/ninelives/issues/585)) |
| T101 | A compute machine that was broken into reads and writes every private network, on whichever machines it has guests, or keeps doing so after it was taken out of the cluster | X4 | B1, B8 | Left while it is in the cluster, as with VLANs: any machine may have to run a guest of any network it is trusted with. Through the tunnel it reaches guests alone and none of the hosts' ports. Once it is out it can't say that it is there, and within five minutes every other machine drops its key. It can't put back an older list ([tunnel.md](components/tunnel.md), K2, K7) | init's tunnel test, the list's tests, and `scripts/vm_network_security_test.py tunnel` eviction check ([#585](https://github.com/GetFelix/ninelives/issues/585)) |
| T102 | A guest on the machines' own network uses a machine's address there, the router's or another guest's, or answers for one of them | X8 | B8 | Its port sends from its own MAC alone, and from the address its lease gave it, in ARP too; an address outside the range set aside for guests sends nothing though the responder pinned it ([guest-network.md](components/guest-network.md#on-the-machines-own-network), G2, G9) | init's test with real frames, `NL_LAN_GUESTS` profile tests (`scripts/tests/test_image_profiles.py`), and `scripts/vm_network_security_test.py lan` ([#583](https://github.com/GetFelix/ninelives/issues/583)) |
| T103 | A guest on the machines' own network reaches a machine's ports, its own machine's or another's, directly or by way of the network's router | X8 | B8, B1 | Every machine, issuers too, drops what has a guest's MAC or an address of the guests' range, before it looks at its connections, by the filter loaded at boot. Left: a router that puts its own address on what it passes back. The guest then finds what any computer there does, and needs a certificate or a token | init's test with real frames and `scripts/vm_network_security_test.py lan` (direct, spoofed, and via non-SNAT router; [#583](https://github.com/GetFelix/ninelives/issues/583)) |

### Services on one machine

| # | Threat | X | B | Mitigation | Check |
|---|---|---|---|---|---|
| T16 | Become root from a service, through a kernel bug, a capability or a setuid program | X3 | B2 | No root process to attack, no setuid binaries or file capabilities, no capability that amounts to root; seccomp and Landlock per service; no shell or compiler; hardened kernel with lockdown and no modules; patch deadline. A kernel bug still wins. | the no-root rule (S24), S6, S1, S2, S9; kernel bugs accepted ([0001](decisions/0001-linux-kernel.md)) |
| T17 | Read another service's credentials | X3 | B2 | Credentials readable only by their service; Landlock limits each service to its own files | S8, S6 |
| T18 | Call out from a compromised service: exfiltrate, fetch tools, reach cloud metadata | X3 | B1 | Each service connects only where its role needs; cloud metadata only from the join | gap: S18 |
| T19 | Persist across a reboot | X3, X4 | B2, B6 | Read-only root; nothing on the data partition can be executed; from M4, dm-verity. Against X4 this is partial: root writes the data partition through the mounted filesystem or the decrypted device, including configs, CA bundles and join output read at every start, and filesystem metadata parsed before the drop. | S3, S13 for X3; partial for X4: S25, reprovision from outside ([#75](https://github.com/GetFelix/ninelives/issues/75)) |
| T20 | Exploit the DHCP or time client, which parse network input and need some privilege | X1, X3 | B2 | Clients chosen without shell hooks ([0006](decisions/0006-debian-base.md)); each runs as its own uid with only the capability it needs. Those capabilities are still large (T69, T70). | the no-root rule (S24), S6, S1 |
| T21 | Exploit PID 1 through the join config, which comes from cloud metadata or a config partition | X1, X7 | B2 | The join runs as its own isolated service, not inside PID 1. The init and join designs must hold to this. | gap: init and [join](components/join.md#reading-it-without-root) designs ([#46](https://github.com/GetFelix/ninelives/issues/46), [#5](https://github.com/GetFelix/ninelives/issues/5)); PID 1 opens the raw partition and never reads it |
| T22 | Read secrets out of the diagnostics interface: a kernel crash dump holds memory, credentials included | X3, X4 | B1 | Crash dumps are treated as secrets: reading one needs more than reading service output | S11, S8 |
| T23 | Secrets written to service output or to the log | X3 | B2, B4 | felixd formats tokens as placeholders and tests for leaks; Felix's output is not tested by us; S8's test scans everything captured | S8 |
| T67 | Take over PID 1 after the drop | X3, X1 | B2 | PID 1's input after the drop is the launcher channel (fixed-size typed messages: started, exited with a status) and the services' output pipes, which it copies to bounded storage without parsing. It takes no network input and does not parse the join config. It keeps only `CAP_KILL` and `CAP_SYS_BOOT`; launchers run only their fixed program; `/proc/sys` read-only after boot. | the no-root rule (S24); gap: init design ([#46](https://github.com/GetFelix/ninelives/issues/46)) lists them |
| T68 | Subvert PID 1 before the drop, while it is uid 0 with every capability | X7, X6 | B2, B6 | A small early path that reads no network input, no join config, and from the data partition only the join's role file, constrained as [From kernel exec to the drop](#from-kernel-exec-to-the-drop) says; signed kernel, command line and root from M4; a crafted data partition needs the disk key (S16); without it, an area marked as recently written reads as an older copy or as noise (0037) | the no-root rule (S24), S13, S16; accepted before M4 (T46) |
| T69 | A compromised time client sets the clock; on a core machine, minted tokens outlive their TTL on every broker | X1, X3 | B2, B5 | Authenticated time stops a network attacker, not the client itself. PID 1 watches the clock (cancel-on-set `timerfd`, hourly rate check) and treats a step over 1 s after the first sync, a step over 60 s before it once a certificate holder runs, or a slew over 1000 ppm as a compromised client: ordered shutdown and reboot, rate limited. Left: tokens minted in the seconds before the shutdown, which Felix bounds only if brokers reject an `iat` ahead of their clock; a slew under 1000 ppm. | S15, [init design](components/init.md#bounding-the-clock-and-the-network-helpers) |
| T70 | A compromised DHCP client uses `CAP_NET_ADMIN` to open ports, lift egress limits or reroute traffic, `CAP_NET_RAW` to sniff or spoof, or chains a parser bug with an nf_tables or tc bug into root | X1, X3 | B2, B1 | The parser holds no capability; a separate applier holds them, with seccomp allowing netlink only for `NETLINK_ROUTE` and denying the xtables `setsockopt` options, and a kernel without legacy xtables or unused tc classifiers and actions (S2). The packet filter loads before the drop, so no service needs `NETLINK_NETFILTER`. Unprivileged user namespaces are off, so no service gets `CAP_NET_ADMIN` in a namespace of its own. TLS keeps rerouted or sniffed traffic unreadable. Left: a parser bug reaches the applier only through a typed lease; an applier bug can reroute traffic, spoof frames on the local link, but not get around S7 or S18: tc is compiled out and the packet filter's hooks run after any route. The applier applies only one interface's address, default route, on-link static routes, MTU and DNS. A route-handling kernel bug is still root. | S6, S2, S24, S10, [init design](components/init.md#bounding-the-clock-and-the-network-helpers) |
| T71 | A compromised join installs an attacker's CA or credentials for every service, or takes the Raft peer token on a core machine | X1, X7 | B2, B5 | The join runs only on first boot and its uid never runs again; it writes each service's directory without being able to read the others afterwards; the CAs it installs must match the fingerprints in the join config; it never carries the Raft peer token or any Felix token | gap: [join design](components/join.md) ([#5](https://github.com/GetFelix/ninelives/issues/5)), S20 |
| T74 | A service attacks its own launcher, which shares its uid but not its seccomp filter or Landlock rules, or kills it | X3 | B2 | Yama `ptrace_scope` 3 and non-dumpable launchers, so the service cannot ptrace or read it; the launcher takes no input from its service; the service's seccomp filter allows `prlimit64`, `setpriority`, `ioprio_set` and `sched_set*` only on itself. PID 1 cannot re-fork a launcher, so when a Felix, felixd or renewal launcher dies the init reboots the machine, at most twice in any 24 hours of uptime counted across boots, then leaves it up and degraded. | S24, S2; the rate-limited reboot is accepted (one machine is one failure domain) |

### One machine to the cluster

| # | Threat | X | B | Mitigation | Check |
|---|---|---|---|---|---|
| T24 | Forge any tenant's tokens from a core machine's Raft store | X4, X7 | B5, B4 | Encryption at rest (S16) covers only a disk read offline. By default no user workload runs on a core machine: the issuer defaults `core_workloads = deny` and sends `FELIXD_CLAIMS=system` to core machines' `felixd-core` agent ([0018](decisions/0018-workloads-on-core-machines.md), built). | issuer, join and formation tests verify `FELIXD_CLAIMS=system` on core; gap: upstream ([felix#2801](https://github.com/GetFelix/felix/issues/2801): signing-key seeds in every member's store) |
| T25 | Replace or rewrite control-plane metadata from a core machine's Raft member | X4 | B5 | No shared peer token, so a member speaks only as itself ([felix#2802](https://github.com/GetFelix/felix/issues/2802)), and no peer request replaces the whole store. A member can still change metadata through the group. By default no user workload runs on a core machine: the issuer defaults `core_workloads = deny` and sends `FELIXD_CLAIMS=system` to core machines' `felixd-core` agent ([0018](decisions/0018-workloads-on-core-machines.md), built). | issuer, join and formation tests verify `FELIXD_CLAIMS=system` on core; gap: every core machine holds a member of the group |
| T26 | Inject records into shards a compromised broker replicates, or serve readers wrong data | X4 | B1, B4 | Felix compares replicated bytes, so existing records on honest replicas cannot be rewritten, and refuses bootstrap over a follower that holds records. Appends past the tail are accepted. | gap: upstream ([felix#2803](https://github.com/GetFelix/felix/issues/2803): no record signatures) |
| T27 | Forge any workload's output, take any lease, mark workloads failed, read all of felixd's namespace, from any machine | X4, X2 | B4 | System control programs are isolated in `system` on `core` machines only (`felixd-system`, zero-overlap worker RBAC policies, `nl-admission` `system_tenant` checks requiring `system.lease` and `role=core` placement, [#273](https://github.com/GetFelix/ninelives/issues/273)). Within `default`, production brokers configure `FELIX_LEASE_TOKEN_KEY_FILE` for per-lease stream tokens and `felixd check --complete` detects replay mismatches, but a hostile `default` node can still write `default`'s `leases`/`epochs` caches. | `system/admission/tests/rules.rs`, `tools/fx/src/cluster/tests.rs`, `issuer/src/seed/tests.rs` ([#273](https://github.com/GetFelix/ninelives/issues/273)); upstream gap for `leases`/`epochs` cache-write hardening ([felixd#74](https://github.com/GetFelix/felixd/issues/74)) |
| T28 | Erase history with a node's trim grant | X4 | B4 | `felixd init --grant-trim` gives every node trim over the whole namespace. Neither the image nor `fx cluster init` passes it, and `fx cluster`'s policy-separation audit refuses any `stream.trim` grant on system or worker roles. | `tools/fx/src/cluster/tests.rs` |
| T29 | Attack other machines through their open ports with crafted input | X4 | B1 | As T8: listed ports, isolated and patched services | S7, S6, S9 |
| T30 | Use a stolen machine credential from another host | X4, X7 | B1 | With `FELIX_TLS_CLIENT_CERT_BIND_SUBJECT=true`, a token presented on a client port without the certificate key issued to its subject is refused, so a token alone is useless. The join issues felixd a certificate and the image points felixd at it. Stealing the key as well works until the certificate expires (24 h at most). Forwarded requests are bound too (T73). | S10, S19; the qemu refusal tests are not written |
| T31 | Keep working after the machine is found and revoked | X4 | B1, B5 | Per-machine principal so revocation hits one machine; its certificates are not renewed and expire within 24 h, after which its tokens are refused on every client port and peers refuse its internal and Raft connections. Felix has no certificate revocation on its client or internal listeners (Raft members have `FELIX_RAFT_TLS_REVOKED`, which the image does not set), so until expiry the certificates work, and revocation of tokens fails open on a broker cut off from the control plane. | S19, S25; fail-open accepted (Felix chose availability, and alerts on the feed's age) |
| T32 | Pose as another machine in felixd's `nodes` cache or take its node id | X4 | B4 | Broker identity is certificate-bound, and `system`'s `nodes` cache is writable only by core machines' `felixd-system` (`role:felixd.system.node`, [#273](https://github.com/GetFelix/ninelives/issues/273)), so workers cannot poison `system/nodes`. Within a namespace, `nodes` remains writable by every node of that namespace. | S19, `issuer/src/seed/tests.rs`, `tools/fx/src/cluster/tests.rs`; upstream gap ([felixd#74](https://github.com/GetFelix/felixd/issues/74), [felixd#82](https://github.com/GetFelix/felixd/issues/82)) |
| T33 | Delete, patch or trim any workload stream from the machine that runs admission | X4 | B4 | Felix can grant create alone since 0.8.0 (`stream.create`, [felix#2805](https://github.com/GetFelix/felix/issues/2805)); felixd still grants admission `stream.manage`, which includes delete. The image and RBAC seed run admission exclusively on core machines (`felixd-system`, `role:felixd.system.admission`), and `nl-admission` + `fx cluster` enforce control-machine-only placement (`role=core`, [#273](https://github.com/GetFelix/ninelives/issues/273)). | `system/admission/tests/rules.rs`, `tools/fx/src/cluster/tests.rs`, `issuer/src/seed/tests.rs`; accepted until felixd uses `stream.create` |
| T72 | Attack a core machine's broker through the input it parses after login (publish, subscribe, cache frames), with any tenant's client token or a stolen worker token, plus the certificate bound to it. This moves from a worker to a core machine with no workload on the core machine. | X4, X2 | B1, B4 | Mutual TLS narrows it to holders of a certificate from the cluster's client CA and a matching token; the Kafka and MQTT listeners are off. As T29. A broker exploit gets the broker's uid, which does not reach the control plane's store on the same machine (S6, S24); a kernel exploit from there gets the cluster. | S10, S6, S9, S24 narrow it. Decided ([#77](https://github.com/GetFelix/ninelives/issues/77)): core brokers serve no tenant clients, so the core client port is closed (S7) and no client is sent there ([join design](components/join.md#core-machines-are-internal-only)). Core brokers run with `FELIX_NODE_ROLE=internal`, so placement gives them no shard and forwarding no longer reaches them. The pinned Felix has this ([felix#2841](https://github.com/GetFelix/felix/pull/2841)) and the image sets it; no qemu check shows it yet |
| T73 | A compromised broker reuses client tokens it was shown, by forwarding requests to other brokers | X4 | B1, B4 | The owning broker verifies a forwarded token's signature, tenant and grants, and the certificate chain the client presented, against the owner's own client CA and the subject binding ([felix#2823](https://github.com/GetFelix/felix/pull/2823)). The chain is not secret, so a compromised broker can still replay a chain and token it was shown, for publish and cache operations on streams other brokers own, until either expires (900 s for the token) or the token is revoked. It cannot use them on a client port, which needs the key, or delegate. Core brokers hold no shard, so they are never the owner. | narrowed by felix#2823; open: proof that the client holds the key ([felix#2818](https://github.com/GetFelix/felix/issues/2818)) |

### Supply chain and pipeline

| # | Threat | X | B | Mitigation | Check |
|---|---|---|---|---|---|
| T34 | A felixd release that is signed but malicious | X5 | B6 | Signature and hash (S4), reviewed bump, and a byte comparison with a rebuild from the tag in the bump job and on the pull request (S23). A malicious tag is not caught. The rebuild matches only with the release's C toolchain, which the runner image supplies. | S4, S23 |
| T35 | A tampered Felix release | X5 | B6 | Hash checked against the Sigstore bundle on Felix's `SHA256SUMS` ([felix#2845](https://github.com/GetFelix/felix/pull/2845)). Felix's release checks that the archive builds the same twice ([felix#2799](https://github.com/GetFelix/felix/issues/2799)) | S4; NineLives does not rebuild Felix (S23) |
| T36 | A malicious Debian package or a compromised archive key | X5 | B6 | Archive signature, pinned snapshot, short package list | S4, S1; accepted (we trust Debian) |
| T37 | The Debian pin falls behind security fixes | X5 | B6 | Advisory feeds open pull requests; rebuild on deadline | S9 |
| T38 | Tampered kernel source, or a malicious upstream commit | X5 | B6 | Signature against pinned fingerprints; a malicious accepted commit is not caught | S4; accepted for upstream commits |
| T39 | Compromised mkosi, CI tool, Action or runner image | X5, X6 | B6 | `check_workflows.py` holds Actions to a commit, images to a digest, `curl` and `wget` downloads to a hash and runners to an OS version (S21). A compromise common to both reproducible builds is not caught by S5. | partly: S21 (a runner image cannot be pinned to a build); common mode accepted until S12 lets others rebuild |
| T40 | `actionlint` fetched by an unhashed script | X5 | B6 | Pinned by SHA-256, and `scripts/check_workflows.py` fails a `curl` or `wget` download with no hash check. | S21 ([#70](https://github.com/GetFelix/ninelives/issues/70)) |
| T41 | A malicious release of a Rust crate we depend on | X5 | B6 | `Cargo.lock`, `cargo deny`, few dependencies | accepted |
| T42 | A malicious change merged to `main` | X6 | B6 | Pull request and `CI ok` required. An approving review by someone other than the author is not enforced, and cannot be with one maintainer account, which is also the identity agents act through. | gap, decision open ([#71](https://github.com/GetFelix/ninelives/issues/71)) |
| T43 | A pull request workflow that steals secrets or writes to the repository | X6 | B6 | Workflows run with `contents: read` and no secrets. Publishing credentials only in the release workflow on a protected tag. | S21 |
| T44 | Theft of the image signing key | X6 | B6 | Kept outside CI's reach, rotation written down | S13 (M4) |
| T45 | Users cannot tell what an image contains or where it came from | X5, X6 | B6 | SBOM, provenance, source | S12 |

### Boot, updates and physical access

| # | Threat | X | B | Mitigation | Check |
|---|---|---|---|---|---|
| T46 | Replace the kernel or root on disk, or boot another signed loader | X7, X4 | B6 | Signed kernel image and dm-verity root; a key database with only NineLives keys, so a stock signed shim does not boot. Before M4, none. | S13; accepted before M4 (no published images) |
| T47 | Change the kernel command line (`init=`, `mitigations=off`, lockdown off) | X7, X4 | B6 | The command line is inside the signed kernel image | S13, S17 |
| T48 | Boot an older signed image with known holes | X6, X7 | B6 | From M4, an old image boots but gets no credentials: they are TPM-sealed under a PCR policy signed offline and a minimum-version NV floor | S13 |
| T49 | A production machine boots a development image with a console shell | X6, X7 | B6 | Production refuses development images | gap: S22 |
| T50 | A malicious, old, withheld or badly timed update | X6, X1 | B6 | Signed, fresh, staged updates; versions reported | gap: S22 |
| T51 | A rollback onto a Felix that cannot read the data | X6, X4 | B6 | Rollback limited to images whose Felix reads the data partition | gap: S22 |
| T52 | Read the data partition from a stolen disk or a cloud snapshot: credentials, signing seeds, the log | X7 | B1 | Encryption at rest with LUKS2 (`aes-xts-plain64`, 512-bit key, optional `hmac-sha256` integrity per [0037](decisions/0037-encryption-at-rest.md)) and the key sealed to the machine's TPM 2.0 PCR policy (`init/src/data/crypt.rs`, `init/src/data/tpm_seal.rs`, `init check`, S25 `init wipe-data`) | S16 (`init/src/data/crypt/tests.rs`, `init/src/data/tpm_seal/tests.rs`, `init/src/config/tests.rs`); default-on + qemu `swtpm` check follow with M4 S13 images ([#60](https://github.com/GetFelix/ninelives/issues/60)) |
| T53 | A console login | X7 | B1 | No shell in production images | S1 |
| T54 | DMA from a device | X7 | B1 | IOMMU on in strict mode, through the hardening config | S2 |
| T55 | Firmware or bootloader implants, cold-boot memory reads | X7 | B1 | None | accepted (hardware and firmware are trusted) |
| T56 | Read another service's or workload's memory through CPU flaws | X2, X3 | B2, B3 | Current microcode, kernel mitigations on | gap: S17 |

### The computer of the person

`fx` and Mission Control run on a person's own computer, as that person. Mission
Control reads the log by the person's Felix grants and asks admission, so the
worst it can do is what those allow. `fx` does more for an operator: with their
certificate and Felix tokens it also manages machines, tenants and grants
([formation](components/formation.md#operators-felix-access)), so an operator's
computer is worth as much as the cluster. Two things are new here. What both
show was partly written by workloads (X2) and guests (X8), and their files are
outside the image. An attacker who runs as the person has what the person has;
that is accepted (T117).

| # | Threat | X | B | Mitigation | Check |
|---|---|---|---|---|---|
| T110 | A record, name or label attacks what shows it: markup or script in Mission Control's window, escape sequences in `fx`'s terminal, characters that turn or hide the text beside them | X2, X8 | B4 | Mission Control puts text into the page as text, never as markup, and replaces control and direction characters and the invisible ones it knows. `fx` escapes everything but printable ASCII (its I2). | Unit tests of both |
| T111 | A script gets into Mission Control's page all the same, through a bug in the app, a crate or the system's webview. It could press the person's buttons, read what is on screen and send it away. In the desktop build it could also ask Dioxus for a file: Dioxus answers its page with any file the person can open, the token among them | X2, X5 | B4 | A content security policy. In the browser build it allows no script but the app's own files, and there are no credentials there ([0020](decisions/0020-browser-read-path.md)). In the desktop build it names the few addresses the app itself needs, so the page can ask for no other file and connect to no other computer. Inline script stays allowed, because Dioxus starts from one. | Browser: `scripts/mission_control_pages.py` serves every page under the policy. Desktop: `scripts/mission_control_policy.py` tries to read a token under it in WebKitGTK, and the live check uses the app under it. Gaps in the desktop build: Dioxus opens any web address the page goes to in the system's browser; a content security policy does not cover WebRTC; and the script could fill in the connect form with its own brokers and the system's CA file, which sends them the token |
| T112 | Another account on the computer reads the token or the key | X10 | B4 | Both refuse a token or key file that others can read or that is not the person's own. The settings Mission Control keeps name those files and never hold what is in them. `fx` keeps an operator's access and refresh tokens in files only they can open, in a directory only they can open. | Unit tests |
| T113 | A computer is lost, or a token is copied off it | X10 | B4 | An access token is short lived. An operator's refresh token is not: it lasts 30 days, and works only with their client certificate, whose key is on the same computer, so a lost computer is one to revoke at once. An operator can revoke the principal: `fx` and Mission Control then stop reading and say why. | S10, S19; the live check revokes a token with the app open. Disk encryption is the person's to turn on |
| T114 | Pose as the cluster to collect a person's token, or show them a false one | X1 | B1 | The brokers' certificate is checked against the CA file and the name in the person's settings before the token is sent, and there is no setting that skips it. A broker that is really the cluster's and is compromised can still show false records (T26). | S10; upstream gap for T26 |
| T115 | The person runs a hostile module, one they were sent or one the cluster holds | X10, X2 | B3 | Admission decides who may run what, and the module gets what any workload gets (T11 to T13). `fx` also runs modules on the person's computer, among them ones it reads from the cluster's log (`fx at`): with no imports, and with the fuel and memory limits of the program's own spec for each call. A long replay has no limit in total; the person stops it. Mission Control has no Wasm engine. | Unit tests; the engine in `fx` is patched on deadline (S9) |
| T116 | A replaced copy of `fx` or Mission Control | X5, X6 | B6 | A release signs its checksums and attests build provenance for both, keyless ([release.md](components/release.md)); it helps whoever checks. Nothing is released yet. Without a signing account, macOS cannot check who made the app. | S12 |
| T117 | A program that runs as the person uses their credentials, or drives the app | X10 | B4 | None: it is the person as far as the computer can tell. What it asked admission for is a record with the principal's name. What it read is not recorded there. | accepted |
| T118 | Formulas in an exported audit run when it is opened in a spreadsheet | X2 | B4 | A cell that begins with a formula character gets a `'` before it, and is quoted. | Unit tests in `src/audit.rs` |
| T119 | A backup or export somebody else made attacks `fx vm import` through its readers, or unpacks to something huge | X10 | B4 | The readers are in Rust with no `unsafe`, bounded and fuzzed. Paths in an archive are never used as paths, a disk that points at another file is refused, and a disk's length is checked before a byte is written ([vm-import](components/vm-import.md#security)). | Unit tests and fuzzing |
| T120 | Mission Control's settings file is changed, so it connects to other brokers, trusts another CA file, and sends them the token | X10 | B4 | Only the person's own account can write the file. The app connects with it when it starts, without asking; the form shows the brokers and the CA file on the first run and under Connection. An attacker who can write it already runs as the person (T117). | accepted |

### Web gateway (edge)

The edge web gateway (`nl-web` and `nl-web-certs`, [web-gateway.md](components/web-gateway.md), [#548](https://github.com/GetFelix/ninelives/issues/548)) is the one surface reachable from strangers on the web (`X9`). It runs on dedicated `edge` machines with no broker, no `felixd` and no VMs, holds no server-side session state, never asks for a person's Felix token, and keeps all ACME/TLS private keys local to the machine that generated them.

| # | Threat | X | B | Mitigation | Check |
|---|---|---|---|---|---|
| T129 | A web client forges caller identity (`as` / `as_groups`), replays a session cookie across hosts or after sign-out, or steals another caller's cached answer via `Idempotency-Key` | X9 | B9 | The gateway never trusts browser headers or body fields for `as`; it authenticates every protected request via a stateless AEAD-sealed `__Host-nl` cookie bound with the host name as AAD (or an OIDC JWKS-verified `Authorization: Bearer` token whose `aud` names the host), enforces 12 h session lifetime, 1 h group freshness, and `ninelives:web/sign-out@1` cutoffs, restricts `as_groups` to groups named by the address, and hashes `Idempotency-Key` with `(as, host, key)` while ignoring the header for `anyone` (W2, W5, W7). | `system/web-gateway` session and e2e failover tests |
| T130 | Another web site acts for a signed-in person (CSRF) or frames an app page (clickjacking) | X9 | B9 | `__Host-nl` cookies are `Secure; HttpOnly; SameSite=Lax; Path=/`; every non-`GET`/`HEAD` cookie-authenticated request requires an exact `Origin` matching the address itself; every response carries `strict-transport-security`, `x-content-type-options: nosniff`, `referrer-policy: same-origin`, and `frame-ancestors 'none'` (plus a strict `default-src 'self'` CSP on static files, and `set-cookie` dropped from workload answers). | `web/tests/files.rs`, `system/web-gateway` CSRF and header tests |
| T131 | A compromised edge machine or `nl-web` process acts as any signed-in person, reads passing traffic (including VM web software passwords), or pivots to unrelated streams, VMs, or the control plane | X3, X4 | B9, B2, B4 | Edge machines run no VMs, broker or `felixd`, and open only ports 80 and 443 on the outer interface (S7, S18). `nl-web` runs unprivileged with read-only access to host certs and no write access to ACME account keys (`nl-web-certs`). Felix grants limit the gateway strictly to inputs, its own answers, and views of accepted `web/open` decisions (W3), and VM connections only to accepted `pages` VM+port pairs (W8). Every call published is attributed to that edge machine's principal; recovery revokes the edge machine (S25) and rotates the session sealing key. | `system/admission` & `system/web-gateway` boundary tests; gap: `edge` image/nftables qemu check (#548 piece 5) |
| T132 | Browser cookies, bearer tokens, client IP addresses, or ACME/TLS private keys leak into the Felix log or off the edge machine | X3, X4, X9 | B9, B4 | Call dispatch strips `cookie`, `authorization`, `x-forwarded-for`, and client addresses before publishing call records (W4), forwarding only an allowlist of safe headers. ACME account and host private keys are generated locally on each edge machine (`0600`/`0640`), wiped on drop with `zeroize`, and never written to Felix; only non-secret HTTP-01 challenge responses and certificate expiry metadata are shared (W6). | `web/tests/certs.rs`, `system/web-gateway` W4 secret-scrubbing & W6 key-locality tests |
| T133 | HTTP request smuggling or host confusion against VM web software (`pages`) or the port 80 ACME responder | X9 | B9, B8 | `nl-web` parses HTTP/1.1 once with strict bounded Rust parsing (no `unsafe`), rejects ambiguous framing (`Content-Length` + `Transfer-Encoding`, duplicate `Host`/`Content-Length`, control characters -> `400`), strips `__Host-nl*` cookies from upstream requests and upstream `Set-Cookie`, overwrites `x-forwarded-for`/`-proto`/`-host`, and writes a fresh canonical HTTP/1.1 request to the VM (ADR 0030, W8). Port 80 answers only open-host `/.well-known/acme-challenge/<token>` or `308` to HTTPS, and `404` for everything else. | `web/src/certs/port80.rs`, `system/web-gateway` smuggling refusal & proxy tests |
| T134 | A flood, slowloris head, oversized body, huge site archive, or unbounded live view exhausts the edge gateway or fills the log | X9 | B9, B1 | Strict bounds on request head size (16 KiB), header count (128), head read timeout (10 s), per-address call body cap (1 MiB default, 4 MiB max -> `413`), site tar (32 MiB, 2,000 files), live views (10,000 keys, 16 MiB -> `503`), per-person request rate limits (`per_person_s` -> `429`), and in-flight call waits (256 per address -> `503`). | `web/tests/site.rs`, `web/tests/live.rs`, `system/web-gateway` limit tests |
| T135 | VM passthrough (`pages`) silently bypasses ADR 0027's recording guarantee or exposes a Wasm workload directly without the log | X4, X9 | B9, B4 | Admission accepts `pages` only for VMs (refusing workloads with `not_a_vm`), requires explicit `"recorded": false` on `pages` requests per [0030](decisions/0030-web-software-in-a-vm.md), and refuses `"recorded": false` on Wasm app addresses. `/web/<host>`, `fx web ls`, and gateway proxy responses (`x-ninelives-recorded: false`) explicitly disclose that VM passthrough requests are not recorded, while session start/end and per-minute counts remain recorded. | `system/admission/tests/rules.rs`, `tools/reader` & `tools/fx` `/web` tests, `system/web-gateway` proxy tests |
| T136 | An unauthorized caller opens another team's domain, hijacks an existing app's host name, or silently exposes an app to `anyone` | X2, X4, X9 | B4, B9 | `ninelives:web/open@1` and `close@1` enforce `web.open`/`web.close` on the validated RFC 1123 host name plus `app.update` on the target app; a host already held by another app is refused as `exists`; `who` has no default so no address is ever opened to `anyone` unless explicitly requested (W7). | `system/admission/tests/rules.rs`, `system/web` unit tests |

### Denial of service

| # | Threat | X | B | Mitigation | Check |
|---|---|---|---|---|---|
| T57 | Flood a machine's ports | X1 | B1 | Felix caps client connections per address, and peer connections at 512 total and 16 per source; listed ports only | S7; volumetric floods accepted (the network's job) |
| T58 | Fill a broker's disk by publishing: Felix has publish rate caps but no storage quotas | X4, X2 | B4 | Service output and crash dumps are bounded and kept apart from Felix's data, so they cannot fill it. Felix's own data can still fill. | S11; upstream gap ([felix#2804](https://github.com/GetFelix/felix/issues/2804): per-tenant quotas) |
| T59 | A busy workload slows the log on a shared machine | X2 | B2 | Felix's reserved share | N4 |
| T60 | Take every lease or mark every workload failed from one machine | X4 | B4 | None: lease tokens still let a node take a lease | upstream gap ([felixd#74](https://github.com/GetFelix/felixd/issues/74)) |
| T61 | Take down a majority of core machines | X1, X4 | B5 | Inherent in a majority quorum. Five core machines tolerate two. | accepted |
| T62 | Cut a broker off from the control plane so revocations and key retirements stop reaching it | X1 | B5 | Felix keeps serving and fails open for up to one token TTL: a revoked token is accepted, and its streams stay open, until it expires. It exports the feed's age | accepted (Felix's choice of availability; the age is alerted on) |
| T63 | Skew clocks so leases churn | X1 | B1 | Authenticated time. Output stays correct regardless, because the fence, not the lease, guards it. | S15 |
| T64 | Crash a service or the kernel repeatedly with crafted input | X1, X4 | B1, B2 | Restart with backoff; the cluster survives a lost machine; dumps kept for diagnosis | S11; accepted (one machine is one failure domain) |
| T65 | Flood the join with attempts | X1 | B5 | Join attempts rate limited and single use | gap: S20 |
| T66 | Fork bomb or memory blowup inside one service | X3 | B2 | Per-service cgroup limits | S6 |

## Gaps

These are tracked from [#74](https://github.com/GetFelix/ninelives/issues/74), which does not list S26, felix#2818 or felix#2837.

Closed by new requirements on this repository:

- **S15** ([#59](https://github.com/GetFelix/ninelives/issues/59)) authenticated time (T7, T63): the hypervisor clock is built, with a qemu check that a plain NTP server on the machine's network cannot move its clock or be asked (boot-test, `boot_image.py --rogue-ntp`); NTS for physical machines, which have none, is not, and a physical machine cannot join until it is
- **S16** ([#60](https://github.com/GetFelix/ninelives/issues/60)) encryption at rest (T24 offline, T52): LUKS2 (`aes-xts-plain64`, 512-bit key, optional `hmac-sha256` integrity per [0037](decisions/0037-encryption-at-rest.md)), TPM 2.0 PCR-bound key sealing/unsealing, volatile key zeroization, `init check` policy validation, and S25 `init wipe-data` are built and unit-tested (`init/src/data/crypt.rs`, `init/src/data/tpm_seal.rs`, `init/src/data/crypt_linux.rs`); enabling `data_encryption = "tpm"` by default and end-to-end qemu `swtpm` verification land with M4 S13 images
- **S17** ([#61](https://github.com/GetFelix/ninelives/issues/61)) CPU microcode and mitigations (T47, T56)
- **S18** ([#62](https://github.com/GetFelix/ninelives/issues/62)) egress limited per service (T18)
- **S19** ([#63](https://github.com/GetFelix/ninelives/issues/63)) credentials per machine, certificates at most 24 h and renewed on the machine, shared secrets listed (T4, T30, T31, T32). Gated on where the CA keys live ([#16](https://github.com/GetFelix/ninelives/issues/16)). Narrowing a machine to its role's needs is blocked upstream.
- **S20** ([#64](https://github.com/GetFelix/ninelives/issues/64)) authenticated join and bootstrap, and the first certificate (T2, T5, T10, T65, T71)
- **S21** ([#65](https://github.com/GetFelix/ninelives/issues/65)) the pipeline's own inputs pinned (T39, T40, T43), and the `main` ruleset checked daily. No release workflow or `v*` tag ruleset exists yet. Required review by a second identity (T42) is open.
- **S22** ([#66](https://github.com/GetFelix/ninelives/issues/66)) authenticated, fresh, safe updates (T49, T50, T51)
- **S23** ([#67](https://github.com/GetFelix/ninelives/issues/67)) independent rebuild of reproducible components (T34). Built for felixd, not for Felix.
- **S24** ([#68](https://github.com/GetFelix/ninelives/issues/68)) no root after early boot (T16, T67, T68, T70, T74)
- **S25** ([#75](https://github.com/GetFelix/ninelives/issues/75)) a compromised machine is reprovisioned from outside and rejoins with new credentials; for a core machine, it leaves Raft membership first, then every tenant signing key is rotated (T19, T31)
- **S26** every actuation is fenced at its target, carries its resource, an idempotency key and a deadline, and isolated executors sign responses (T75, T76, T77, T80, T81, T121–T124), decided in [0013](decisions/0013-actuation-contract.md) and [0039](decisions/0039-actuation-and-signed-responses.md), modeled in [`specs/ActuationFence.tla`](../specs/ActuationFence.tla), and tested in [`plugins/driver-host/tests/fenced_actuation.rs`](../plugins/driver-host/tests/fenced_actuation.rs). Upstream executor response-signing and per-lease epoch-token wiring follow in [felixd#71](https://github.com/GetFelix/felixd/issues/71) and [felixd#74](https://github.com/GetFelix/felixd/issues/74).
- PID 1 does not parse the join config (T21), the join runs only on first boot (T71), and the image never grants node trims (T28): rules for the init and join designs.
- The time client's `CAP_SYS_TIME` and the DHCP applier's `CAP_NET_ADMIN` are bounded from outside the helper (T69, T70), decided in [#69](https://github.com/GetFelix/ninelives/issues/69): PID 1 reboots on a clock change outside the policy, and the applier cannot get past the packet filter. Left for Felix: brokers rejecting a token whose `iat` is ahead of their clock.
- Core brokers serve no tenant clients (T72): decided in [#77](https://github.com/GetFelix/ninelives/issues/77), designed in the [join design](components/join.md#core-machines-are-internal-only). The image sets `FELIX_NODE_ROLE=internal` on core brokers and opens no client port there; no qemu check shows that T72 is closed.

Upstream, where only Felix or felixd can fix it:

- Signing-key seeds in every control-plane member's store (T24): [felix#2801](https://github.com/GetFelix/felix/issues/2801).
- No record signatures, so a broker can inject records (T26): [felix#2803](https://github.com/GetFelix/felix/issues/2803).
- Any node can write any output and take any lease (T27, T32, T60): [felixd#74](https://github.com/GetFelix/felixd/issues/74). Felix's part ([felix#1625](https://github.com/GetFelix/felix/issues/1625)) is closed. Per-lease tokens narrow writes once brokers have a lease key, which the image does not set.
- No storage quotas per tenant (T58): [felix#2804](https://github.com/GetFelix/felix/issues/2804).
- Admission can delete streams (T33): Felix has `stream.create` since 0.8.0 ([felix#2805](https://github.com/GetFelix/felix/issues/2805)), and felixd 0.2.0-preview.6 does not grant it yet.
- A compromised broker can replay a client's certificate chain and token on forwarded publish and cache operations until either expires, since a forward carries no proof that the client holds the key (T73): [felix#2818](https://github.com/GetFelix/felix/issues/2818).
- A broker reads its control-plane client certificate only at start, so a renewed one needs a restart (S19), which the init makes on the renewal helper's request and which drops the broker's connections for a moment: [felix#2837](https://github.com/GetFelix/felix/issues/2837).
- Felix's audit log ([felix#2806](https://github.com/GetFelix/felix/issues/2806), since 0.8.0) covers control-plane changes and refusals, not publishes or trims, so an attacker's writes still look like the node's they came from. Nothing on the machines ships it elsewhere.

## Accepted

- Hardware, firmware, the hypervisor and the cloud provider are trusted (T55).
- Linux is a large trusted base; a kernel bug reachable from a service gives
  root ([0001](decisions/0001-linux-kernel.md), T16).
- Debian packages and accepted upstream kernel commits are trusted (T36, T38).
- Before M4, nothing checks what boots and the data partition is plaintext
  (T46, T52). M1 and M2 run development clusters and publish no images.
- Losing a core majority stops the cluster (T61), and a broker cut off from
  the control plane fails open on revocation (T62).

## Open questions

| Question | Needed by | Proposal |
|---|---|---|
| Does a change to `main` need an approving review from a second identity (T42, [#71](https://github.com/GetFelix/ninelives/issues/71))? All work, agents included, goes through one maintainer account. | M4, and before any published image | Decided: a separate reviewer identity whose approval the ruleset requires, set up in M4. Until then the gap stays open. |
| Where do the CA keys and the join's minting live? ([#16](https://github.com/GetFelix/ninelives/issues/16), [#73](https://github.com/GetFelix/ninelives/issues/73)) | M1 | Not on a machine that runs workloads; short-lived certificates renewed by each machine |
| Who rebuilds a published image outside GitHub, so a common-mode build compromise is caught (T39)? | First published image | Anyone, from the S12 provenance; a scheduled rebuild on a second CI provider |

## Keeping this current

This page changes in the same pull request as anything that changes a row:
a component design, a requirement, or a bump of Felix or felixd that changes
what they protect. It is revised before native programs
([felixd#75](https://github.com/GetFelix/felixd/issues/75)), effects
([felixd#71](https://github.com/GetFelix/felixd/issues/71)), upgrades (M4)
and real hardware (M6) ship. Like a decision record, it gets an independent
adversarial review.
