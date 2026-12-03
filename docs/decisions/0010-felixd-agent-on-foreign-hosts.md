# 0010: felixd runs as an agent on hosts NineLives does not boot

**Status:** Proposed. Nothing depends on it, and nothing in it is built.
Needed only for the clowder profile described below, which no milestone
plans yet. NineLives is paused until Felix 0.8 ships.

## Context

A *clowder* is a NineLives cluster that spans several kinds of site: private
data-center hypervisors, VMs in a cloud VPC, and small edge sites reached
over a WAN. It runs VMs (QEMU/KVM), containers (containerd), networking (OVN,
eBPF, WireGuard) and block storage (Ceph or LINSTOR), driven by felixd
controllers over Felix. Felix caches hold desired and observed state, streams
carry events, and queues hand out leased work.

Clowder is a NineLives configuration, not a separate project, and the word
names the multi-site cluster, not a product. The name is also used by an
existing open-source Kubernetes operator from Red Hat
([RedHatInsights/clowder](https://github.com/RedHatInsights/clowder)), which
is one more reason not to brand anything with it.

Every machine in a NineLives cluster today boots the NineLives image
([design](../design.md#what-runs-on-a-machine)). A clowder cannot assume
that. Two kinds of host keep their own Linux:

- **Existing hypervisors.** A data center already runs them, with their own
  distribution, kernel, storage drivers and operations team. Reimaging them is
  often not allowed.
- **Cloud VMs** where the provider's image is a requirement (support
  contracts, marketplace images, a managed kernel), or where custom images are
  slow to roll out.

On those hosts only a felixd agent would run. This record proposes what that
agent needs, how it joins, and what the cluster gives up by trusting a host
whose operating system it does not control. It is written now so the
[join design](../components/join.md) and the
[threat model](../threat-model.md) do not close doors a clowder would need.

## Decision (proposed)

**A host NineLives does not boot may join a cluster as a `foreign` worker:
it runs only the felixd agent and a renewal helper, holds no Felix data and no
keys that can mint identities, joins with the same single-use token and issuer
as any machine, and is marked as foreign in its certificates and in the
scheduler's facts, so placement and grants can tell it apart.** A foreign host
can never take the core, storage or issuer role.

### What the agent needs from the host

| Need | Proposal | Why |
|---|---|---|
| Kernel | Linux 5.15 or later (open question below) | cgroup v2 with `cgroup.kill` (5.14), pidfd, Landlock (5.13) for the agent's own sandbox, and in-tree WireGuard (5.6). 5.15 is the oldest kernel in the common long-term distributions we would expect to meet. |
| cgroups | cgroup v2 only, unified hierarchy, with a subtree delegated to the agent | Workload isolation and accounting depend on it. A host still on v1 or the hybrid layout is refused at join. |
| Init | Any. A systemd unit ships as the default, with `Delegate=yes` for the cgroup subtree. Nothing in the agent calls systemd. | The host keeps its own init. NineLives' init ([0002](0002-our-own-init.md)) is not on these hosts. |
| C library | A static (musl) build of felixd, or one linked against an older glibc | Felix's and felixd's release binaries need glibc 2.38 ([0006](0006-debian-base.md)), newer than many long-term distributions ship. felixd would need a second release artifact. |
| Packaging | One signed tarball per architecture, checked as [0004](0004-components-from-pinned-releases.md) checks components, plus `.deb` and `.rpm` built from the same bytes | The host's package manager installs it, but the bytes are the pinned, verified release. |
| Clock | An authenticated time source on the host, which the agent checks but does not configure | S15 cannot be enforced on a host we do not configure. The agent reads the kernel's sync status and refuses to join or renew while the clock is unsynchronized. |

### Joining and identity

The join design applies with these differences:

- **The token arrives differently.** There is no config partition. The
  operator runs the join once on the host, reading the join config from a file
  or standard input. The token keeps every S20 property: single use, expires,
  names one role, refused once used.
- **The issuer is checked the same way.** The host checks the issuer against
  the issuer root fingerprint in its config before it sends the token
  ([0008](0008-ca-keys-and-machine-certificates.md)).
- **Certificates.** Only a cluster CA client certificate for felixd, as a
  worker gets. Never an internal or Raft CA certificate. Certificates still
  live 24 hours and are renewed at half life by presenting the current one.
- **Felix tokens.** As in [0009](0009-node-tokens-from-felix-exchange.md), with
  the subject `nl/<node id>/<incarnation>/felixd` and an issuer group of its
  own, `group:<iss>#foreign`, so a grant can include or exclude foreign hosts
  as a set.
- **Keys** stay in files readable only by the agent's user. TPM-backed keys
  and cloud instance identity are later options, as for every machine.

### What a foreign host gives up

| Property of a NineLives machine | On a foreign host |
|---|---|
| Measured, verified boot (S13) and encryption at rest sealed to it (S16) | None that the cluster can check. Whatever the host does is the host owner's. |
| Atomic A/B upgrades with rollback (S22, M3) | The agent is upgraded alone, through the host's package manager. The rest of the host follows its owner's schedule. |
| Minimal surface, hardened kernel, read-only root (S1, S2, S3) | No. The host may run shells, compilers, other agents and other management software. |
| No root after early boot (S24) and per-service isolation (S6) | The agent runs as its own user with a seccomp filter and Landlock where the kernel has them, but the host has root, and so does its operator. |
| Patch deadline (S9) | Covers the agent only. The host's kernel and packages are its owner's. |
| Our init's ordering and shutdown contract ([0002](0002-our-own-init.md)) | The host's init starts and stops the agent. The agent's own shutdown contract (about 130 s with default settings, [felixd-contract.md](../felixd-contract.md)) becomes a requirement on the unit file. |
| Wipe and rejoin from outside (S25) | Only where the cluster's operator controls the hypervisor or cloud account. Otherwise revocation is the only lever. |

### How the threat model changes

A foreign host is treated as **X4 from the start**: whoever administers it is
assumed able to read every credential on it and run anything as the agent.
For these hosts the [worker row](../threat-model.md#what-one-compromised-machine-can-do)
is the expected case, so:

- **Per-lease tokens are a precondition.** Today any worker can forge any
  workload's output in felixd's namespace (T27). A cluster with foreign hosts
  should not run production work until per-lease tokens are in felixd
  ([felixd#74](https://github.com/GetFelix/felixd/issues/74)).
- **Placement must be able to keep work off foreign hosts.** The scheduler
  reads `foreign` as a fact, and a workload's spec can require or refuse it.
- **No Felix data, no signing keys.** A foreign host never runs a broker or
  control plane, so T24, T25 and T26 do not grow.
- **One more trusted party.** The host's own administrators and software join
  "What we trust" for the work placed on that host, and only for it. The
  threat model would gain a row for this, and a boundary B7, between a foreign
  host and the cluster, enforced by mutual TLS, per-machine credentials and
  grants (S10, S19), with none of B2's in-machine protections.
- **Revocation still works.** It is per principal (S19), so revoking a
  foreign host cuts it off within one certificate lifetime without touching
  anything else.

### Upgrades and version skew

- **felixd.** The agent is the same felixd release the image pins in
  `components.toml`, never a separate fork. felixd currently requires every
  node to run the same felixd build for Wasm workloads, because fuel and stack
  limits depend on the code wasmtime generates
  ([felixd design](https://github.com/GetFelix/felixd/blob/main/docs/design.md#the-workload-contract)).
  So a foreign agent reports its build as a fact, and the scheduler places a
  Wasm workload only on nodes whose build matches the one its spec records.
  An agent one release behind may keep running driver workloads (proposed in
  felixd) but takes no Wasm work. Two releases behind, it takes nothing.
- **Felix.** The agent is a Felix client, and Felix negotiates features with
  flag bits rather than versions, so an older agent keeps working against a
  newer broker. The cluster still states a minimum agent version, and the
  issuer refuses renewal below it, which bounds how long an unpatched agent
  can stay.
- **Order.** The cluster upgrades first, then agents, the same order NineLives
  machines follow.

## Options considered

| Option | Why not (for now) |
|---|---|
| **Require the NineLives image on every host** | Simplest and the strongest security, but it rules out existing hypervisors and many cloud accounts, which is most of what a clowder is for. |
| **NineLives as a VM on each existing hypervisor** | Keeps every NineLives property inside the VM, but the workloads a clowder manages are the hypervisor's own VMs, storage and network, which a guest cannot drive. |
| **A container image for the agent** | Runs anywhere with a container runtime, but driving QEMU, cgroups and host networking from a container needs so many privileges that the container adds little, and the host's runtime becomes another trusted dependency. Could be offered later for container-only hosts. |
| **Foreign hosts as storage machines too** | Would let edge sites keep data locally, but puts plaintext records of many tenants on hosts the cluster cannot vouch for (A1). The edge question is a Felix one ([felix#3610](https://github.com/GetFelix/felix/issues/3610)). |

## Consequences

- The join design gains a second delivery path for the join config, and the
  issuer a `foreign` role and group.
- The requirements page has to say which rows apply to foreign hosts. Most of
  S1 to S24 are written for "every machine" and would read "every machine
  NineLives boots".
- The threat model gains B7 and rows for the host's own administrators.
- felixd needs a static or older-glibc release build, and the scheduler
  needs `foreign` and the felixd build as facts.
- Cluster operators take on hosts whose patch level they do not control. The
  minimum agent version is the only guarantee they get.

## Open questions

These are not decided. Each is a question for review.

- **Kernel minimum.** Is 5.15 right, or should RHEL 9's 5.14, with its
  backports, count? Does the eBPF networking a clowder wants need more?
- **Driver privileges.** Driving QEMU/KVM, OVN and Ceph or LINSTOR needs
  `CAP_NET_ADMIN`, access to `/dev/kvm` and block devices, and often root.
  Is that the agent, or separate helpers it talks to, each with one job?
- **Existing management software.** A hypervisor that already runs another
  manager (libvirt with its own tooling, OpenStack Nova) cannot have two
  owners for the same VMs. Does the agent adopt existing VMs, or only manage
  ones it created?
- **Cloud instance identity.** Should a cloud VM join with its provider's
  signed identity document instead of a token, as M5 plans for NineLives
  machines?
- **Attestation.** Is there a cheap check (a TPM quote of the host's boot) that
  would let a foreign host earn more trust, or is that a different role?

## Reopen when

- felixd stops requiring one build per cluster for Wasm workloads.
- Felix has record signatures or per-lease writes enforced at the broker, so a
  compromised worker can no longer forge output it does not hold a lease for.
- The edge-site design ([felix#3610](https://github.com/GetFelix/felix/issues/3610)) puts Felix data at the edge, which would ask for a
  foreign storage role.
