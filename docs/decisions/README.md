# Decisions

Each file here records one choice about how NineLives is built: what we
chose, what else we looked at and why we turned it down, what it costs, and
what would make us reopen it. The design ([design.md](../design.md)) says what
the system does. These files say why it is built the way it is.

| # | Decision | Status | Holds through |
|---|---|---|---|
| [0001](0001-linux-kernel.md) | The kernel is stock Linux | Accepted | M2, then reviewed |
| [0002](0002-our-own-init.md) | PID 1 is our own init, written in Rust | Superseded by [0038](0038-init-scope-and-boundaries.md) | Re-decided 2026-12-31 |
| [0003](0003-mkosi-image-build.md) | Images are built with mkosi, in CI | Accepted | M2 |
| [0004](0004-components-from-pinned-releases.md) | Felix and felixd ship from pinned, verified releases, not a submodule | Accepted | Open-ended |
| [0005](0005-rust-and-unsafe.md) | System code is Rust, and `unsafe` lives in one place | Accepted | Open-ended |
| [0006](0006-debian-base.md) | The root is built from a minimal, pinned Debian 13 | Accepted | M2 |
| [0007](0007-kernel-from-upstream-source.md) | The kernel is built from upstream source with our own config | Accepted | Open-ended |
| [0008](0008-ca-keys-and-machine-certificates.md) | CA keys live offline and on issuer machines; machines renew their own certificates | Accepted | M1 |
| [0009](0009-node-tokens-from-felix-exchange.md) | Node tokens come from Felix's token exchange, with the issuer as identity provider | Accepted | M1 |
| [0010](0010-felixd-agent-on-foreign-hosts.md) | felixd runs as an agent on hosts NineLives does not boot (clowder profile) | Proposed | Open |
| [0011](0011-fx-is-a-client.md) | `fx` is a client on the user's own computer, not a shell in the image | Proposed | Until the name service ([#11](https://github.com/GetFelix/ninelives/issues/11)) |
| [0012](0012-mission-control-is-a-dioxus-client.md) | Mission control is one Dioxus client for web, desktop and mobile, on the shared design language | Accepted | Open-ended |
| [0013](0013-actuation-contract.md) | Every actuation carries a fencing token its target checks; effects for one-shot calls, drivers for resources with a lifecycle | Accepted | Until Felix offers a fence a target can check directly |
| [0014](0014-mission-control-manages-machines.md) | Mission control manages machines through recorded requests, never its own authority | Accepted | Until the operator tooling design |
| [0015](0015-plugins.md) | Everything beyond running workloads is a plugin: any kinds, interfaces and screens; host parts by image profile, control and sandboxed parts through admission | Accepted | Until per-profile images cost more to build than run-time extensions |
| [0016](0016-mission-control-for-teams.md) | Mission control for teams uses Felix's roles, tenants, OIDC sign-in and audit log, and runs no server of its own | Accepted | When the browser credential decision chooses a gateway, or Felix gains per-tenant audit or step-up sign-in |
| [0017](0017-jailed-child-pools.md) | A service starts jailed children from a pool of uids its launcher holds: slot launchers forked before the drop, limits delegated inside a root-fixed ceiling, no new groups or capabilities after boot | Accepted | Until pool code passes 2.5k lines, needs a capability after the drop, or M5 moves children's lifecycle onto the log |
| [0018](0018-workloads-on-core-machines.md) | Whether core machines run user workloads is cluster policy; the default, and the recommendation for production, is no | Accepted | Until core machines hold no cluster-wide secrets |
| [0019](0019-system-programs-namespace.md) | System programs run in their own felixd namespace, whose node role only core machines hold; other machines read the decisions they act on and write none | Accepted | When felixd grants leases instead of nodes taking them, or executors check decisions by replay |
| [0020](0020-browser-read-path.md) | Mission control reads a cluster from its desktop and mobile builds only; the web build stays the sample | Accepted | When a team needs live data in a browser, or browsers can use a non-exportable key for mutual TLS |
| [0021](0021-vm-disks-are-files.md) | A VM's disks are sparse raw files, made with no capability and handed to QEMU as descriptors ([0033](0033-vm-volumes-on-xfs.md) says on which partition) | Accepted | Until a measured need for block-device speed or live snapshots |
| [0022](0022-vm-disks-on-two-machines.md) | A VM's disk can live on two machines: a service of our own writes both copies, and the log records which are current | Accepted; not offered until measured on real hardware | Until our kernel has DRBD 9, or volumes need more than two copies |
| [0023](0023-vm-firewall-rules.md) | Per-VM firewall rules are data in BPF maps, read by one program the image loads at boot, so nothing writes the packet filter after boot | Accepted | When netfilter gains a capability narrower than all of nfnetlink, or the eBPF path costs more per packet than the floor's rules |
| [0024](0024-workload-library.md) | The workload library is signed data that the cluster keeps: entries hold no code, are pinned by hash and add no ability | Accepted | Until felixd isolates containers well enough, or entries need logic |
| [0025](0025-apps-are-directories.md) | An app is a directory of programs, started by one request and answered by one decision; nothing below admission knows that apps exist | Accepted | Until an app needs something none of its programs can hold |
| [0026](0026-a-program-sees-its-names.md) | What a program may touch is the list of names in its spec, bound once and turned into limits by admission | Accepted | Until a program has to lend a permission to another |
| [0027](0027-questions-are-records-first.md) | A question between programs, into a VM or to and from the web is a record before anything acts on it, and so is its answer | Accepted | Until its measured cost rules out a common kind of app |
| [0028](0028-small-vms-before-the-native-tier.md) | Existing software runs in VMs, small ones of our own for container images; felixd's native tier waits for a measured need | Accepted | Until small VMs measurably cost more than what they run |
| [0029](0029-storage-peer-certificates.md) | The storage peer link between a volume's two copies has a certificate kind and a root of its own | Accepted | Until a link between machines can share a root without resting on a name check |
| [0030](0030-web-software-in-a-vm.md) | Web software in a VM is passed through after sign-in: the log has the address, the sessions and counts, not the requests | Accepted | Until such a program can say on its channel what it did |
| [0031](0031-one-intake.md) | Requests about machines go on `sys.intake` with every other request; there is no `sys.nodeops` | Accepted | Until felixd can give a running workload another input |
| [0032](0032-volumes-and-networks-stand-alone.md) | Volumes and networks are made by name and outlive VMs; a VM's description says which it uses, so there is no request to attach; VMs may share the machines' LAN where the profile allows it | Accepted | Until volumes with two copies are offered |
| [0033](0033-vm-volumes-on-xfs.md) | VM volumes are on an XFS partition of their own, so snapshots and copies are instant and still need no capability | Accepted | Until real guests wait more than a second for a snapshot |
| [0034](0034-credentials-are-sealed-to-the-core-machines.md) | A credential's value is sealed on the person's device to the core machines' keys, and given to one service on one machine when the log says that its work needs it | Accepted | When Felix no longer keeps every tenant's signing keys on core machines, a company needs its own secrets server as the only source, or machines have a TPM-sealed key |
| [0035](0035-a-copy-is-promised-no-room.md) | A copy made for a try is promised no room; storage-local deletes it when the free room falls under a line, so every other promise holds | Accepted | When real guests on real disks fill the room faster than a delete gives it back, or XFS counts shared blocks once |
| [0036](0036-one-admission-for-every-namespace.md) | One admission, in `system`, decides for every namespace, and each workload it accepts names the namespace it runs in | Accepted | When a tenant has to decide for itself what runs in its namespace, or admission's rate holds a cluster back |
| [0037](0037-encryption-at-rest.md) | Disks are encrypted from the first boot (AES-XTS over keyed checksums), and the key is sealed to the machine's TPM once verified boot is built | Accepted | When a real disk shows synced writes much slower than twice, or the kernel refuses every offline change without a journal |
| [0038](0038-init-scope-and-boundaries.md) | Keep our own Rust init, acknowledge its actual pre-drop scope, and freeze new runtime scope behind a PID 1 vs. helper-service boundary | Accepted | M5, or until core production `init/src/` passes 35k lines or gains scope a helper service can hold |
| [0039](0039-actuation-and-signed-responses.md) | Isolated per-kind executor services act as fenced targets with workload-derived idempotency keys, spec-bound credentials, and node-signed responses; controllers replay, drivers are audited | Accepted | Until Felix lease tokens carry felixd's epoch directly, hardware attestation binds image measurements, or a target supports neither fencing nor deduplication |
| [0040](0040-ceph-rbd-storage.md) | External Ceph RBD volumes run in jailed per-volume `qemu-storage-daemon` and `nl-ceph-ctl` slots behind `ceph-relay`, confined to monitors and `osd_cidrs` by phase-0 cgroup-connect eBPF and fenced by atomic omap epoch CAS + RADOS blocklisting | Accepted | Until Landlock filters destination IPs, a pure-Rust Ceph RBD client reaches parity, or NineLives runs Ceph daemons |

Decisions are measured against the
[security and networking requirements](../requirements.md).

## When to write one

Write a record when a choice is hard to undo, constrains later work, or is
one a reviewer will reasonably ask about. Picking a library inside one
component usually is not; picking the kernel, the init, the image format or
a wire format is.

## Format

Copy an existing record. Every record has these sections:

- **Status:** Proposed, Accepted, or Superseded by a later number. A record
  is Proposed while it is open for argument, and code may not depend on it
  yet. It becomes Accepted when it merges after review. A record
  is never edited to say something else once accepted. A new record
  supersedes it, and the old one gets a line pointing forward.
- **Context:** what forces the choice now, and which milestone needs it.
- **Decision:** one paragraph, specific enough to check code against.
- **Options considered:** each alternative with the real reason it lost.
- **Consequences:** what this commits us to, including the costs.
- **Reopen when:** the conditions that would make us decide again. A record
  without them is a record nobody will revisit.

Add its number to the part of the [architecture picture](https://ninelives.getfelix.dev/architecture/)
it belongs to, in [`site/data/architecture.toml`](../../site/data/architecture.toml); the site's
build fails until it is on one.

A record is merged through a pull request like code, and gets an independent
review before it is accepted.
