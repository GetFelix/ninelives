# 0015: VMs, storage and networks are plugins a deployment chooses

**Status:** Proposed. The VM driver ([#264](https://github.com/GetFelix/ninelives/issues/264)),
local volumes ([#327](https://github.com/GetFelix/ninelives/issues/327)),
guest networking ([#330](https://github.com/GetFelix/ninelives/issues/330))
and mission control's VM and node pages
([#334](https://github.com/GetFelix/ninelives/issues/334),
[#335](https://github.com/GetFelix/ninelives/issues/335)) depend on it.
Builds on [0013](0013-actuation-contract.md) and on
[0014](https://github.com/GetFelix/ninelives/pull/324) (proposed). The
design is [plugins.md](../plugins.md).

## Context

The "VMs on three machines" milestone turns NineLives into something that
can replace Proxmox for a small cluster: VMs created from mission control,
on local disks and bridged VLANs, restarted elsewhere when a host dies.
Not every NineLives cluster wants that. A cluster that only runs Wasm
workloads, an edge site that runs containers, and a storage-only cluster
each want a different set, and the [clowder](0010-felixd-agent-on-foreign-hosts.md)
configuration wants Ceph and OVN in place of local disks and bridges.

If VMs and storage are built straight into the image, every machine pays
for all of them:

- **Surface.** QEMU, `/dev/kvm`, device-mapper thin pools, bridges and the
  console proxy's port are on every machine, including the ones that never
  run a VM. S1 ships only what a listed requirement or component needs, and
  S2, S6, S7 and S18 grow with each of them.
- **Trust.** Every machine's certificate would allow it to run every driver,
  so a compromised Wasm-only worker could act as a hypervisor driver at a
  target that accepts its role (0013, "What a target trusts").
- **Shape.** Mission control and `fx` would hard-code VM, volume and network
  pages, so a cluster without them shows empty pages, and anyone who wants
  a new kind (GPUs, an external IPAM, a backup target) has to change
  NineLives itself.

Most of the mechanism already exists in pieces. felixd binds effect kinds
in a spec, each node says which kinds it performs (`serves`), the scheduler
places a workload only where its kinds are performed, and admission allows
only the kinds its policy lists. 0013 sets the contract every actuation
follows: effects for one-shot calls, drivers for resources with a
lifecycle, a fence at every target. The image is already assembled from
reviewed lists (components, packages, executables, users, services, kernel
fragments). What is missing is the unit that ties one capability's pieces
together, the rule for which machines get it, and the way the cluster and
its clients learn it is there.

This has to be settled before #264 writes the first driver, because the
first driver sets the pattern every later one copies.

## Decision

**A capability that acts on the world outside the log, such as VMs, a
kind of storage or a kind of network, is a plugin: one signed, versioned
bundle with a manifest, the effect and driver kinds it defines (WIT), an
optional host part (the executor or driver services, the packages and
kernel options they need, and their isolation profile), a control part
(deterministic Wasm controllers, record schemas, request types and an
admission fragment), and declarations for `fx` and mission control, which
are data and never code. Host parts are chosen when an image is built:
a deployment profile lists the plugins its images carry, and the image
build verifies each one and adds its pieces to the reviewed lists, so a
machine never gains host code at run time. The join token names the role
and the subset of the image's plugins a machine may run, and the issuer
writes the grants and certificate fields for exactly that subset, so a
target can refuse a machine that was not given the plugin. Control parts
are installed and enabled on the log, as requests on `sys.plugins` that
admission decides, and admission's policy for kinds, request types and
grants is the base policy plus the enabled plugins'. Plugins depend on
interfaces (a volume provider, a network port), never on each other.
Machines report the plugins and kinds they carry in their facts, and
mission control and `fx` show exactly what the `plugins` cache and those
facts say is there, and nothing for a plugin that is absent.**

### The plugin

| Part | What it holds | Where it runs | When it changes |
|---|---|---|---|
| Manifest | Id (`publisher:name`), version, the interfaces it provides and needs, its kinds, the grants it adds, the most its host part may hold | Read by the image build, admission, `fx` and mission control | With the plugin's version |
| Kinds | WIT for each effect kind and driver resource kind, each with its target class (fenced, keyed, read-only) | The contract between control and host parts | A new kind version; old ones stay served for a release |
| Host part | Executor and driver services, Debian packages, kernel options, users, ports, outbound rules, seccomp and Landlock profiles | On machines whose profile carries it and whose join token names it | With an image upgrade (M3) |
| Control part | Wasm controllers, desired and observed record schemas, request types, admission fragment | felixd workloads in the plugin's own namespace | Through admission, with a what-if replay first |
| Declarations | Resource types, list columns, detail sections, actions, capacity dimensions, `fx` nouns and verbs | Rendered by `fx` and mission control | With the control part |

### The rules

1. **No host code at run time.** A host part enters a machine only in an
   image, verified and listed like any component (S1, S3, S4, S5). The
   image build refuses a plugin whose isolation profile asks for more than
   its manifest declares, or whose manifest asks for more than the profile
   allows for that plugin.
2. **One image per profile.** A profile is an image build input
   (`images/profiles/<name>.toml`). The shipped profiles are `base` (no
   plugins, today's image) and `compute` (VMs, local volumes, bridged
   guest networks). An image's name and its `os-release` carry its profile,
   and a machine reports it.
3. **The join token narrows, never widens.** It names the role and a subset
   of the image's plugins. A machine starts host services only for plugins
   its token named; the issuer records the set, and the machine's Felix
   grants and certificate allow those plugins' driver and executor roles
   and nothing more. A target accepts calls only from a machine whose
   certificate names its plugin (0013).
4. **Control parts go through admission.** Installing, enabling, upgrading,
   disabling and removing a plugin are requests on `sys.plugins`.
   Admission folds that stream, so its decisions about plugins replay like
   any other. Installing a plugin, or an upgrade that adds a kind, a grant
   or a host capability, needs the `plugin.install` grant and shows the
   person the exact capability change before they send it. Other upgrades
   need `plugin.upgrade`.
5. **Publishers are trusted by the operator, not by the cluster.** A
   plugin is signed by its publisher (sigstore, as 0004 checks components).
   The cluster's list of trusted publishers is changed only by an issuer
   Admin command with an operator certificate (as in 0014), because it
   widens what every later install may bring. GetFelix's first-party
   plugins are on the list by default and can be taken off.
6. **Interfaces, not plugins.** A plugin names the interfaces it provides
   and needs, by WIT package and version range
   (`ninelives:volume/provider@1`). The VM plugin needs a volume provider
   and a network port provider; any storage or network plugin that
   provides them satisfies it. Admission refuses to enable a plugin whose
   needs no enabled plugin provides.
7. **Least privilege per plugin.** Each plugin's controllers run in its own
   felixd namespace with grants on its own streams and caches only. Each
   host service is its own user with only the capabilities, devices, files
   and outbound addresses its profile lists (S6, S18, S24), and holds only
   its own kinds' credentials.
8. **Removal waits for the resources.** Admission refuses to remove a
   plugin while resources of its kinds exist, and refuses to disable one
   that another enabled plugin needs. Disabling stops new requests of its
   types; drivers keep reconciling what exists.
9. **Clients show what is there.** `fx` and mission control read the
   `plugins` cache and the machines' facts. An enabled plugin gets its
   pages, tree entries, actions and commands. An enabled plugin that no
   machine is up to serve is shown with that warning. A plugin that is not
   installed gets nothing: no navigation entry, no empty page, no disabled
   button. Every action a plugin declares is an `fx` command on the same
   request path before mission control offers it (0014).

### First-party plugins for the milestone

| Plugin | Provides | Needs | Host part | Issues |
|---|---|---|---|---|
| `ninelives:vm-qemu` | VMs (driver `ninelives:vm/driver@1`), console, guest agent queries | `volume/provider@1`, `net/port@1` | `nl-vm-driver`, QEMU from Debian, KVM and vhost kernel options, the console proxy's port | #264, #328, #329, #332, #333, #337, #341 |
| `ninelives:storage-local` | `volume/provider@1`, host-local, not shared, with snapshots | | `nl-storage-local` on LVM thin pools (in-tree dm-thin) | #327, #336 |
| `ninelives:net-bridge` | `net/port@1` on Linux bridges and VLANs, IP leases | | `nl-net-bridge`, bridge and VLAN kernel options | #330, #331, #340 |

ZFS is not a first-party plugin: it is an out-of-tree kernel module under
the CDDL, which 0001 and 0007 rule out and whose combined kernel binary we
would not distribute. A third party may ship it in a profile of their own,
under a decision record of their own. Ceph comes later as a client plugin
providing a shared `volume/provider@1`, fenced by RBD's exclusive lock and
blocklist as felixd's driver design describes.

## Options considered

**Build VMs and storage into the image and turn them off by config.** One
image, one build, no plugin format. Turned down: every machine carries
QEMU, the thin-pool tools and their kernel options whether or not it uses
them (S1), every certificate allows every driver, and third parties still
have to change NineLives to add a kind.

**Load host parts at run time as signed system extensions** (verity-signed
images layered over `/usr`, as systemd-sysext does). One base image, and a
machine gains a plugin without reimaging. Turned down for now: the kernel
has no loadable modules (0007), so the kernel options a plugin needs must be
in the image anyway; it is a second verified boot path beside S13's, with
its own rollback and measurement rules to get right; and a machine whose
running code changes outside an image upgrade breaks the one-image,
one-version story S22 and the M3 upgrades rest on. Reopened if the number of
profiles makes per-profile images too costly to build and test.

**Plugins as felixd native workloads** (felixd#75), scheduled like any
workload. One mechanism for everything. Turned down for host parts: a VM
driver needs `/dev/kvm`, device-mapper and tap devices, and giving felixd the
power to start programs that hold them lets any compromise of the workload
runtime reach them. The same argument puts `nl-ops` outside felixd in 0014.
Controllers stay felixd workloads.

**Mission control loads plugin code** (a Wasm or JavaScript UI module per
plugin). The most flexible screens. Turned down: mission control holds the
person's own credentials, so plugin code in it would act with them, and
its rule that nothing from the log is rendered as markup would no longer
hold. Declarations rendered by a fixed set of widgets cover lists, forms,
status, history and charts; a widget a plugin needs that does not exist
is added to mission control, reviewed, once.

**Plugins depend on plugins by name.** Simpler to resolve. Turned down: the
VM plugin would have to name every storage plugin, and a third-party
storage plugin could not serve it. Interfaces are the CSI and CNI lesson.

**Trust any signed plugin the person installing it accepts.** The browser
extension model. Turned down: a plugin's grants and host capabilities
apply cluster-wide, so who may widen trust is the operator's decision, made
with an operator certificate, not a grant a submitter may hold.

## Consequences

- A plugin format, an SDK crate with the WIT packages, the driver runtime
  (lease, fence, action log and reconcile loop from felixd's driver design,
  written once) and a conformance suite every plugin runs: the frozen-holder
  fault test (S26), idempotency, `unknown` resolved by reading back, and the
  deadline.
- The image build gains profiles. CI builds and boots one image per shipped
  profile, per architecture, which doubles image builds while there are two.
  The `compute` profile is x86_64 only at first.
- felixd gains three things: node facts that carry the plugins and driver
  kinds a machine runs, an executor that forwards a kind to a local
  executor service with the token (0013's "per-machine executor service"),
  and an admission that reads its kinds, request types and grants from
  enabled plugins instead of compiled lists.
- The issuer's Make token takes a plugin set, and a new Admin command
  changes the trusted publisher list.
- A new stream, `sys.plugins`, and cache, `plugins`, with grants
  `plugin.install`, `plugin.upgrade` and `plugin.remove`.
- Mission control's VM, storage and network pages are built from
  declarations rather than written per page, which costs more up front for
  the first plugin and nothing for the next.
- Each host plugin adds rows to S6, S7 and S18 and to the threat model, in
  its own pull request, listed under its profile.
- Issues #264, #325 to #337 and #340 to #341 change as listed in the design.

## Reopen when

- The profiles to build and test grow past what CI can boot on every pull
  request, which is when run-time system extensions are worth their cost.
- felixd's native tier lands with an isolation story strong enough to hold
  a driver's device access.
- A plugin needs a screen the widget set cannot express and the widget
  would serve no other plugin.
- Felix can check a request's authority per record, so admission no longer
  needs to fold `sys.plugins` itself.
