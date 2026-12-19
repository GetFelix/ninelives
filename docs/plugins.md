# Plugins: VMs, storage and networks as parts a deployment chooses

Decision: [0015](decisions/0015-plugins.md) (proposed). This document is the
design behind it: what a plugin holds, how a deployment picks its plugins,
how a plugin is trusted, installed and upgraded, how a third party adds a
new kind, and how `fx` and mission control show what is installed. VMs on
QEMU/KVM and local, ZFS and Ceph storage are the worked examples.

Nothing here is built. It rests on what is:
[0013](decisions/0013-actuation-contract.md) (effects and drivers, a fence
at every target), felixd's effect binding, `serves` and admission policy
([felixd design, Effects](https://github.com/GetFelix/felixd/blob/main/docs/design.md#effects)),
felixd's [driver proposal](https://github.com/GetFelix/felixd/blob/main/docs/driver-workloads.md),
and the image's reviewed lists ([image](components/image.md)).

## Contents

- [What a plugin is](#what-a-plugin-is)
- [Kinds and interfaces](#kinds-and-interfaces)
- [The host part](#the-host-part)
- [Deployment profiles](#deployment-profiles)
- [Plugins on the log](#plugins-on-the-log)
- [Versions and upgrades](#versions-and-upgrades)
- [Trust](#trust)
- [Adding a new kind](#adding-a-new-kind)
- [fx and mission control](#fx-and-mission-control)
- [Worked example: VMs](#worked-example-vms)
- [Worked example: storage](#worked-example-storage)
- [What changes in the milestone's issues](#what-changes-in-the-milestones-issues)
- [Open questions](#open-questions)

## What a plugin is

A plugin is everything one capability needs, in one signed bundle with one
version. The cluster's core (Felix, felixd, the init, the join, the issuer,
admission, the scheduler) knows nothing about VMs or disks; it knows
plugins.

```mermaid
flowchart LR
    subgraph bundle["plugin bundle (signed)"]
        m[manifest]
        k[kinds: WIT]
        h[host part]
        c[control part: Wasm + schemas]
        d[declarations: fx + mission control]
    end
    h -->|image build| img[profile image]
    c -->|sys.plugins, admission| log[(the log)]
    d -->|sys.plugins| log
    log --> mc[fx, mission control]
    img --> facts[node facts: plugins, kinds]
    facts --> mc
```

There are two tiers, by whether the plugin brings code that runs on a
machine outside felixd:

| Tier | Has | Installed | Examples |
|---|---|---|---|
| Control-only | Kinds it only uses, control part, declarations | At run time, through admission | A placement policy, quotas, an external IPAM or CMDB reached with `felixd:http/fetch` once felixd performs it, a VM importer |
| Host | All of the above, plus a host part with its own kinds | In an image, chosen by a profile; its control part then through admission | VMs, local volumes, bridges, Ceph client, GPU passthrough |

A control-only plugin can never add a kind nobody performs: its manifest may
only use kinds that a host plugin or felixd provides, and admission refuses
it otherwise.

### The manifest

```toml
id = "ninelives:vm-qemu"
version = "1.0.0"
publisher = "https://github.com/GetFelix/ninelives/.github/workflows/plugin.yml"
summary = "Virtual machines on QEMU and KVM"

[provides]
drivers = ["ninelives:vm/driver@1.0.0"]
effects = ["ninelives:vm/guest-query@1.0.0"]

[needs]
interfaces = ["ninelives:volume/provider@1", "ninelives:net/port@1"]
felixd = ">=0.3"
mission-control-widgets = ">=1"

[grants]                      # added to the cluster's grant names
vm = ["create", "start", "stop", "reconfigure", "delete", "migrate", "console"]

[host]                        # the most the host part may hold
roles = ["worker", "storage"]
arch = ["x86_64"]
services = ["nl-vm-driver", "nl-vm-console"]
devices = ["/dev/kvm", "/dev/vhost-net", "/dev/vhost-vsock", "/dev/net/tun"]
capabilities = []             # none: taps come from the network plugin
ports = [{ port = 5901, proto = "tcp", why = "console proxy, mTLS (#332)" }]
outbound = []
kernel = ["KVM", "KVM_INTEL", "KVM_AMD", "VHOST_NET", "VHOST_VSOCK"]
packages = ["qemu-system-x86", "ovmf"]

[control]
namespace = "plg.vm"
workloads = ["vm-placement", "vm-ha"]

[ui]
declarations = "ui.toml"
```

The `[host]` table is a ceiling, not a request. The profile's review sets
what the services actually get, and the image build fails if the two
disagree in the plugin's favour.

## Kinds and interfaces

Every kind is a WIT package named `publisher:area/interface@version`.
`felixd:` and `ninelives:` are reserved for GetFelix. Each kind states, as
0013 requires, its shape (effect or driver) and its target class (fenced,
keyed or read-only).

An **interface** is a set of kinds other plugins may depend on. Three are
defined with the first plugins:

| Interface | Kinds | Properties a provider states |
|---|---|---|
| `ninelives:volume/provider@1` | Driver: `volume` (create, resize up, delete, snapshot, roll back). Its observed entry carries what QEMU needs to open the volume | `shared` (attachable from another machine), `snapshots`, `thin`, `encrypted`, the fence it uses |
| `ninelives:net/port@1` | Driver: `port` (create on a network, set VLAN and rules, delete). Its observed entry names the tap, created owned by the VM's user | `vlan`, `firewall`, `ipam` |
| `ninelives:vm/driver@1` | Driver: `vm`. Effect: `guest-query` (read-only: the guest agent's addresses and state) | `live-migrate`, `uefi`, `tpm` |

A plugin that needs an interface names a version range and, where it
matters, a property: the HA controller in `vm-qemu` needs `shared = true` to
restart a VM elsewhere with its disk, and falls back to "restart from the
last backup" (#336) when the provider is local. Admission checks needs
against enabled providers when a plugin is enabled, and mission control
uses the same properties to grey out nothing: it simply leaves out the
actions a provider cannot do, and says why on the resource's page.

## The host part

### What it adds to the image

The image is already assembled from reviewed lists. A host part is a
fragment of each list, kept in the plugin bundle and added by the image
build for profiles that carry it:

| Image list | The plugin's fragment | Checked by |
|---|---|---|
| `components.toml` | Its own binaries, by hash and signature | S4, 0004 |
| `packages.toml` | Debian packages (QEMU, OVMF, `thin-provisioning-tools`) from the pinned snapshot | S4, 0006 |
| `executables.toml` | Every executable those bring | S1 |
| `users.toml` | One user per service, and per-VM users for QEMU | S6, S24 |
| `init.toml` | Its services, their profiles, start order and the plugin they belong to | S6 |
| Kernel fragment | Options from its `[host].kernel`, built in (no modules) | S2, 0007 |
| Ports and outbound | Rows for S7 and S18 | S7, S18 |

So a `base` image is byte for byte what it is today, and a `compute`
image's inventory shows exactly which files, users, ports and kernel
options each plugin brought.

### Executors and drivers

Both shapes from 0013 run the same way: as services the init starts, each
its own user with no capabilities unless its profile lists one, outbound
only to Felix and its own targets. Not as felixd workloads, for the reason
0014 keeps `nl-ops` outside felixd: the workload runtime should never hold
`/dev/kvm` or device-mapper.

- **An effect kind** is performed by a local executor service. felixd's
  in-process executor, beside the lease holder, forwards the request over a
  Unix socket the service owns, with the five fields 0013 names. The
  service is the target and checks the fence. felixd's node config lists
  the kinds and their sockets; a kind appears in the node's `serves` only
  while its service answers a health probe, so a crashed executor takes
  its kinds out of placement instead of failing requests into history.
- **A driver kind** is a reconcile loop, written once in the SDK's driver
  runtime from felixd's driver proposal: per-resource leases, the fencing
  token, the action log `drv.<host>.<plugin>.actions`, observed entries and
  events. The plugin supplies the probe and the keyed steps. The target is
  whatever the plugin acts on: for QEMU the driver itself keeps the
  per-VM epoch on the data partition and checks it in the same write that
  records the step; for Ceph it is RBD's exclusive lock.

A node's facts gain two fields beside `serves`: `drives` (the driver kinds
its services run) and `plugins` (id, version and bundle hash of every
plugin whose host part the machine runs, from its image and join token).

## Deployment profiles

### At image build

A profile is a list of plugins with pinned versions and bundle hashes:

```toml
# images/profiles/compute.toml
profile = "compute"
arch = ["x86_64"]

[[plugin]]
id = "ninelives:vm-qemu"
version = "1.0.0"
sha256 = "…"

[[plugin]]
id = "ninelives:storage-local"
version = "1.0.0"
sha256 = "…"

[[plugin]]
id = "ninelives:net-bridge"
version = "1.0.0"
sha256 = "…"
```

The build verifies each bundle's signature (fails closed, S4), checks its
`[host]` ceiling against the profile's reviewed limits, merges the
fragments, and names the image `ninelives-<version>-<profile>-<variant>-<arch>`.
`os-release` carries `NINELIVES_PROFILE`, and the machine reports it.

Shipped profiles: `base` (no plugins) and `compute`. Others, such as
`storage` (Ceph client only) or `edge` (containers, no VMs), come with
their plugins.

### At join

A cluster can mix profiles: three `base` core machines and any number of
`compute` workers is the expected small cluster. The operator decides per
machine:

```
fx node token --role worker --plugins vm-qemu,storage-local,net-bridge --node pve-2
```

The issuer's Make token takes the plugin set. At redemption the issuer
checks the set is a subset of what the machine's image carries (the join
reports its profile and plugin hashes), writes the Felix grants for those
plugins' driver and executor roles, and puts the set in the machine
certificate. The init starts host services only for the plugins in the
certificate. A machine with the `compute` image joined without
`vm-qemu` runs no VM driver, and no target will accept one from it.

Changing a machine's plugin set is a rejoin under a new token, as a role
change is.

## Plugins on the log

### Records

| Name | Kind | What it holds | Written by |
|---|---|---|---|
| `sys.plugins` | stream | Requests: install, enable, upgrade, disable, remove; each with the bundle hash and the requester | `fx plugin`, mission control |
| `wl.admission.out` | stream | Admission's decision on each, as for specs | admission |
| `plugins` | cache | Per plugin: state, version, bundle hash, publisher, declarations hash, decided offset | admission's projector |
| `bundles` | content store | The bundle's control part and declarations, by hash, as `modules` holds Wasm | the requester |

States: `installed` (known, verified, nothing running), `enabled`
(controllers running, request types accepted, clients show it),
`disabling` (no new resources, drivers still reconcile), `removed`.

### What admission checks

On install or an upgrade that widens anything:

1. The bundle's signature is from a publisher on the trusted list, and
   its publisher key is not revoked.
2. The requester holds `plugin.install`.
3. The plugin's needs are met by enabled providers, and its `felixd` and
   widget versions are met by the cluster.
4. The capability change: new kinds, new grant names, a wider `[host]`
   ceiling. The decision records the change, and mission control shows it
   before sending, as Run shows a plan.

On enable, admission starts the controllers as workloads in the plugin's
namespace, through its own projector, with the grants the manifest lists
and nothing in `sys` or other plugins' namespaces. Its policy for request
types, kinds and grants becomes the base policy plus every enabled plugin's
fragment. Because admission folds `sys.plugins`, a `replay --what-if` of
admission shows how a plugin change would have changed past decisions.

On remove: refused while any resource of the plugin's kinds exists in its
desired-state cache, or while another enabled plugin needs an interface
only it provides.

## Versions and upgrades

- **Kinds are semver'd WIT packages.** A driver serves the current and the
  previous minor version of its desired-state schema, so a cluster
  upgrades in two steps without a flag day.
- **Order: host parts first, then control parts.** Host parts move with
  image upgrades (M3), staged so the cluster never loses more machines
  than it can (S22). Admission refuses to enable a control part that needs
  a kind version some machine carrying the plugin does not serve, and
  names the machines.
- **Controllers upgrade the felixd way.** A new controller module switches
  at an input offset (`--upgrade-at`), after a `replay --what-if` over the
  recorded history shows which placement or HA decisions it would have
  changed (#263). This is the one upgrade check Proxmox and Kubernetes
  operators cannot offer.
- **Declarations upgrade with the control part.** An older mission control
  that does not know a widget version shows the plugin's fields as plain
  key and value text, and says it is older than the plugin needs. It never
  guesses.

## Trust

| Threat | What stops it |
|---|---|
| A malicious or tampered bundle | Publisher signature checked at image build and by admission; trusted publishers changed only by an issuer Admin command with an operator certificate |
| A plugin that quietly asks for more on upgrade | Admission computes the capability change; widening needs `plugin.install` and is recorded; the image build refuses a `[host]` ceiling above the profile's review |
| A compromised worker acting as a driver it was not given | The join token's plugin set is in the certificate; targets accept only machines whose certificate names the plugin (0013) |
| A compromised plugin service reaching another plugin's targets | Each service its own user and credentials; outbound limited per user (S18); targets check the plugin in the certificate |
| A compromised controller writing outside its plugin | Controllers run in the plugin's namespace with grants on its streams only |
| Plugin UI acting with the person's credentials | Declarations are data rendered by mission control's own widgets; no plugin code runs in a client; record text is rendered as text |
| A revoked publisher key | Admission refuses new installs and upgrades; mission control marks installed plugins from it; the operator decides whether to disable them |

Every plugin change is a record with the requester's name, so `fx why`
explains an enabled plugin, and an auditor sees plugins and workloads in
one history.

## Adding a new kind

A third party who wants GPU passthrough, an external Ceph, or an IPAM
integration does this, without a change to NineLives:

1. Picks a namespace (`acme:`) and writes the WIT for its kinds, or
   implements an existing interface such as `volume/provider@1`.
2. Builds with the SDK crate (`ninelives-plugin`): WIT packages, the
   driver runtime, an executor service skeleton, and the manifest schema.
3. Runs the conformance suite: frozen holder (S26), fence raise on claim,
   idempotent retry, `unknown` resolved by reading back, deadline refused,
   typed bodies only. A plugin that fails it is refused by the image build.
4. Signs the bundle with its own sigstore identity.
5. For a control-only plugin: the operator trusts the publisher once and
   installs it. For a host plugin: the operator builds an image with a
   profile that lists it, reviews its fragments as the profile's review,
   and the image says in its name that it is not a GetFelix profile.

What a third party cannot do: add a widget to mission control, add host
code to a running machine, or depend on another plugin's internals.

## fx and mission control

Both read the same two things: the `plugins` cache and every machine's
facts. From them each knows, per plugin, whether it is enabled, which
machines serve it, and its declarations.

### What a declaration says

```toml
# ui.toml in ninelives:vm-qemu
[[resource]]
kind = "ninelives:vm/driver@1"
noun = "vm"                       # fx vm …
plural = "Virtual machines"
tree = "machine"                  # shown under the machine that hosts it
icon = "vm"                       # from the design language's set
columns = ["name", "state", "host", "vcpus", "memory", "disks"]
search = ["name", "tags", "ip"]

[[resource.section]]
title = "Hardware"
widget = "fields"
from = "desired"                  # the desired-state schema
fields = ["vcpus", "cpu_type", "memory", "firmware", "disks", "nics"]

[[resource.section]]
title = "Console"
widget = "console"
action = "console"

[[resource.action]]
id = "create"
request = "ninelives:vm/create@1"   # request type on intake; the form comes from its schema
grant = "vm.create"
steps = ["image", "size", "disks", "network", "cloud-init"]

[[resource.action]]
id = "stop"
request = "ninelives:vm/stop@1"
grant = "vm.stop"
confirm = true

[[capacity]]
dimension = "vcpus"
from = "facts.plg.vm.vcpus"
```

The widget set is mission control's, versioned, and small: `fields`,
`table`, `timeline`, `chart` (from metrics the plugin's services export),
`history` and `why` (first-party, for every resource), `console`, and
`form` (generated from a request schema). Each renders record text as
text.

### Rendering rules

- **Not installed, or installed and not enabled:** nothing. No navigation
  entry, no tree branch, no search results of its kinds, no empty page, no
  disabled button. A cluster with no plugins looks like today's mission
  control.
- **Enabled:** its resource types join the left tree (#334) and search, its
  actions appear where it declares them, its capacity dimensions join
  Capacity and the lose-a-machine simulator, and its machine sections join
  the node page of machines whose facts carry it, and only those (#335).
- **Enabled, no machine serving it:** its pages stay, since its resources
  exist, with a banner that names the plugin and says no machine that is
  up runs it. Actions that need a driver are left out until one is up.
- **A machine whose kind version is older than the controller needs:** the
  node page says so and names the image upgrade that fixes it.
- **An action** shows the exact request and admission's verdict before
  sending, as Run does, and is offered only if the person's grants allow
  it. Every declared action exists as `fx <noun> <verb>` first, built from
  the same declaration, so mission control never has a power `fx` lacks.
- **Plugins page:** one page lists installed plugins, their publisher,
  version, state, which machines serve each, the capability change of a
  pending install or upgrade, and the resources that block a removal.

`fx` follows the same rules: `fx plugin ls|install|enable|upgrade|disable|remove`,
and a noun per enabled resource type (`fx vm create`, `fx volume ls`). A
noun of a plugin that is not enabled is an unknown command, with a hint
that names the plugin.

The sample cluster mission control ships with gains the three first-party
plugins, and a second sample with none, so both the full and the empty
shape are tested.

## Worked example: VMs

`ninelives:vm-qemu` on a `compute` image.

**Host part.** `nl-vm-driver` (user `nl-vm`, group `kvm`, no capabilities)
reconciles VMs on its machine. Each VM's QEMU runs as its own uid from a
reserved range, with QEMU's own seccomp sandbox (`-sandbox on`) and a
Landlock rule set limited to its disks, its sockets and its tap, applied
before exec, so no process is root (S24). The init starts one launcher per
service at a fixed uid today, so a launcher that may drop to a uid in a
reserved range is new init work (see open questions). The tap comes from
`net-bridge`, which creates it owned by the VM's uid, so the VM driver holds
no `CAP_NET_ADMIN`. `nl-vm-console` is the console proxy (#332), the
plugin's one port, mTLS only, which checks the person's `vm.console` grant.

**Control part.** `vm-placement` folds VM requests, node facts (vCPU,
memory, the volume provider's pool space, labels) and observed events, and
writes desired state. `vm-ha` folds observed events and lease losses, and
restarts a VM elsewhere when its storage is `shared`, or from its last
backup when it is not (#333).

**Creating a VM, end to end:**

1. The person fills the create wizard (or `fx vm create`). Mission control
   shows the `ninelives:vm/create@1` request and admission's verdict.
2. Admission checks the grant `vm.create`, quotas, and that a machine can
   hold it, and accepts the request on `sys.intake`.
3. `vm-placement` picks `pve-2`, and writes desired state: a volume for
   `storage-local`, a port for `net-bridge`, then the VM.
4. `nl-storage-local` on `pve-2` creates the thin volume under its fenced
   lease; `nl-net-bridge` creates the port and VLAN.
5. `nl-vm-driver` sees all its inputs observed, takes the VM's lease, and
   starts QEMU with the idempotency key in the domain's metadata.
6. The observed event lands. `fx why vm/7f3c` walks from the running VM to
   the request, the placement decision and each driver step.

If `nl-vm-driver`'s holder freezes in step 5 and another takes over, the
new holder raises the VM's fence before it acts, and the late start is
refused at the target (S26).

## Worked example: storage

All three implement `ninelives:volume/provider@1`, so `vm-qemu` uses
whichever is enabled without knowing which.

**Local (`ninelives:storage-local`).** One LVM thin pool per machine on a
partition or disk the join config names, using in-tree dm-thin
(`DM_THIN_PROVISIONING`), so no out-of-tree module. Volumes are
thin, snapshot-able, and not shared. The fence is the driver's own
per-volume epoch, checked with the step. Pool size and use go in node facts
(`facts.plg.storage-local.pool`), which `vm-placement` and Capacity read.
Once S16 lands (M3), the pool sits on a dm-crypt device whose key is sealed
like the data partition's; until then it is plaintext, as the data partition
is, and the threat model says so. This is #327 with LVM-thin decided.

**ZFS.** Not first-party. ZFS is an out-of-tree module under the CDDL;
0001 and 0007 rule out out-of-tree modules and loadable modules, and a
kernel binary with ZFS built in is one we would not distribute. A third
party may build a `storage-zfs` plugin and a profile with its own kernel,
with a decision record of their own reopening 0007 for that profile. The
interface means `vm-qemu` would work with it unchanged.

**Ceph (`ninelives:storage-ceph`, later).** A client plugin against an
existing Ceph cluster first: QEMU opens RBD through librbd, so the host part
needs no kernel RBD and only outbound access to the Ceph monitors and OSDs.
`shared = true`, which turns on HA restart with the disk and live migration
(#337). The fence is RBD's exclusive lock with the token in the lock cookie,
and blocklisting the old client, as felixd's driver design describes.
Running Ceph's own daemons on NineLives storage machines is a separate,
larger plugin with its own profile.

## What changes in the milestone's issues

| Issue | Change |
|---|---|
| #264 VM driver | Built as `ninelives:vm-qemu` on the SDK's driver runtime; the runtime is extracted as it is written |
| #325 mission control manages VMs and nodes | VM operations come from `vm-qemu`'s declarations; `fx vm` is generated from them; adds the plugins page and `fx plugin` |
| #326 bare-metal join | Joins a `compute` image; Make token takes the plugin set |
| #327 local volumes | Becomes `ninelives:storage-local` implementing `volume/provider@1`; LVM-thin, not ZFS |
| #328 image library | Part of `vm-qemu`; images stored as volumes from the provider |
| #329 cloud-init seeds | Part of `vm-qemu` |
| #330 guest bridge and VLANs | Becomes `ninelives:net-bridge` implementing `net/port@1` |
| #331 guest IP leases | A controller in `net-bridge` |
| #332 console proxy | `vm-qemu`'s `nl-vm-console`, its port declared in the manifest |
| #333 restart elsewhere | `vm-ha` in `vm-qemu`; uses the provider's `shared` property, backup restore otherwise |
| #334 resource tree, VM page, wizard | Rendered from declarations; the widget set is built here |
| #335 node page | Plugin sections only for machines whose facts carry the plugin |
| #336 snapshots and backups | Snapshots in `volume/provider@1`; backups a separate plugin with a backup-target interface |
| #337 live migration | `vm-qemu`, offered only with a `shared` provider or with disk copy |
| #338 OIDC, #339 metrics | Core, not plugins; plugins declare the metric series their charts use |
| #340 per-VM firewall | `net/port@1`'s `firewall` property, in `net-bridge` |
| #341 import from Proxmox and ESXi | A control-only plugin using `vm/driver@1` and `volume/provider@1` |

New work this design needs, in order:

1. The plugin manifest, bundle format and signature check (ninelives).
2. felixd: `drives` and `plugins` in node facts; forwarding a kind to a
   local executor service; admission reading `sys.plugins`.
3. The SDK crate: WIT packages, driver runtime, conformance suite.
4. Image profiles in the build, with `base` unchanged byte for byte.
5. Issuer: plugin set on Make token and in the certificate; the trusted
   publisher Admin command.
6. Mission control's widget set and plugin renderer; `fx plugin` and
   generated nouns.

## Open questions

- Whether a plugin's controllers share one namespace per plugin or one per
  controller. One per plugin is proposed; finer grants can come later.
- Whether per-VM leases fit felixd's planned scale (about a thousand
  workloads per cluster). #264 measures it; per-host leases with a per-VM
  epoch counter are the fallback.
- How a machine changes its plugin set without a full rejoin.
- Whether control-only plugins from a trusted publisher should still need
  an operator certificate for their first install, not only a grant.
- Whether the profile limits for third-party host plugins live in their
  own repository or in a fork of `images/`.
- How the init starts QEMU under a per-VM uid: a launcher allowed a reserved
  uid range, or a fixed pool of VM users declared in `users.toml`.
