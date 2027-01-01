# Plugins: everything beyond running workloads, chosen per deployment

Decision: [0015](decisions/0015-plugins.md) (accepted). This document is the
design behind it: what a plugin holds, how a deployment picks its plugins,
how a plugin is trusted, installed and upgraded, how anyone adds a kind the
core has never heard of, and how `fx` and mission control show what is
installed. The model is generic: a plugin can bring any resource kind,
effect kind, shared interface and screen. VMs on QEMU/KVM, local and Ceph
storage, a DNS plugin and model serving are worked examples, not a list of
what plugins may be.

Nothing here is built. It rests on what is:
[0013](decisions/0013-actuation-contract.md) (effects and drivers, a fence
at every target), felixd's effect binding, `serves` and admission policy
([felixd design, Effects](https://github.com/GetFelix/felixd/blob/main/docs/design.md#effects)),
felixd's [driver proposal](https://github.com/GetFelix/felixd/blob/main/docs/driver-workloads.md),
and the image's reviewed lists ([image](components/image.md)).

## Contents

- [What a plugin is](#what-a-plugin-is)
- [What stays in the core](#what-stays-in-the-core)
- [Kinds and interfaces](#kinds-and-interfaces)
- [The sandboxed part](#the-sandboxed-part)
- [The host part](#the-host-part)
- [Deployment profiles](#deployment-profiles)
- [Plugins on the log](#plugins-on-the-log)
- [Versions and upgrades](#versions-and-upgrades)
- [Trust](#trust)
- [Adding a new kind](#adding-a-new-kind)
- [fx and mission control](#fx-and-mission-control)
- [Worked example: VMs](#worked-example-vms)
- [Worked example: storage](#worked-example-storage)
- [Worked example: DNS](#worked-example-dns)
- [Worked example: model serving](#worked-example-model-serving)
- [What changes in the milestone's issues](#what-changes-in-the-milestones-issues)
- [Open questions](#open-questions)

## What a plugin is

A plugin is everything one capability needs, in one signed bundle with one
version. The cluster's core (Felix, felixd, the init, the join, the issuer,
admission, the scheduler, `fx` and mission control) knows nothing about
VMs, disks, DNS or models; it knows plugins, kinds and interfaces, and runs
whatever they define.

```mermaid
flowchart LR
    subgraph bundle["plugin bundle (signed)"]
        m[manifest]
        k[kinds: WIT]
        h[host part]
        s[sandboxed part: Wasm drivers]
        c[control part: Wasm + schemas]
        d[declarations: fx + mission control]
    end
    h -->|image build| img[profile image]
    c -->|sys.plugins, admission| log[(the log)]
    s -->|sys.plugins, admission| log
    d -->|sys.plugins| log
    log --> mc[fx, mission control]
    img --> facts[node facts: plugins, kinds]
    facts --> mc
```

A plugin has up to three parts, and which it has decides how it gets into a
cluster:

| Part | What runs | Installed | Needs from the machine | Examples |
|---|---|---|---|---|
| Control | Deterministic Wasm controllers in felixd, schemas, admission fragment | At run time, through admission | Nothing beyond felixd | Placement and quota policies, a VM importer, a controller that turns labels into DNS records |
| Sandboxed | Wasm executors and drivers in `nl-sandbox` | At run time, through admission | A profile that carries `nl-sandbox` | DNS provider APIs, ACME certificates, a cloud's API, a CMDB or IPAM, a webhook |
| Host | Native services, packages, kernel options | In an image, chosen by a profile | The plugin in the image and in the join token | VMs, local volumes, bridges, Ceph client, GPU model serving |

Any combination is allowed: control only, control and sandboxed, control
and host, or all three. A plugin can never add a kind nobody performs:
admission refuses to enable a plugin whose controllers bind a kind that no
enabled plugin, no profile in the cluster and felixd itself provides.

## What stays in the core

The core runs anything that fits the plugin contract and owns only the
contract itself. These are fixed, and change only through a decision record:

- **The two shapes of actuation** from 0013, effect and driver, with the
  five fields, the target classes and the fence. A plugin's kinds are
  instances of them.
- **Machines and their roles** (core, storage, worker, issuer). A plugin
  places work with labels and facts, not new roles.
- **Identity, admission and the log**: who may ask, how a request is
  decided and recorded, and how anything is replayed and explained.
- **The image's rules**: S1 to S26, the reviewed lists, no loadable
  modules, one image per version.
- **The widget set** clients render declarations with.

Everything else, including every resource type, interface, page, grant
name and profile, comes from plugins, first-party or not.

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

[reads]                       # observed data outside its own namespace
interfaces = ["ninelives:volume/provider@1", "ninelives:net/port@1"]

[sandbox]                     # none: this plugin has no sandboxed part
outbound = []

[host]                        # the most the host part may hold
roles = ["worker", "storage"]
arch = ["x86_64"]
services = ["nl-vm-driver", "nl-vm-console"]
devices = ["/dev/kvm", "/dev/vhost-net", "/dev/vhost-vsock", "/dev/net/tun"]
capabilities = []             # none: taps come from the network plugin
ports = []                    # none: the console travels over Felix (#332)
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

An **interface** is a WIT package other plugins may implement or use. Any
plugin may publish one, and an interface may also ship alone, as a bundle
with no parts, so two publishers can agree on it without either owning the
other's plugin. A plugin's needs are **required** (it cannot be enabled
without a provider) or **optional** (its features that use the interface
appear when a provider is enabled). The first plugins publish these three,
which are examples like any other:

| Interface | Kinds | Properties a provider states |
|---|---|---|
| `ninelives:volume/provider@1` | Driver: `volume` (create, resize up, delete, snapshot, roll back). Its observed entry carries what QEMU needs to open the volume, and `hosts`, the machines it may be attached on | `shared` (`none`: only on its own machine; `copies`: on the machines that have a current copy; `any`), `snapshots`, `thin`, `encrypted`, the fence it uses |
| `ninelives:net/port@1` | Driver: `port` (create on a network, set VLAN and rules, delete). Its observed entry names the tap, created owned by the VM's user | `vlan`, `firewall`, `ipam` |
| `ninelives:vm/driver@1` | Driver: `vm`. Effect: `guest-query` (read-only: the guest agent's addresses and state) | `live-migrate`, `uefi`, `tpm` |

A plugin that needs an interface names a version range and, where it
matters, a property: the HA controller in `vm-qemu` needs `shared` to be
`copies` or `any` to restart a VM elsewhere with its disk, and falls back to "restart from the
last backup" (#336) when the provider is local. Admission checks needs
against enabled providers when a plugin is enabled. Mission control uses
the same properties: it leaves out the actions a provider cannot do, rather
than greying them out, and says why on the resource's page.

An interface can hold anything WIT can describe: driver kinds, effect kinds,
request types, or only the shape of an observed entry, as the DNS example's
`acme:dns/names@1` does. The core checks only that providers and consumers
agree on the package and version.

## The sandboxed part

Most capabilities people add drive an API and need nothing on the machine:
a DNS provider, a certificate authority, a cloud, a CMDB, a ticketing
system. Rebuilding an image for each would make plugins something only an
image builder can add. A sandboxed part runs them at run time instead.

`nl-sandbox` is a first-party host service, carried by profiles that want
it and joined only by machines whose token names the plugins it may run.
It runs each plugin's Wasm executors and drivers as components with no
files, no devices, no clock beyond what the runtime passes in, and one
capability: outbound HTTPS and DNS to the addresses the plugin's manifest
lists, and only those. It implements the same driver runtime and executor
contract as a host part, so a sandboxed driver is fenced and keyed exactly
like a native one; the target classes follow what the external API can do
(an absolute upsert by key is keyed, a provider with conditional writes on a
version can be fenced).

The allowlist changes at run time as plugins are enabled, which the packet
filter cannot follow, since it is loaded before the privilege drop. So
`nl-sandbox` reaches the network only through `nl-egress`, a proxy on the
same machine that holds the enabled plugins' address lists and refuses
everything else. Its S18 row is "TCP 443 and DNS to any address, through
`nl-egress`", wider than any other service's, and the threat model records
it. A deployment that will not accept that leaves `nl-sandbox` out of its
profiles, and its plugins' drivers must be host parts.

Credentials for an external API are named in the request and resolved by
`nl-sandbox` from the cluster's secret source, never put on the log (0013).
felixd does not resolve credentials yet, so neither can the sandbox; that
work comes first (see open questions).

## The host part

### What it adds to the image

The image is already assembled from reviewed lists. A host part is a
fragment of each list, kept in the plugin bundle and added by the image
build for profiles that carry it:

| Image list | The plugin's fragment | Checked by |
|---|---|---|
| `components.toml` | Its own binaries, by hash and signature | S4, 0004 |
| `packages.toml` | Debian packages (QEMU, OVMF) from the pinned snapshot | S4, 0006 |
| `executables.toml` | Every executable those bring | S1 |
| `users.toml` | One user per service, and a reserved uid range for QEMU's child pool ([0017](decisions/0017-jailed-child-pools.md)) | S6, S24 |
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

GetFelix ships `base` (no plugins) and the profiles its own plugins need:
`compute` above, and later `inference` (model serving on GPU machines) and
`storage` (Ceph client). An operator writes their own profile the same way,
for any mix of plugins, and reviews its fragments as part of that profile.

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
4. The capability change: new kinds, new grant names, new `[reads]`
   outside its namespace, new `[sandbox]` outbound addresses, a wider
   `[host]` ceiling. The decision records the change, and mission control shows it
   before sending, as Run shows a plan.

On enable, admission starts the controllers as workloads in the plugin's
namespace, through its own projector, with the grants the manifest lists:
its own streams and caches, read access to the observed data that
`[reads]` names (providers of an interface, or entries with a label), and
nothing else in `sys` or other plugins'
namespaces. Its policy for request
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
  image upgrades (M4), staged so the cluster never loses more machines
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

A third party who wants anything the core does not have, GPU passthrough,
an external Ceph, a DNS provider, an IPAM, a message queue, does this,
without a change to NineLives:

1. Picks a namespace (`acme:`) and writes the WIT for its kinds, or
   implements an existing interface such as `volume/provider@1`.
2. Builds with the SDK crate (`ninelives-plugin`): WIT packages, the
   driver runtime, an executor service skeleton, and the manifest schema.
3. Runs the conformance suite: frozen holder (S26), fence raise on claim,
   idempotent retry, `unknown` resolved by reading back, deadline refused,
   typed bodies only. A plugin that fails it is refused by the image build.
4. Signs the bundle with its own sigstore identity.
5. For a plugin with only control and sandboxed parts: the operator trusts
   the publisher once and installs it. For a host plugin: the operator builds an image with a
   profile that lists it, reviews its fragments as the profile's review,
   and the image says in its name that it is not a GetFelix profile.

What a third party cannot do is anything in [What stays in the core](#what-stays-in-the-core):
add a shape of actuation, a machine role or a widget, put native code on a
running machine, or reach another plugin's data beyond the interfaces it
declares in `[reads]`.

## fx and mission control

Both read the same two things: the `plugins` cache and every machine's
facts. From them each knows, per plugin, whether it is enabled, which
machines serve it, and its declarations.

### What a declaration says

```toml
# ui.toml in ninelives:vm-qemu
[[resource]]
kind = "ninelives:vm/driver@1"
noun = "vm"                       # fx vm …; keys <plugin>.<noun>.<name> in desired and observed
path = "vm"                       # its computed paths, /vm/<name> (names.md, "Computed paths")
desired_by = "vm-placement"       # the control workload whose desired outputs fill desired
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

Nothing in a declaration names a built-in page. A plugin declares its own
navigation group (`nav = "Compute"`, or any name), where its resources sit
in the tree (`tree` is `cluster`, `machine` or another kind's id, so a DNS
record can sit under the VM it names), its list columns, its sections, its
actions and its capacity dimensions. Two plugins that declare the same group
share it. Mission control lists every plugin's types after Machines in the sidebar,
those of one group together.

The widget set is mission control's, versioned, and small, because it is
what lets any plugin have screens without running code in the client:
`fields`, `table` (the resources of another kind that are attached to this one),
`rows` (a short list of its own, such as a volume's snapshots), `timeline`, `chart` (from metrics the plugin's services
export), `history` and `why` (first-party, for every resource), `console`
(a terminal stream through a proxy the plugin declares), `log` (text lines
from a stream the plugin names), and `form` (generated from a request
schema). Each renders record text as text. A plugin that needs a widget
that does not exist asks for it in mission control, once, and every plugin
can use it after.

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
  sending, as Run does. It is offered whenever it applies to the resource's
  state; if the person's grants do not allow it, the plan says so and names
  the grant and object admission would check, so they know what to ask
  for, and Send stays off. Every declared action exists as `fx <noun> <verb>` first, built from
  the same declaration, so mission control never has a power `fx` lacks.
- **Plugins page:** one page lists installed plugins, their publisher,
  version, state, which machines serve each, the capability change of a
  pending install or upgrade, and the resources that block a removal.

`fx` follows the same rules: `fx plugin ls|install|enable|upgrade|disable|remove`,
and a noun per enabled resource type (`fx vm create`, `fx volume ls`,
`fx dns record ls`). A noun of a plugin that is not enabled is an unknown
command, with a hint that names the plugin.

The sample cluster mission control ships with gains the worked examples'
plugins, a second sample with none, and a third with only a made-up plugin
whose kinds no first-party code knows, so the full, the empty and the
unknown shapes are all tested.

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
no `CAP_NET_ADMIN`. `nl-vm-console` is the console proxy (#332), which
carries a console's bytes over Felix, so the plugin has no port; Felix's
grant on the VM's console streams is the person's `vm.console` grant.

**Control part.** `vm-placement` folds VM requests, node facts (vCPU,
memory, the volume provider's pool space, labels) and observed events, and
writes desired state. `vm-ha` folds observed events and lease losses, and
restarts a VM on another machine in its volumes' `hosts`, or from its last
backup when there is none (#333).

**Creating a VM, end to end:**

1. The person fills the create wizard (or `fx vm create`). Mission control
   shows the `ninelives:vm/create@1` request and admission's verdict.
2. Admission checks the grant `vm.create`, quotas, and that a machine can
   hold it, and accepts the request on `sys.intake`.
3. `vm-placement` picks `pve-2`, and writes desired state: a volume for
   `storage-local`, a port for `net-bridge`, then the VM.
4. `nl-storage-local` on `pve-2` creates the volume's file under its fenced
   lease; `nl-net-bridge` creates the port and VLAN.
5. `nl-vm-driver` sees all its inputs observed, takes the VM's lease, and
   starts QEMU with the idempotency key in the domain's metadata.
6. The observed event lands. `fx why vm/7f3c` walks from the running VM to
   the request, the placement decision and each driver step.

If `nl-vm-driver`'s holder freezes in step 5 and another takes over, the
new holder raises the VM's fence before it acts, and the late start is
refused at the target (S26).

## Worked example: storage

All of these implement `ninelives:volume/provider@1`, so `vm-qemu` uses
whichever is enabled without knowing which.

**Local (`ninelives:storage-local`).** Sparse raw files on the machine's
data partition, made by a service with no capabilities and handed to QEMU
as open descriptors ([0021](decisions/0021-vm-disks-are-files.md)). No
device-mapper, so no `CAP_SYS_ADMIN`. Volumes are thin (unwritten blocks
cost nothing, nothing is overcommitted) and not shared; snapshots start as
copies of a stopped volume. The fence is the driver's own per-volume epoch,
checked with the step. Its driver tells `vm-placement` how much the machine may
promise ([vm-placement.md](components/vm-placement.md#a-machines-drivers)); room
and use go in node facts (`facts.plg.storage-local.pool`), which Capacity reads.
Once S16 lands (M4) the files sit inside the data partition's dm-crypt
device; until then they are plaintext, as the data partition is, and the
threat model says so. This is #327's first step.

**On two machines (`ninelives:storage-replicated`, later).** The same raw
files, each on two machines, written by a service of our own that QEMU reaches
over NBD on a Unix socket. A write is answered once both machines
have it, and a controller records which copies are current, so a VM restarts
with its disk on the other machine and a copy that is behind is never started.
`shared = "copies"`. The fence is an epoch kept with each copy, and a volume
is opened only for the newest start of its VM. It comes after local volumes
and backups, and is not offered until it has been measured on real disks and a
real network. Decided in [0022](decisions/0022-vm-disks-on-two-machines.md),
designed in [storage-replicated](components/storage-replicated.md).

**ZFS.** Not first-party. ZFS is an out-of-tree module under the CDDL;
0001 and 0007 rule out out-of-tree modules and loadable modules, and a
kernel binary with ZFS built in is one we would not distribute. A third
party may build a `storage-zfs` plugin and a profile with its own kernel,
with a decision record of their own reopening 0007 for that profile. The
interface means `vm-qemu` would work with it unchanged.

**Ceph (`ninelives:storage-ceph`, designed in [0040](decisions/0040-ceph-rbd-storage.md)
and [storage-ceph.md](components/storage-ceph.md)).** A client plugin against an
existing Ceph cluster: `nl-storage-ceph` runs per-volume jailed
`qemu-storage-daemon` slots (and short-lived `nl-ceph-ctl` slots) linking
`librbd1`/`librados2` behind `ceph-relay`, confined to the cluster's monitors
and `osd_cidrs` by a phase-0 cgroup-connect eBPF map so neither kernel RBD nor
guest-QEMU network/key access is needed. `shared = "any"`, which turns on HA
restart with the disk and live migration (#337) on every machine that reaches
the cluster. The fence is an atomic RADOS omap epoch CAS (`ninelives.start`)
paired with `osd blocklist add` and RBD's exclusive lock. Running Ceph's own
daemons on NineLives storage machines is out of scope.

## Worked example: DNS

`acme:dns`, a third-party plugin with no host code, to show that a plugin
GetFelix never wrote fits without a change to NineLives.

**Kinds.** A resource kind `acme:dns/zone@1` and `acme:dns/record-set@1`,
drivers. An interface `acme:dns/names@1` that any plugin may provide: "these
resources of mine want these names and addresses".

**Parts.** A control part with `dns-names`, a controller that folds the
observed events of every enabled provider of `acme:dns/names@1` and writes
desired record sets. A sandboxed part with one driver per provider API
(PowerDNS, Route 53, Cloudflare), whose manifest lists their API hosts as
its outbound addresses. The target class is keyed: a record set is written
as an absolute value by name, and its key is kept in the provider's record
comment or tag, so a repeat is harmless and `unknown` is resolved by reading
the record back.

**Composition.** `ninelives:vm-qemu` knows nothing about DNS. The DNS
plugin ships its own provider of `acme:dns/names@1` that reads any
resource whose observed entry carries an address and a `dns` label, so VMs,
model endpoints and workloads all get names the same way, and neither
plugin names the other. A plugin that wants finer control, such as
per-NIC names, provides the interface itself.

**Install.** The operator trusts the publisher once (issuer Admin command),
then `fx plugin install acme-dns-1.2.0.bundle`. Admission shows the change:
two resource kinds, one interface, grants `dns.zone.*` and `dns.record.*`,
read access to observed entries labelled `dns`, outbound to three API
hosts. On enable, mission control gains a "DNS" group with zones
and record sets, record sets appear in the tree under the resource they
name, and `fx dns` appears. Nothing else in the cluster changes.

## Worked example: model serving

`ninelives:model-serve`, to show a plugin that both offers an effect kind
to workloads and keeps resources with a lifecycle, on machines picked by
hardware.

**Kinds.** An effect kind `ninelives:inference/run@1`, the mode B request
from [inference as an effect](inference-as-effect.md): read-only, retried
freely, answered once per effect id. A resource kind
`ninelives:inference/endpoint@1`, a driver: a model, by hash, loaded on one
or more machines with a queue limit. Loading takes minutes and holds GPU
memory, so losing track of it leaves something allocated: a driver, by
0013's test.

**Parts.** A host part, `nl-inference`, the per-machine executor the
inference design describes, with the GPU's in-tree driver (AMD's `amdgpu`)
in its kernel fragment and access to the render device only. NVIDIA's
driver is out of tree, so an NVIDIA profile is a third-party profile with
its own kernel and decision record, like ZFS. A control part with
`endpoint-placement`, which places endpoints by the `gpu` label and the
machines' facts (`facts.plg.model-serve.vram`, models loaded).

**What it shows.** A workload binds `ninelives:inference/run@1` like any
other effect kind; felixd places it only where the kind is served, and its
responses replay without a GPU. Mission control gains an "Inference" group:
endpoints with their machines, loaded models and queue depth charts, and a
capacity dimension for GPU memory, which joins the lose-a-machine simulator
with no change to mission control.

## What changes in the milestone's issues

| Issue | Change |
|---|---|
| #264 VM driver | Built as `ninelives:vm-qemu` on the SDK's driver runtime; the runtime is extracted as it is written |
| #325 mission control manages VMs and nodes | VM operations come from `vm-qemu`'s declarations; `fx vm` is generated from them; adds the plugins page and `fx plugin` |
| #326 bare-metal join | Joins a `compute` image; Make token takes the plugin set |
| #327 local volumes | Becomes `ninelives:storage-local` implementing `volume/provider@1`; files on the data partition ([0021](decisions/0021-vm-disks-are-files.md)), not LVM-thin or ZFS |
| #328 image library | Part of `vm-qemu`; images stored as volumes from the provider |
| #329 cloud-init seeds | Part of `vm-qemu` |
| #330 guest bridge and VLANs | Becomes `ninelives:net-bridge` implementing `net/port@1` |
| #331 guest IP leases | A controller in `net-bridge`; guests get them by DHCP from `nl-guest-dhcp`, whose acknowledgements pin each port's address ([guest-network.md](components/guest-network.md)) |
| #332 console proxy | `vm-qemu`'s `nl-vm-console`, over Felix with no port ([vm-console.md](components/vm-console.md)) |
| #333 restart elsewhere | `vm-ha` in `vm-qemu`; chooses from its volumes' `hosts`, backup restore otherwise |
| #334 resource tree, VM page, wizard | Rendered from declarations; the widget set is built here |
| #335 node page | Plugin sections only for machines whose facts carry the plugin |
| #336 snapshots and backups | Snapshots in `volume/provider@1`; backups a separate plugin with a backup-target interface, S3-compatible storage first ([vm-backup.md](components/vm-backup.md)) |
| #337 live migration | `vm-qemu`, offered between machines in its volumes' `hosts`, or with disk copy |
| #338 OIDC, #339 metrics | Core, not plugins; plugins declare the metric series their charts use |
| #340 per-VM firewall | `net/port@1`'s `firewall` property, in `net-bridge` |
| #341 import from Proxmox and ESXi | No plugin: `fx` reads the files on the person's computer and sends the request every VM has ([vm-import.md](components/vm-import.md)) |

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
- Decided in [0034](decisions/0034-credentials-are-sealed-to-the-core-machines.md): where
  `nl-sandbox` resolves credentials from. It asks `nl-credentials` on the core machines.
- Whether `nl-sandbox` and `nl-egress` run on every worker that names a
  sandboxed plugin, or only on machines with an `egress` label, so the
  wider S18 row stays on a few machines.
- How the init starts QEMU under a per-VM uid. Proposed in
  [0017](decisions/0017-jailed-child-pools.md): a child pool, a uid range
  reserved in `users.toml` with one slot launcher per uid forked before the
  drop.
