# 0015: Everything beyond running workloads is a plugin a deployment chooses

**Status:** Proposed. The VM driver ([#264](https://github.com/GetFelix/ninelives/issues/264)),
local volumes ([#327](https://github.com/GetFelix/ninelives/issues/327)),
guest networking ([#330](https://github.com/GetFelix/ninelives/issues/330))
and mission control's resource and node pages
([#334](https://github.com/GetFelix/ninelives/issues/334),
[#335](https://github.com/GetFelix/ninelives/issues/335)) depend on it.
Builds on [0013](0013-actuation-contract.md) and on
[0014](https://github.com/GetFelix/ninelives/pull/324) (proposed). The
design is [plugins.md](../plugins.md).

## Context

NineLives' core runs deterministic workloads on a log, keeps machines
joined and fenced, and records every decision. Everything people want to
run on top of that is open-ended: VMs, block storage and guest networks for
a cluster that replaces Proxmox, but just as much DNS zones, TLS
certificates, model serving on GPUs, backups to an object store, an
external CMDB or IPAM, a message queue, a game server fleet. No list we
write today will be complete, and the "VMs on three machines" milestone is
only the first set someone needs.

Not every cluster wants any given set. A cluster that only runs Wasm
workloads, an edge site, a storage cluster and a GPU inference cluster each
want different ones. If each capability is built into the image and the
clients:

- **Surface.** Every machine carries every capability's binaries, devices,
  kernel options and ports, including machines that never use them (S1, S2,
  S6, S7, S18).
- **Trust.** Every machine certificate allows every driver, so a
  compromised Wasm-only worker could act as any driver at a target that
  accepts its role (0013, "What a target trusts").
- **Shape.** `fx` and mission control hard-code a page set, so a cluster
  without VMs shows empty VM pages, and a capability nobody planned for
  needs a change to NineLives itself.

Most of the mechanism exists. felixd binds effect kinds in a spec, nodes say
which kinds they perform (`serves`), the scheduler places a workload only
where its kinds are performed, and admission allows only the kinds its
policy lists. 0013 sets the one contract every actuation follows, and its
two shapes are general: an effect is any one-shot call, a driver is
anything with a lifecycle. The image is assembled from reviewed lists. What
is missing is a unit that carries any capability's pieces, the rule for
which machines get it, and a way for the cluster and its clients to learn
what is there without knowing in advance what it might be.

This has to be settled before #264 writes the first driver, because the
first driver sets the pattern every later one copies.

## Decision

**Anything the cluster offers beyond running workloads is a plugin: one
signed, versioned bundle that defines its own resource kinds, effect kinds,
request types, grants, shared interfaces, controllers and screens. The core
knows no plugin by name and has no built-in category, resource type,
interface or page for any of them. A plugin has a manifest, the kinds it
defines (WIT, each an effect or a driver under 0013), the interfaces it
provides and needs, and up to three parts: a control part of deterministic
Wasm controllers, schemas and an admission fragment; a sandboxed part of
Wasm executors and drivers that reach only the network addresses the
manifest names; and a host part of native services, packages and kernel
options. Control and sandboxed parts are installed at run time, as requests
on `sys.plugins` that admission decides. Host parts are chosen when an
image is built, by a deployment profile, and the join token names the
subset a machine may run; no native code enters a machine at run time.
`fx` and mission control learn every plugin's resource kinds, actions and
screens from its declarations, which are data rendered by the clients' own
widgets, and show exactly what the `plugins` cache and the machines' facts
say is there, and nothing for a plugin that is absent.**

### The plugin

| Part | What it holds | Where it runs | Enters the cluster |
|---|---|---|---|
| Manifest | Id (`publisher:name`), version, kinds, interfaces provided and needed, grant names, outbound addresses, the most its host part may hold | Read by the image build, admission and the clients | With each part |
| Kinds and interfaces | WIT packages: resource kinds (drivers), effect kinds, request types, and interface packages other plugins may implement or use | The contract between parts and between plugins | With the plugin |
| Control part | Deterministic Wasm controllers, record schemas, admission fragment | felixd workloads in the plugin's namespace | At run time, through admission |
| Sandboxed part | Wasm executors and drivers with no devices, no files and no host capabilities, reaching only the manifest's outbound addresses | `nl-sandbox`, a first-party service in profiles that carry it | At run time, through admission |
| Host part | Native services, Debian packages, kernel options, users, ports, isolation profiles | On machines whose image carries it and whose join token names it | At image build |
| Declarations | Resource views, tree placement, actions, forms, charts, capacity dimensions, `fx` nouns and verbs | Rendered by `fx` and mission control | With the control part |

A plugin may have any combination of parts. A placement policy is control
only. A DNS plugin that drives a provider's API is control plus sandboxed.
VMs and model serving need a host part.

### The rules

1. **The core names no plugin.** No resource type, page, interface, grant or
   profile is special to the core. First-party plugins use the same format,
   checks and namespaces as anyone's. What the core does fix is listed in
   the design ("What stays in the core") and changes only through a
   decision record.
2. **Every kind is an effect or a driver.** Whatever a plugin acts on, its
   kinds follow 0013: the five fields, a target class, the fence. That is
   what lets the core run kinds it has never heard of.
3. **No native code at run time.** Native binaries, packages and kernel
   options enter a machine only in an image, verified and listed like any
   component (S1, S3, S4, S5). The image build refuses a plugin whose
   isolation profile asks for more than its manifest declares, or whose
   manifest asks for more than the profile allows. Wasm runs at run time
   only in felixd (deterministic) or in `nl-sandbox` (network only).
4. **Profiles choose host parts.** A profile is an image build input
   listing plugins; an image's name and `os-release` carry it, and a
   machine reports it. Operators define their own profiles; GetFelix ships
   `base` (no host parts, today's image byte for byte) and the profiles its
   own plugins need.
5. **The join token narrows, never widens.** It names the role and the
   subset of the image's host and sandboxed plugins a machine may run. The
   issuer writes the Felix grants and certificate fields for exactly that
   subset, and a target accepts calls only from a machine whose certificate
   names its plugin (0013).
6. **Run-time parts go through admission.** Installing, enabling,
   upgrading, disabling and removing are requests on `sys.plugins`, which
   admission folds, so plugin decisions replay like any other. Installing,
   or an upgrade that adds a kind, a grant, an outbound address or a host
   capability, needs `plugin.install` and shows the exact capability change
   before sending. Other upgrades need `plugin.upgrade`.
7. **Publishers are trusted by the operator.** Bundles are signed by their
   publisher (sigstore, as 0004 checks components). The trusted publisher
   list changes only by an issuer Admin command with an operator
   certificate (as in 0014).
8. **Plugins meet through interfaces.** Any plugin may publish an interface
   package, provide one, or need one, by WIT package and version range.
   Admission refuses to enable a plugin whose required needs no enabled
   plugin provides; optional needs light up when a provider appears.
   Plugins never depend on each other by name.
9. **Clients show what is there, for any plugin.** `fx` and mission
   control read the `plugins` cache and the machines' facts. An enabled
   plugin gets the navigation group, tree entries, pages, actions,
   capacity dimensions and commands its declarations describe. An enabled
   plugin no machine is up to serve is shown with that warning. A plugin
   that is not installed gets nothing: no navigation entry, no empty page,
   no disabled button. Every declared action is an `fx` command on the same
   request path before mission control offers it (0014).
10. **Names are namespaced.** Kinds, interfaces and request types carry the
    publisher's namespace. Grant names, `fx` nouns and stream and cache names
    carry the plugin's; admission refuses an install whose names collide with
    an enabled plugin's.
11. **Least privilege per plugin.** Controllers run in the plugin's own
    felixd namespace with grants on its own streams and caches. Each host
    service is its own user with only what its profile lists, and each
    plugin holds only its own kinds' credentials. Sandboxed parts reach only
    their manifest's addresses, through the machine's egress proxy.
12. **Removal waits for the resources.** Admission refuses to remove a
    plugin while resources of its kinds exist, or while another enabled
    plugin requires an interface only it provides. Disabling stops new
    requests; drivers keep reconciling what exists.

### Worked examples

The design works these through. None of them is special to the core.

| Plugin | Parts | Shows |
|---|---|---|
| `ninelives:vm-qemu` | Control, host | Resource kinds with a lifecycle on local devices; needs two interfaces other plugins provide |
| `ninelives:storage-local`, `ninelives:storage-ceph` | Control, host | Two providers of one interface, local and shared; the consumer does not know which |
| `ninelives:net-bridge` | Control, host | A provider another host plugin hands devices through |
| `acme:dns` | Control, sandboxed | A third-party plugin with no host code, driving an external API, installed at run time; it adds records for any plugin's resources that provide a name |
| `ninelives:model-serve` | Control, host | An effect kind workloads consume (inference, as in [inference as an effect](../inference-as-effect.md)) next to a resource kind (a model endpoint), placed on machines by a hardware label |

ZFS is not a first-party plugin: it is an out-of-tree kernel module under
the CDDL, which 0001 and 0007 rule out and whose combined kernel binary we
would not distribute. The same holds for any plugin whose host part needs an
out-of-tree module, such as NVIDIA's GPU driver; such a plugin needs a
profile, a kernel and a decision record of its own.

## Options considered

**Build each capability into the image and turn it off by config.** One
image, no plugin format. Turned down: every machine carries every
capability (S1), every certificate allows every driver, and a capability
nobody planned for still needs a change to NineLives.

**A fixed set of plugin categories** (compute, storage, network, each with
a built-in interface and page). Easier to render well, and what Proxmox and
most hypervisor dashboards do. Turned down: the next capability is the one
that does not fit a category, and a category in the core is the place the
core starts knowing about VMs again. Interfaces published by plugins give
the same composition without the core owning them.

**Load host parts at run time as signed system extensions** (verity-signed
images over `/usr`, as systemd-sysext does). Turned down for now: the kernel
has no loadable modules (0007), so kernel options must be in the image
anyway; it is a second verified boot path beside S13's; and a machine whose
running code changes outside an image upgrade breaks the one-image,
one-version story S22 and the M3 upgrades rest on. Reopened if profiles
grow past what CI can build and boot.

**Only host parts, no sandboxed tier.** Simpler: every executor and driver
is a native service in an image. Turned down: most capabilities people add
drive an API (DNS providers, certificate authorities, clouds, CMDBs) and
need no device or file on the machine, and an image rebuild for each would
make plugins a vendor-only feature. The cost is that `nl-sandbox` reaches
the network through an egress proxy whose allowlist changes at run time,
which the design records against S18.

**Plugins as felixd native workloads** (felixd#75). One mechanism for
everything. Turned down for host parts: a driver that holds devices must
not be started by the workload runtime, for the reason 0014 keeps `nl-ops`
outside felixd. Controllers stay felixd workloads.

**Mission control loads plugin code** (a Wasm or JavaScript module per
plugin). The most flexible screens. Turned down: mission control holds the
person's own credentials, so plugin code in it would act with them, and its
rule that nothing from the log is rendered as markup would no longer hold.
Declarations over a versioned widget set express any resource as fields,
tables, timelines, charts, forms and history; a widget no plugin can do
without is added to mission control once, reviewed.

**Trust any signed plugin the person installing it accepts.** Turned down:
grants, outbound addresses and host capabilities apply cluster-wide, so who
may widen trust is the operator's decision, made with an operator
certificate.

## Consequences

- A plugin format, an SDK crate (WIT for the core contracts, the driver
  runtime from felixd's driver design written once, executor and driver
  skeletons, the manifest schema) and a conformance suite every plugin
  runs, whatever it does: the frozen-holder fault test (S26), idempotency,
  `unknown` resolved by reading back, and the deadline.
- `nl-sandbox` and an egress proxy, as a first-party service in profiles
  that want run-time drivers. Its S18 row is wider than other services' and
  the threat model says so; a deployment that will not accept it leaves it
  out of its profiles.
- The image build gains profiles, and CI builds and boots one image per
  shipped profile and architecture.
- felixd: node facts carry the plugins and driver kinds a machine runs; the
  executor forwards a kind to a local executor service or to `nl-sandbox`
  with the token; admission reads kinds, request types and grants from
  enabled plugins instead of compiled lists.
- The issuer's Make token takes a plugin set, and a new Admin command
  changes the trusted publisher list.
- A new stream, `sys.plugins`, and cache, `plugins`, with grants
  `plugin.install`, `plugin.upgrade` and `plugin.remove`.
- Mission control and `fx` render every resource page, action and command
  from declarations, which costs more for the first plugin and nothing for
  the next, including plugins GetFelix never wrote.
- Each host plugin adds rows to S6, S7 and S18 and to the threat model in
  its own pull request, listed under its profile.
- Issues #264, #325 to #337 and #340 to #341 change as listed in the design.

## Reopen when

- Profiles grow past what CI can build and boot on every pull request,
  which is when run-time system extensions are worth their cost.
- felixd's native tier lands with an isolation story strong enough to hold
  a driver's device access.
- A plugin needs a screen the widget set cannot express and the widget
  would serve no other plugin.
- A capability turns up that fits neither an effect nor a driver.
- Felix can check a request's authority per record, so admission no longer
  needs to fold `sys.plugins` itself.
