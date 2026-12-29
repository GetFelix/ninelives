# VM placement (`vm-placement`)

Status: design, in review ([#506](https://github.com/GetFelix/ninelives/issues/506), split from [#264](https://github.com/GetFelix/ninelives/issues/264)). The controller is built in [`plugins/vm-placement/`](../../plugins/vm-placement/), and the felixd workload around it in [`system/controllers/`](../../system/controllers/). What it can't run without yet is under [Not yet](#not-yet).

## What it does

`vm-placement` turns the VM and volume requests admission accepted into
desired state for the drivers on each machine: a volume for storage-local, a
VM for vm-qemu, and each machine's list of VMs. It picks the machine a new VM
runs on, says why it passed the others over, and answers each request. A
volume and a VM's machine are one question, so it decides both
([volumes-and-networks.md](volumes-and-networks.md)).

It is a deterministic felixd workload, one for every VM, in the `system`
namespace ([0019](../decisions/0019-system-programs-namespace.md)). A
workload per VM would use up the thousand felixd plans for. Its decisions
are a function of its inputs in log order, so `fx why` walks from a running
VM to the request that made it, and `fx what-if` replays the same inputs
under another rule.

## What it does not do

- **Move a VM because its machine went quiet.** A machine that stops
  reporting keeps its VMs. `vm-ha` restarts one elsewhere when every disk of
  it is of two copies, whose provider fences the old holder
  ([#333](https://github.com/GetFelix/ninelives/issues/333), vm-ha.md), and
  vm-placement takes that start as its own.
- **Retry.** No room is an answer with a reason. The person asks again.
- **Check grants.** Admission does, before the decision exists.
- **Pick addresses.** It hands each VM's NICs to the IPAM controller
  ([guest-leases](https://github.com/GetFelix/ninelives/issues/331)), which
  leases the addresses; the guest gets them by DHCP.
- **Read what a machine says it uses now.** What it promised is its own
  record, so a replay promises the same.

## Inputs

All read in the workload's merge order.

| Input | Read as |
|---|---|
| Admission's decisions (`wl.admission.out`) | Granted `ninelives:vm/create@1`, `reconfigure@1`, `start@1`, `stop@1`, `restart@1` and `delete@1`, with the VM's name (the decision's `key`), and `ninelives:volume/create@1`, `grow@1` and `delete@1`, with the volume's name; `ninelives:storage/add@1` and `remove@1`, with the storage box's name; and of an app's copy `vm/copy@1` and `vm/keep@1`, with the copy's name; `ninelives:quota/set@1` and `delete@1`, with whose [quota](volumes-and-networks.md#quotas) it is; each with its body. `ninelives:node/reboot@1` and `poweroff@1`, with the machine's name and a deadline, `ninelives:node/forget@1` ([A machine gone for good](#a-machine-gone-for-good)), and `ninelives:machine/labels@1` ([Labels an operator sets](#labels-an-operator-sets)). Other types are passed over. A body that does not read is refused with its reason |
| Networks (`network/<name>` on `wl.ipam.out`) | The VLAN of each NineLives network, and whose copy it is, if it is one's. A card has the number its network has now. Its subnet's prefix, gateway and DNS servers, for cloud-init |
| Leases (`lease/<vm>/<nic>` on `wl.ipam.out`) | The address ipam leased to each card, with the MAC it was for. A VM with a cloud-init seed gets it as a static address once there is one for its card's MAC and the network's prefix is known, and DHCP until then ([guest-leases.md](guest-leases.md#cloud-init)) |
| Images (`image/<namespace>/<name>` on `wl.images.out`) | The id and length of each image, whether it is uploaded, and whether it is a disk's ([vm-images.md](vm-images.md#an-images-record)) |
| A machine's facts (`obs.vm-qemu`, `obs.storage-local`, `obs.storage-box`) | What each driver says of its machine, [below](#a-machines-drivers) |
| storage-local's observed volumes (`obs.storage-local`) | A volume on a machine at a length, handed to its `owner` (`present`), or gone (`deleted`); or one of a copy that storage-local ended (`ended`), or never got all of (`unmade`). `absent` and `lost` are none of these: nothing that a VM can use, and its delete not yet taken |
| nl-storage-box's observed volumes (`obs.storage-box`) | A volume on a storage box, under the `start` of the entry that the machine speaks of: its length, whether its disk is open there, and that it is `lost` or `deleted` |
| vm-qemu's observed VMs (`obs.vm-qemu`) | Whether anything of a VM is left on a machine (`here`: a QEMU, a fence, open volumes), why it isn't as asked (`why`), and how far the machine is with its part of a copy |
| volume-copies' volumes (`volume/<id>` on `wl.volume-copies.out`) | For each volume of two copies, the machines its copies are placed on and those whose copy is current (`hosts`), storage-replicated.md |
| vm-ha's moves (`moved/<vm>` on `wl.vm-ha.out`) | A VM started on another machine under a newer start, since its own was lost: `{"format": 1, "number", "machine"}`. Taken only for a VM all of whose disks are of two copies, and only if newer than its start |

Its settings are `issuer`, the name of the cluster's issuer as its assertions
have it, and `live_snapshots`, `true` or `false` (the default): whether a
volume's snapshot is taken while its VM runs ([below](#a-volumes-snapshots)).

### A machine's drivers

Observed events are felixd-driver's
([driver-workloads.md](https://github.com/GetFelix/felixd/blob/main/docs/driver-workloads.md#reporting-observed-state)),
on `obs.<plugin>`: one stream for that plugin's drivers on every machine, since a
controller's inputs can't grow when a machine joins. So every compute machine
writes to it, and an event counts only from the driver of the machine it speaks
for. The broker says who published it, and that has to be the principal of
`nl/<machine>/<incarnation>/<plugin>` ([0009](../decisions/0009-node-tokens-from-felix-exchange.md)).

A driver says first which incarnation it is on, with what the machine has, as the
status of its claim on the machine, `<plugin>.host.<machine>`. It says so again
every two minutes:

| Driver | Status |
|---|---|
| vm-qemu | `{"incarnation": "<32 hex digits>", "vcpus": 16, "memory_mib": 60000, "processor": "x86-64", "labels": ["ssd", "x86-64"]}`: what VMs may have, the machine's own share taken out ([Arm machines](#arm-machines)) |
| storage-local | `{"incarnation": "<32 hex digits>", "pool_bytes": 1000000000000}` |
| storage-box | `{"incarnation": "<32 hex digits>", "kinds": ["nfs", "iscsi"]}`. A machine without it runs every VM but those with a disk on a storage box |

Before that nothing it says is taken, and no VM is placed there. A machine that was installed anew has
another incarnation, and from its first word the one before it isn't heard.

Of a VM or volume an event counts only if that is placed on that machine. So a
machine that is broken into says nothing of what runs on the others. Per resource
only the event with the highest claim epoch counts, and the latest of those,
since a driver that has just lost a resource can still publish one.

The stream is in `system`, where the controller runs, and that is all a driver
writes there. It holds its claims and its observed entries in the namespace that
its machine's felixd agent is a node of. So a driver has three rights in `system`:

| Right | On |
|---|---|
| `cache.read` | `views`, the plugin's keys in this controller's view `desired` |
| `stream.subscribe` | `wl.vm-placement.out`, where a driver checks each entry of the view before it acts on it |
| `stream.publish` | `obs.<plugin>` |

A machine that is broken into can speak for no other, but it can flood these
streams, and then requests wait
([0019](../decisions/0019-system-programs-namespace.md#consequences)).

The request bodies are in the table in
[plan-request-shapes](https://github.com/GetFelix/ninelives/issues/504)
with vm-qemu's limits: 1 to 64 vCPUs; 128 to 1048576 MiB, even; 1 to 8
disks counting the cloud-init seed, exactly one boot disk; at most 4 NICs,
each naming a network, and an `address` in it if it wants a certain one; labels the machine must carry. A disk is a new
volume (`size_gib`, 1 to 65536, with `image`, as `namespace/name`, and `name`) or one that exists
(`volume`), never both, and a new one may be on a storage box (`storage`), with an optional `serial` and `bus` (`virtio` when left
out, or `scsi` or `sata`: at most 6 SATA disks, none read-only). `firmware` is
`uefi` when left out, or `bios`, whose entry names no variable store (the
volume is made all the same, so a reconfigure can turn it to UEFI). A create's
`start: false` places the VM and leaves it off, as an import does
([vm-import.md](vm-import.md)); a reconfigure has no `start`. A VM with
neither field has the entry it always had.
What the controller picks, a machine, MACs, volume ids and VLANs, is never in a
body. It passes the address a card asks for on to ipam and answers without waiting:
whether the card can have it is in its lease, as a refusal if not
([guest-leases.md](guest-leases.md#the-controller)).

## Outputs

`desired` is the workload's view: felixd keeps its latest record of each key where
a driver on each machine reads it, with the rights [above](#a-machines-drivers).
Other workloads can read `out` and nothing else of it.

| Output | Key | Value |
|---|---|---|
| `desired` | `storage-local.volume.<id>` | `{"format": 1, "host", "owner"?, "length", "image"?, "try"?, "from"?, "snapshots"?, "roll_back"?}`, or deleted. `try` is the id of the copy that it is a clone for. The last three are for [its snapshots](#a-volumes-snapshots) |
| `desired` | `vm-qemu.vm.<name>` | The entry vm-driver reads (`wire::vm_desired`): power and spec, checked with `VmSpec::check` first. Deleted with the VM |
| `desired` | `vm-qemu.copy.<id>.<host>` | A machine's part of a copy that is being made ([copies-and-undo.md](copies-and-undo.md#one-moment)). Deleted once the copy is made or given up |
| `desired` | `vm-qemu.host.<host>` | `{"format": 1, "vms": [...], "copies"?: [...]}`: the VMs whose entry is written, by name, and the parts of copies, `<id>.<host>` |
| `desired` | `storage-box.volume.<id>`, `storage-box.host.<host>` | A volume on a storage box, and those that a machine sees to ([storage-box.md](storage-box.md#what-it-is-told)) |
| `desired` | `storage-local.host.<host>` | `{"format": 1, "volumes": [...]}`: the volumes on the machine, which storage-local's driver there follows. A volume stays listed until storage-local reports it gone after its delete, since a driver that loses a volume from its list only lets go of it; kept volumes stay listed |
| `out` | `vm/<name>` | `{"format": 1, "host", "owner", "made", "refused"?}`: the machine a VM is on, who asked for it (the decision's `requester`), the offset of the decision that made it, and [what its machine refuses](#what-a-machine-refuses). Empty when the VM is deleted. [Figures and alerts](figures.md) follow VMs by it |
| `out` | `nics/<vm>` | `{"format": 1, "nics": [{"nic", "mac", "network", "address"}], "copy"?}`, `address` only where the card asks for one and `copy` the app's copy that the VM is of, for the [address controller](guest-leases.md); empty once vm-qemu said that nothing of a deleted VM runs, since its addresses may go to others then |
| `out` | `volume/<name>` | `{"format": 1, "id", "length", "owner", "made", "image"?, "from"? or "backup"?, "host"?, "vm"?, "deleting"?, "snapshots"?, "restoring"?, "refused"?, "copies"?, "storage"?}`: a volume, whose it is, the machine it is on once it is on one, the VM that has it, and its snapshots, the oldest first, each `{"name", "length", "made", "state"?}` with the state `taking` or `deleting` until that is done; `copies` is 2 for one kept on two machines, which has no `host`; `storage` is the storage box it is on, and `host` then the machine that sees to it. Empty when it is gone |
| `out` | `storage/<name>` | `{"format": 1, "kind", "address", …, "owner", "made"}`: a storage box on record, as `storage/add` had it. Empty once it is removed |
| `out` | `copy/<name>` | `{"format": 1, "request", "state"}`: how far the app's copy is that the request at `request` on `sys.intake` asked for: `making`, `made`, `kept`, `ending`, or `over` once nothing is left of it. One that is refused is `over` at once. The record stays, with the last copy of that name |
| `out` | `copies/<id>` | `{"format": 1, "length", "labels", "name"}`: a volume of two copies for volume-copies to place and keep, and the name an operator's `use-copy` names it by. Empty once it is deleted, when volume-copies has its files deleted |
| `out` | `start/<id>` | `{"format": 1, "number", "machine"}`: the start a volume of two copies may be opened for, the VM's, on its machine (storage-replicated.md, `start`) |
| `out` | `ha/<vm>` | `{"format": 1, "machine", "start", "vcpus", "memory_mib", "disks"}`: what vm-ha is told of each VM, its disks by volume id. Empty when the VM is deleted |
| `out` | `quota/<person>`, `quota/everyone` | `{"format": 1, "vms"?, "vcpus"?, "memory_mib"?, "volumes"?, "volumes_gib"?, "networks"?}`: a quota as it was set, networks included, which ipam keeps to. Empty when there is none |
| `out` | `used/<person>` | `{"format": 1, "vms", "vcpus", "memory_mib", "volumes", "volumes_gib"}`: what the VMs and volumes of a person take. Empty when they have none |
| `out` | `labels/<host>` | `{"format": 1, "image", "set", "labels"}`: a machine's labels as its image gives them, those an operator set over them (`{"gpu": true, "ssd": false}`), and so the ones it is placed by ([Labels an operator sets](#labels-an-operator-sets)). Written when the machine is first heard from and whenever either changes; empty once it is gone for good |
| `answers` | the decision's offset | `{"format": 1, "request", "vm", "volume", "copy", "machine" or "quota", "outcome"}`, where the outcome is `placed` or `made` (with `host`), `changed` (for a machine's labels with `labels`, the ones it is placed by now), `deleting`, `deleted`, `forgotten` (with `vms` and `volumes`), or `refused` with a `word` for programs and a `reason`; and in `passed` each machine passed over, with why. A delete is answered twice: `deleting`, and `deleted` once it is done. So is a copy: `copying` with its `hosts`, and `copied` with `still_ms`, how long the original stood still, or `refused`. A snapshot is `taking`, then `taken`, and a roll back `restoring`, then `restored` |

A volume has a name, the person's, and an id, its file's, from the offset of
the decision that made it: `v<hex>` for one made by itself, `v<hex>-d<i>` for
a new disk of a VM's create or reconfigure, `v<hex>-c<n>` for a copy's, and `v<hex>-vars` for a VM's
firmware variable store (540672 bytes as storage-local.md says), which is
not a volume anyone names. An id is never used again and stays inside the
64-byte rule whatever the name. A new disk is named `<vm>-disk<n>`, the
first free `n` from its place in the list, unless the request names it. Its
serial is the one asked for, else the volume's name if it is 1 to 20 of
`A-Z`, `a-z`, `0-9` and `-`, else the `disk<n>` that a default name ends in,
else the volume's id, so it stays with the volume whatever its place in the
list. A NIC's MAC is `02:4e:` and a 32-bit number the
controller counts up: locally administered, unicast, and never given twice.

A card is known by the network it is on, not by its place in the list. One that is taken
away leaves the others their MACs, and so their addresses ([guest-leases.md](guest-leases.md)).
In a list that is as long as before, one that names another network is the card that had its
place, moved there. Any other gets a MAC of its own. A card's VLAN is what its network has
now: if the network is gone the card has its cable out, until one of that name is there
again, since the number may be another network's by then.

## The rule

A machine fits a VM when it runs both `vm-qemu` and `storage-local`, both said
what it has within the last five minutes, it carries every label asked for, and has room for the VM beside everything
promised on it: vCPUs one for one, memory, the pool's bytes, and 4,096 volumes,
since each change of one writes the machine's whole list. Promised
is every VM placed there that is not yet deleted with its variable store,
and every volume there, attached or not.

A VM that names a volume on a machine goes to that machine, or is refused
with that machine's reason (`no_room_on`, or `machine_down` when it has no
facts or is quiet); one that names volumes on two machines is refused as `apart`. A
volume on no machine yet goes with the first VM that uses it. Of the machines that fit, the VM goes to the one with the most memory
left after it; then the one with fewer VMs; then the first by name. Each
machine that does not fit is listed with its first reason: a missing
plugin, a missing label, memory, vCPUs, pool or volumes, in that order. For one
that is quiet, that is the reason.

### Where a VM goes

Two fields of `vm/create@1` and `vm/reconfigure@1` narrow the choice:

- **`machine`** names the one machine it runs on. It goes there, or is refused with
  that machine's reason: `no_room_on`, or `machine_down` when it has no facts, is
  quiet or is about to stop. A VM whose volumes are on another machine is refused as
  `not_named`. Labels in `on` still have to be there.
- **`spread`**, a name of 1 to 32 of `a-z`, `0-9` and `-`, keeps a group apart: no
  two VMs of one owner with the same `spread` run on one machine, so losing a
  machine takes one of them at most. Each machine that runs one is passed over with
  `runs another VM of spread <name>`. Another owner's `spread` of the same name is
  their own. An app's copy doesn't count, since it runs beside its original.

Both hold where a VM is placed. Nothing moves a VM yet, so a reconfigure that names
another machine than its own is refused as `moves`, and one that puts it in a
`spread` that its owner already has on its machine is refused as `no_room_here`.

A VM whose disks all have two copies is the exception: vm-ha starts it on the other
machine when its own is lost ([vm-ha.md](vm-ha.md)). One that names its `machine`
isn't: its `ha/<vm>` record gives it a grace of a hundred years. A `spread` is weaker
there, since a VM that runs beside another of its group is better than one that
doesn't run: the record names the group (`"spread": "<owner>/<name>"`), vm-ha picks a
machine without one of it where it has a choice, and its report says `"apart": false`
where it had none.

**A machine that is off is quiet.** After five minutes without a word from either
driver nothing new goes there, no VM and no volume. What is there stays: it can be
changed, stopped and deleted, and the drivers do that when they are back. The time
is each driver stream's own: it moves on by the broker's times on the reports in
that stream, two and a half minutes at most for one, and by nothing else. So a
replay decides the same, a request that is read before older reports refuses
nothing, and after an outage no machine is quiet for it. It also means that a
machine is quiet only once another has gone on without it: if all are off, a new VM
is placed and waits. A machine that goes off is still given VMs until then, and
those wait for it.

**A machine that is asked to stop** by a granted `ninelives:node/reboot@1` or
`poweroff@1` ([nl-ops.md](nl-ops.md)) gets nothing new from that moment, until
both its drivers have claimed the machine anew. If that doesn't come, because
`nl-ops` didn't act, it is until five minutes after the request's deadline. By
then a machine that did stop is quiet.

## A machine gone for good

A granted `ninelives:node/forget@1`, with the machine's name as its key and an
empty body, says that a machine will never come back: it died, or was taken out of
the cluster. Without it a quiet machine keeps its VMs and volumes for good, since
nobody can tell off from gone, and a VM there can't be deleted, because its delete
waits for the drivers to say that nothing of it runs.

- **Only a quiet machine** can be forgotten. One that was heard from within five
  minutes, that never said when it was heard from, or that is only about to stop, is
  refused as `not_quiet`: it may still run what it has. A name with no machine and
  nothing on it is refused as `no_machine`.
- **What was on it goes at once.** Every VM there is deleted with every volume on the
  machine: those made with it, those only attached to it, those its own delete was to
  keep and those attached to nothing. A delete that was waiting for the drivers ends
  then, with its own answer. A volume of two copies stays, detached, since its other copy
  is on another machine. The entries are written empty, the VMs' cards are given
  back to the address controller, and the names are free.
- **Volumes on storage boxes stay,** detached, and any machine may see to them.
- **The answer** is of `machine`, `outcome: "forgotten"`, and lists the VMs and the
  volumes that went (`vms`, `volumes`), so that the request's record says what was lost.
- **Its drivers aren't heard again.** The controller passes over everything that the
  drivers it knew there publish. A machine that joins again under that name has a new
  incarnation and so new drivers, and is a new, empty machine. If the old one does
  come back after all, its drivers' reports are passed over and what it still runs is
  nobody's: the operator reinstalls it.

`fx node forget <machine> --machine-off` asks for it, and admission grants it by
`node.forget` on the machine's name. A backup of a VM that was
lost this way is restored as a new VM. The labels an operator set on it go with it.

## Arm machines

A VM runs on its machine's own processor, x86-64 or aarch64, which vm-qemu's
driver reports as `processor`. A driver that says none is from before Arm
machines, and on x86-64. On an Arm machine:

- Its variable store is 64 MiB, AAVMF's, and counts as that.
- There is UEFI alone and no SATA controller. A VM that asks for `bios` or a
  `sata` disk passes such a machine over, and can't be changed to have one there.
  A CD drive is on the SCSI controller instead.

No image says yet which processor it is for. In a cluster that has machines of
both, a VM's `on` names the one its image needs, `aarch64` or `x86-64`, which
every machine has as a label, and so does the `on` of a volume of two copies: a
VM that vm-ha starts on a machine of the other processor finds a disk that it
can't boot.

## Labels an operator sets

A machine's labels come from its image, through its vm-qemu driver, so every
machine of an image carries the same. A granted `ninelives:machine/labels@1`,
with the machine's name as its key, sets labels on that one machine over its
image's:

```json
{"labels": {"gpu": true, "ssd": false, "rack-a": null}}
```

- **`true`** gives the machine the label, **`false`** takes one of its image's
  away, and **`null`** takes back what was set, so that the image's word counts
  again. A label the body doesn't name stays as it was. A label set this way wins
  over the image's, also when the image's change later.
- **The labels it is placed by** are its image's with those set over them. They
  count wherever labels do: a VM's `on`, a volume's `on`, and a VM that grows on its
  own machine. What is on the machine already stays where it is; a VM there that
  asks for a label the machine no longer has can't be reconfigured there.
- **The body** names 1 to 64 labels, each 1 to 64 of `a-z`, `0-9` and `-`, as a
  VM's `on` names them, with `true`, `false` or `null`; anything else is refused by
  admission as `invalid_body`, and here as `body`. A machine has at most 64 labels
  set: one more is refused as `too_many_labels`.
- **A machine that was never heard from**, or is gone for good, is refused as
  `no_machine`. One that is quiet keeps its labels; one that is forgotten loses
  them, and a machine that joins under its name starts from its image's.
- **The answer** is of `machine`, `outcome: "changed"`, with `labels`, the ones it
  is placed by now. The record `labels/<host>` on `out` says the same with the
  image's and those set, for `fx machine labels`.

Admission grants it by `machine.labels` on the machine's name. A label can be what
keeps one tenant's VMs on machines of their own, so whoever may set one decides where
others' VMs may go: it is an operator's grant.

## A volume's life

1. **Made by itself** (`volume/create@1`): on no machine, or on the one the
   person chose (`on`, a machine or labels), whose room is then promised.
   Nothing is written yet, since storage-local's file always has a VM
   (storage-local.md, L2): it is made with the first VM that uses it.
   No more than 4,096 volumes are on no machine or on a storage box, since no machine's room holds those back; one more
   is refused as `too_many_volumes`. With `copies: 2` it is kept on two
   machines that volume-copies chooses, by `on`'s labels, and nothing of it
   is promised here: [below](#a-volume-of-two-copies).
   **From one disk of a backup** (`"backup": {"vm", "id", "disk"}`, in place of
   `image` or `from`): placed at once, where the person said or where there is
   room, and its entry is written at once with that `backup`, without an owner.
   storage-local makes the file out of the volume store's sight, has `nl-backup`
   write the disk into it, and only then takes it as the volume (vm-backup.md,
   "Restore"). Whether the backup is there is the machine's to find; a refusal
   is the volume's `refused` until it is tried again. Admission wants
   `vm.backup` on the backup's VM, which need not exist any more.
2. **Attached.** A VM's create or reconfigure names it. It goes to that VM's
   machine, and its entry names the VM as its `owner`. A volume of another
   person's is refused as `not_theirs`, by who the VM belongs to and not by who
   changes it (0032). A second VM is refused as `attached`. A VM's entry waits
   until storage-local reports each of its volumes handed to it, which
   storage-local does only once no QEMU has the file, so two VMs never write one
   volume.
3. **Detached.** A reconfigure that leaves it out. Its entry keeps the last
   owner until another VM takes it.
4. **Grown** (`volume/grow@1`): larger only, within its machine's room. A VM
   sees it at its next start.
5. **Deleted** (`volume/delete@1`): refused while attached. One with no file
   goes at once; otherwise its entry is deleted, and it is `deleted` once
   storage-local reports it gone.
6. **Lost.** Its machine came back without it (storage-local.md, L7). It keeps its
   name, its machine and its VM, which doesn't start. Deleting it takes what is left
   of it, if anything is.

A volume made with a VM is marked as made for it until it is detached or
attached to another VM. Deleting a VM with `volumes: delete` deletes only
the volumes made for it; the rest are detached.

## A volume's snapshots

`volume/snapshot@1`, `volume/rollback@1` and `volume/delete-snapshot@1` each name a snapshot
of the volume, and `volume/create@1` takes one as `from`, written `volume/snapshot`.
storage-local makes them ([0033](../decisions/0033-vm-volumes-on-xfs.md)). Here is what it is
told, when, and who waits.

- **By an id.** The volume's entry lists the `snapshots` it is to have, each by an id from
  the decision that asked for it, `snap-<hex>`. So one that is deleted and taken again
  under its name is another. storage-local takes what is missing, and deletes the ones named so that
  aren't listed. A backup's own have other names and are left alone. An entry of a
  volume that never had one says nothing of them, and then none is touched.
- **A roll back has a number**, its decision's offset: `"roll_back": {"to", "number"}`. It stays
  in the entry, and storage-local does only one with a higher number than the last it
  did. The volume is then as long as it was when the snapshot was taken.
- **Only while nothing writes.** Both are refused as `running` while the VM that has the
  volume is wanted on, or storage-local says that a VM has the file open still. A VM that is
  started before it is done waits. A volume that no VM has had is `no_disk`: there is nothing
  in it. If its machine is off, the request is refused as `machine_down` rather than
  kept for later, since a snapshot is of the moment a person asked for.
- **While the VM runs, with `live_snapshots`** (0033; off until a real disk is measured,
  docs/experiments/live-snapshots). A snapshot of a volume that a VM has open and runs
  with on that volume's machine is taken there: the machine gets a copy's entry,
  `vm-qemu.copy.<snapshot id>.<machine>`, that says `{"do": "snapshot"}` with the VM as
  its own copy and the volume's id beside the snapshot's. vm-qemu pauses the VM,
  storage-local clones the open file, the VM goes on. The entry is taken back once
  storage-local reports the snapshot (`taken`), once the machine gives up (`refused` as
  `snapshot_given_up`, with the machine's reason, and nothing of it is kept), or once it is
  deleted. The VM keeps running throughout. A roll back still waits for the VM to stop.
- **One at a time.** Until it is done, another, a roll back or a grow is `not_ready`. A
  snapshot that can't be taken is given up by deleting it. The volume's record says why, as
  for anything a machine refuses.
- **Room is promised in full:** a snapshot takes the volume's whole length and one place
  among the machine's volumes until storage-local reports it gone. A volume has 15 at most, which
  leaves storage-local's sixteenth to a backup.
- **A volume from a snapshot** goes to the snapshot's machine, or is refused as
  `snapshot_elsewhere`. Its file is made at once, for no VM yet, so the snapshot can be
  deleted after it. Until it is there, neither the snapshot nor its volume can be
  (`not_ready`).
- **They go with their volume.** Deleting it deletes them. A volume of a copy that was made
  for a try has none.

## A VM's life

1. **Create.** Placed, or refused (`exists`, `no_network`, `no_room` with
   every machine's reason, `no_image`, `image_not_ready`,
   `image_not_a_disk`, `image_larger`, `no_volume`, `volume_exists`, `attached`,
   `not_theirs`, `apart`, `no_room_on`, `machine_down`, or the body's reason). Placed
   writes its volumes' entries and its NICs at once, and answers `placed`.
2. **Its entry.** Written once storage-local reports every volume on that
   machine at its length or longer and handed to it, and the machine's list
   with it. Order matters only through what was observed.
3. **Start and stop.** The VM entry's power. A stop's `how` and `within_s`
   (an hour at most) go beside it as `stop` when the stop asked for
   either: vm-qemu then kills at once for `forced`, or powers down and
   kills after `within_s` in place of its own 120 s. An ordinary stop's
   entry has no `stop`, so a driver from before reads it as it did, and a
   start takes it away. Neither waits for the disks of a
   reconfigure under way: the power is written on the spec the VM has. A
   guest that powers itself off is a stop too: vm-qemu reports it
   (`"by": "guest"`), its entry is written off, and a start turns it on
   again. Until then the driver doesn't start it, as it would a crash.
   **A restart** (`vm/restart@1`, a stop's body) adds one to the entry's
   `restarts`, with the restart's `stop` beside it, and turns the VM on.
   vm-qemu stops a QEMU started from an entry with fewer, by that way, and
   starts it again with the entry's spec, so a restart is how a running VM
   takes a reconfigure. One asked while a reconfigure's new disk is on its
   way is written once the disk is there, so the restart takes it. A VM that
   is off is started. Admission asks for `vm.stop` and `vm.start` on the VM.
4. **Reconfigure.** The whole body again, every disk it keeps named by its
   volume. A disk left out is detached, never deleted; a new one is made for
   it; an existing one is attached. A disk grows by its volume's own
   request. It stays on its machine: if that has no room, it is refused with
   the machine's reason, never moved. New volumes are asked for at once, and
   the VM's entry is written again once they are there.
5. **Migrate** (`vm/migrate@1`, body `{}` or `{"to": "<machine>"}`). Planned
   migration of a live VM whose disks are all shared (`storage-replicated` or
   `storage-box`), not pinned to a machine, and not part of an app copy.
   Admission asks for `vm.migrate` on the VM. When `to` is omitted,
   `vm-placement` picks the best live peer matching CPU architecture, labels,
   room, and current copies / `storage-box` access (preferring `spread` apart
   and most free memory), bumps `start`, updates `ha/<vm>` and `start/<disk>`
   (or triggers graceful `storage-box` handoff), and answers `migrating`.
6. **Delete.** The VM's entry is deleted and the VM taken off its machine's
   list at once (`deleting`). Its volumes are deleted only once vm-qemu
   reports, after the delete, that nothing of it is left there: its variable
   store always, and with `volumes: delete` the volumes made for it. Every
   other volume is detached and stays, still taking its room. It is
   `deleted` once storage-local reports each of those gone after its delete
   was asked for, and the name may be used again.

## What a machine refuses

An answer is about the request: `placed` says that a machine was found, not that the VM
runs. What a machine then can't do for it is in the VM's record, as `refused`: the reason
that a disk of it isn't there (`its disk web-disk0: ...`), or, with its disks there, why
vm-qemu doesn't start it. A volume's own record has it too. The drivers give the reason in
their observed entries, at most 200 characters, and it goes when the step is taken or
nobody asks for it any more. Nothing here decides on it: the drivers try again by
themselves, and a person changes or deletes what can't be done. A volume that is `lost`
([storage-local.md](storage-local.md#steps-and-observed-entries)) says that it was made
there and is gone, since no try will bring it back.

## A copy's life

An app that is copied to try something on ([copies-and-undo.md](copies-and-undo.md)) is one
request here for all its VMs, since their volumes are to be of one moment:

```json
{"ends": 1798300000, "networks": {"shop-net": "shop-try-shop-net"},
 "vms": {"shop-try-db": {"of": "shop-db", "memory_mib": 4096}}}
```

Its key is the copy's name. Admission writes it as a part of `app/copy@1`, beside one
`network/copy@1` for each network; nobody asks for it by itself. How far a copy is stands in `copy/<name>` on `out`, for `ipam`,
`apps` and whoever shows it.

1. **Accepted** whole or refused whole. Each VM goes to its original's machine, where the
   clones are, and needs its memory, processors and a place for each volume there. The disk
   promises it nothing (0035). A VM that isn't running from volumes that are all there,
   that is deleted or is a copy for a try itself, is refused, and so is a name that is taken.
2. **Made** (`copying`). The copy's networks have to be there first. Then each machine has its
   part, a phase at a time and the next only once all have done the one before. An app on
   one machine takes one. No VM and no volume of the copy is written before all are done.
3. **There** (`copied`). Its volumes have entries that say whose try they are, and its VMs
   run if their originals did. Each has its original's MAC addresses, disk serials, host
   name and cloud-init instance, so its guest finds itself where it was and makes no new SSH
   host keys. A card whose network isn't among the copied ones has its cable out, and only
   VMs of the copy can be on its networks. What a person changes on such a VM follows the
   same rules; none of the copy's disks can be detached or grown.
4. **Given up** if a machine says so, or if it isn't made within ten minutes by the clock of
   vm-qemu's drivers. Nobody knows then which clones there are or may yet be, so every one
   is deleted, made or not, which uses up its id. The request is `refused` as `given_up` with
   the reason, and the name is free once all are gone.
5. **Ended.** storage-local ends a try when its time is over or the room is short, one volume
   after the other. The first that says so takes every VM of the copy away. Nobody is
   answered, since nobody asked. `vm/end@1` does the same by request, also while the copy is
   being made, which then is `given_up`. One that is kept is refused as `kept`: its VMs are
   deleted as any others. Once the last VM is gone the copy is `over`, and `ipam` deletes its
   networks.
6. **Kept** (`vm/keep@1`), if the machines have as much room as its volumes promise. They are
   volumes as any others from then on. Its networks stay the copy's.

The machines know a copy by an id from the decision that made it, `c<hex>`. A name can be used
again, and what a machine says late of the first would count for the second.

## Putting a VM back

`undo` takes the controller as it was at a moment and as it is now, both from a replay of
its inputs, and gives the one request that puts a VM's description back: a `reconfigure`,
or a `create` for a VM that was deleted.

- **Every disk is named by its volume.** The description that a person once sent may say
  `size_gib: 20`. Sent again it would make an empty disk.
- **A volume is the same only if its id is.** One that was deleted and made again under
  the same name isn't put back.
- **What isn't put back is listed:** volumes that are gone, in use, on another machine or
  larger than they were, networks that are gone or changed, new MAC addresses, and the
  firmware's boot entries of a VM that was deleted. Without its boot disk there is no
  request.
- **The request is tried** on a copy of the controller, so a refusal is known before a
  person sends it.

A test makes 600 histories of requests, undoes each from a random moment, and compares:
what differs is what was listed, and no volume is made, lost or taken from another VM.

ipam has the same for networks. `fx undo` around both, and the guard against a change in
between (`if`), come next.

### A volume of two copies

A volume made with `copies: 2` (0022) is written as `copies/<id>` for
volume-copies, which places its copies on two machines and writes back which
are current. It has no machine of its own here and no file of storage-local's.

- **A VM goes where a copy is.** One that uses it is placed only on a machine
  with a current copy of each such disk, or, before any copy is made, on one
  its copies go to. Until volume-copies has placed it, a VM with it is refused
  as `not_ready`; a machine with no copy of it is refused as
  `not_with_copies`.
- **Its start.** Every VM gets a start, a number higher than any before it,
  when it is made and when it gets a disk of two copies that it didn't have.
  Each such disk is told the start as `start/<id>`, and the VM's entry carries
  it on the disk with `"provider": "storage-replicated"`: its machine's service
  opens the volume for that start alone, so a VM that was replaced can't take
  it back.
- **Its entry waits** until the machine's copy is current, as a disk of
  storage-local's waits for its file.
- **vm-ha.** Every VM is written as `ha/<vm>`. When vm-ha starts one on
  another machine (`moved/<vm>`), the VM goes there under that start if every
  disk of it is of two copies and the start is newer than its own: its
  firmware settings' file is made anew on that machine, since the old one was
  on the machine that was lost, and its entry follows once that is there.
- **Not offered for it yet:** a fill from an image, a machine chosen for it, a
  grow, or a copy of its VM for a try. A delete takes it at once, when no VM
  has it; volume-copies has its files deleted.

### A volume on a storage box

A box is on record by its name (`storage/add`), and a volume names it (`storage`) in
place of a machine ([storage-box.md](storage-box.md)). It takes no room of any machine.

- **A VM goes anywhere that runs `nl-storage-box`.** The others are passed over with
  that reason. The VM's entry has the disk with `"provider": "storage-box"` and the
  `start` that its volume's entry has.
- **One machine at a time.** The volume's entry names its VM's machine. When the volume
  is taken from a VM, its entry goes on naming the machine, with no VM and a new
  `start`. The volume goes to another machine only once the first has said, under that
  `start`, that the disk isn't open. Until then the new VM waits, and its record says
  for which machine. One that is off holds the volume, unless it had said so before.
  `node/forget` frees it.
- **Deleted** by the machine that sees to it, or by another that is up if that one is
  off and had let go. A disk on an iSCSI target is let go of, with its data.
- **Refused:** a second volume on one disk of a target, also under another name of its
  box; a box's removal while a volume is on it.
- **Not offered yet:** a fill from an image, a snapshot or a backup, a snapshot of it,
  and a copy of its VM for a try.

## Not yet

- **Snapshots while a VM runs**, once 0033 has measured them with real guests, and of all
  a VM's volumes at one moment (`vm/snapshot@1`), a volume from a backup, and
  snapshots of a volume of two copies, which are placed and moved and wait for
  storage-replicated's service on the machines and vm-driver's part of it.
- **A volume made at once on the machine chosen with `on`.** Its room is
  promised then, and its file is made with the first VM that uses it, since
  storage-local's file always belongs to a VM.
- **Admission.** felixd's own lets no workload read its decisions and knows no
  request about a VM. NineLives' own ([#504](https://github.com/GetFelix/ninelives/issues/504))
  does both, and waits for a felixd release with typed requests.
- **The drivers on a machine.** Both read the controller's view and say what their
  machine has ([`driver-host`](../../plugins/driver-host/)). They aren't services in
  an image yet, the issuer gives a machine no principal for them, and nothing
  writes their three rights in `system`.
- **Labels for a volume of two copies.** volume-copies places its two copies by
  the labels storage-replicated's service reports of each machine, not by those an
  operator set here.
- **A drain.** felixd's `drains` cache isn't on the log, so a machine that an
  operator drains still gets VMs.
- **`fx why` and `fx what-if`** over its answers.
