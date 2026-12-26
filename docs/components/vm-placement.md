# VM placement (`vm-placement`)

Status: design, in review ([#506](https://github.com/GetFelix/ninelives/issues/506), split from [#264](https://github.com/GetFelix/ninelives/issues/264)). The controller's step is built in [`plugins/vm-placement/`](../../plugins/vm-placement/); the workload around it, which reads its streams and writes `desired`, is not.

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
  reporting keeps its VMs. Restarting a VM elsewhere needs proof that the
  machine is off ([#333](https://github.com/GetFelix/ninelives/issues/333),
  `vm-ha`).
- **Retry.** No room is an answer with a reason. The person asks again.
- **Check grants or quotas.** Admission does, before the decision exists.
- **Pick addresses.** It hands each VM's NICs to the IPAM controller
  ([guest-leases](https://github.com/GetFelix/ninelives/issues/331)), which
  leases the addresses; the guest gets them by DHCP.
- **Read what a machine says it uses now.** What it promised is its own
  record, so a replay promises the same.

## Inputs

All read in the workload's merge order.

| Input | Read as |
|---|---|
| Admission's decisions (`wl.admission.out`) | Accepted `ninelives:vm/create@1`, `reconfigure@1`, `start@1`, `stop@1` and `delete@1`, with the VM's name (the decision's `key`), and `ninelives:volume/create@1`, `grow@1` and `delete@1`, with the volume's name; each with its body. Other types are passed over. A body that does not read is refused with its reason |
| Machine facts | Per compute machine: vCPUs and MiB VMs may have, storage-local's pool in bytes, labels, and the plugins it runs. A machine that leaves sends a removal |
| Networks (`network/<name>`) | The VLAN of each NineLives network. A VM keeps the VLAN its NICs were given until it is reconfigured |
| storage-local's observed volumes | A volume on a machine at a length, handed to its `owner` (`present`), or gone (`absent`, `deleted`) |
| vm-qemu's observed VMs | Whether anything of a VM is left on a machine (`here`: a QEMU, a fence, open volumes) |

Observed events are felixd-driver's, on `obs.<host>.<plugin>`. One counts only from the stream of the machine it speaks for, and only for a VM or volume placed on that machine, so a machine that is broken into says nothing of what runs on the others. Per machine and resource only the event with the highest claim epoch counts, and the latest of those, since a driver that has just lost a resource can still publish one.

The request bodies are in the table in
[plan-request-shapes](https://github.com/GetFelix/ninelives/issues/504)
with vm-qemu's limits: 1 to 64 vCPUs; 128 to 1048576 MiB, even; 1 to 8
disks counting the cloud-init seed, exactly one boot disk; at most 4 NICs,
each naming a network; labels the machine must carry. A disk is a new
volume (`size_gib`, 1 to 65536, with `image` and `name`) or one that exists
(`volume`), never both, with an optional `serial`.
What the controller picks, a machine, MACs, volume ids, VLANs and the
guest's addresses, is never in a body.

## Outputs

| Output | Key | Value |
|---|---|---|
| `desired` | `storage-local.volume.<id>` | `{"format": 1, "host", "owner", "length", "image"?}`, or deleted |
| `desired` | `vm-qemu.vm.<name>` | The entry vm-driver reads (`wire::vm_desired`): power and spec, checked with `VmSpec::check` first. Deleted with the VM |
| `desired` | `vm-qemu.host.<host>` | `{"format": 1, "vms": [...]}`: the VMs whose entry is written, by name |
| `desired` | `storage-local.host.<host>` | `{"format": 1, "volumes": [...]}`: the volumes on the machine, which storage-local's driver there follows. A volume stays listed until storage-local reports it gone after its delete, since a driver that loses a volume from its list only lets go of it; kept volumes stay listed |
| `out` | `vm/<name>` | `{"format": 1, "host", "owner", "made"}`: the machine a VM is on, who asked for it (the decision's `requester`), and the offset of the decision that made it. Empty when the VM is deleted. In felixd's default output, since that is the one that another workload can read: [figures and alerts](figures.md) follow VMs by it |
| `nics` | VM name | Each NIC's index, MAC and network, for IPAM; empty when the VM is deleted |
| `answers` | the decision's offset | The VM or volume, what came of it (`placed` on a machine, `made`, `changed`, `deleting`, `deleted`, or `refused` with the reason), and each machine passed over with why |

A volume has a name, the person's, and an id, its file's, from the offset of
the decision that made it: `v<hex>` for one made by itself, `v<hex>-d<i>` for
a new disk of a VM's create or reconfigure, and `v<hex>-vars` for a VM's
firmware variable store (540672 bytes as storage-local.md says), which is
not a volume anyone names. An id is never used again and stays inside the
64-byte rule whatever the name. A new disk is named `<vm>-disk<n>`, the
first free `n` from its place in the list, unless the request names it. Its
serial is the one asked for, else the volume's name if it is 1 to 20 of
`A-Z`, `a-z`, `0-9` and `-`, else the `disk<n>` that a default name ends in,
else the volume's id, so it stays with the volume whatever its place in the
list. A NIC's MAC is `02:4e:` and a 32-bit number the
controller counts up: locally administered, unicast, and never given twice.

## The rule

A machine fits a VM when it runs both `vm-qemu` and `storage-local`,
carries every label asked for, and has room for the VM beside everything
promised on it: vCPUs one for one, memory, and the pool's bytes. Promised
is every VM placed there that is not yet deleted with its variable store,
and every volume there, attached or not.

A VM that names a volume on a machine goes to that machine, or is refused
with that machine's reason (`no_room_on`, or `machine_down` when it has no
facts); one that names volumes on two machines is refused as `apart`. A
volume on no machine yet goes with the first VM that uses it. Of the machines that fit, the VM goes to the one with the most memory
left after it; then the one with fewer VMs; then the first by name. Each
machine that does not fit is listed with its first reason: a missing
plugin, a missing label, memory, vCPUs or pool, in that order.

## A volume's life

1. **Made by itself** (`volume/create@1`): on no machine, or on the one the
   person chose (`on`, a machine or labels), whose room is then promised.
   Nothing is written yet, since storage-local's file always has a VM
   (storage-local.md, L2): it is made with the first VM that uses it.
   `copies: 2` and `from` are refused as `not_offered`.
2. **Attached.** A VM's create or reconfigure names it. It goes to that VM's
   machine, and its entry names the VM as its `owner`. A second VM is
   refused as `attached`. A VM's entry waits until storage-local reports
   each of its volumes handed to it, which storage-local does only once no
   QEMU has the file, so two VMs never write one volume.
3. **Detached.** A reconfigure that leaves it out. Its entry keeps the last
   owner until another VM takes it.
4. **Grown** (`volume/grow@1`): larger only, within its machine's room. A VM
   sees it at its next start.
5. **Deleted** (`volume/delete@1`): refused while attached. One with no file
   goes at once; otherwise its entry is deleted, and it is `deleted` once
   storage-local reports it gone.

A volume made with a VM is marked as made for it until it is detached or
attached to another VM. Deleting a VM with `volumes: delete` deletes only
the volumes made for it; the rest are detached.

## A VM's life

1. **Create.** Placed, or refused (`exists`, `no_network`, `no_room` with
   every machine's reason, `no_volume`, `volume_exists`, `attached`,
   `apart`, `no_room_on`, `machine_down`, or the body's reason). Placed
   writes its volumes' entries and its NICs at once, and answers `placed`.
2. **Its entry.** Written once storage-local reports every volume on that
   machine at its length or longer and handed to it, and the machine's list
   with it. Order matters only through what was observed.
3. **Start and stop.** The VM entry's power. A stop's `how` and `within_s`
   are kept for the driver that reads them; the first driver powers down
   and kills after its own limit. Neither waits for the disks of a
   reconfigure under way: the power is written on the spec the VM has.
4. **Reconfigure.** The whole body again, every disk it keeps named by its
   volume. A disk left out is detached, never deleted; a new one is made for
   it; an existing one is attached. A disk grows by its volume's own
   request. It stays on its machine: if that has no room, it is refused with
   the machine's reason, never moved. New volumes are asked for at once, and
   the VM's entry is written again once they are there.
5. **Delete.** The VM's entry is deleted and the VM taken off its machine's
   list at once (`deleting`). Its volumes are deleted only once vm-qemu
   reports, after the delete, that nothing of it is left there: its variable
   store always, and with `volumes: delete` the volumes made for it. Every
   other volume is detached and stays, still taking its room. It is
   `deleted` once storage-local reports each of those gone after its delete
   was asked for, and the name may be used again.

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

## Not yet

- **Snapshots, roll backs and copies** of a volume (`volume/snapshot@1`,
  `rollback@1`, `delete-snapshot@1`, `from`), which come with 0033's XFS
  partition, and **two copies** (0022).
- **A volume made at once on the machine chosen with `on`.** Its room is
  promised then, and its file is made with the first VM that uses it, since
  storage-local's file always belongs to a VM.
- **One owner.** 0032 lets a VM use only volumes of its own owner. The step
  isn't told who a request is from yet, so whoever may make a VM could name
  anybody's volume and read it. It has to be told, and refuse, before it runs.
- **The workload.** The step is a pure Rust crate. Running it needs
  felixd's Rust SDK ([felixd#458](https://github.com/GetFelix/felixd/issues/458)),
  the readers of each input's records, and its snapshot.
- **Writing `desired`.** A Wasm workload writes records to its output
  stream; nothing copies a controller's `desired` records into the
  `desired` cache yet. That is felixd's to add, as admission's projector
  writes `workloads`: the latest record per key, put in log order, fenced
  by the holder's epoch. Until then a driver can be tested on entries put by
  hand.
- **Facts.** Where machine facts come from: storage-local's pool is in its
  node facts (`facts.plg.storage-local.pool`), but a workload may not read
  `sys.facts`, so each machine's drivers report them as an observed event
  of the machine's host claim, and the controller folds those.
- **Inputs per machine.** Observed events are on `obs.<host>.<plugin>`, a
  stream per machine. The controller's spec then lists every compute
  machine's streams, and a machine that joins changes the spec. felixd may
  rather give drivers one stream per plugin.
- **storage-local's driver.** The service that reads
  `storage-local.volume.<id>` and creates, grows and deletes volumes, and
  reports each one, including a delete of a volume it never made.
- **`fx why` and `fx what-if`** over its answers.
