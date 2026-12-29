# Restarting a VM on another machine (`vm-ha`)

Status: design draft for [#333](https://github.com/GetFelix/ninelives/issues/333). The step is built in [`plugins/vm-ha/`](../../plugins/vm-ha/); the workload around it is not. It needs a disk that another machine can open, which today means [storage-replicated](storage-replicated.md) ([0022](../decisions/0022-vm-disks-on-two-machines.md), accepted, not built).

## What it does

When a machine is lost, `vm-ha` starts its VMs again on another machine, and makes sure exactly one copy of each VM can change its disk afterwards. It is a deterministic felixd workload in the `system` namespace, beside `vm-placement`, and writes the same kind of `desired` entries: a new start of the VM on a new machine.

## The question #333 left open: what proves the old copy is harmless

A machine whose lease lapsed may be off, cut off, or frozen and about to wake. felixd's driver rule is that silence never kills a running VM, so `vm-ha` cannot count on the old machine to stop. Pacemaker answers this with STONITH: switch the old machine off out of band before starting elsewhere. NineLives answers it with the disk instead.

**The rule: a VM moves on a lapsed lease only when every one of its disks is fenced by its provider.** A provider fences a disk when opening it on the new machine, at a higher epoch, makes every later write from the old holder fail ([0013](../decisions/0013-actuation-contract.md)). Then the old copy may still run for a while, but it can change nothing, which is what "exactly one copy" has to mean when nothing can reach the old machine.

| Disk kind | Fenced by its provider | What `vm-ha` does when the machine is lost |
|---|---|---|
| storage-replicated (0022) | Yes: the open raises the epoch on the surviving copy and the old holder's session ends | Restarts the VM on the machine that holds the current copy, on its own |
| storage-box (NFS / iSCSI) | Yes: opening at a higher `start` epoch fences the old holder via SCSI-3 Persistent Reservation `PREEMPT` (iSCSI) or atomic `<file>.epoch` sidecar (NFS) | Restarts the VM on any healthy machine running `nl-storage-box` with room, keeping `spread` where possible |
| storage-local (a file on one machine) | No, and no other machine has the bytes | Never moves it. It reports the VM as lost with its machine, and offers a restore from the last backup as an action a person takes, because writes since the backup are gone and the old machine may come back with them |
| Any disk kind added later | Only if its provider says so in its capabilities | Moves only if every disk says so |

So no out-of-band power-off is needed, and none is offered in the first version. A machine with a BMC could add one later as another kind of proof; it would change only the storage-local row.

The network is the other copy's other way to be seen: two copies can both answer on the guest network until the port moves. The guest network floor ([guest-network.md](guest-network.md), #346) binds a port to one machine at a time; `vm-ha` writes the new start only after the network controller has moved it, and the old machine's port is refused from then on.

## When it acts

1. **The machine's lease lapses.** felixd's lease, not a missed report: a machine that only stopped reporting keeps its VMs.
2. **A grace period passes**, 60 seconds by default and set per VM. A machine that comes back within it keeps its VMs, and nothing was moved. This is the time a person trades against downtime.
3. **For each VM placed on that machine**, in the order the VMs were made: if any disk is not fenced by its provider, report `lost` with the reason and stop. Otherwise pick the target (below) and write a new start.
4. **The new start** goes through the same path as `vm-placement`'s: the volume first, opened at a higher epoch, then the port, then the VM entry. If the open is refused because the old holder dropped the disk first, the old holder had writes this copy lacks; the VM is reported `refused` with that reason and a person decides.

### Picking the target

Only machines that hold a current copy of every disk can run the VM without copying, and for 0022 that is the other machine in `hosts`. It prefers that machine even if the lost one is back, because the lost one may have answered writes it never flushed. If that machine has no room, the VM waits and is reported `waiting` with the reason; it is not squeezed onto a machine that would have to copy the disk first.

Among the machines that can take it, one without another VM of its `spread` group (vm-placement.md, "Where a VM goes") comes first, then the one with the most memory left. Where every one has such a VM, it starts there all the same, and its report says `"apart": false`: a group that runs beside itself is better than a VM that doesn't run. A VM that names its `machine` never moves (its grace is a hundred years).

### A machine that comes back

Its driver finds a higher epoch on its disks, or reads the new placement once it reaches Felix, and drains: stops the VM, removes the port, reports `fenced`. `vm-ha` takes nothing back to it on its own.

## What it does not do

- **Kill or switch off a machine.** No STONITH in the first version.
- **Move a VM because it crashed on a live machine.** The driver restarts it in place, as it does now.
- **Live migration.** A planned move with memory is its own piece of work.
- **Restore a local disk on its own.** That loses writes; it is a person's call.

## Inputs and outputs

Inputs, in log order: lease changes for machines (from felixd), `vm-placement`'s placements and deletes (one of an older start than a move already made is passed over, and a deleted VM never starts again), providers' capabilities, the volume providers' observed reports (epoch and holder), and the network controller's port moves. Outputs: new `desired` starts, and a record per VM (`moved`, `lost`, `waiting`, `refused`) with its reason, so `fx why` explains each.

### As built: the workload's records

`vm-ha` runs as a felixd workload in `system`
([`system/controllers/vm-ha`](../../system/controllers/vm-ha/)), and
`plugins/vm-ha`'s `workload` is what it reads and writes.

| Reads | Key | Value |
|---|---|---|
| `wl.vm-placement.out` | `ha/<vm>` | `{"format": 1, "machine", "start", "vcpus", "memory_mib", "disks", "grace_s"?, "spread"?, "priority"?}`, `spread` the VM's group as `<owner>/<name>`, `priority` one of `critical`, `high`, `normal` (default), `low`; no value once the VM is deleted |
| `wl.volume-copies.out` | `volume/<volume>` | `hosts`, the machines with a current copy. Such a volume is fenced; a disk with no record here is not |
| `wl.volume-copies.out` | `open-refused/<volume>` | `{"format": 1, "machine", "start"}`: an open refused as behind (`NotCurrent`), which marks matching VMs `refused` |
| `wl.ipam.out` | `port/<vm>` | `{"format": 1, "machine"}`: where the VM's port is now |
| `obs.vm-qemu` | `vm-qemu.host.<host>` | `incarnation`, `vcpus`, `memory_mib`, from that machine's VM driver alone (0009) |

| Writes to `out` | Value |
|---|---|
| `port/<vm>` | `{"format": 1, "from", "to"}`: move the port first |
| `moved/<vm>`, and `start/<volume>` for each disk | `{"format": 1, "number", "machine"}`: the new start, for vm-placement and for volume-copies. A VM's is under `moved/` so that it is never read as a volume's |
| `report/<vm>` | `{"format": 1, "state"}`: `moving` (with `to`), `moved` (`to`, `start`), `lost` (`disk`), `waiting`, `refused`; a move that put the VM beside another of its spread group has `"apart": false` |

**The lease is the driver's voice.** felixd's leases are kept in its caches,
not on the log, so a deterministic step can't read them. A machine has its
lease here while its VM driver is heard from, which driver-host does every
ten seconds (`CHECK = 10s`), and loses it after three of those (`30s`) of
the plugin's own time, as felixd counts a node gone after three intervals
without its facts. The plugin's time moves on by what each report is newer
than the newest before it, at most `15s` a report, as vm-placement's does:
so a log that was quiet for everyone, or a broker whose clock is far ahead
for a while, makes no machine that goes on reporting lapse.
Moving stays safe either way: only a disk whose provider fences the old
holder lets a VM move. With the default `15s` grace period (tunable per VM
via `--grace`), crash failover completes in ~45 seconds (or ~30 seconds
with `--grace 0`). Within each step, VMs due to move are ordered by
`--priority` (`critical`, `high`, `normal`, `low`) before creation order so
critical services claim surviving host capacity first.

A deleted VM's keys go with it: its port, its move, its disks' starts
and its report; volume-copies keeps a volume's newest start in its
record, so the deleted `start/<volume>` changes nothing there. A deleted
volume is no copy to move to. A step moves at most 100 VMs, and what each
machine has promised is counted once a step; with 4,096 VMs on 64 machines,
one gone and half its VMs waiting for room, the largest step takes about a
sixth of a step's fuel.

## Test plan

| Test | Where | Done when |
|---|---|---|
| Kill a machine running a VM on storage-replicated; after the grace period exactly one copy runs, on the other machine, and its disk has every write the guest was told was done | qemu, three machines (#333's done criterion) | The old machine, woken afterwards, can write nothing and drains |
| Cut a machine's network but keep it running; the VM moves; the old copy's writes fail | qemu, three machines | Same as above, without a reboot |
| Same with a storage-local disk | qemu, two machines | Nothing moves; the VM is reported `lost` with the restore offered |
| The machine comes back within the grace period | qemu | Nothing moves |

## Order of work

1. storage-replicated (0022), which this needs; it has no owner yet.
2. The provider capability that says a disk is fenced.
3. `vm-ha`'s step, built like `vm-placement`'s, with these tests on fakes.
4. The kill test in CI on three machines.
