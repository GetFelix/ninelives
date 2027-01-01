# Trying an app on a copy, and putting things back

Status: **Design accepted, 2026-12-25**
([0035](../decisions/0035-a-copy-is-promised-no-room.md) for the room). Tracked in
[#614](https://github.com/GetFelix/ninelives/issues/614). Built: the comparison for VMs and
networks, `undo` metadata on VM/network create and change requests, `fx undo` (both
`--dry-run` and live send with `if` set to the compared decision, [fx.md](fx.md#fx-undo)),
app copies for VMs and Wasm programs (`start_from` workload seeds with isolated streams and
stripped effects/credentials), and `fx app copy|keep|end`. It builds on
[0025](../decisions/0025-apps-are-directories.md),
[0032](../decisions/0032-volumes-and-networks-stand-alone.md) and
[0033](../decisions/0033-vm-volumes-on-xfs.md). It is the first two of the four in
[volumes-and-networks.md](volumes-and-networks.md#what-the-log-adds).

## What it does

**A copy.** `fx app copy shop` makes the whole app a second time, as it is now: its VMs
with their disks, its private networks with the same addresses, its programs with their
state. It takes seconds. Nothing in it reaches the real one, or anything else. A person
tries an update there, or a repair, or a command they aren't sure of. A day later it is
gone.

**Putting back.** `fx undo /vm/db --to 14:00` shows what has changed in the VM's
description since two o'clock, and sends the requests that put it back.

A copy is for before. Undo is for after.

## What it does not do

- **Undo what happened on a disk.** A description is a few lines on the log. A disk's
  contents are its snapshots' and backups' business. Undo says which is the last one
  before that moment.
- **Bring the outside along.** A copy that is cut off can't show whether a payment goes
  through.
- **Merge back.** What was tried on a copy is done again on the real one, by the same
  update.
- **Test load.** The copy shares the machine with the real one.
- **Stand in for a backup.** A copy's blocks are the original's. A broken disk takes
  both.

## A copy

### What becomes of each part

| In the app | In the copy |
|---|---|
| **A VM** | A VM `<copy>-<name>` with the same description, on the same machine, since a clone can't leave it. The same MAC addresses, host name and serial numbers, so that nothing inside notices |
| **A volume** | A clone, from one moment for all of them, marked as a try's (0035) |
| **A private network** that a VM of the app is on | One with the same range, leases and names, and another number. No gateway |
| **A card on any other network,** the LAN included | The card is there and its cable is out |
| **A program (Wasm)** | A program with the same module, settings and state. Its inputs start empty |
| **A stream of the app** | A new, empty one |
| **A name that asks somebody outside** (a web call, a model, a person) | It is there and refuses, unless it is allowed at the start. Only names that read can be allowed, as in a [trial](trying-updates.md#a-trial) |
| **An address at the web gateway** | One of its own, for the person who made the copy |

So a copy needs memory and processors as the original does. Those aren't shared, and a
machine with too little is the most common reason for a no: `no_room: the copy needs 12
GiB of memory, node-2 has 5`. A person can then leave VMs out, or give them less.

### One moment

An app's parts talk to each other. A database that already has an order and a shop that
hasn't sent it yet would be a state that never was. So everything stops for a moment:

1. `nl-storage-local` syncs the volumes and prepares the clones, while everything still
   runs. This is done on every machine before any VM stands still.
2. The VM driver of each machine pauses the app's VMs there, has their volumes cloned at
   once, and says so. It is a call each, on the machine itself.
3. When all have said so, all go on. The copy counts only if every machine says that its
   VMs stood still until then.

That is one moment, though the clones aren't made at the same time. What a VM sends
after it goes on can only be in another's clone if that VM was cloned later, and by then
all were cloned. `vm-placement` asks for these steps, since it is the one that writes what
the drivers are to do. An app on one machine needs no word from another, and its pause is
a few milliseconds.

A machine's part is an entry in `vm-placement`'s view, `vm-qemu.copy.<id>.<host>`,
which the VM driver follows and claims as it does a VM's:

```json
{"format": 1, "copy": "c2f1", "ends": 1798300000, "do": "clone",
 "vms": [{"vm": "shop-db", "as": "shop-try-db", "volumes": [["v1a-d1", "v2f1-c1"]]}]}
```

| `do` | The machine | Then says |
|---|---|---|
| `ready` | Checks and prepares each volume | `ready` |
| `clone` | Pauses its VMs and has their volumes cloned | `cloned` |
| `go-on` | Lets them go on | `done`, with the longest that one stood still, or `gave-up` if one didn't stand still all the time |
| `whole` | All of it, for an app on one machine | `done` or `gave-up` |
| `snapshot` | Pauses its VMs, has a snapshot of each volume taken (storage-local's `snapshot`, 0033), lets them go on. Each VM's `as` is itself, and each volume's name is its snapshot's | `done` or `gave-up` |

`gave-up` has the reason in it and is the end: `vm-placement` has the clones deleted. A
VM that is off is cloned as it is, and it counts only if nobody started it meanwhile.

What was on the way between two VMs is lost in the copy, as it is when a cable is
pulled, and TCP sends it again or gives up. No part has seen something that another
hasn't done.

**The pause has a limit of 5 seconds,** which each driver keeps by itself: a VM goes on
after that whatever happened to the others, and the copy is given up. The clone itself
takes a moment for a disk in few pieces and longer for one in many (0033), so
`nl-storage-local` counts first and says no beforehand.

Two things can make it longer, and in both the copy is given up:

- **A disk that is slow to flush.** QEMU answers `stop` only once it has flushed the
  guest's disks, with the guest standing still, and hears nothing else before that. Tried
  with QEMU 8.2: a flush of 1.5 s was a pause of 1.5 s. That is what the sync beforehand is
  for. The VM goes on as soon as QEMU answers.
- **A driver that dies during the pause.** The next one finds the guest standing and lets
  it go on at its first look.

What the disks hold is what they would after a power cut. The copy's VMs boot from that.

### Cut off

The controller of addresses allows a range twice only when one of the two networks is
marked a copy's. Such a network has no gateway, can't be given one, and no other VM can
be put on it. Its number is a tunnel's of its own (0032), so the two never share a wire.
Built in the address controller (`NetworkRequest::Copy`,
[guest-leases.md](guest-leases.md#a-copys-network)). It holds the other way round too: a
card of the copy on any other network gets no lease. An app doesn't say which networks are its
own, so each private one that its VMs are on is made again. Whatever else is on the
original isn't in the copy. A network that is kept with its copy stays the copy's.

That is why nothing inside has to be changed, and also why a copy is safe to start: a
shop's copy that finds 2,000 unsent mails in its queue can't send one.

**Getting in.** The console works as for any VM. A page of the app is reached through
the web gateway, which opens a connection to the VM and takes none from it
([web-gateway.md](web-gateway.md)). A copy's page has a bar that says it is a copy. The
gateway needs a card on the copy's network for that. With no gateway in the cluster, the
console is the way in.

### Whose, and for how long

- **Who may.** `app.copy` on the app, and on the copy's own name. A copy has all the app's data in it, passwords and
  customers included, so the grant is as strong as reading its disks, and the page says
  that. The copy belongs to who made it.
- **It ends.** After a day, unless another time is given, 7 days at most, or when somebody
  ends it. It is stopped, its volumes, networks and streams are deleted, and its history
  stays on the log. `nl-storage-local` keeps the time on the machine itself, so it ends also
  while the rest of the cluster is away. `fx app keep` makes it an ordinary app with the full promise of room. It stays cut off
  until its networks are changed by hand.
- **It may end sooner** when the machine needs the room (0035). A copy ends whole, the
  one with the least time left first, and then the room is looked at again. A copy is
  made, or goes on after a pause, only with three times the line free. With less it
  would be paused again a moment later.
- **It isn't backed up,** and a backup policy that matches by name skips it.

### Requests

`ninelives:app/copy@1`, key: the new app's name.

```json
{"key": "shop-try", "body": {"of": "shop", "hours": 24, "without": ["shop-search"],
  "less": {"shop-db": {"memory_mib": 4096}}, "allow": []}}
```

`hours` is 24 if it is left out. `without` and `less` name the app's own programs, and a VM
can't be given more than it has. Admission answers with one decision for the copy and one for
each part of it, as for a start ([admission.md](admission.md#a-copy-of-an-app)). What the
parts are made of is what the app is on the log: a VM that somebody changed by itself is
copied as it is, and a card that it got on another network has its cable out.

| Request on the copy | |
|---|---|
| `app/keep@1` | It stays, if there is the room |
| `app/end@1` | It goes now, with its disks. One that is kept goes as any app does |
| `app/stop@1`, `app/start@1` | Its VMs go off and on, and it still ends in its time |
| `app/update@1` | The update that the real one gets, which is the point. Changing a VM isn't built for any app yet ([apps.md](apps.md)) |

Its name is free again once nothing is left of it.

**What it needs that isn't there:**

| Needs | From |
|---|---|
| A workload that starts from another's state at an offset, with empty inputs | felixd. It restores a snapshot already. New is a spec that names whose |
| A pause that the driver ends by itself and a part of a copy to do, on every machine. Built, and `vm-placement` tells the machines ([a copy's life](vm-placement.md#a-copys-life)) | vm-qemu's driver |
| Clones with the mark, and the look at the room (built: `ready`, `clone` and `low` on the [attach socket](storage-local.md#the-attach-socket)) | `nl-storage-local` |
| A range twice, for a network marked as a copy's. Built | The address controller |
| `apps` as a running program. Built, and its service is in review | 0025 |

The first version is VMs only. An app with programs in it is refused with that reason
until felixd has the first row, unless the request leaves them out.

### In Mission Control

*Try on a copy* is on the app's page and beside *Update*. Before it starts, it shows the
parts, the memory and the room it needs against what is there, and what will be refused
inside. The copy is listed under its app, with the hours it has left. Its page has
*Update this copy*, and after that *Do the same to shop*, which opens the real app's
update with the same version and settings, for the person to send.

## Putting back

### What is compared

Everything that was ever accepted is on the log. For a path and a moment, `fx undo`
takes the description that held at that moment and the one that holds now, and shows the
difference:

```
$ fx undo /vm/db --to 14:00
/vm/db now, against 14:00 (request 4711, Anna)
  memory     16 GiB  ->  8 GiB
  disks      - scratch           detached, the volume stays
             + pgdata-old        attached again
  networks   office              no change
Not put back:
  pgdata     grown from 100 to 200 GiB at 14:32. A volume can't shrink
  what is on the disks. Last snapshot before 14:00: pgdata@nightly, 02:00
1 request: vm/reconfigure db. It takes effect when db restarts.
Send? [y/N]
```

`--to` takes a time, a request's number, or `last` for the change before the latest. The
comparison is a function, in `fx` and Mission Control alike, and it writes nothing.

Both descriptions come from the controller that decided them, replayed up to each moment,
and not from the requests. It knows what was accepted and still refused for want of room,
what each new disk was named, and whether a volume is the same one or another with its
name. The request is tried on a copy of it, so a refusal is shown before anyone sends.

| Path | Put back |
|---|---|
| `/vm/<name>` | Processors, memory, disks by volume, cards, labels |
| `/net/<name>` | Its description, if no lease would be stranded |
| `/vol/<name>` | Only whether it exists: a deleted one can't come back from the log, and undo names the newest backup |
| `/app/<name>` | The version and settings, as the app's own [going back](apps.md#going-back) does it, with what that can't undo |

### Rules

- **It is an ordinary request,** with the person's own grants of today and `if` set to
  the decision that was compared. If someone changed the VM in between, it is refused
  and shown anew.
- **It says what it undoes:** `undo: {"to": 4711}` in the request. So history reads
  "Anna put db back to 4711", and an undo can itself be undone.
- **What is gone stays gone.** A volume or a network that was deleted since is listed
  under *Not put back*, with what could stand in for it. Undo never leaves it out in
  silence.
- **It doesn't start or stop anything.** Whether a VM runs isn't part of its
  description.
- **A deleted VM comes back** with its description, on its volumes, if those were kept.
  That is what deleting a VM offers by default.
- **More than one thing.** `/app/shop` is one request with all its parts, so all of it
  goes back or none.

## Invariants

- **K1.** Nothing sent from inside a copy reaches a network, a stream or an outside
  service that isn't the copy's own.
- **K2.** The original is changed in nothing. It pauses for 5 seconds at most, but for the
  two cases under [One moment](#one-moment).
- **K3.** All volumes of a copy are from a time when every VM of the app was paused.
- **K4.** No volume without a try's mark is ever deleted for room.
- **K5.** Undo sends nothing that wasn't shown, and shows everything it can't do.
- **K6.** A copy that has ended leaves no volume, network, lease or stream.

## Failure modes

| What fails | What happens |
|---|---|
| One machine doesn't answer the pause | All go on after 5 s at most. The copy is given up, and says which machine |
| A machine dies between the clones | The same. Clones that were made are deleted |
| The machine of the original dies while there is a copy | The copy is gone. The original does what it does without one |
| `vm-placement` moves to another machine halfway | It reads the steps from the log and goes on. The machines let their VMs go on by themselves when the 5 s are over, and then it gives up |
| `apps` is down when a copy ends | All of it goes. Only its name isn't free before `apps` is back |
| Room runs short | Paused and told, then deleted (0035) |
| The copy's hours end while someone uses it | It is told an hour and ten minutes before, with *2 more hours* |

## Security

- **A copy has the original's secrets.** K1 is what keeps them in. Tested by trying to
  get out: every address of the real network, the machines, the LAN, the internet, DNS.
- **Its programs have none of the original's credentials**
  ([credentials.md](credentials.md)): a credential's work is the original's, so an ask
  from the copy is refused.
- **The same MAC twice** is on two networks that never meet. On a VLAN that means the
  switch has to keep its table per VLAN, which managed ones do and a plain one may not.
  So copies get tunnels only, and wait for them (#585).
- **Threats:** a person with `app.copy` and without a sign-in to the VM gets its data by
  the console or by booting it otherwise. So the grant isn't given with `app.update`.

## Test plan

| Check | Proves | Where |
|---|---|---|
| Two VMs that count to each other, copied 100 times under load: the copy's counters are never ahead of what the other sent | K3 | qemu, two machines |
| A machine is cut off between pause and clone: every VM goes on within 5 s | K2 | qemu |
| From inside a copy, every way out is tried | K1 | qemu |
| The original writes at full speed while a copy exists, on a disk that is all promised: no error, no pause | K4, 0035 | A real disk |
| Generated histories: undo, then compare with the old description. What differs is what was listed | K5 | Unit |
| A copy ends, and by hand, and for room: nothing with its name or mark is left | K6 | qemu |

## Order of building

1. **Undo as a function and `fx undo --dry-run`.** Needs only the records that admission
   writes for typed requests (step 2 of the plan). Then sending.
2. The room rule and the clones in storage-local. Built.
3. The pause with a limit, in the VM driver.
4. Copies of VMs, once tunnels are there. Built but for `fx` and the pages. To come: a word an
   hour and ten minutes before the end, and *2 more hours*, which `nl-storage-local` has no
   way to be told yet.
5. Programs, once felixd starts a workload from another's state.

## Open questions

- **A way out that is chosen.** Some tries need a package from the internet. A list of
  addresses for one copy is possible once each VM has its own rules (0023). Until then,
  none.
- **Licences bound to a machine's hardware.** The copy has the same serial numbers, so
  two run at once for a while. The page could say so for images that are known for it.
- **Copying to another machine,** when the first has too little memory. It is a real
  copy over the network and takes the full room there. Close to moving a volume (0022).
- **The line in 0035** and the 20,000 pieces come from one probe. Real disks will move
  them. Ending a copy empties its files and doesn't remove them, and that was faster on
  a loop device: 0.15 s for 20,000 pieces and 0.8 s for 100,000, where the probe's
  removal took about 0.16 ms for each. The rule still counts with the slower number.
