# storage-replicated: a VM's disk on two machines

Decision: [0022](../decisions/0022-vm-disks-on-two-machines.md) (accepted).
The controller's step, `volume-copies`, is built in
[`plugins/volume-copies/`](../../plugins/volume-copies/). Of the service that
moves the data, the frames between machines, the write gate, the copy and state
files, the region map and the keeper's side of a session are built in [`plugins/storage-replicated/`](../../plugins/storage-replicated/);
the rest is not. Not offered to users until it has been measured on real disks
and a real network (the last row of the test plan). What was tested, and on what, is in
[experiments/replicated-disks](../experiments/replicated-disks/README.md).

## What it does

`ninelives:storage-replicated` is a plugin ([plugins.md](../plugins.md)) that
provides `ninelives:volume/provider@1`. It keeps each volume as a raw file on
two machines and writes both before it answers the guest. When the machine
running the VM dies, the VM restarts on the other with its disk; when the
other dies, the VM goes on.

It has two parts. `nl-storage-replicated`, one service per machine, moves the
data. `volume-copies`, a deterministic controller in felixd, decides where
copies live and which of them count.

```mermaid
flowchart LR
    subgraph a["machine a: runs the VM"]
        q["QEMU"] -->|"NBD, Unix socket"| sa["nl-storage-replicated"]
        sa --> fa[("v.raw")]
    end
    subgraph b["machine b: keeps the second copy"]
        sb["nl-storage-replicated"] --> fb[("v.raw")]
    end
    sa -->|"writes, flushes, epoch: mTLS"| sb
    sa -->|"open, drop, add, close"| log[("the log")]
    log <--> c["volume-copies"]
    c -->|"which copies count"| log
```

The promise, in the guest's terms: **whatever a flush covered survives losing
either machine, or the power of both. Whatever was only answered survives
losing either machine, if the VM then runs on the other.** That is at least
what one real disk promises. A VM started again on the machine that lost power
has what that machine's disk kept, which is everything a flush covered. It
holds while both copies count; while only one does, the VM has what
`storage-local` gives. A machine that loses power and a second that dies
before the pause below is over count as losing both.

## What it does not do

- **Keep a VM's memory.** The VM boots on the other machine, as after a power
  cut. A second live copy of the VM is a separate, later question.
- **Decide that a machine is dead.** `vm-ha` ([#333](https://github.com/GetFelix/ninelives/issues/333))
  does, from the machine's lease. This part makes it safe to be wrong.
- **Back up.** Deletions and corruption are copied like any write
  ([#336](https://github.com/GetFelix/ninelives/issues/336)).
- **Let two machines write at once.** One holder at a time.
- **Keep more than two copies**, other than while one is being moved.
- **Grow a disk under a running VM**, at first. QEMU's NBD client takes the
  size when it connects and cannot change it, so a grow shows at the VM's next
  start.
- **Snapshots**, at first. As with `storage-local`, a stopped volume can be
  copied.

## Interfaces

### To the VM driver

The volume's observed entry carries, besides what every provider gives:

| Field | What it is |
|---|---|
| `hosts` | The machines whose copy is current, so where the volume may be attached. `vm-placement` and `vm-ha` choose among these. |
| `socket` | On the machine that holds it, the path of the volume's NBD socket |
| `copies` | Each copy's machine and state: current, filling with bytes left, or behind since when |

`shared` for this provider is `copies`. The property is `none`, `copies` or `any`
in the interface: `storage-local` is `none`, Ceph is `any`.

QEMU attaches with its NBD client and one option that matters:

```
driver=nbd, server.type=unix, server.path=<socket>, export=<volume>, reconnect-delay=4294967295
```

`reconnect-delay` makes QEMU wait for a restarted service rather than give the
guest an I/O error. It is why the driver passes a path and not an open
descriptor: a descriptor cannot be connected again. The service checks the
caller's uid (`SO_PEERCRED`) against the pool slot
([0017](../decisions/0017-jailed-child-pools.md)) the VM driver named. A
socket offers one volume to one start of its VM, and its path is not used
again, so a QEMU that was replaced and still waits to reconnect never finds
the disk of a later start.

The disk is offered only after its open is confirmed (V8 below).

**As built, the VM driver's side.** vm-placement's entry names such a disk
with `"provider": "storage-replicated"` and its `start`. The VM driver asks
nl-storage-replicated to `open` it for that start (on
`/run/ninelives/storage-replicated/attach`, naming its own uid), connects to
the socket it answers with, and hands QEMU that connection as the disk:
`driver=nbd,server.type=fd`, since QEMU in its jail makes no socket of its
own (#345). At the VM's close it asks `close` for each. What this lacks is
the reconnect above: a restart of nl-storage-replicated ends the connection,
and QEMU can't open another, so the guest sees I/O errors until the VM is
started again. Which way closes that is open (see "Open questions").

### Between machines

One TCP port, TLS 1.3 with both machines' certificates (S10, S19). A session
is for one volume. The holder sends its epoch, then frames: write, zero,
flush, and hash a range. The keeper applies them in order and answers each.
Frames have fixed limits, and a frame past the volume's length ends the
session.

### On the log

The record of a volume, written only by `volume-copies`:

| Field | What it is |
|---|---|
| `epoch`, `holder` | The volume's fence epoch (0013), one higher with every accepted open, and the machine that opened it at that epoch |
| `start` | Which start of the VM it was opened for. `vm-placement`, `vm-ha` and a migration each write a new, higher one when they say which machine the VM is to run on |
| `generation` | Goes up with every accepted request |
| `current` | The copies that have every answered write |
| `copies` | Every machine that keeps a file for the volume, current or not, and the copy's id: random, made when the file is, and kept beside it, so a machine whose disk was replaced does not pass for the copy it lost |
| `clean` | Set when the holder closed it with every copy flushed |

The requests a machine's service makes, on a stream only that machine can
write, so who asks is known from the grant:

| Request | When | Accepted if | Effect |
|---|---|---|---|
| `open(start)` | The VM is to run here, or this machine's service restarted under it | This machine's copy is current, and the start is the newest there is and names this machine. If it is the record's own start, this machine must be the holder | Holder, epoch and start change, and `clean` is cleared. If the last holder did not close cleanly, `current` becomes this copy alone |
| `drop(copy, generation)` | A copy stopped answering | From the holder, at its epoch, at the record's generation | The copy leaves `current` |
| `add(copy, generation)` | A copy has everything again | Same | The copy joins `current` |
| `close(generation)` | The VM stopped or is moving | Same | `clean` is set |

The controller takes them in the log's order, so a takeover and a drop that
race have one winner, and `fx why volume/7f3c` can say which copy counted when
and who asked. A holder refused because the generation moved reads the record
and asks again; one refused because the epoch moved is no longer the holder.

The start is what keeps a replaced VM out. Its machine's copy becomes current
again once it has caught up, and its QEMU may still be waiting for the socket.
If a current copy were enough, a restart of that machine's service would take
the volume from the VM that runs, and the old one would write from its old
memory. The prototype has no starts, and there exactly that happened.

`volume-copies` also places copies (below), and handles
`use-copy(volume, machine)`, an operator's order to accept a copy that is
behind. That one needs its own grant, `volume.force`, and its preview says how
long ago the copy stopped counting. No fence reaches a holder that runs on
with one copy and is cut off from the log: it asks nobody before it answers.
So the order is refused while that machine has its lease, and otherwise the
operator confirms that the machine is off. What it answered after the copy
stopped counting is lost.

### As built: the workload's records

`volume-copies` runs as a felixd workload in `system`
([`system/controllers/volume-copies`](../../system/controllers/volume-copies/)),
and `plugins/volume-copies`' `workload` is what it reads and writes.

| Reads | Key | Value |
|---|---|---|
| `wl.vm-placement.out` | `copies/<volume>` | A volume of two copies to make, `{"format": 1, "length", "labels", "name"}`; no value once deleted. `name` is vm-placement's, which an operator's order names |
| `wl.vm-placement.out`, `wl.vm-ha.out` | `start/<volume>` | `{"format": 1, "number", "machine"}`: a new start |
| `wl.admission.out` | | Granted `ninelives:volume/use-copy@1`, keyed by the volume's name: `{"machine", "confirmed_off"}`, grant `volume.force` |
| `obs.storage-replicated` | `storage-replicated.host.<host>` | `incarnation`, `room_bytes`, `labels`, `plugins`, and `peer`: `ADDR:PORT`, where its keeper takes sessions (a report whose `peer` is no socket address isn't taken) |
| `obs.storage-replicated` | `storage-replicated.ask.<volume>` | A request as above: `{"ask": "open", "start", "copy"}`, `drop`, `add`, `close`, `made` |

A machine's events count only from the principal its claim gives (0009),
which is what "a stream only that machine can write" is here. A machine has
its lease while its service is heard from, as vm-ha.md says.

| Writes | Key | Value |
|---|---|---|
| `desired` | `storage-replicated.volume.<volume>`, and `out` `volume/<volume>` | `{"format": 1, "hosts", "peers", "record"}`: `peers` maps each machine with a copy (or placed for one) to its keeper's address; an entry is written again when one of those addresses changes. The certificate, not the address, says which machine answers (0029), so a wrong address only fails |
| `desired` | `storage-replicated.host.<host>` | `{"format": 1, "volumes": [...]}`: every volume with a copy placed or kept there |
| `out` | `unplaced/<volume>`, `rebuild/<volume>`, `stale-start/<volume>` | Why it has no machines (each machine's reason when it was asked for), a copy being made again, a start passed over. Each goes once the volume is placed, the copy made again counts, or the volume is deleted |
| `answers` | The request's offset | `{"format": 1, "volume", "from", "outcome"}`, with `word` when refused |

A copy goes only to a machine that holds its lease: a machine that is gone
and empty has the most room, and would take every new volume. A volume that
no two machines can take waits in the controller, and is tried again by
itself whenever a machine's facts change, a machine is back, or a volume
goes; nobody has to ask again. A step makes at most 25 copies again or
places at most 25 waiting volumes, and tries at most 32 of them, since each
rewrites a machine's whole list; the next steps take the rest. With 4,096
volumes on 64 machines and one gone, the largest step takes about a fifth
of the fuel felixd gives one (the replay test of size).

The plugin's time moves on by each report's news, at most 150 s a report,
as vm-placement's does: a log quiet for everyone, or a broker whose clock is
an hour ahead for a minute, moves it on by one report's worth, so neither
makes a machine that goes on reporting lose its lease.

A new cluster runs `volume-copies` and `vm-ha` (`fx cluster init --programs`),
every worker of the compute image runs the service below, and admission takes
`copies: 2`.

### As built: the service on a machine

`nl-storage-replicated` ([`plugins/storage-replicated-driver`](../../plugins/storage-replicated-driver/))
is a driver of felixd-driver's reconcile loop on the host loop the other
drivers share. It follows volume-copies' `desired` view: the machine's list,
`storage-replicated.host.<host>`, and each listed volume's entry,
`storage-replicated.volume.<volume>`, which holds the record. A machine's copy
is a resource of its own, `storage-replicated.volume.<volume>.<host>`, with a
claim and an `observed` entry of its own: two machines follow one entry at
once, and a claim on the volume alone would shut one of them out. Its host claim
says what volume-copies places by: `room_bytes` ([Room](#room)), the
machine's `labels` (`--label`) and `plugins`. Its
requests are events on the plugin's stream in `system`,
`storage-replicated.ask.<volume>` with the request as the status, published
as its own principal.

| The record | This machine's copy | What it does |
|---|---|---|
| deleted | there | deletes it |
| places a copy here | none | makes it under a new id, then asks `made` |
| places a copy here | there, not named | asks `made` again, once for each version of the entry |
| names it | not opened by this process | opens it at the record's length |
| names it, after a failed write, and it no longer counts | there | deletes it, and makes it again (V11) |
| neither places nor names it | there | deletes it |

A copy the record counts is never deleted, and every step holds the
copy's claim.

The keeper listens on `--listen` (every address, port 7439 unless said),
with the storage peer certificate under `$DATA/credentials/storage-replicated/`
and the storage roots under `$DATA/trust/`, read again for each session. A
session is taken only from the machine the volume's record names as holder,
at the epoch it names, as the volume's loop last read the record; any other
ends unanswered after the handshake. `--advertise` says where the other
machines reach the keeper: in the image it is `own`, the address by which the
machine reaches the brokers. The service reports it as the machine's `peer`,
and volume-copies hands it to each volume's holder. The machine's packet
filter opens the port and Landlock leaves the service no other; who calls is
settled by the certificate and the record, as above.

On a machine that runs VMs (`--vm-driver UID`), the VM driver asks on
`/run/ninelives/storage-replicated/attach`, one line of JSON:
`{"open": {"volume", "start", "uid"}}`, the start of its VM and the uid
that will connect to the disk, or `{"close": {"volume", "start"}}` once that
start's QEMU has stopped.
The service checks that its copy is current and that the start is the
newest there is and names this machine, asks `open`, and waits up to 30 s
for the record to name this machine holder at that start (V8). It then
takes its own copy at the new epoch, and opens a session to the other copy's
keeper if that copy is current; one that doesn't answer is dropped through
the record before the disk is offered. The answer is
`{"opened": {"socket", "export", "length"}}`, the NBD socket for that start
alone, or `{"refused": {"reason"}}` with one of `unknown`, `not-current`,
`not-newest-start`, `not-opened`, `busy` or `failed`. Asking again for the
same start gets the same socket. The socket takes one connection at a time,
from that uid only, until the volume is over here. A newer start, once the
record has it, ends an older one still offered here, as a `close` would: a VM
driver that restarted has nothing to close it by. After a restart of the
service, an open waits for the volume's entry to be read, and is `not-opened`
if that takes longer than 30 s, so the relay asks again.

While the disk is offered, the service looks every 5 s for a copy the record
keeps and doesn't count, on a machine whose keeper answers. It opens a session
there at a higher session number, sends what the copy lacks (the regions
noted since the drop, or every region whose hash differs when the notes can't
be trusted), holds writes while both copies flush, and asks `add` with the
generation catching up began at. A refused `add` leaves the copy behind, to be
caught up again. An unanswered one is asked again every 5 s, and writes wait
for its answer: it may still be accepted, and a write answered from this copy
alone meanwhile would be missing from a copy that counts. After each batch sent,
the catching up pauses for as long as it took, up to 100 ms, for the guest's
own requests.

A `close` flushes every copy that counts (dropping one that doesn't answer),
asks the record to `close`, waits for it to be clean, and answers `"closed"`.
The disk is not offered after it, whatever the record answered. A close for a
start not offered here is `"closed"` if the record has it closed or names
another holder or start.

Not built yet: a copy left on disk for a volume no longer listed here, and
the VM driver's side (how QEMU in its jail reaches the disk is open, see
"Open questions").

### Room

Copies are on the volumes partition, where storage-local's volumes and its
image cache are too, and each of the two services promises full lengths. How
much of the partition is whose isn't fixed: a machine that never has a copy
gives volumes all of it. Each says in a file in its directory in `/run` how
much it has promised in all, storage-local with its images' limit, and has
what the other leaves of 99% of the partition. Before one promises more it
writes what it would have promised, and only then reads the other's file. Of
two that promise at once, at least one sees the other, so together they never
promise more than there is. After a boot nothing new is promised until both
have said what they have on disk.

The controllers learn what is left from the machine's next report
(`pool_bytes`, `room_bytes`), at most two minutes later. A volume or a copy
that they place in between, and that no longer fits, is refused by the
machine and is tried again.

### Files

Under the plugin's own directory on the volumes partition, kept
by the same volume store as `storage-local`
([#327](https://github.com/GetFelix/ninelives/issues/327)): `volumes/<id>.raw`,
and `state/<id>` with the copy's id and the highest epoch it has seen, synced
before a higher epoch is answered. A state with no file, which a crash inside
`make` leaves, is no copy: it is made again under a new id.

## How it works

### What the service is doing with a volume

| State | Writes and flushes | Leaves when |
|---|---|---|
| Both | Go to both copies; answered when both have them | The peer fails: Hold. The VM stops: closed |
| Hold | Wait | The record drops the peer: One. The record names another holder: over |
| One | Go to this copy; the regions written are noted | The peer is reachable: catching up |
| Catching up | Go to this copy, and to the peer where it is already up to date | Nothing is left to send: Both, then `add`. The peer fails: One |
| Over | Refused, reads included; the VM driver stops this QEMU | |

### Losing the second machine

1. A request to it fails, or is not answered within 3 s. A connection that
   closes, as on a planned stop, needs no wait.
2. Writes and flushes stop being answered. Reads go on.
3. If the request got no answer, the service tries the peer once more. If the
   same process answers, only the connection was lost: it opens a new session,
   sends again what was in flight, and goes on as before. (The prototype skips
   this step.) Otherwise, or if the peer answered that a write or flush
   failed, it sends `drop`, and from then on only the record's answer counts.
4. The record drops the copy. Every held write is answered, and the VM goes
   on with one copy.

The wait must stay well under the 30 s after which a Linux guest's SCSI layer
gives up on a request by default. If
the controller was itself on the dead machine, step 4 also waits for its
failover.

A volume may say `on-one-copy = "hold"` instead: writes wait until the second
copy is back or a new one is made. That trades the VM's availability for never
having an answered write on one machine only. The default is to go on.

**A copy whose write or flush failed is not used again.** Linux reports a failed
`fsync` once; the next one succeeds, with the data gone from the disk and
still readable from the page cache. So the flush is not repeated, and a
compare would find such a copy equal. The service on that machine remembers
the failure, takes no more sessions for the copy, and once the other copy is
current deletes it and makes it again under a new id.

If neither the peer nor the log can be reached, the machine is probably the
one cut off, and the other may be taking over. Writes wait, for as long as it takes.

### Losing the machine that runs the VM

1. `vm-ha` sees the machine's lease expire and picks a machine from `hosts`,
   as a new start. It prefers the other machine even if the first is already
   back, because the first may have lost writes that were answered and not
   flushed, and opening its copy would drop the one that has them.
2. The service there sends `open` with that start. If the old holder's
   `drop` got in first, this copy is no longer current and the open is
   refused: the old holder is alive, or was, with writes this copy lacks.
3. Accepted, it raises the epoch on its own copy. That waits for a write in
   hand, ends the old holder's session and refuses all its later ones.
4. It offers the disk, and the VM boots.

An old holder that was only cut off or frozen finds out by its next write:
the peer refuses it, `drop` is refused, and it is over. Until then its VM may
read its own old copy, as 0013 accepts for any holder that is not told; it can
complete no write. Its port on the guest network is fenced separately (#346).

### Catching up

**A machine that was away while the VM ran on.** The service has noted, in
64 KiB regions, everything written since the peer last flushed. It sends those
regions and nothing else. The regions the peer had answered but not flushed
are in the set, because a power cut may have taken them.

**After the VM's machine crashed**, or its service did. Its copy may hold writes
that were never answered and that the current copy does not have, and nothing
on disk says where. So the two are compared: both hash each 64 KiB region that
either has data in, and those that differ are sent. In general, **a copy is
trusted to differ only where noted if the process that notes has run without
a break since the two were last equal. Otherwise it is compared.** The map of
regions is kept in memory only, so losing it costs time and nothing else.

In both cases the VM keeps running. A region is locked while it is compared
or copied, and a write to it waits. When nothing is left to send, the service
first begins to hold writes for the peer, then flushes, then asks to `add`,
naming the generation from before it began. If the peer fails in between, the
`drop` moves the generation and the late `add` is refused.

The copying is capped so it does not starve guests or Felix (N4). The cap is
to be set from measurement.

### Placing copies

- `volume-copies` picks two machines when a volume is made, among those whose
  image and token carry the plugin, that the tenant's labels allow (#348),
  with room for the full length on each (0021 promises no more than it has).
  Where machines carry a rack or site label, two different ones.
- Each machine reports its room as facts, as `storage-local` does. Both copies
  count, and Capacity shows the volume's cost on both.
- The VM runs where a copy is. A machine that keeps a VM's second copy should
  also have the CPU and memory to run it, which mission control's "lose a
  machine" view checks.
- **A machine that stays away** for 15 minutes (longer than an image
  upgrade's reboot) has its copies made again on a third machine: the written
  part of the disk is sent there while the VM runs, and it joins `current` at
  the end. If the old machine comes back after that, the record no longer
  lists its file, and its service deletes it.
- **Draining a machine** makes the new copy first and drops the old one after,
  so there are always two. For the VM's own machine, the VM is migrated to its
  second copy first. This needs room for a third copy while it runs.
- **With only two machines** there is nowhere to rebuild. The volume runs on
  one copy, and mission control says so, until the other is back.

### Live migration (#337)

Between the volume's two machines nothing has to be copied. The target's
service offers the disk in standby: reads come from its own copy and writes
wait. QEMU migrates the memory with `pause-before-switchover`. In that pause
the source's service flushes and sends `close`, the target's sends `open`,
and the migration goes on. In the prototype the disk's part took 4 ms.

To any other machine, the second copy is moved there first, then the VM. If
the migration fails after the handover, the target closes, the VM gets a new
start on the source, and the source opens the volume again. That is safe only
while the VM has not run on the target.

### Backups (#336)

A backup is still needed for everything that is copied faithfully: a deleted
file, a bad upgrade, ransomware. It is also the way back when the only current
copy is lost. Backups read the holder's copy; nothing about them changes.

## Invariants

- **V1.** A write or flush is answered only when every copy that the record
  may call current has it. "May" includes a request whose answer was lost.
- **V2.** Every copy the record calls current has every answered write of
  every holder so far, except that a machine that has just lost power may lack
  writes no flush covered, until it is dropped. A copy that is not current is
  never opened, except by an operator's `use-copy`.
- **V3.** Every write to a copy, whether from this machine's VM or from the
  peer, passes one gate that holds the copy's epoch and session. Raising it
  waits for writes in hand and refuses every later one.
- **V4.** Opening a session on a copy ends the one before it, before the first
  new frame is applied. A connection that stalled cannot deliver old writes
  after new ones.
- **V5.** A request to the record names the generation it was decided on. Every
  accepted request moves it.
- **V6.** Writes that overlap are applied to both copies in the same order.
- **V7.** A region is taken as equal only from an unbroken map or a compared
  hash.
- **V8.** A disk is not offered to a VM until its open was confirmed by the
  peer accepting the epoch, or by the record leaving this copy alone.
- **V10.** A volume is opened only for the newest start of its VM. A VM that was
  replaced cannot get its disk back, whatever restarts on its machine.
- **V11.** After a write or flush on a copy fails, no later flush of that copy is
  answered, and the copy does not count again.
- **V9.** The service holds no capability, opens files only under its own
  directory, and starts no process.

## Failure modes

| What fails | What happens | Why that is acceptable |
|---|---|---|
| The second machine | Writes pause up to 3 s plus the record's answer, then go on with one copy | Going on sooner could lose answered writes |
| The VM's machine | The VM boots on the other after its lease expires, with every answered write | |
| Both at once | The VM is down until a machine with a current copy is back; every flushed write is there | As one machine losing power |
| The VM's machine, while the other is behind | The VM does not start on the older copy. It waits, or an operator uses `use-copy` or a backup | Starting it would quietly undo writes |
| The network between the two, log reachable from both | The holder drops the other and goes on; nothing moves | |
| The VM's machine is cut off from both | Its writes wait, and the VM starts on the other once the lease expires | The old one can complete no write |
| The log | Nothing, while both copies answer. If a copy is lost too, writes wait for the log | Two failures |
| The service on the VM's machine crashes | The disk relay holds QEMU's connection, connects again and sends what wasn't answered; the service opens the volume again for the same start, at a new epoch, and compares copies. If the VM was started elsewhere since, the open is refused and the VM driver stops this QEMU | No I/O error reaches the guest |
| The second machine is slow but answers | Every write is as slow as it is; a request over 3 s drops it. The service reports its latency | The alternative is a copy that is behind |
| A connection flaps | Each loss pauses writes. After three in ten minutes the peer is left out for ten more | A VM that runs on one copy beats one that stutters |
| A read fails on this machine's disk | Read from the peer if it is current, and reported | |
| A write or flush fails on this machine's disk | Not answered and not tried again; the VM is paused and `vm-ha` moves it to the other copy | Going on would leave this copy behind as holder, and a second flush would say yes to lost data |
| A write or flush fails on the second machine's disk | It is dropped, and its copy is made again from the start | As above |
| The data partition fills | Cannot come from a guest: full lengths are promised within the quota (0021) | |
| The two copies differ without anyone knowing (a disk returns wrong data) | Found by the periodic compare below, which cannot say which is right | Open question |

## Security

Runs as its own user, no capabilities, seccomp, Landlock limited to its state
directory and sockets (S6). No device-mapper, no loop devices, no io_uring.

- **Ports.** One TCP port (S7), open on the cluster interface of machines that
  carry the plugin. Outbound for its uid: that port, and Felix (S18).
- **A keeper checks its caller:** the certificate's machine must be the
  volume's holder in the record at that epoch. For an epoch it has not seen,
  the keeper reads the record itself, and refuses if it cannot. So an invented
  high epoch (T78) does not work here.
- **NBD from QEMU is hostile input** (T95): QEMU parses what the guest sends,
  and may be taken over by it. The parser is small, bounded and fuzzed.
- **What a break-in reaches.** One service holds every replicated volume on
  its machine, both those it serves and those it keeps, as `storage-local`
  does for its own.
- **A second machine is trusted like the first** (T92). It can read the disk
  and spoil its copy.
- **At rest**, both files are as the data partition is: plaintext until S16.

It answers T75, T78 and T90 for its volumes, and adds T92 to T95 to the
[threat model](../threat-model.md#workloads-guests-and-plugins-sharing-a-machine).

## Test plan

| What | Where |
|---|---|
| V1, V2, V3, V5, V8, V10: the model of the record protocol, and with each rule left out | CI, on every change to the protocol. A first version is in `experiments/`; the product's belongs beside felixd's TLA modules, with a third copy added |
| V10: cut off the VM's machine, start the VM on the other, let the first copy catch up, then restart the first machine's service with its old QEMU still waiting | The plugin conformance suite |
| V11: a disk that fails one write-back, on each machine, through an injected `fsync` error | CI |
| V1, V2, V4, V6, V7: random power loss, freezes, partitions and log outages under load, the promise checked after each and the files compared at the end | A short run in CI on every change, a long one nightly. Each rule has a switch that turns it off and must make the test fail |
| V3 as S26's frozen-holder test | The plugin conformance suite |
| V9 and the port | The image checks and the boot test, as for any service |
| Failover, loss of the second machine, a restarted service, live migration, with a guest that checks its own flushed records | Three machines in CI, with #333's kill test |
| The NBD and peer parsers | Fuzzed |
| Latency and throughput against `storage-local`, and Felix's p99 during a rebuild (N4) | Real machines with NVMe and 10 Gbit/s. No released profile carries the plugin before this is done |

### As built: the kill tests

`scripts/replicated_kill_test.py` runs the service's own parts for two
machines on one host (`nl-replicated-trial`, built with the driver crate's
`trial` feature: the copies, the keepers over TLS with the test
certificates, the disks offered to the VM driver, catching up), with
volume-copies' record rules (`Record::ask`) in a stand-in record process in
place of the log. A load writes numbered 4 KiB blocks with 32 in flight and
logs every answer. Each round does one of:

| Round | What happens to node-a, the VM's machine, under load | What is checked |
|---|---|---|
| kill | Its service is killed (`kill -9`), as losing power takes it; the VM starts on node-b | Every write node-a answered is on node-b's disk |
| freeze | Its service is stopped (`SIGSTOP`), the VM starts on node-b and writes there, then node-a runs on with its old VM still writing | node-b's answered writes are there; every write node-a answered, even after it woke, is on node-b's disk unless node-b wrote that block since; none of node-a's unanswered late writes is there |
| cut | The network between the copies is cut both ways | node-a drops node-b's copy and keeps answering alone; the VM can't start on node-b while its copy is behind; once the network is back node-b's copy is caught up and added; then node-a is killed and every write it answered is on node-b's disk |

CI runs one round of each on every change to the service, its library or
the record (about two minutes with the build), and the daily run ten.
Two bugs put in on purpose were caught: a holder that answers a write
without sending it to the other copy (every block lost in the kill round),
and a keeper whose gate lets in writes at an old epoch (node-a's late
writes over node-b's in the freeze round). Not covered yet: a power cut
that loses what a copy hadn't flushed (the trial's copies are files on one
kernel), a guest's own file system, three machines, and a switch for each
rule in CI.

## What it needs first

1. `ninelives:volume/provider@1` with `shared` as three values and `hosts`,
   as in [plugins.md](../plugins.md#kinds-and-interfaces).
2. The volume store (#327), with the gate of V3 in it.
3. The driver runtime and QEMU attach (#264), with an NBD socket path among
   what a VM's slot may reach (#345).
4. System control programs that workers cannot forge (#273).

Then, in order: the service with two fixed copies and catching up; the
controller with open, drop and add; `vm-ha` choosing from `hosts` (#333);
placing, rebuilding and draining; standby for live migration (#337).

## Decided

- **How a VM's disk outlives a restart of the service.** QEMU in the #345
  jail makes no socket, so it can't connect again by itself, and the
  doc's `reconnect-delay` on a path is out. Three ways were tried against
  QEMU 8.2 (Debian's pin is 10.0; QEMU's NBD client and block layer did not
  change in what matters here), with a guest that writes numbered sectors in
  a loop and the server killed under it:
  - *A new descriptor over QMP* (`getfd`, `blockdev-add`, `blockdev-reopen`
    of the raw node onto it): refused. QEMU flushes the old node first, and a
    flush on a lost connection fails, so the swap never happens. An NBD node
    over a descriptor can't connect again by itself either.
  - *A relay that QEMU's connection goes through*: 100 kills of the server
    in one run of 60,000 writes; the guest finished without an error, and
    every write it was told was made was on disk. This is the way taken:
    `nl-disk-relay` ([relay](#the-disk-relay)).
  - *A path in the jail* (socket and connect for QEMU): not taken, since it
    loosens #345, which the other way doesn't need.
  With any of them a disk is also marked `werror=stop,rerror=stop`, so a lost
  connection that can't be carried over pauses the VM (status `io-error`)
  rather than failing a guest's write: tried with the relay out of the way,
  the guest paused and nothing it was told was written was missing.

### The disk relay

`nl-disk-relay` is a program of its own on a machine that runs VMs, between
the VM driver and the service, so that neither one's restart reaches a guest.
It takes the VM driver's requests in the service's own form (`open`,
`close`), passes each on as its own uid, and offers each disk on a socket of
its own for that start, to the uid the VM driver names. QEMU's connection
ends in the relay; the relay's ends in the service. When the service's side
is lost, the relay connects again (asking the service to `open` the volume
again if its socket is gone, which a restarted service answers at a higher
epoch) and sends every request not yet answered once more, in order. That is
safe because the service answers in order, so what is unanswered is always
the last requests sent; because a read, a write or a write of zeroes leaves
the same bytes however often it is applied; and because the relay gives QEMU
a reply only once it has all of it. A volume that is over here (another
start or holder, or not current) ends QEMU's connection, and the VM pauses.

- **Which certificate the peer link uses.** A kind and a root of its own,
  since none of the join's six fits
  ([0029](../decisions/0029-storage-peer-certificates.md)). The join and the
  issuer make it for workers, and the plugin's `link` module carries a
  session over it: TLS 1.3, the storage root alone on both sides, the
  keeper's name checked by the holder, and the caller's checked against the
  record's holder at the hello's epoch.

## Open questions

- **3 s, 15 minutes and the copying cap.** Starting points, set by the
  measurements in the test plan.
- **Whether to note written regions on disk**, so that a crash of the VM's
  machine needs no full compare. It costs a synced write the first time a
  region is written after it was quiet. Left out until a compare is shown to
  take too long: at 1 GB/s, 1 TiB of data takes about 18 minutes, on one copy.
- **A periodic compare of copies that are in step.** Cheap to add, since the
  compare exists. With two copies and no checksums it can report a difference
  but not repair it.
- **vhost-user-blk instead of NBD**, for speed. It gives the service the
  guest's memory, so it needs its own look at T86.
- **What a start is made from**: the VM's lease epoch, if leases turn out to be
  per volume or VM, or else the controller's own count of placements. #264
  measures that. A count of opens alone, which the prototype used, is not
  enough (V10).
