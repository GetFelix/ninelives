# VM backups

Backups of VM disks to S3-compatible object storage, with retention and
restore ([#336](https://github.com/GetFelix/ninelives/issues/336)): what lets
a VM come back after its machine is gone when its disks were local files
([0021](../decisions/0021-vm-disks-are-files.md)). plugins.md makes backups a
plugin of their own, `ninelives:vm-backup`, with a backup-target interface;
S3-compatible storage is its first target (decided 2026-12-23), which covers
MinIO, Ceph's object gateway and the cloud providers' stores with one
client. Snapshots come from `storage-local` (#336, part 1); which backups
to keep is `plugins/vm-backup`'s retention (part 2).

**Status:** design. Snapshots, retention, the controller's step and its workload are built; the rest below is not.

## What it does

On a schedule or on request, the plugin's controller asks for a backup of
a VM. The VM driver takes a snapshot of each of its disks, `nl-backup` on
that machine reads each snapshot, cuts it into 4 MiB chunks, encrypts and
uploads the chunks the repository does not already hold, then uploads an
encrypted manifest that lists them, and the backup is recorded on the log.
Unchanged chunks are not uploaded again, so every backup after the first
sends only what changed, though it still reads and hashes all the data the
disk holds. Retention prunes manifests by the policy, and a
collection pass deletes chunks no manifest names. A restore creates new
volumes, writes each chunk into them after checking it, and starts the VM
on any compute machine, which is the path back when a machine is lost.

## What it does not do

- Back up anything but VM disks: not a VM's memory, Felix's data or the
  machines themselves.
- Consistent backups of a running guest's filesystems. The first version
  backs up a stopped VM, or one whose disk writes QEMU has paused while the
  snapshot is taken; freezing filesystems through a guest agent comes later.
- Take a snapshot at once. A `storage-local` snapshot is a whole copy (0021),
  so the VM's writes wait for the data the disk holds to be copied: about
  100 seconds for 100 GB at 1 GB/s. The policy page says so next to the
  schedule. A shorter pause needs QEMU to copy blocks before they are
  overwritten ("Open questions").
- Replicate disks or keep a VM running through a machine's loss: that is the
  two-machine disk design (0022).
- Other targets than a bucket and an NFS share. The interface below lets
  another NineLives machine follow without changing the format.

## Interfaces

### The repository in the bucket

One repository per cluster, under a prefix the plugin's config names:

| Object | Holds |
|---|---|
| `<prefix>/config` | The repository's format version, chunk size and the fingerprint of its key, in plain text so a wrong key is reported before anything is decrypted |
| `<prefix>/chunks/<id[0:2]>/<id>` | One chunk, encrypted |
| `<prefix>/backups/<vm>/<backup>` | One backup's manifest, encrypted |

A **chunk** is 4 MiB of a disk at a 4 MiB-aligned offset, the last one
shorter. A chunk that is all zeros, or that lies in a hole of the snapshot,
is not stored: the manifest leaves its offset out and a restore leaves a
hole there. A chunk's **id** is HMAC-SHA256 of its bytes under a key
derived from the repository key, in hex, so equal chunks share one object
and the bucket's owner learns nothing from the ids. Each chunk object is
the chunk sealed with ChaCha20-Poly1305 under a second key derived from the
repository key, with its id as associated data, so one chunk cannot stand
in for another. The nonce is the first 12 bytes of the id: the same chunk
always seals to the same object, so an upload repeated after a crash writes
the same bytes, and two different chunks share a nonce only if their ids
collide in 96 bits. The cryptography is ring's, the library the join and
the issuer already carry, as rustls will be for the S3 connection.

A **manifest** names the VM, the backup's id and time (the log's), the VM's
spec as it was, and for each disk its serial, length and the (offset, chunk
id) pairs of its stored chunks. It is sealed the same way, with its own
object key as associated data and a random nonce. It is uploaded last, so
a backup that stops part way leaves chunks and no manifest.

A manifest is at most 64 MiB, about 2.7 TiB of a VM's data that is not
zeros. A backup that would pass it is refused while it runs: written, it
could not be read back, and it would stop every collection. Splitting a
manifest over several objects would lift this and needs a new format.

### Keys and credentials

**Decided 2026-12-25** ([vm-images.md](vm-images.md)): `nl-links`, on the
storage machines, is the one service that holds the bucket's key, for
backups and images alike. It signs a link for each request (SigV4's query
form, 15 minutes) and sends it sealed to the asker over Felix, so no
machine that runs VMs holds a bucket key.

The repository key (32 bytes) is `nl-links`'s too. It is one of the cluster's
stored credentials ([0034](../decisions/0034-credentials-are-sealed-to-the-core-machines.md)):
`backup-key`, for the target `{"cluster": "backup-key"}`, drawn on a core
machine with `fx credential make backup-key --for cluster=backup-key`. A
repository is of one key, so of several versions `nl-links` takes the oldest
that isn't ended. A cluster without one takes no backup, and each step says
why.

**As built: a step's links.** `nl-backup` has no connection to Felix, and
`storage-local`, which has it do the step, has no way out to the bucket. So a
step comes with one more descriptor (`--links-fd`), one end of a pair of
sockets, and asks there:

1. `nl-backup` sends an ask: an id, a key made for this ask alone, and what it
   needs, up to 100 things. Each is named by what it is (`config`, a chunk by its
   id, a manifest by its VM and backup, a page of a list), never by a key of
   the bucket.
2. `storage-local` puts in front which machine this is, by which joining, and
   the step or the new volume it is for, and appends it to
   `plg.vm-backup.links.ask`, which is kept for an hour. It asks up to six times
   if no answer comes in 20 seconds.
3. `nl-links` believes none of that. The broker says who published the record,
   and that has to be `storage-local`'s service on the machine it names. The
   step has to be in vm-backup's `desired` view, with the go, for that machine
   and with its deadline ahead, or the volume in vm-placement's, on that machine
   and made from a backup. And the step has to need what is asked:

   | Step | What it gets |
   |---|---|
   | Each | A read of `config` |
   | A backup | A look at any chunk and a write of it, `config` if there is none, and its own manifest |
   | A prune | The delete of the manifests it names |
   | A collection | The lists, a read of each manifest, and the delete of chunks |
   | A volume from a backup | A read of that backup's manifest, and of chunks |

   Every write is signed with `If-None-Match: *`, so nothing that is there is
   written over.
4. The answer goes to `plg.vm-backup.links.reply`, in memory and kept for a
   minute, sealed to the ask's key as an image's is. `storage-local` hands it
   on and can't read it.

The repository key comes in the same sealed answer as the link for `config`,
which is every step's first, and where the repository is comes with that link.
`nl-backup` has the key in memory until the step ends. A refusal is one word, and
the step's reason has it: `machine`, `step`, `key` (there is no `backup-key`),
`malformed` or `failed`.

What a machine that is taken over gets by this: the key, once a step of a VM on it
runs, and then the chunks it knows the ids of. It gets no list, no other VM's
manifest, so no ids, and nothing to delete.

Losing the repository key loses every backup. Mission control is to show its
fingerprint. The key is sealed to the operator's recovery key as each stored
credential is, but the command that opens one with it isn't built
([credentials.md](credentials.md)), so until then a cluster that is lost takes
its backups with it.

### Services and steps

| Part | Where | Does |
|---|---|---|
| Controller | felixd, deterministic | Schedules backups per policy, asks for them, plans retention ([retention](../../plugins/vm-backup/)), asks for prunes and collections, plans restores |
| `nl-backup` | Each compute machine, its own user, no capabilities | Reads a snapshot from a descriptor `storage-local` passes it, uploads chunks and the manifest; for a restore, writes chunks into a descriptor of a new volume; fetches VM images ([vm-images.md](vm-images.md)); outbound only to the S3 endpoint (S18), by links from `nl-links`, holding no bucket key |
| `nl-links` | Storage machines, its own user, no capabilities | Holds the bucket's key and signs links for backups and images; Felix only |
| VM driver | `ninelives:vm-qemu` | Stops or pauses the VM's disk writes for the snapshot, then resumes |
| `storage-local` | Its store | Takes and deletes the snapshot; creates the restore's volumes; passes descriptors |

Each step is a driver step under 0013: fenced, keyed, with an outcome on
the action log. A backup's record on the log (VM, backup id, time, manifest
key, bytes uploaded) is what retention plans over and what `fx why` shows.

#### `nl-backup`'s socket

`storage-local` holds the descriptors and has no way out of the machine, and
`nl-backup` is the other way round. So neither starts the other: `nl-backup serve` reads a socket, `/run/ninelives/backup/steps`, and does a step for
each message, at most four at a time.

- The caller sends the step's command line in one datagram, with descriptors beside it: first
  one end of a socket pair, where the answer goes, then the step's own. Those are
  3, 4 and so on, in the order they were sent. `--config` is `nl-backup`'s own and is refused.
- The answer is the status that the step's process would have exited with, and its output.
- It serves one user, `storage-local`'s, by the uid that the kernel puts on each message, and drops
  anybody else's.
- It never listens or accepts, and its seccomp profile has neither call. It has TCP sockets, for the
  bucket, and `listen` on one that isn't bound opens a port that Landlock doesn't see
  ([init.md](init.md), "Service profiles").

**Without a config** (`serve` with no `--config`, as the compute image runs it) it has the
bucket by links alone: a step on the repository asks for its own ("Keys and credentials"), and
an image comes from the bucket its link names, over TLS to the public certificate authorities, which are compiled in, or to the CAs in
a file given with `--ca`. So a machine isn't told where the bucket is, and a bucket that moves
is followed with the next link. The packet filter limits what it reaches by port and not by
address ([firewall.md](firewall.md)), so a link is as good a word on that as a config: whoever
could forge one gets a GET sent from the machine to a host whose certificate is good, and sees
nothing of it, and its bytes are no image. With a config, the config's repository is used and `--links-fd` isn't. A bucket on
another port than 443, or with a CA of its own, isn't reached from the image yet, and neither is
an NFS share.

A step that ends without an answer says nothing about the step, which is then looked for in the
bucket (`has`) or done again. A caller that goes away doesn't stop its step: that ends by its own
`--timeout`.

### The controller

`plugins/vm-backup`'s `controller` is the step, over the log's time alone
(each input's append time), so a replay asks for the same steps.

| Input | |
|---|---|
| A VM's schedule, or its removal | How often (at least an hour) and the retention policy. A schedule that keeps nothing is not taken |
| A backup asked for now | Goes as soon as nothing keeps it back |
| The machine a VM is on | From the placement controller; a backup runs there |
| `nl-backup`'s start report | A report for a step that is not live (given up, or never asked) is refused |
| A step's outcome | Backed up, pruned, collected, failed, or unknown |
| Anything else | Only its time, so a schedule falls due |

It asks for a backup once a VM's last try is a schedule's length old; for
prunes after each backup, as retention plans; and for a collection a week
after the last one (or the first backup), on the first-named machine. A
collection that fails, or never starts, is due again a day later on the next
machine, and backups run in between, so a dead machine or a bucket that
refuses deletes never stops them. A backup's id is its step's name and its
time is its start report's on the log, which `nl-backup` writes in the
manifest, so no machine's clock decides what retention prunes. A backup whose
outcome comes after the controller let it go is still recorded.

### As built: the controller's workload

The controller runs as the felixd workload `vm-backup` in `system`
([`system/controllers/vm-backup`](../../system/controllers/vm-backup/)), and
`plugins/vm-backup`'s `workload` is what it reads and writes.

| Request | Key | Body | Grant on the key |
|---|---|---|---|
| `ninelives:backup/schedule@1` | The VM | `{"every_s": 86400, "keep": {"last": 7, "daily": 7, "weekly": 4, "monthly": 6}}`, or `{"off": true}` | `vm.backup` |
| `ninelives:backup/now@1` | The VM | `{}` | `vm.backup` |

`every_s` is an hour to a year, and each count is at most 1,000. A schedule
belongs to the VM's name: taking it away, or deleting the VM, keeps the
backups there are, and a backup or prune runs only while the VM is on a
machine. `plugins/vm-backup`'s `body` reads both bodies, for admission and
for the controller alike.

It reads admission's decisions, `vm/<name>` in vm-placement's output for the
machine each VM is on, and `obs.vm-backup`, the backup drivers' events. A
driver first says what its machine is, as the status of its claim
`vm-backup.host.<host>` with the machine's incarnation; its events count
only from the principal that gives (0009), and a step's only from the
machine it was asked of, under the newest claim epoch heard. The steps run
in storage-local's program on each machine, which holds the snapshots, so
that principal is storage-local's service's. It writes:

| Output | Key | Value |
|---|---|---|
| `desired` | `vm-backup.host.<host>` | `{"format": 1, "steps": [...]}`, the steps that machine's driver runs |
| `desired` | `vm-backup.step.<step>` | `{"format": 1, "host", "what", "deadline_s"}`; `what` is `{"kind": "back_up", "vm", "backup"}`, `{"kind": "prune", "vm", "backups"}` or `{"kind": "collect"}`. Once its start report is taken it is written again with `"go": true` and `started_s`, the report's time on the log |
| `out` | `backup/<vm>/<backup>` | `{"format": 1, "vm", "backup", "time"}`, taken out once pruned |
| `out` | `schedule/<vm>` | The schedule, taken out with it |
| `out` | `missed/<vm>` | `{"format": 1, "vm", "backup", "at_s", "why"}`: the VM's last backup was not taken, with the machine's reason or that it never started or never said how it ended. Taken out once a backup is taken, or with the VM. `fx backup list` shows it |
| `answers` | The request's offset | `{"format": 1, "request", "vm", "outcome"}`: `scheduled`, `unscheduled`, `asked`, `no_vm` (a backup now of a VM on no machine), `too_many` (past 8,192 schedules) or `invalid` |

A step's driver reports its status `started`, and sends nothing to the
bucket until its entry says `go`: no `go`, or the step off its machine's
list, means that it does not begin. A backup's time is `started_s`. It ends with `backed_up`, `pruned`, `collected`, `failed`
(with a `reason`) or `unknown`. A step leaves its machine's list once it
ended, or once nothing of it can still be running. One record asks for at
most 100 steps and lets go of at most 100, and a prune names at most 500
backups; the next record, or the next prune, takes the rest. A backup let go
of without an outcome waits a week for it. The driver that runs the
steps on each machine (the snapshot, the pause, `nl-backup` with its
descriptors) and restore are not built yet.

### As built: the steps on a machine

Each machine's storage-local program runs the steps
([`plugins/storage-local-driver`](../../plugins/storage-local-driver/)'s
`backup`), beside its volumes and on the same store, since only the store
takes a snapshot and hands out its descriptor (B6). It is a second plugin
of the same host loop, `vm-backup`: it claims `<host>.vm-backup`, follows
`vm-backup.host.<host>` in vm-backup's view, and holds each step's claim
while it runs. `nl-backup` does the work over the socket it serves, so the
program starts no process and holds none of the bucket's secrets.

1. A step's status says `started`, and nothing more happens until the
   controller writes its entry again with `go`.
2. A backup takes a snapshot of every volume of the VM on this machine (its
   owner is the VM), only while none of them is attached: until the pause of
   0033 is measured and built, only a stopped VM is backed up, and a running
   one fails with that reason. `nl-backup back-up` gets the snapshots'
   descriptors, each disk's serial being its volume's id, a spec that lists
   the disks and their lengths, and the go's `started_s` as the backup's
   time. The snapshots are deleted whatever came of it. A prune runs
   `delete` for each backup it names; a collection runs `collect`.
3. Its status says how it ended: `backed_up`, `pruned`, `collected`, or
   `failed` with `nl-backup`'s reason. What a step did is kept in a file per
   step on the machine, so a restart neither runs it twice nor forgets that
   it began. One under way when the program stopped ends `unknown`, and the
   controller waits out its deadline: `nl-backup` may finish it unseen.
4. Off the list, its file and any snapshot of its name go, and its claim
   is let go of.

What the machine's storage-local service needs beside its own rights: the
claims and observed entries of plugin `vm-backup` in the driver caches, read
of vm-backup's `desired` view in `system`, and publish on `obs.vm-backup`.
Not built yet: the spec of the VM itself (its CPUs, memory and cards) in the
backup, and restore.

### Retention and collection

The controller plans which backups to keep with the policy's `last`,
`daily`, `weekly` and `monthly` counts and asks `nl-backup` to delete the
pruned manifests. A collection lists every manifest, reads the chunk ids
they name, and deletes chunks no manifest names and that are older than 48
hours by the bucket's own clock, so a backup tried again after a failure
finds the chunks it already sent.

**A collection never runs beside a backup.** The age alone does not protect
one: a backup skips a chunk the bucket already holds, and that chunk may be
months old and named by nothing since its last backup was pruned. A
collection that had listed the manifests before the new one arrived would
delete it, and the new backup would be recorded with a chunk missing. S3
has no lock and not every store a conditional delete, so the controller
keeps the two apart for the whole repository:

- Backups run beside each other. A due collection goes first: no new backup
  starts, and the collection waits for the running ones to end.
- `nl-backup` reports that it is starting a step, and makes its first
  request to the bucket only once the log holds that report. A report that
  comes after the controller gave the step up is refused, so a step
  delivered late does nothing.
- Every backup and every collection has a deadline (24 hours and 1 hour).
  `nl-backup` measures it on its own monotonic clock from before it sent
  that report, starts no request after it, and gives each request a time
  limit of 5 minutes. A backup past its deadline uploads no
  manifest; a collection past it deletes nothing more, and the next one
  goes on from there.
- When the outcome is `unknown`, because the machine went away, the
  controller waits until the deadline and 10 minutes have passed since the
  report on the log before it starts the other kind. A lease alone would
  not do: the bucket does not check a fence, so a holder that lost its
  lease could still delete.

### Restore

A restore names a backup and a target: the same VM, which is stopped and
gets new volumes in place of its old ones, or a new VM. Before it runs,
mission control shows what changes: the backup's time, each disk's length,
and the spec differences from the VM as it is now. `nl-backup` checks every
chunk's id against its bytes after decrypting and before writing; a missing
or altered chunk stops the restore and names the chunk, and the new volumes
are deleted.

**As built: a volume from one disk of a backup.** A restore always makes a
new volume and never writes over one (#336). It is `volume/create@1` with
`"backup": {"vm", "id", "disk"}` in place of `image`, `disk` being the disk's
place in the backup (plan-request-shapes.md, "Restore from a backup"), so
placement and room are a create's. A VM comes back by restoring each of its
disks so and making a VM that names the new volumes; restoring in place is
a stop, a delete that keeps the volumes, and a create with the restored
ones. On the machine the volume's entry names the backup, and
`storage-local`:

1. begins a file of the entry's length out of the store's sight
   (`.<volume>.restore`), refused if the volume exists or there is no room;
2. has `nl-backup restore --vm VM --backup ID --into N=FD` write the disk
   into it, each chunk checked against its id (B3), refused when the disk is
   longer than the volume (a longer volume reads as zeros past the disk);
3. makes that file the volume with the create step (`CreateRestored`), which
   flushes it and looks again at its length and the room.

A restore that fails removes its file, and the volume's status says why
(`its backup: chunk … missing or altered`, `no such backup`, …); it is tried
again 10 minutes later, until somebody deletes the volume. A file left by a
restore that stopped with the program goes at its next start. Not yet: the
backup's record does not carry each disk's length, so a client sizing the
volume reads the error or the backup's manifest.

It needs `volume.create` on each new volume and `vm.backup` on the backed-up
VM (vm-placement.md, "A volume's life").

### As built: a repository on an NFS share

In place of a bucket, a machine's config can name an NFS share (#586),
for a home lab or a small company whose backups go to a NAS:

```text
nfs-address 10.0.0.5
nfs-path /volume1/backups
nfs-user 1109
prefix cluster-a
repository-key-file /var/lib/ninelives/credentials/nl-backup/repository-key
```

`nfs-user` and `nfs-group` are the numbers the box is told it is (0 when left
out); NFS believes them, so the share should be open to the machines alone.
The bucket's lines stay for an image's fetch; the two S3 key files may be left
out. nl-backup speaks NFS version 3 itself, with storage-box's client (no
mount, no kernel client, no root), and is built with the feature `share` for
it.

The format, the keys and the steps are the bucket's. A key's parts before its
last are folders. An object is written whole under a name of its own in
`<prefix>/tmp`, flushed with the box, and then given its key: by a hard link,
which the box refuses if something has the key, where the bucket has a put
with `If-None-Match`; or by a rename over it, where the bucket has a put. A
reader never sees half an object. A first name left by a step that died is
deleted when nl-backup opens the share a day later. A listing's times and its
clock are the box's: the clock is a file in `tmp` that nl-backup has the box
mark as changed now. A box that restarts during a write, or drops the
connection, is asked again once on a new connection.

Tests: the objects and a back up, restore and collection on nfs-ganesha
(`share::tests`, in CI as root); the share holds sealed chunks only. Not yet:
the config's lines from the cluster (who writes the machine's config), and a
second target beside the first.

## Invariants

- **B1.** Nothing reaches the bucket unencrypted except `config`.
- **B2.** A manifest is uploaded only after every chunk it names is.
- **B3.** A restore writes no chunk whose id does not match its bytes, and
  leaves no volume behind when it fails.
- **B4.** A collection deletes no chunk named by any manifest, and no chunk
  younger than 48 hours.
- **B5.** A policy that keeps nothing is refused (retention's own check).
- **B6.** `nl-backup` opens no volume or snapshot by path; it gets
  descriptors from `storage-local`.
- **B7.** No collection's delete overlaps a backup, from the backup's first
  look at the bucket to its manifest, whatever became of the machine that
  ran either.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| S3 unreachable or refusing | The backup step's outcome is a failure, which `fx backup list` shows with its reason until a backup is taken; the snapshot is deleted; the next schedule tries again | Nothing half-written counts as a backup (B2) |
| A backup stops part way | Chunks without a manifest; collection removes them after 48 hours | Room on S3 for two days |
| The machine is lost mid-backup | The same, from the controller's view: an intent with no outcome resolves `unknown`, then a new attempt | Driver semantics (0013) |
| A chunk is missing or altered in the bucket | Restore stops and names it (B3); other backups that do not name it still restore | Content ids find it; nothing guesses |
| Wrong repository key | `config`'s fingerprint does not match; nothing is decrypted or written | Reported before any work |
| The repository key is lost | No backup can be read | Stated where the key is set; mission control shows its fingerprint |
| A collection's machine is cut off and keeps deleting | It stops at its deadline; no backup starts until that and 10 minutes have passed (B7) | Backups wait up to 70 minutes |
| A backup's machine is cut off and keeps uploading | It uploads no manifest after its deadline; no collection starts before | Collection waits up to a day; the bucket grows meanwhile |
| The pool has no room for the snapshot | The step fails before the VM's writes are paused, and says how much room is missing. A snapshot takes room for the disk's whole length (0021), so a pool more than half promised may not back up its largest disk | Shown on the VM and its policy; nothing is overcommitted to make a backup |

## Security

`nl-backup` runs as its own user with no capability, reaches the S3
endpoint only, and holds no key but the repository's, for as long as a step
runs. It reads volumes only through descriptors it is given, so it cannot read a
volume nobody asked it to back up. In the bucket it does what its step needs
and no more ("Keys and credentials"). A key per tenant is for later. The
bucket's owner sees object sizes,
counts and times, and nothing of their content or which chunks are equal
across clusters. A bucket owner who deletes or rolls back objects can deny
a restore but not change what it writes (B3). Object lock, so that a
compromised cluster cannot delete its own backups, is a later option of the
target.

Requirements and threats: S18 (outbound to the endpoint only), T90 (the
plugin reaches only volumes it is handed), and #333's restart elsewhere,
which restores from here when a volume's `hosts` leave it nowhere to start.

## Test plan

| Check | Where |
|---|---|
| Chunking of a sparse file: holes and zero chunks left out, offsets and the last short chunk right | Unit |
| Sealing and opening chunks and manifests; a chunk under another id, a flipped byte, the wrong key all refused | Unit |
| Backup then restore through an S3 server in the test (MinIO's binary, pinned): byte-identical volumes, holes kept | Integration |
| A second backup of a lightly changed disk uploads only the changed chunks | Integration |
| A backup killed before its manifest, then a collection: chunks kept inside 48 hours, removed after | Integration with a fake clock |
| A chunk whose last manifest was pruned more than 48 hours ago, used again by a new backup while a collection is due: the backup restores | Model of the controller and `nl-backup`, with a machine cut off at each step |
| A restore with a missing chunk fails, names it, and leaves no volume | Integration |
| A VM backed up on one machine, its machine removed, restored and booted on another | qemu, two machines (#336's done criterion) |

## Open questions

- Freezing guest filesystems for consistent backups of a running VM,
  through QEMU's guest agent.
- A shorter pause for a running VM: QEMU copying blocks before they are
  overwritten into the snapshot's file, and its dirty bitmaps to read only
  what changed.
- Object lock, and a second target beside the first (a bucket and a share, or
  another NineLives machine).
