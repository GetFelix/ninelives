# nl-ops: machine operations on the log

The service on each machine that turns an admitted reboot or power-off
request into a byte on the init's request FIFO
([0014](../decisions/0014-mission-control-manages-machines.md)). Tracked in
[#325](https://github.com/GetFelix/ninelives/issues/325).

Status: designed here. The request's text, the checks, the journal and the
write to the FIFO are built in [`ops/`](../../ops/), tested against files
and a FIFO in a temporary directory. Nothing feeds it requests yet: reading
admission's decisions waits on admission deciding `node.*` requests (Open
questions), and no image runs it.

**What changes with admission's typed requests**
([0031](../decisions/0031-one-intake.md)). There is no `sys.nodeops`. `nl-ops`
reads admission's decisions and nothing else, and an accepted
`ninelives:node/reboot@1` or `poweroff@1` for this machine is what this page calls
a request with its answer: the key is the machine, the body has the boot id and the
deadline, who asked is what the broker recorded, and the decision's offset takes
the place of the request id. The checks, the journal and the FIFO stay. The rest
of this page describes the text form that is built, until the code changes.

## What it does

`nl-ops` reads `sys.nodeops`, keeps the requests that name its own machine
and its current boot, and for each one whose deadline has not passed and
whose admission answer is an accept, records the request id in its journal,
syncs the journal, and then writes `r` (reboot) or `p` (power off) to
`/run/ninelives/init/request`. The init then stops the machine as it would
for the power button ([init.md](init.md#signals-and-stop-requests)). A request is
acted on at most once per boot.

## What it does not do

- It never decides who may. Admission decides, against the `node.reboot` and
  `node.poweroff` grants; `nl-ops` only checks that admission's accept for
  that request, every field of it, is on the log. The request's `by` field is shown in its
  log and nowhere relied on.
- It does no other operation. Drains are felixd's (`drains` cache); power
  on, hard power off and reimage are the BMC or hypervisor driver's under
  [0013](../decisions/0013-actuation-contract.md). A request of any other
  kind is ignored.
- It publishes nothing. Its credentials grant subscribe on `sys.nodeops` and
  on admission's answers and nothing else (0014). What it did shows as the
  machine's new boot id in its node facts, and in the init's log.
- It never signals PID 1, runs a program, or holds a capability. The FIFO
  is its only way to the init.
- It does not retry. A request it could not act on (the FIFO was not
  there, the journal could not be synced) is logged and dropped; the person
  sends a new one.

## Interfaces

**The request**, one record on `sys.nodeops`, as text. Every line is
`key value` with one space; the lines come in this order, each exactly once,
each ending in `\n`, and nothing else is in the record:

```
ninelives:node/op@1
kind reboot
machine core-2
boot 2c91a4d8-0e71-4f0a-9b55-3a1d6c0e8f21
deadline 1798062300
request 6f1e0c3a9b2d4e5f8a7b6c5d4e3f2a1b
by gabriel@getfelix.dev
```

- `kind`: `reboot` or `poweroff`. The other kinds 0014 puts on this stream
  (`power`, `reimage`) are the driver's, and `nl-ops` ignores them.
- `machine`: the node id, one lowercase label as the join checks it (1 to
  63 of `a-z0-9-`, no `-` at either end).
- `boot`: the kernel's boot id for the boot the request is for, as
  `/proc/sys/kernel/random/boot_id` prints it (36 lowercase characters,
  dashes at 8, 13, 18 and 23). The init reports it in its records, and
  mission control reads it from node facts.
- `deadline`: Unix seconds, decimal, no sign or leading zero.
- `request`: 32 lowercase hex digits, chosen by the sender at random.
- `by`: who sent it, 1 to 256 printable ASCII bytes. Shown, never trusted.

The text is canonical: a record that does not encode back to the same bytes
(a second space, `+5`, `05`, upper-case hex, a carriage return) is ignored.
A record over 1 KiB is ignored unread.

**Admission's answer** for a request: the request's whole text and accept or
refuse. An answer counts only for the request it quotes, byte for byte. The
id alone would not do: the sender picks it, so someone allowed to reboot one
machine could have that accepted and send the same id again to power off
another. Read from wherever admission writes its answers for `sys.nodeops`. That place is
not settled (Open questions); the code takes the answer as a value.

**Its boot id**: read once at start from `/proc/sys/kernel/random/boot_id`.

**The clock**: `CLOCK_REALTIME`, compared with `deadline`. `nl-ops` starts
after the time service, in the same phase as felixd.

**The journal**: `$DATA/ops/acted`, owned by `nl-ops`, mode 0600. One line
per acted request, `<boot> <request> <kind>\n`, in the record's own
spellings. On start, a journal whose lines name another boot is replaced by
an empty one (written to `acted.new`, synced, renamed, directory synced), so
it only ever holds this boot's requests. A last line a crash cut before its
newline was never synced, so its byte was never written; it is dropped the
same way. Any other line in no journal's form stops `nl-ops` from acting
until the file is removed. It holds at most 64 lines; a full journal refuses
to act.

**The FIFO**: `/run/ninelives/init/request`, the init's, group `nl-stop`,
mode 0620 ([init.md](init.md#signals-and-stop-requests)). Opened write-only,
non-blocking, close-on-exec, for each request, written one byte, closed.

**Its log**: one line on stdout per request it decides on, in the init's
record form: the request id, kind, machine, boot, `by`, and `acted` or the
reason it did not act. The init keeps it with every service's output.

## Invariants

- **O1.** `nl-ops` writes to the FIFO only for a request that names this
  machine, this boot, a deadline not yet passed, and whose admission answer
  is an accept that quotes that same request.
- **O2.** No request id is written to the FIFO twice in one boot, across
  restarts of `nl-ops`: the id is in the synced journal before the byte is
  written.
- **O3.** A request whose deadline is more than 900 s after the time it is
  read is ignored, so a request planted for later cannot sit on the log
  waiting for its moment. Mission control's requests carry 300 s.
- **O4.** A record that is not canonical, is over 1 KiB, or has another
  kind, is ignored, and nothing about it reaches the journal or the FIFO.
- **O5.** The only bytes `nl-ops` ever writes to the FIFO are `r` and `p`,
  one per write.

## Failure modes

- **The FIFO is missing or has no reader** (`ENOENT`, `ENXIO`). The init
  always holds it open for reading, so this means the init is not running
  as designed. Logged, not retried: the request id is already in the
  journal, so the request is spent, and the person sends a new one if the
  machine is still up.
- **The journal cannot be written or synced** (disk full, I/O error).
  Nothing is written to the FIFO. Acting without the journal could repeat
  a reboot after an `nl-ops` restart, so the request is dropped and logged.
  The journal then records nothing more until it is opened again, which
  drops the part of a line the failure may have left: `nl-ops` exits, and
  the init restarts it.
- **The disk stalls while the journal is synced.** The deadline is checked
  again after the sync. Past it, nothing is written to the FIFO: the machine
  does not stop long after the person gave up on the request.
- **Power is cut between the journal's sync and the byte.** The request is
  spent and the machine did not stop. After the power comes back the boot
  id is new, so the request can never match again; the person sees the new
  boot in node facts.
- **`nl-ops` crashes or is restarted.** It reads the journal again before
  acting on anything, so a request it already acted on is not acted on
  again (O2). The init restarts it as any service.
- **The clock is wrong.** A slow clock lets a request act up to the skew
  after its deadline; a fast one ignores fresh requests. Both are bounded by
  the time service's own checks (S15), and neither lets a request act on
  another boot.
- **Two requests in one boot**, reboot then power off. Both are acted on if
  both are admitted. The init changes only the final action during a
  shutdown that has started ([init.md](init.md#signals-and-stop-requests)).
- **The log floods `sys.nodeops`.** `nl-ops` reads every record, and parses
  at most 1 KiB of each. Admission's grants limit who can write the stream.

## Security

`nl-ops` runs as its own uid, gid `nl-ops` with the supplementary group
`nl-stop` (901), no capabilities, under its own seccomp profile and Landlock
rules: read its credential directory and `/proc/sys/kernel/random/boot_id`,
write `$DATA/ops`, and write the FIFO. Outbound it reaches only the
cluster's Felix ports (S18); it listens on nothing (S7). It runs on every
role (S6, S24).

It trusts the log for what was asked and admission's answer for whether it
may be done, as felixd does for workloads. It trusts nothing in the request
beyond the fields it checks. Holding `nl-stop` lets a compromised `nl-ops`
reboot or power off its own machine and nothing more: the FIFO takes two
bytes, both stops. That is a denial, and the reason 0014 keeps this power
out of felixd, whose workload runtime is the larger target.

Threats: T76 (a forged request acts only with admission's accept for that
same request on the log, not one that borrows an accepted id) and T77 (a request for another machine or another boot is
ignored, whoever wrote it). The init's stop path keeps its bound: no
process but the kernel, the init and `nl-stop`'s members can request a stop.

## Test plan

| Invariant or failure | Test | Where |
|---|---|---|
| O1 | Each check refused alone: another machine, another boot, a passed deadline, no answer, a refusal, an accept for the same id with any other field changed; and a request that passes all of them acts | unit (`ops/src/check/tests.rs`) |
| O2 | Act, open the journal again as a restarted `nl-ops`, offer the same request: it is not written. A journal from another boot is emptied on open, and a torn last line is dropped | unit, temporary directory |
| O3 | A deadline 901 s ahead is ignored, 900 s acts | unit |
| O4 | Every non-canonical spelling, every missing, extra or reordered line, a record over 1 KiB, `kind power` and `kind reimage` | unit, and a fuzz target in a later slice |
| O5 | The FIFO in a temporary directory reads back `r` or `p` and nothing else | unit |
| FIFO without a reader | `ENXIO` is returned and the journal still holds the id | unit |
| Journal cannot record | A full journal: nothing reaches the FIFO. A failed write: nothing more is recorded until it is opened again | unit |
| Disk stall | The deadline passes during the sync: nothing reaches the FIFO | unit |
| End to end | A test image's `nl-ops` acts on a request a test service writes, and the machine reboots once | qemu, once it is fed (Open questions) |

## Open questions

| Question | Proposal | Decides | Needed by |
|---|---|---|---|
| Admission deciding `node.*` | Settled by [0031](../decisions/0031-one-intake.md): typed requests on `sys.intake`, decided like every other. To be built ([#504](https://github.com/GetFelix/ninelives/issues/504)) | | Before `nl-ops` reads the log |
| `nl-ops`'s credentials | The join writes an `ops` credential directory per machine, its principal granted `stream.subscribe` on admission's decisions only | [join.md](join.md), [#73](https://github.com/GetFelix/ninelives/issues/73) | Before an image runs it |
| `init check` lets only `console` have gid 901 | Allow `nl-ops` too, by name, and no other | init | Before an image runs it |
