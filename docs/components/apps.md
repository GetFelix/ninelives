# Apps

What runs from one library entry, as one directory: started whole, updated in
steps that are on the log, and gone back from where that loses nothing.
Decision: [0025](../decisions/0025-apps-are-directories.md).

**Status:** built, and not deployed. Starting, stopping and the steps of an update
are decided by [admission](admission.md#an-app). `apps` is a felixd workload in
[`system/controllers/apps`](../../system/controllers/). What an app is, what an update
changes (`app.rs`) and how one is carried out (`drive.rs`, `carry.rs`) are functions in
`library/`, which both use. An update can start new programs and stop those that are
gone. One that changes a program that runs is refused as `not_supported`: felixd takes
no request for that yet, and nothing makes the backup that a VM's change needs. The
service that `apps` [asks](#what-apps-asks-for) is `nl-apps`, in
[`system/apps-service`](../../system/apps-service/). It is in no image yet, so no update
moves on a cluster. `fx` reads the [paths](#paths).

## What it does

Admission accepts an app whole, in one decision with every program's spec
([library.md](library.md#requests)). From those decisions, and nothing else,
anyone can say what each app is: its entry, its version, its programs, and the
version it ran before.

A system program, `apps`, carries out updates. It reads admission's decisions, looks at
how the changed programs do, and asks for the next step. It also says when nothing is left
of an app's [copy](copies-and-undo.md), so that admission lets the copy's name go.

## What it does not do

- Keep a list of its own. The decisions are the list.
- Run anything. felixd runs workloads and `vm-placement` places VMs, each from
  its own item, and neither knows that apps exist.
- Hold a right to start things. It can only ask for what a person's accepted
  update already holds.

## Interfaces

### Paths

| Path | Is |
|---|---|
| `/app` | The apps that were started, and those that were stopped |
| `/app/receipts` | Its entry, its version, the version before, and its programs |
| `/app/receipts/desk` | The same as `/proc/receipts-desk`. A VM's is the same as `/vm/receipts-reader`. What is below it is what is below that path |

They are computed from the decisions, as `/proc` is, so nobody can bind them and
they can't be wrong.

### Starting and stopping

A start needs no steps. Its programs start together, and a program that reads
another's stream before anything is on it waits, as any reader does.

A stop gives every program the state `stopped`. Streams and volumes stay, and
starting the same entry again, under the app's name, goes on from them. A name
that a program ever had stays its app's: `web-db-x` can be read as `db-x` of the
app `web` or `x` of the app `web-db`, and whichever had it first keeps it. A name
that an update would start is the app's from its decision on, and is let go when
the update ends without having started it.

| Refused as | When |
|---|---|
| `exists` | The app is there and not stopped, or a program's name is another app's |
| `no_such`, `not_running` | There is no such app, or it is stopped |
| `another_entry` | The app is another entry. Its programs could not read these streams |
| `other_streams`, `another_kind` | A program would read or write other streams, keep another number of copies of them, or be a VM where it was a workload |
| `update_running` | An update is under way |
| `not_supported` | An update would change a program that runs. Not built yet |

An update needs the grant `app.update`, and for each program that comes or goes the grants
to start or stop it alone. Admission tries all of that when it accepts the update, so a
step isn't refused later for a grant that was missing from the start.

### What an update changes

The request holds the new version whole. Against what runs, each program is one
of these:

| | What happens |
|---|---|
| The same | Nothing. It isn't stopped |
| New | It starts |
| Gone | It stops. Its streams and volumes stay |
| Changed, a workload | The new module, settings or names take over at an input the holder picks and records. No record is lost or run twice |
| Changed, a VM | It is stopped, backed up, changed and started |

A workload's streams can't change under it, since what it did with them is on
its output. The labels that say which entry and version a program came from
don't count as a change, or every update would restart everything. The page shows
the table before anything is sent, from the same function admission uses.

### An update's steps

`apps` takes one app's update as a list, in this order:

1. **Change** each program that changes, in the order the entry lists them, and
   start the new ones. Order is for the person who reads along: a program that
   is ahead of another finds its records on the log later. A VM has a step
   before its own change: **stop it and back it up**. It stays stopped until it
   is changed, so nothing is written to it that the backup lacks. The page says
   beforehand that it is away for as long as its backup takes.
2. **Wait** until each of them runs and is healthy by the entry's own rule, for
   at most 10 minutes. `apps` looks every 10 seconds, and goes on when it found all of
   them healthy twice in a row. A program that starts and dies over and over can be up
   at any one look.
3. **Stop** the ones that are gone. Last, so that going back finds them running.

A step is a request on `sys.intake`:

```json
{"format": 2, "type": "ninelives:app/step@1", "key": "receipts",
 "body": {"update": 9120, "do": "change", "program": "receipts-desk"}}
```

`do` is `back-up`, `change`, `stop`, `back` or `end`, and `update` is the offset
of the accepted update. (`gone` is for a copy of which `vm-placement` wrote that it is over,
and then `update` is the request that made the copy.) Admission holds that update, so it checks that whoever asks has
the grant `app.step`, that this is the update under way, and that this is
its next step. It then decides the program's own item, with the person who asked
for the update as the requester. What acts on it, the projector or
`vm-placement`, sees the decision it always sees.

So an update's steps, who asked for it, and why it stopped are all on
`wl.admission.out`, and `fx why` reads them like anything else.

### What `apps` asks for

A felixd workload publishes on no stream but its own, and reads no cache. So a small
service on the same machine, `nl-apps`, does two things for `apps`, as felixd's
[executor services](https://github.com/GetFelix/felixd/blob/main/crates/service/README.md)
do:

| Effect | Holds | Answer |
|---|---|---|
| `ninelives:app/ask@0.1.0` | `{"n", "key", "body"}` of one step | `{"n", "at"}`: the offset the request got on `sys.intake` |
| `ninelives:app/look@0.1.0` | `{"n", "app", "entry", "version", "manifest", "programs": {"shop-search": {"is": "workload", "under": 9121}}}`: each changed program, a workload or a VM, and the request under which it is to run | `{"n", "found": {"shop-search": null}}` for a healthy one, or else why it isn't |

`n` is `apps`' own number for what it asked. felixd names the request that it answers by the
place of the step on the workload's merge log, and contract 0.5 gives a step the place of its
record on that record's own stream. So a workload that asks for effects can't tell from the
name what was answered.

The service writes the request's type itself, so that it can be made to ask for nothing
but a step. It does nothing for a workload that isn't `apps`. An answer is a record on the log, so `apps` does the same in a replay.

**When one is lost.** `apps` asks again after 30 seconds if the service failed or nobody
knows what came of it, and after 5 minutes if no decision came. A failure doesn't say which
ask it was, so all that are open count as failed. Admission takes each step
once. If the first ask did arrive, the second is refused, and `apps` passes over that,
since it knows which request was the one it waits for. The same goes for refusals of
requests that others made about the app.

**Healthy** means, for a workload, that somebody holds it and it runs, and that it is no
further behind its input than its entry's rule allows. The rest of the rule, how old the
last input may be, is for the page and not for an update: a quiet input says nothing of
the program. For a VM it means that its driver says it runs as `vm-placement` last asked
for it. It says so in the namespace where every machine is a node, not in `system`
([names.md](names.md#where-a-kinds-records-are)). What is inside the VM isn't looked at yet. If the service can't read one of these,
it gives no answer for any program, and `apps` asks again.

**The time** is that of the records it reads, and felixd's alarm. An alarm that can't be
set stops `apps`, since nobody would then notice that a program is ill.

### How far an update is

`apps` keeps the view `update`, with a key for each app that was ever updated:

```json
{"format": 1, "update": 9120, "state": "waiting", "ill": {"shop-search": "it restarts"}}
```

`state` is `changing`, `waiting`, `ending` or `going-back`, and at the end `done`,
`went-back`, `halfway` or `stopped`. `why` says what made it go back. Nothing is decided
by it: a client that can't read it can still tell what the app is from admission's
decisions (A1).

### Going back

When a step fails or the wait ends, `apps` asks for `"do": "back"`, program by
program, in the reverse order:

- **A workload** goes back to the module, settings and names it had, from the
  next input on. What the new version wrote stays on the log.
- **A VM** goes back to its backup only if it was never healthy on the new
  version. It was stopped for that backup, and its ports open only once it is
  healthy, so nobody can have written to it since.
- **A VM that was stopped for its backup and not changed yet** starts again as
  it was. If that step is refused, the update's end starts it.
- **Any other VM** stays as it is. The app is halfway then, and the page says
  which programs are on which version and what going back would lose. That is a
  person's choice.

After an update is done, going back is an update to the version before, asked
for by a person. The page shows what it would lose first.

## Invariants

- **A1.** What `/app` shows is a function of admission's decisions. Two clients
  that read to the same offset show the same.
- **A2.** An app is started whole or not at all.
- **A3.** `apps` can cause nothing that an accepted update does not hold.
- **A4.** A program that an update doesn't change isn't stopped or moved by it.
- **A5.** An app has at most one update under way. A second is refused as
  `update_running`. A stop is not: it ends the update.
- **A6.** No step that goes back by itself loses what a person or a program
  wrote.
- **A7.** No update ends with a VM stopped that ran before it and is not gone.
- **A8.** An update goes back for want of health only after a look, made when the 10
  minutes were over, found a program ill. That nobody could look says nothing about the
  programs.

## Failure modes

| What fails | What happens |
|---|---|
| The machine `apps` runs on | It resumes elsewhere, as any workload does, at the step it was on |
| A step's request is sent twice | The second is refused: the step was already decided |
| The service beside it is down | Updates wait where they are, and go on when it is back. Nothing goes back for it (A8) |
| Admission is down | The same. The ask is on the log, and is made again every 5 minutes |
| A program never turns healthy | It goes back after 10 minutes, and the update's end says which one it was |
| A backup fails | The VM starts again as it was, what was changed before it goes back, and the update ends |
| Admission refuses a step | The update goes back. A program it doesn't let go back stays as it is, and the update ends halfway |
| `apps` is stopped | Nothing that runs is touched. An update waits at its step |

## Security

`apps` is a system program with no grant beyond reading admission's decisions. The service
beside it may publish on `sys.intake` and holds `app.step`, and nobody else should hold
that. To see how far behind a program is, it may also ask where any stream ends, and read
felixd's records of workloads, as an operator's `fx` does. Admission takes a step only for an update that a person, with a grant for each item,
had accepted, and decides the program's item as that person. So if `apps` or the service
is taken over, it can hold up or go back on updates people asked for, or say that a
program is healthy that isn't. It can't start or reach anything else.

## Test plan

| What | Where |
|---|---|
| What an update changes, one field at a time, and what it refuses | `library/tests/app.rs` |
| A6 and A7: somebody who writes to the VM whenever it runs and works, under every failure | `library/tests/drive.rs` |
| A1: the apps folded from recorded decisions, in one read and in two | `library/tests/app.rs` |
| Steps: a backup that fails, a program that never turns healthy or turns ill, a step refused, a stop at any step, asks and answers lost in every order, nobody to look (A8) | `library/tests/drive.rs`, against an admission and a cluster of its own |
| Who may ask for an update and a step, as whom it is done, and A3 | `system/admission/tests/rules.rs`, with `apps` over admission's own records |
| What the service calls healthy, that it asks for nothing but a step and only for `apps`, and what it answers when a write fails or may have | `system/apps-service/tests/service.rs`, over a log in memory |
| A restart between any two inputs, and felixd's limits with 200 apps and 1,000 programs | `system/controllers/replay/tests/apps.rs`, in felixd's runtime |
| An update that is well and one that isn't, on a real cluster | felixd's three-node test cluster, once felixd can change an admitted workload |

## Open questions

- **How an admitted workload changes.** felixd refuses a request that names an
  upgrade, since admission can't see which inputs have run. The proposal is
  that the request names the change and the holder says at which input it
  starts.
- **Who keeps a VM's ports closed until it is healthy.** The network service, by
  the same rule the page shows. Until it does, the page has to say that what
  is written to a VM before it is first healthy is lost if the update goes back.
- **Whether an entry may ask for longer than 10 minutes**, or for a check of its
  own between two programs. Neither until an entry needs it.
