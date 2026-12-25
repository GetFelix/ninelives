# Apps

What runs from one library entry, as one directory: started whole, updated in
steps that are on the log, and gone back from where that loses nothing.
Decision: [0025](../decisions/0025-apps-are-directories.md).

**Status:** design. What an app is, what an update changes (`app.rs`) and how one
is carried out (`drive.rs`) are functions in `library/`. The program around them
isn't built. The paths need the tree of names
([#505](https://github.com/GetFelix/ninelives/issues/505)), the requests need
admission's typed requests
([#504](https://github.com/GetFelix/ninelives/issues/504)), and an update needs
felixd to change an admitted workload, which it can't yet.

## What it does

Admission accepts an app whole, in one decision with every program's spec
([library.md](library.md#requests)). From those decisions, and nothing else,
anyone can say what each app is: its entry, its version, its programs, and the
version it ran before.

A system program, `apps`, carries out updates. It reads admission's decisions
and what became of each step, and asks for the next one.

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
   at most 10 minutes.
3. **Stop** the ones that are gone. Last, so that going back finds them running.

A step is a request on `sys.intake`:

```json
{"format": 2, "type": "ninelives:app/step@1", "key": "receipts",
 "body": {"update": 9120, "do": "change", "program": "receipts-desk"}}
```

`do` is `back-up`, `change`, `stop`, `back` or `end`, and `update` is the offset
of the accepted update. Admission holds that update, so it checks that the
request comes from `apps`, that this is the update under way, and that this is
its next step. It then decides the program's own item, with the person who asked
for the update as the requester. What acts on it, the projector or
`vm-placement`, sees the decision it always sees.

So an update's steps, who asked for it, and why it stopped are all on
`wl.admission.out`, and `fx why` reads them like anything else.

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

## Failure modes

| What fails | What happens |
|---|---|
| The machine `apps` runs on | It resumes elsewhere, as any workload does, at the step it was on |
| A step's request is sent twice | The second is refused: the step was already decided |
| A program never turns healthy | It goes back after 10 minutes, and the update's end says which one it was |
| A backup fails | The VM starts again as it was, what was changed before it goes back, and the update ends |
| Admission refuses a step | The update goes back. A program it doesn't let go back stays as it is, and the update ends halfway |
| `apps` is stopped | Nothing that runs is touched. An update waits at its step |

## Security

`apps` is a system program with one grant beyond reading: publish on
`sys.intake`. Admission takes `app/step` from its principal alone, and only for
a program of an update that a person, with a grant for each item, had accepted.
If `apps` is taken over, it can hold up or go back on updates people asked for. It
can't start, reach or read anything else.

## Test plan

| What | Where |
|---|---|
| What an update changes, one field at a time, and what it refuses | `library/tests/app.rs` |
| A6 and A7: somebody who writes to the VM whenever it runs and works, under every failure | `library/tests/drive.rs` |
| A1: the apps folded from recorded decisions, in one read and in two | `library/tests/app.rs` |
| Steps: a backup that fails, a program that never turns healthy or turns ill, a step refused, a stop at any step | `library/tests/drive.rs`, against an admission and a cluster of its own |
| A restart between any two inputs | With `apps`, over recorded inputs |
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
