# Trying an update on past calls

Status: design, in review ([#553](https://github.com/GetFelix/ninelives/issues/553)). It builds on [`fx what-if`](fx.md#fx-what-if) and
felixd's
[what-if](https://github.com/GetFelix/felixd/blob/main/docs/design.md#what-if-every-decision-a-module-would-change),
which are built, on
[0025](../decisions/0025-apps-are-directories.md), and on felixd's designs for
[requests with
answers](https://github.com/GetFelix/felixd/blob/main/docs/proposals/457-requests-with-answers.md)
and the [Rust
SDK](https://github.com/GetFelix/felixd/blob/main/docs/proposals/458-sdk.md).
`fx what-if --calls` puts inputs together into calls. The rest of the two parts
below isn't built.

## What it does

Before a program is changed, a person sees what the new version would have done
with the calls of the last days: how many it answers the same, which it answers
otherwise, and how. There are two ways, and the first is the default.

1. **Compare.** The new module runs over the recorded inputs on the person's own
   computer, with the answers that models, web servers and people gave then.
   Nothing is sent and nothing is written.
2. **Trial.** Where the new version asks something new, a recorded answer doesn't
   exist. A trial runs it in the cluster as an app of its own beside the real one,
   on the same calls, and lets it ask what the person allows.

## What it does not do

- **Prove that an update is right.** It shows what differs. Whether that is better
  is for the person who reads it.
- **Compare VMs.** What happens in a guest isn't on the log. Calls to a VM are
  answered with what it said then. An update of a VM is tried on a copy of its app
  ([copies-and-undo.md](copies-and-undo.md)).
- **Switch.** That is the app's update ([library.md](library.md#requests)), after
  this.
- **Run the old version again to compare.** Its answers are on the log already.

## Interfaces

### From inputs to calls

What-if lines up decisions input by input. A person thinks in calls, and one call is
many inputs: it comes in, its program asks a model, the answer is another input, and
so on. Which input belongs to which call can be read off the log, with no help from
the program:

- a call's own input starts it;
- the answer to an effect belongs to the call whose step asked for it, by the
  request's id in the answer;
- a record from a stream the program reads, such as what a person said, belongs to
  the call that its key names, if it names one: `<caller>/<id>`, of a call that came
  in, or of one that a step of it made of another program;
- everything else, such as an alarm, belongs to none and is shown under "between
  calls".

A call's **result** is its answer, then the records it wrote and what it asked of
others. Two versions decided the same if all three are the same, byte for byte. If
only the order differs or only the wording of a question to a model, it is listed as
"the same result, by another way".

### Where the comparison stops being exact

If the new version asks a question that the old one didn't, nobody answered it, and
the call can't go on. In felixd's what-if everything after that is marked, since any
later decision may rest on the missing one. On a busy program that is nearly
everything after the first changed prompt. Three rules make it less:

1. **By key.** A module built with the SDK says in its component that a step for one
   key reads and changes only that key's state. Then only later calls for the same
   key are marked. The SDK's interface gives a handler nothing else, and its harness
   checks it. A module that says nothing is marked as today.
2. **An alarm is answered by the replay.** A firing holds nothing but a time. The
   replay fires the new version's alarm before the first input that was appended
   after it was due. So a change in timing isn't an unanswered question.
3. **A question asked again at another moment.** If the same call asks the same
   question, by name, path and body, but earlier or later than then, it gets the
   recorded answer once the answer was there. It is counted as exact if nothing else
   for that key came between.

So each call is in one of these:

| | Means |
|---|---|
| Decided the same | The result is the same |
| Decided differently | The result differs, and every answer it rests on was given then |
| Can't tell | It asked something new, or follows a call for the same key that did |
| Failed | The new version refused the input or stopped |

A new version that asks less has no gap: an answer it never asked for is left out, and
those it does rest on were given.

"Can't tell" is never added to one of the others, and the page shows it as large as
they are.

### Running it

```
fx try receipts@1.5.0 [--since 7d] [--program desk] [--json]
```

It takes the app's update as [library.md](library.md#requests) has it, and compares
each workload in it that changes, one after the other. The new version's settings
and names count too, so a changed limit can be tried without a new module. Several
shards of one service are compared side by side and added up. It reads with the
person's own grants, as `fx what-if` does, and says at the start how many inputs it
will run and where from. It stops at 15 minutes unless told otherwise, and says how
far it got.

Exit 0 whatever it finds, 1 if it couldn't compare. `--json` has the counts and
every call that isn't the same, so CI can decide for itself.

**In Mission Control** the page for an update shows it under each program that
changes, with a button to run it: the four counts, then the calls that differ,
grouped when the same field changed the same way. A call opens both versions side by
side: the answer, the records, and the questions with the answers they got.
The update can be sent without it. The request then says `tried: false`, and so does
the app's history.

### A trial

For the calls that can't be told, or for a new model or prompt, where new answers are
the point. It is an app of its own, `receipts-try-1`, started and stopped by the
requests every app has. Its programs are the new version's, and three things differ:

- **What comes in.** A library program, `again`, copies the chosen calls from the
  real app's streams, in order, as fast as they are answered or at the pace they came.
  Each copy has the caller and the id of the first. The program believes them
  because a setting of the trial names `again` as it names a gateway.
- **What it may ask.** Each name in its specs that asks goes to a library program,
  `recorded`, that answers from the real app's log: the same question gets the same
  answer. For each name the person chooses what happens with a new question: refuse
  it, which is the default, or ask for real. Only names that read can be asked for
  real: a web `get`, a model through a `models` program with a budget of the trial's
  own ([models-and-people.md](models-and-people.md)). A `fetch`, a mail, a change to a
  VM or a question to a person is never real in a trial.
- **How long it lives.** It is stopped when the calls are through or after a day, and
  its streams go with it a week later.

The result is compared call by call, as above, by the first call's id. What it cost
is on the page.

## Invariants

- **U1.** Comparing writes nothing and asks nobody.
- **U2.** A call is listed as the same or as different only if every answer it rests
  on is one that was recorded for that same question.
- **U3.** Two people who compare the same versions over the same inputs get the same
  report.
- **U4.** A trial has no name that can change something outside itself.
- **U5.** A trial spends no more than its own budget, and none of the real app's.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| The history is trimmed | It starts at the oldest snapshot the new version can read, and says from when | |
| The new version can't read the old snapshots | From the initial state if the whole history is there, or it says that it can't compare. The update would fail in the same way | Better here than at the switch |
| It would take hours | It stops at the limit and reports the part it did | `--since` is there |
| A module says it keeps keys apart and doesn't | Some calls are listed as exact and aren't. The replay can catch the plain case: it runs one key's calls alone and compares, for ten keys picked by their hash | A module that lies about itself harms its own reader |
| A trial's program stops | The trial ends, and the call it stopped at is the finding | |

## Security

- Comparing runs a module on the person's computer, in the same sandbox as
  `fx what-if`, with what the person may read already.
- A trial holds copies of real calls. Its streams get the real app's grants for
  reading, and no wider ones.
- `again` and `recorded` read the real app's streams. Admission allows that as for any
  name: the trial's owner must be the app's owner.
- **Threats.** T83 and T84. No new kind of access.

## Test plan

| Test | Where |
|---|---|
| Calls are put together right: several at a time, a call that asks twice, an answer after a move to another machine | Unit, over recorded streams |
| U2: a new question in one key, and calls before, after, and for other keys | Unit |
| An alarm earlier, later, and never due | Unit |
| The changed limit from the receipts example: 12 of 2,861 calls differ, each for the reason that was put in | felixd's test cluster |
| U4: a trial whose new version sends mail, writes to a web server and stops a VM | felixd's test cluster: nothing arrives |
| U1: the grants it runs with can't write | `fx`'s own test |

## Order of work

1. Calls from inputs, over today's what-if report. Nothing in felixd changes, and it
   can be built once requests with answers are in.
2. `fx try` for an app, and the page.
3. In felixd's replay: marking by key, and answering alarms.
4. `recorded` and `again`, then trials.

## Open questions

- **Whether an update should need it.** Pick: no. A security fix at night has to go
  out. The history says whether it was tried.
- **How much of the answers to keep.** Comparing needs the streams of the last days,
  answers included. Retention is per stream, and an entry's default may be shorter
  than what somebody wants to try. Pick: the page shows how far back it can go.
- **The TypeScript SDK**, the other half of this step of the plan, waits until the Rust
  one has settled what a module says about itself.
