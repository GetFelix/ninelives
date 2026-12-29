# Connecting programs

One program's output as another's input: how a person makes that, what the
cluster does with it, and how Mission control and `fx` show what feeds what.
It builds on felixd's
[pipelines](https://github.com/GetFelix/felixd/blob/main/docs/design.md#pipelines)
and on [0026](../decisions/0026-a-program-sees-its-names.md), and needs no new
record.

**Status:** built in `fx library start` and Mission control. An output with a name
other than `out` can be read once every machine runs a felixd that reads record level
21; until then such a start is refused, and says why.

## What it does

A connection is a line in the reading program's spec: its input is the other
program's output stream, `wl.<id>.out`. There is no connection object, no list of
them and no program in between. Everything here helps a person write that line,
and shows the lines there are.

- **Starting a program**, the form lists the programs whose output it can read,
  shows the newest record of the one picked, and offers that record's fields for
  the settings that name a field.
- **From a program**, the + on it asks where its output goes and opens that form with
  the program as the source, so a chain of three is that twice.
- **Between two programs that run**, a second one starts beside the reader, with the
  same settings and the new input. An input can't change (below).
- **The Connections page** draws what feeds what, from the specs.

![What feeds what](connecting/connections.png)
![Starting an app on another's output](connecting/start.png)
![Two apps that run already](connecting/running.png)

## What it does not do

- Change records on the way. A program such as Mask fields does that, as a stage
  of its own whose input and output are on the log.
- Join several outputs into one input. A program that reads two streams, such as
  Join two streams, says so in its entry.
- Move a program to another input, or stop one by itself.
- Let anybody read what they couldn't before. Admission decides who may read another
  person's program ([Security](#security)).

## Interfaces

### Which output is read

A program names each record it writes: Threshold alert writes `alert`, Rolling
summary `summary`, Filter and route whatever its routes say. They are all on the
one stream. felixd gives a reader the ones named `out` and passes over the rest,
so today a reader of Threshold alert runs, keeps up, and is never given a record.

felixd's `reads_output`, a field of the spec, names the output to read for an input
(record level 21). Without it a program reads `out`, as before.

| | Threshold alert | Rolling summary | Latest value | Order fraud check | Filter and route | The other five |
|---|---|---|---|---|---|---|
| Writes | `alert` | `summary` | `latest` | `decision`, `page` | what `routes` and `other` say | `out` |

The names are read from the log and not from the entry: a program's newest
records say what it writes, whoever wrote the program. A program that has written
nothing yet has its entry's example instead, and the form says so.

### As a path

`/proc/<id>/<output>` is the output `<output>` of program `<id>`, and `/proc/<id>` is its
`out`. `fx library start --in in=/proc/load-summary/summary` takes both, beside
`/stream/<name>` and a bare stream name. `fx run --in` takes the first when it is built
on a felixd that has the field: it makes its spec with felixd's own types, where the
library's start is plain JSON.

### The request

`nl_library::start` makes the spec for both clients. A stream may be given with
an output, and the spec then has:

```json
{"input": "wl.load-summary.out", "reads_output": {"wl.load-summary.out": "summary"}, "reads": 21}
```

### The fields

An entry's settings of type `field` and `fields` hold a place in a record, such as
`/mean`. The form flattens the newest record of the source into its places, with the
value at each, and offers those that hold what the setting takes. What a person picks
or types is looked up in the same record, and the form shows what it finds or says
that the newest record has no such field. That is a warning and never stops a start:
records differ, and the next one may have it.

### What feeds what

The page folds the specs it has already read: a program is a node, an input
`wl.<id>.out` is an edge from `<id>`, and any other input is a node without a program.
It shows for each edge the output's name, how far behind the reader is, the newest
record and what the reader's settings use of it. A stopped program is drawn, dimmed.

## Changing an input

An input is fixed once a program has run. felixd numbers a program's steps by the
offsets of its one input, so what its state and its output rest on is a place on
that stream, and another stream has no such place. Admission and felixd both refuse
the change.

So connecting two programs that run starts the reader again under another name,
reading the new source from the oldest record that is kept. Because its state is a
function of its input, it then holds what it would have held from the start. The
person sees both, and stops the old one when they like. Nothing moves that reads the
old one's output: those are connections of their own, and the page lists them before
the start.

Two ways to do better were left out:

- **Number every program's steps on a merge log**, as felixd does for one with several
  inputs. An input could then be added at a step. It costs every program a second
  stream and a write a step, for something done rarely.
- **A stream of its own between any two programs**, with a small program that copies
  from one to the other, so that the copier is what changes. It doubles the records and
  puts a program in every line of `fx why`.

## Loops

A program names its inputs when it starts, and admission lets it read only a program
that exists. So the newest program of a loop would have to have been there first, and
no loop can be made by starting programs. Two ways are left: a program that reads
itself, which the form refuses, and a program that was removed and started again under
its old name, reading something that reads it. Both clients follow the sources of what
is picked back to their start, and refuse a pick that comes to the program's own name.
The page draws what it finds and doesn't hang on a loop made by other means.

## Failure modes

| What happens upstream | What the reader does |
|---|---|
| It stops, or its machine is lost | Waits at the end of its input, and goes on when there is more. Mission control says that its source is stopped |
| It is removed and its streams stay | The same. The page shows the source as removed |
| It is removed with its streams | The reader can't go on, and felixd leaves it to a person (needs operator). So removing a program lists its readers first |
| It is started again under the same name, on new streams | felixd notices when the new stream is shorter than what the reader has read, and leaves it to a person. A longer one is not noticed ([felixd #133](https://github.com/GetFelix/felixd/issues/133)) |
| It writes faster than the reader reads | The reader falls behind, which its state says. The source is not slowed |
| It gets a version that writes another output, or other fields | The reader is given nothing, or rejects what it can't use. The page says that no record came under that name since |
| Its old records are trimmed | A new reader starts at the oldest that is kept, and the form says from when |

A machine whose felixd reads a level below 21 is never given a program with
`reads_output`. While no machine reads it, the form says so and Start is off.

## Invariants

- **C1.** What the page draws is a function of the specs. Two clients that read the
  same specs draw the same.
- **C2.** A start from the form and the `fx` command beside it ask for the same spec.
- **C3.** The form never sends a start whose source, followed back, comes to the program
  itself.
- **C4.** A program that names an output is given every record under that name from its
  first input on, once and in order, and no other.
- **C5.** Connecting running programs stops nothing and changes no spec that is there.

## Security

Reading another program's output is decided by admission, as any input is: both
programs have one owner, or the policy lists the stream as shared. The form shows only
programs that this person can see, and admission still refuses what they may not read.
Naming an output is no wall: whoever may read the stream may read every name on it.

A record shown in the form is another program's data. It is shown as text, cut at
4 KiB, and its fields go into a setting only when a person picks them. An address can
fill in the form (`?from=/proc/<id>/<output>`), and it starts nothing: a person still
presses Start, beside all that will be asked for.

## Test plan

| What | Where |
|---|---|
| C4, across a takeover | felixd, `tests/pipeline.rs` |
| The spec with an output, its level, and every wrong pick (C2, C3) | `library/tests/start.rs` |
| Paths with an output | `tools/start`, `tools/fx` |
| The fold: chains, one source of two, two sources of one, a source that is gone, a loop (C1) | `tools/mission-control/src/links.rs` |
| Fields of a record: nested, lists, keys with `/` and `~`, not JSON | `library/src/places.rs` |
| What a setting finds in the newest record | `tools/mission-control/src/pages/source.rs` |
| The page and the form, at three widths, with axe | `scripts/mission_control_pages.py` |
| Three programs, each on the one before, with the middle one's machine lost | felixd's three-node test cluster |

## Open questions

- **Whether an app's own programs are drawn as one** when entries hold more than one
  ([0025](../decisions/0025-apps-are-directories.md)). Until one does, a program is a node.
- **Whether a removed program's streams go with it.** The change that adds removing
  decides that. This design holds for both.
