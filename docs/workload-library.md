# The workload library: ready-made workloads, started and watched in one place

Decision: [0024](decisions/0024-workload-library.md) (accepted). This document
is the design behind it: what an entry holds, how the cluster gets and checks
the list, how one is started, updated and watched, and what is built first.
The workloads considered are in
[workload-library-candidates](workload-library-candidates.md).

**All nine entries can be started.** felixd's releases ship their modules, five
of them from 0.2.0-preview.5 on. Join two streams also needs a cluster on that
release, since it goes by the names of its streams. Built so far: reading and checking an entry, making the request
that starts it, the list of what is offered as a fold of the log, mission
control's pages on the entries kept in `library/entries/`, with a form that
starts one, and `fx library list`, `show` and `start`.
What the rest needs, and what is missing, was read from the code on 2026-12-25
and is in [What can run today](#what-can-run-today).

## Contents

- [What an entry holds](#what-an-entry-holds)
- [Library or plugin](#library-or-plugin)
- [Apps run in small VMs first](#apps-run-in-small-vms-first)
- [How a new entry shows up by itself](#how-a-new-entry-shows-up-by-itself)
- [Starting one](#starting-one)
- [Updates and going back](#updates-and-going-back)
- [Watching one run](#watching-one-run)
- [Where it fits in Mission control's steps](#where-it-fits-in-mission-controls-steps)
- [Commands](#commands)
- [What can run today](#what-can-run-today)
- [Checks for every entry](#checks-for-every-entry)
- [First batch](#first-batch)

## What an entry holds

```toml
# The envelope. Its shape never changes, so any client can show it.
format = 1
id = "getfelix/threshold-alert"
version = "1.0.0"
name = "Threshold alert"
summary = "Writes an alert when a reading stays over its limit for a while."
licence = "MIT"
category = "alerts"               # what clients group it by
for = ["home", "company"]
needs-client = 1                  # the settings and widgets it uses

[needs]
level = 12                        # the felixd record level, or
interfaces = []                   # such as "ninelives:vm/driver@1"

[[program]]                       # one here; an app has several
name = "alert"
kind = "stream"                   # stream, system or container
module = "sha256:4b07…"           # always a hash, never a tag
view = "alert"                    # the outputs kept for its page

[program.names]                   # all it can see; the rest is refused
in = { read = "?", label = "Readings" }   # "?" is picked at the start

[[program.setting]]
id = "above"
type = "number"
label = "Alert above"

[watch]
healthy = "behind < 100 and last-input < 5m"
[[watch.figure]]
id = "over"
label = "Past the limit now"
show = "count"                    # over the entries of the program's view
of = "state"
is = "alert"
bad = "> 0"
[[watch.alert]]
when = "over > 0"
say = "{key} is past its limit"
```

An app's program names its image by digest, its data directories and its ports. A system's names a disk image by its SHA-256 ([#328](https://github.com/GetFelix/ninelives/issues/328)), or says "bring your own", as Windows does.

### Programs and names

An entry is a list of programs, though each of the first ones holds one. What a program may touch is its list of names, and nothing else: `in` is what the program's page and its settings call the input, and `read` is what is behind it. `"?"` is asked of the person at the start. A name that begins with `./` is inside the entry, so one program can read what another writes.

**Both are recorded at the start: the local name and the stream it was bound to.** A program with `contract = "0.6"` goes by its names, and its spec holds them, each with what is behind it ([felixd #454](https://github.com/GetFelix/felixd/issues/454)); its entry needs level 14. For any other program the spec's `inputs` lists the streams in the order in which the program lists its `read` names, and the labels say which program of which entry and version it is. The entry's record is kept as long as anything runs from it, so the pair can always be read back, and a later spec with names says the same thing without a new entry format.

### Settings

A setting's `type` says what it holds. Each is checked in the form, before anything is sent, the way the program itself would:

| `type` | Holds |
|---|---|
| `text` | Any text. `min` is the fewest characters, and `choices = ["pass", "drop"]` lists all it can be, for a form to offer |
| `number` | A number; `min`, `max` and `whole` narrow it |
| `duration` | A whole number and `s`, `m`, `h` or `d`, such as `90s`; `min` is the shortest |
| `field` | Where a field is in a record, such as `/sensor/id` |
| `fields` | Several of those, with commas between them |
| `pairs` | `value=output` pairs, with commas between them |
| `output` | The name of one output: 1 to 64 of `a-z`, `0-9` and `-` |
| `json` | A JSON object |

A program can also say three things about its settings together. `one-of = [["above", "below"]]` asks for at least one of the settings in each list. `ordered = [["below", "above"]]` takes pairs of numbers of which the first is not over the second when both are given; equal is fine. `then-needs = [["hash", "salt"]]` needs the second when the first is given. A person is told at the second one.

There are no scripts, templates or expressions beyond the small comparison above. A manifest that holds an unknown field, a tag in place of a hash, or markup is refused.

## Library or plugin

A plugin ([0015](decisions/0015-plugins.md)) gives a cluster a new ability: a kind of resource, a driver, code on a machine. A library entry uses abilities that are there and adds none. **If it needs anything new on a machine, it's a plugin.** An entry names the interfaces it needs, and a plugin provides them. Both share the publisher list, the signature check and Mission control's widgets.

## Apps run in small VMs first

The app runner is one VM image that we build and sign. It starts, reads the entry's app description from a read-only disk, runs the pinned container images, and reports health, figures and log lines back over a serial port. (The kernel has vsock turned off, so this needs no change there.) The images are turned into read-only disks before they reach the cluster, so nothing in it fetches or unpacks a container image. Its design is [app-runner.md](components/app-runner.md).

This puts a VM wall around every third-party program, uses the VM work under way, and leaves the entry format ready for felixd's native tier ([felixd #75](https://github.com/GetFelix/felixd/issues/75)) if that comes. It costs memory and start time per app, which have to be measured.

## How a new entry shows up by itself

1. An entry is merged in the library's repository after review and its CI run.
2. A release signs an index: every entry's version, hash and state, a number that only goes up, and an expiry date.
3. The cluster gets the index and the new entries as records on `inputs.library`. First through `fx library sync`, run by an operator or on a schedule. Later through a fetcher that may reach only that one address (`nl-sandbox`, [0015](decisions/0015-plugins.md), not built).
4. A system program, `library`, checks them (below) and writes the accepted ones to a felixd view, which is built today.
5. Mission control watches that view, so the card appears in sessions that are already open, marked "New".

Steps 1 to 3 wait for a repository and a key of its own. Until then the entries come with NineLives: the program has them built in and offers them, new ones too, when a cluster moves to an image that holds it. Steps 4 and 5 are the same.

Nothing starts by itself, and nothing updates by itself.

**Checked before an entry is offered**, each with its reason recorded when it fails:

- It's signed by a publisher the operator trusts. That list changes only with an operator certificate ([0015](decisions/0015-plugins.md)).
- The index is newer than the last one and hasn't expired, so an old one can't be played back.
- Its id is under its publisher's own name, so nobody can replace `getfelix/postgres`.
- Everything it runs is pinned by hash, and it asks for no more than its publisher is allowed.
- Its text is short and plain. Clients show it as text, never as markup.

**Who may add one:** GetFelix, through the repository. An operator, by trusting another publisher. A person with `library.publish` in a tenant, for that tenant only.

| State | New starts | Running copies | What people see |
|---|---|---|---|
| Offered | Yes | Fine | The card |
| Updated | The new version | Keep theirs until someone updates | "Update available", with any new permission shown |
| Withdrawn | No | Keep running | Why, and what replaces it |
| Blocked | No, admission refuses | Keep running, listed under "needs you" | What was found and what to do |

A removed entry stays as a record while anything still runs from it.

**An entry newer than Mission control.** Every client can read the envelope. When `needs-client` is higher than it knows, the card and summary show, Start is off, and the page says which version it needs. A copy that already runs still gets its page, with fields the client doesn't know shown as plain text.

## Starting one

The page shows what the entry is, a form drawn from its settings, what it may do, and admission's answer for these exact settings. One button sends it.

- **What is sent.** One request on `sys.intake`, the same one `fx library start` sends. For a stream, the module is already in the cluster by hash, so nothing is uploaded.
- **Who may.** Today anyone who can publish to intake. This adds a grant, `library.start` on an entry or a publisher. The Operator role ([0016](decisions/0016-mission-control-for-teams.md), proposed) gets it, and Viewer doesn't.
- **What is recorded.** The person, from the broker's own check and never from the request. Admission's answer. The entry's publisher, name, version and program as labels on the spec; the module's hash is in the spec anyway. So `fx why` walks from an alert back to who started which version.
- **When it can't start.** Start stays off and the page names the one thing that's missing: a right the person lacks, a machine with room, an interface no plugin provides, a newer Mission control, a setting admission refused, or a cluster that can't be reached.

A label is only a claim, so the page compares the running module's hash with the entry's and says so when they differ.

An app or a system needs several resources from one request. A control program makes them, and it must check the person's own grants for each one, or it would lend its rights to whoever asks.

## Updates and going back

- **Streams** use what felixd has: run the new version over past input, switch at a chosen input, go back later. No record is lost.
- **Apps** stop, get a snapshot of their disk, start on the new image and must turn healthy. If they don't, the old image and disk come back by themselves. After that, going back is the person's choice, and the page says that it loses what was written since.
- **An update that asks for more** always waits for a person and shows what's new.

## Watching one run

Every page has the same frame: health, where it runs, events, version, what needs attention. The figures, the chart, the table and the alerts are the entry's own, at most six figures.

| Entry | Its figures | Its alerts |
|---|---|---|
| PostgreSQL | Connections, slowest query, transactions, disk left | Disk nearly full, no backup for two days, connections nearly used up |
| Web server | Requests, errors, slowest answers, days left on the certificate | Errors over 5%, certificate ending within 14 days |
| Threshold alert | Keys over the limit, alerts today, records behind | A key over its limit, falling behind |
| Debian VM | Processor, memory, disk | Disk nearly full, VM stopped |

| Signal | Today | To build |
|---|---|---|
| State and the reason, machine, epoch | On the log, read as `felixd ps` does | A shared reader ([#274](https://github.com/GetFelix/ninelives/issues/274)), a read-only role ([felixd #452](https://github.com/GetFelix/felixd/issues/452)) |
| Moves and restarts, with times | Claim records on the output stream | Same |
| How far behind, last input and output | On the log | Same |
| A stream's own figures | Keyed outputs in a felixd view, one named output per workload | Each program writes them |
| Version and update available | Spec labels exist; nothing sets them | The library |
| Steps per second, time per step | felixd's metrics, per machine, not reachable from Mission control | The collector's read path ([#339](https://github.com/GetFelix/ninelives/issues/339)) |
| Processor and memory | Nothing per workload | [#339](https://github.com/GetFelix/ninelives/issues/339) for VMs. Nothing planned for one Wasm workload |
| App health, figures and logs | Nothing | The app runner |
| Alerts while nobody is looking | Designed (`sys.alerts`) | [#339](https://github.com/GetFelix/ninelives/issues/339) |

A Wasm program has no log lines. Its records and its rejected inputs are its log.

## Where it fits in Mission control's steps

The steps are those of [#481](https://github.com/GetFelix/ninelives/issues/481).

| When | What |
|---|---|
| **Step 1**, live and read-only (approved) | The library page, and watching streams: state, machine, moves, how far behind, their own figures. It needs no new right |
| **Early in step 2** | Start a stream entry (built) and stop one (not yet). Mission control and `fx` share the sending code. It doesn't have to wait for company sign-in ([#338](https://github.com/GetFelix/ninelives/issues/338)), because the desktop app connects with the settings `fx` uses |
| **Step 3**, with VMs | Systems, then apps, their updates, console, logs and graphs |

## Commands

`fx library list | show | sync | start | update | stop`, on the same requests as Mission control. As [0014](decisions/0014-mission-control-manages-machines.md) does for machines, each exists in `fx` first.

`list`, `show` and `start` are built ([fx.md](components/fx.md#fx-library)); `sync`, `update` and `stop` are not.

```sh
fx library list
fx library show getfelix/threshold-alert
fx library start getfelix/threshold-alert --as boiler --set above=80 --set for=3m
```

The last one starts the app `boiler`. No stream was named with `--in`, so it gets a new one, `wl.boiler-alert.in`, and prints it. An operator then grants whoever sends the readings publish on that stream.

`start` first checks that the cluster can run the entry and says everything that is missing. What it checks, sends and waits for is in the crate `ninelives-start` (`tools/start/`), which Mission control uses for its own form. Until admission reads typed requests ([#504](https://github.com/GetFelix/ninelives/issues/504)), it sends the one felixd request inside the start, so it takes entries with one program only.

## What can run today

| Kind | State in the code | Missing for a one-action start |
|---|---|---|
| Wasm in felixd | Runs, moves between machines, replays. CI runs it on three NineLives VMs (`smoke` job, passing on main) | Nothing, on a cluster with felixd 0.2.0-preview.4 or later, or 0.2.0-preview.5 for join two streams. The first person to start one there has to have its module: `fx library start --module` uploads it, and Mission control uses it from then on. The order fraud check's module comes with fx. |
| Wasm that needs the outside | The only thing a program can ask for is the time (`felixd:time/now`). A program runs only when a record arrives, so it can't wake itself | A timer and web calls. Services beside felixd: [felixd #382](https://github.com/GetFelix/felixd/issues/382) |
| VMs | The parts are being merged: QEMU command line, disks, setup disk, driver loop | A service that runs the driver ([#264](https://github.com/GetFelix/ninelives/issues/264)) and its six known faults ([#473](https://github.com/GetFelix/ninelives/issues/473) to [#478](https://github.com/GetFelix/ninelives/issues/478)), images ([#328](https://github.com/GetFelix/ninelives/issues/328)), networks ([#330](https://github.com/GetFelix/ninelives/issues/330), [#331](https://github.com/GetFelix/ninelives/issues/331), [#346](https://github.com/GetFelix/ninelives/issues/346)), console ([#332](https://github.com/GetFelix/ninelives/issues/332)), placement |
| Containers and native programs | Nothing. [felixd #75](https://github.com/GetFelix/felixd/issues/75), milestone "Later" | All of it |
| The production image | Starts no services yet (`images/init.toml`), so no cluster runs from it | [#5](https://github.com/GetFelix/ninelives/issues/5), [#6](https://github.com/GetFelix/ninelives/issues/6) |

Uptime checks, scheduled jobs and webhook relays are Wasm too, but they can't run today. They need the timer and the web calls above.

Gaps that every app and system shares:

| Need | State |
|---|---|
| Disks that stay | Built as a library and a service ([0021](decisions/0021-vm-disks-are-files.md), [#327](https://github.com/GetFelix/ninelives/issues/327)). Not running in an image |
| Secrets | No secret source. felixd resolves no credentials ([felixd #74](https://github.com/GetFelix/felixd/issues/74), [felixd #382](https://github.com/GetFelix/felixd/issues/382)). Until then an app makes its own password inside its VM, and the person reads it on the console |
| Names | The name service is designed, not built ([#11](https://github.com/GetFelix/ninelives/issues/11)) |
| Way in | A VM gets its own address on the network, as in Proxmox. Nothing publishes web apps under one name yet |
| Health | None, for any kind. Needs the app runner, above |
| Updates | Streams: built in felixd, with a check first and a way back. Apps and systems: nothing |
| Backups | Being built ([#336](https://github.com/GetFelix/ninelives/issues/336)), S3 first |

## Checks for every entry

Start it, wait for healthy, kill its machine, wait for healthy again, update from the last version, go back, stop, delete. Streams can run on felixd's three-node test cluster now and end with `felixd check --complete`. Systems and apps run on a VM image once [#264](https://github.com/GetFelix/ninelives/issues/264) closes.

## First batch

1. **Streams:** Rolling summary, Threshold alert, Latest value, Filter and route. They can run and be tested in CI as soon as a felixd release takes settings.
2. **Systems:** Debian 13, Ubuntu 26.04 LTS, Home Assistant OS. They need VMs running and no app runner.
3. **Apps:** PostgreSQL 18, Forgejo 15 LTS, Grafana, Prometheus, Jellyfin.

Not in it: **Valkey and the S3 store** are in the next batch, since Garage and SeaweedFS have to be tested against our signed links first, and MinIO is no longer maintained. **Nextcloud** waits, because it needs a database beside it. **Kubernetes** waits for entries with several machines. **Windows** waits for a console screen and a driver disk, and we ship only the setup.
