# Figures of machines and VMs (`nl-figures`, `figures`, `alerts`)

Status: design, in review ([#339](https://github.com/GetFelix/ninelives/issues/339)).
Mission control's graphs and alert rules are built on sample data
([mission-control.md](mission-control.md)). The report, the folds and the rules are
built as a library in [`system/figures/`](../../system/figures/), the service in
[`system/figures-service/`](../../system/figures-service/) and the two workloads in
[`system/figures-workloads/`](../../system/figures-workloads/). The production image runs the
service on every machine; no cluster has the workloads yet.

## What it does

It says how busy each machine and each VM is and was: processor, memory, disk and
network, now and over the last two years, and tells somebody when a figure stays
over a limit or a machine goes quiet. Other texts of ours call the place where the
figures end up "the collector". There is no such server. A small service on each
machine writes a report to the log, and two workloads fold the reports: `figures`
keeps the history that graphs are drawn from, and `alerts` watches the rules.

## What it does not do

- **Open a port.** Nothing fetches from a machine, and no machine is asked.
- **Keep every measurement.** Raw reports live for two hours. After that there are
  minutes, hours and days.
- **Be a metrics database.** No labels to choose, no query language, and a list of
  figures that is fixed in code. Who wants more sends them to a system that is one
  ([Open questions](#open-questions)).
- **Collect logs.** What services print is S11's.
- **Look inside a guest.** Memory is what the machine gave to the VM. What the guest
  does with it, and how full its file systems are, only the guest knows. Programs in a
  VM started by the app runner say it over their channel
  ([app-runner.md](app-runner.md)).
- **Bill anyone.** A machine can lie about its own figures.

## Interfaces

### The report

`nl-figures` runs on every machine. Every 10 seconds it writes one record to the
stream `inputs.figures` in the namespace `system`, at most 64 KiB:

```json
{"format": 1, "machine": "core-2", "incarnation": "0f1e2d3c…", "boot": "2c91a4d8-…", "up_ms": 86410250, "span_ms": 10003, "ago_ms": 0,
 "node": {"cpu": 312, "mem": 640, "mem_kib": 65536000, "data": 410,
          "rd": 1200000, "wr": 5200000, "rx": 900000, "tx": 450000},
 "vms": {"shop": {"cpu": 87, "mem_kib": 8388608, "rd": 0, "wr": 40960,
                  "rx": 1200, "tx": 900}},
 "services": {"broker": {"up": 1, "led": 41}, "felixd": {"up": 1, "held": 14}}}
```

All are whole numbers, so every replay adds them up alike. Shares are in
thousandths. A processor share is of the whole machine, or of the vCPUs that the VM
was given. `rd`, `wr`, `rx` and `tx` are bytes per second over the span. What couldn't
be read is left out, never written as 0. `ago_ms` is how long ago the span ended, by the
machine's steady clock, for a report that had to wait: 60,000 at most. `up_ms` is how long
the machine had been up at that moment, so that a report that was sent twice counts once.
`incarnation` is which joining of the cluster the machine is by, 16 bytes in hex, as its
certificates name it.

| Figure | Read from |
|---|---|
| The machine's | `/proc/stat`, `/proc/meminfo`, `/proc/diskstats`, `/proc/net/dev`, and the size of the data partition |
| A VM's processor and memory | The control group of its slot. `nl-vm-driver`'s metrics port says which slot that is, and how many vCPUs the VM has |
| A VM's disks and network | `nl-vm-driver`'s metrics port, which has them from QEMU and the tap |
| Services | Their metrics ports on loopback, a fixed list of names from each. `up` is 0 for a port that didn't answer |

This is the scraper that S7 and S18 speak of: its user is the only one that reaches
those ports, and its only connection off the machine is to Felix, over mutual TLS.

### `figures`

A system workload ([0019](../decisions/0019-system-programs-namespace.md)). It reads
`inputs.figures`, and where each VM is, which `vm-placement` writes. It takes a report only if
the publisher that the broker recorded is that machine, and a VM's figures in it only if
the VM is placed there. It writes its default output, `out`, which is its view as well, with
the keys below.

A publisher is Felix's principal, a hash of the issuer's name and of
`nl/<machine>/<incarnation>/figures`
([0009](../decisions/0009-node-tokens-from-felix-exchange.md)). The workload makes the same
hash from the report's own words and compares, so it needs no list of machines. Its one
setting is `issuer`, the issuer's name.

| Key | Holds | Kept |
|---|---|---|
| `node/<machine>/now`, `vm/<owner>/<name>/<made>/now` | The last report's figures and its time | Until a day without a report, or the VM is deleted |
| `…/m/2026-12-24T21` | The 60 minutes of an hour: the average and the highest of each | 24 hours |
| `…/h/2026-12-24` | The 24 hours of a day: the same | 35 days |
| `…/d/2026-12` | The days of a month: the same | 2 years |

Hours, days and months are in UTC. Each value is written again when a step of it is
over: an hour's each minute, a day's each hour, a month's each day. So the graph of the
last hour is a minute behind at most. The last time is two minutes after its end, when
no report that waited can still be about it. One step writes 64 of them at most, so in a
large cluster some come a few reports later. An average counts each report for the time
it spans, and a day's comes from the reports and not from its hours' averages. The workload deletes a
view when its time is over, since felixd has no time to live for a view's keys. It looks
once an hour.
A gap in the reports is a gap in the graph.

A VM that moves keeps its key, so its graph goes on. `<made>` is the offset of the decision
that made the VM, so a name that is given to a new VM starts a new graph. `<owner>` is the
principal that asked for it, with every byte but `a-z`, `0-9`, `-` and `.` as `_` and two hex
digits, as the name service writes one.

**Room.** A cluster with 1,000 VMs holds about 200 MB of these in the cache, one with
30 VMs about 6 MB. Reports of 32 machines come to about 3 KB a second.
The minutes cost more, since an hour's value is written whole each time: up to 60 KB a
second with 1,000 VMs, before the log is compacted.

The state is about 13 KB for each VM in a snapshot, and three times that in memory, so a
cluster with 1,000 VMs needs a limit of 256 MiB instead of felixd's 64. A step with 50 VMs in
its report takes 17 million of the default 50 million fuel.

### Who may read

| Who | What | Grant |
|---|---|---|
| Somebody of a tenant | The figures of its VMs | `cache.read` on the keys under `figures/out/vm/<owner>/` |
| An operator | Everything | `cache.read` on the keys under `figures/out/` |

A tenant can't read a machine's figures, since they show what the other tenants do.
`inputs.figures` is read by the two workloads and nobody else.

`fx top` shows what is busiest now, and `fx cat /node/core-2/figures` and
`/vm/shop/figures` the last hour. In Mission Control the graphs on Stats, on a machine's
page and on a VM's page read the same keys, for the last hour, day, month or two years.

### `alerts`

Another system workload. A rule is a request like any other, for the types
`ninelives:alert/set@1` and `delete@1`:

```json
{"format": 2, "type": "ninelives:alert/set@1", "key": "busy-machines",
 "body": {"of": "node/*", "figure": "cpu", "above": 900, "for_s": 300,
          "tell": "oncall", "again_s": 14400}}
```

- **`of`** is a machine, a VM, or all machines or all VMs: `node/core-2`, `vm/shop`,
  `node/*`, `vm/*`. A rule about VMs needs the grant `alert.set`, one about machines
  `node.view`. Whatever a rule about VMs names, it is only ever held against the VMs of who
  set it.
- **`figure`** is one of the report's, or `quiet`: seconds since the last report. A
  machine that is off sends nothing, so `alerts` sets its alarm to the moment at which
  the next machine would count as quiet. A program's input that went quiet is no rule
  here: what is expected of it is kept with the program ([fx.md](fx.md#fx-expect)).
- **`for_s`**: it has to be over the limit in each report of that time, so one peak
  tells nobody. It is over when it has been under the limit for as long. After more than
  a minute without the figure, the time starts anew. A rule about `quiet` has none,
  since `above` is a time already, 30 seconds at least.
- **`tell`** names a target that an operator set up: a web address, with its secret
  held by `felixd-http`
  ([web calls](https://github.com/GetFelix/felixd/blob/main/docs/proposals/455-web-calls.md)),
  or a mail service behind one. `alerts` sends one message when it starts and one when
  it ends, and again every `again_s` while it lasts. A message that failed is tried
  again for an hour.
- **Many at once.** What starts within 30 seconds goes out as one message for each
  target. A switch that fails would otherwise send one for every machine behind it.

Its output `out` has each start, repeat and end, keyed `<owner>/<rule>/<of>`, with the
figure's value and the time, so `fx why` can say why somebody was woken, and which report
it rested on for as long as that is kept. Its view `firing` has the same keys and is the
list that Mission Control shows on Overview. The output `message` is what a target is to
be told, 100 alerts at most and how many more there were. Nothing sends it yet. The rules, who set them and
who changed them are admission's decisions.

An alert about a figure stays on the list while nothing new is known of it, since missing is
never 0 (F3). It is over with the next report that says so, with the VM, or with the rule. A
machine that says nothing for 30 days is no longer counted, and what was told of it is over.

After an outage of `alerts` itself the alarm goes off at once, before the reports of that
time are read, and every machine would seem quiet. So when the newest report it knows is
more than a minute old, it waits for 30 seconds, and again for as long as there are more to
read. Nothing that it reads meanwhile sets the alarm to an earlier time. If there are none, they are quiet. Where all machines are off at the same moment, the
alert comes those 30 seconds later.

Before a rule is sent, the page shows when it would have gone off in the last 24 hours,
from the minutes in the view. It is the same function that `alerts` runs, over
minutes in place of reports, so a peak shorter than one may be missed.

## Invariants

- **F1.** No figure is taken from a publisher other than the machine that it is about,
  nor a VM's from a machine that it isn't placed on.
- **F2.** Nobody reads a figure of a VM of another owner, nor of a machine without the
  operator's grant.
- **F3.** Missing is never 0.
- **F4.** A machine that stops reporting makes `quiet` rules go off, whatever is wrong
  with it.
- **F5.** The workloads act on what is on the log only: a replay finds the same
  averages and the same alerts.
- **F6.** Nothing decides on these figures. Placement, admission and restarts use
  claims, leases and what was promised.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| `nl-figures` stops | The init starts it again. The graph has a gap | |
| Felix can't be reached | The service keeps the last 6 reports and sends them, each with its `ago_ms`, when it can | A minute is what a leader change may take |
| `figures` or `alerts` moves to another machine | It goes on from its snapshot and the reports since | Two hours of them are kept |
| It is down for longer than two hours | The graph has a gap, and `alerts` says after its return which machines are quiet now | |
| The message can't be sent | It is tried again, and the alert is on the list | Someone who relies on a message should test it: the page has a button |
| **The whole cluster is down** | Nobody is told | A cluster can't report its own death. The page for targets says so, and offers a sign of life: a call every few minutes to a service outside that speaks up when it stops |
| The answer to a report is lost | It is sent again, and the first of the two on the log counts. If the broker held it back, that one is counted as late as it was, a minute at most | 10 seconds of a graph are in the wrong place |
| A machine's clock is off | A report counts at the time the broker appended it, less its `ago_ms`. No time of day in it is read | |
| One machine floods | A report is at most 64 KiB, and past 14 from one machine in a minute the rest are passed over, which leaves room for the 6 that waited | |

## Security

- **Runs as.** `nl-figures`: a user of its own, no capability, in the group that may read
  other processes' control groups and `/proc`'s totals, and never a process's own
  files. Its parser for the ports' text is small, bounded and fuzzed, since a service
  that is broken into writes that text.
- **What a break-in gets.** The machine's figures, and the right to write reports as that
  machine. False figures hide or cause an alert about that machine and its VMs. F6 is
  why it is no more than that.
- **What figures give away.** Processor figures in fine steps can show what a neighbour
  computes. Tenants get those of
  their own VMs only, every 10 seconds at the finest and in thousandths, which is less than
  a guest can measure of itself.
- **Requirements.** S7 and S18: the scraper has its place. The words "to the collector" in
  both mean Felix from here on.
- **Threats.** T9, which this answers, and a new row: a machine writes false reports about
  itself or others.

## Test plan

| Test | Where |
|---|---|
| Reading each source, with counters that wrap, a disk that appears and a file that is cut off | Unit |
| F1: a report about another machine, about a VM that is elsewhere, and from a person | Unit and felixd's test cluster |
| F3 and gaps: averages over a minute with one report, none, or two after a delay | Unit |
| F4: a machine is cut off, and the message comes after the time in the rule | felixd's test cluster |
| F5: a day of reports folded in one go and with a restart at every hour | Unit, `felixd check` |
| Rules: a peak, a limit reached and left, many machines at once, a target that is down | Unit, with the function that the page uses |
| F2 | Felix's grants, tried with a tenant's token |
| What it costs: processor time of `nl-figures`, bytes on the log, and the cache with 1,000 VMs | The test cluster, before the numbers above are repeated |

## Order of work

1. The report: `nl-figures`' readers and its record, as a library with fixtures. Built.
2. The folds of `figures` and `alerts`, as functions over reports. Built, but for the
   fuzz target of the ports' text. Mission control's rules move onto the second later.
3. The service in the image, with its port rules. Built: the production image runs it as
   `figures` at uid 1110 on every role, with `renew-figures` for its certificate and token.
   It reads `/proc` and `/sys`, connects to Felix and, through `connect_local`, to the
   broker's port (9100) on core and storage machines, the control plane's (9101) and
   `felixd-system`'s (9104) on core ones, and `felixd`'s (9103) on every role, which
   `figures`, `figures-core` and `figures-storage` give it in `NL_FIGURES_PORTS`. On a
   compute worker the profile's `figures` takes the base one's place with the VM driver's
   port (9102, `vm-qemu`'s `--metrics`) beside `felixd`'s (9103), and every one names the
   slots' control groups. `node/<machine>/now` preserves each scraped service's latest
   metrics alongside the host's figures.
4. The two workloads, on felixd's workload contract 0.5. Built and run in felixd's runtime.
   `alerts` starts only on a felixd that has the alarm
   ([proposal](https://github.com/GetFelix/felixd/blob/main/docs/proposals/456-alarm.md)):
   without it nobody would hear of a machine that is off, so it stops. Left: their
   place in a cluster.
5. Graphs and `fx top` on real figures.
6. Messages: a request for each record of `message`. Needs web calls.
7. `nl-vm-driver`'s metrics port: each VM's slot, vCPUs, disks and network, by the names in
   the service's `reader::driver`. Built (`--metrics 127.0.0.1:PORT`): disks from QMP's
   `query-blockstats` without the firmware's flash, network from each tap's counters in
   `/sys/class/net`. Left: its place in the compute image (the port, the driver's filter
   and Landlock, and `nl-figures`' `--port vm-driver=`), with `nl-figures` there.

## Open questions

- **People who have Prometheus and Grafana.** Pick: a library entry that turns the view
  into their text form behind an address of the [web gateway](web-gateway.md), when that
  exists.
- **Two hours of raw reports** decide how far back `fx why` can go for an alert. Pick:
  `alerts` keeps the reports that a start rests on in its own output, for 35 days.
- **Temperatures, failing disks and fans.** They matter on real machines and need access to
  devices that this service shouldn't have. Pick: with bare metal
  ([#326](https://github.com/GetFelix/ninelives/issues/326)).
