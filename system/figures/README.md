# nl-figures

Figures of machines and VMs ([figures.md](../../docs/components/figures.md),
[#339](https://github.com/GetFelix/ninelives/issues/339)): what the service on each
machine, the two workloads and Mission Control share. A library that opens nothing and
reads no clock. No `unsafe`.

| Module | What it is |
|---|---|
| `read` | A machine's counters, from the text of `/proc/stat`, `meminfo`, `diskstats` and `net/dev`, of a control group, and of a service's metrics port, and what two readings say of the time between them. A counter that started anew says nothing of that span |
| `report` | The record on `inputs.figures`, written and read. `Report::take` accepts it only from the machine that it is about, by the principal Felix has for it, with the VMs that are placed there (F1). `Repeats` passes over what it sends again, and `Flood` what it sends beyond 14 in a minute |
| `fold` | The minutes of an hour, the hours of a day and the days of a month, for everything that figures are about, and which cache values to write. `View` reads one back |
| `rules` | An alert rule as it is asked for, when it starts, is told again and is over, for a figure and for a machine that went quiet. `Together` gathers what starts within 30 seconds. `preview` runs a rule over the minutes of a view |
| `history` | The `figures` workload: a report or a placement in, and the keys to write and delete out. `kept` says when a view goes |
| `watch` | The `alerts` workload: a rule, a report, a placement or its alarm in, and what starts and is over, the messages and the next alarm out |
| `place`, `state` | Which VM is where and whose, as `vm-placement` says it; and a workload's state in a snapshot |

Everything is in whole numbers and takes its times from the records, so a replay finds
the same averages and the same alerts (F5). What couldn't be read is left out and never
0 (F3).

## Build and test

```sh
cargo test
cargo build --release --target wasm32-unknown-unknown
```

One test folds a day of reports of two machines, in one go and with a restart from the
state at every hour, and compares every value.

The service that writes the reports is in [`figures-service/`](../figures-service/), and
what makes the two workloads felixd's in [`figures-workloads/`](../figures-workloads/).

**Not yet:** a fuzz target for the ports' text; Mission Control's alert page on `rules`.
