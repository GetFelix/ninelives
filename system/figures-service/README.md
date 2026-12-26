# nl-figures, the service

Says how busy a machine and its VMs are ([figures.md](../../docs/components/figures.md),
[#339](https://github.com/GetFelix/ninelives/issues/339)). Every 10 seconds it appends one
report to the stream `inputs.figures`. It writes nothing on the machine, opens no port and
decides nothing. The report itself is in [`figures/`](../figures/), which the workloads
share. No `unsafe`.

| Module | What it is |
|---|---|
| `machine` | The files it opens: `/proc`'s totals, which disks and cards are hardware (`/sys`), the data partition's size, and the control group of each VM's slot |
| `port`, `services` | The metrics ports on loopback, 2 seconds and 1 MiB at most, and the fixed list of figures that is taken from each |
| `reader` | Two readings, and the report of the time between them. Which VM is in which slot is the VM driver's to say, on its port |
| `waiting` | The last six reports that aren't on the log yet, each with how long ago it was |
| `felix` | The connection to Felix, over mutual TLS. The connection itself is in [`machine-felix/`](../machine-felix/) |

## Try it

On any Linux, without a cluster:

```sh
FELIXD_NODE_ID=$(hostname) cargo run -- --print --data /
```

It prints a report every 10 seconds. Without `--print` it needs
`NINELIVES_INCARNATION` from the join, by which the workloads know the machine. What it is started with is in `config::USAGE`.

## Build and test

```sh
cargo test
```

The tests read a machine's files from a directory, and ports that they open themselves.
Against a Felix 0.8.1 broker it was run by hand: with the broker stopped for half a minute,
the reports of that time arrived after it, each at its own time.

In the production image it runs on every machine as `figures`, with `renew-figures` for its
certificate and token (images/production/init.toml). **Not yet:** the compute image's VM
driver port and slots, until which a report has no VMs
([figures.md, order of work](../../docs/components/figures.md#order-of-work)).
