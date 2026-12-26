# nl-vm-console

The VM console proxy ([vm-console.md](../../docs/components/vm-console.md), #332):
a person reaches a VM's serial console or screen over Felix, with no port of
its own, and each session is recorded before a byte flows. Runs on compute
machines as its own user, with no capabilities.

| Module | What it is |
|---|---|
| `wire` | The VM driver's console socket: `console` (VM id, serial, screen, or the app channel, which only the driver's app socket answers), answered `opened` with the console as a descriptor or `refused` (not running here, layout, failed); `running`, answered with the VMs the driver runs here, 16 a page |
| `driver` | Both ends of that socket: `ask` for the proxy, a connection per request with a 10 s limit; `running` for the proxy, every page; `listen` and `serve_one` for the driver, which drops any peer but the proxy's uid unanswered and answers from its `Host` |
| `session` | The messages on a VM's `in` stream (`open`, `data` of up to 64 KiB, `alive`, `close`) and `out` stream (`opened`, `data`, `closed` with why), the session records, and `unclosed`, the sessions a machine's proxy left open |
| `proxy` | The sessions as a state machine with no I/O: the open record first, the console asked for only once Felix took it, bytes only from the principal that opened the session, one serial session per VM, ends on close, after 90 s idle, when the VM leaves, when the console closes or a step fails, each with its close record before `closed` |
| `service` | The proxy with its I/O, over a `Bus` (Felix: watch a VM's `in` stream, write a record and wait for its acknowledgement, publish on `out`) and `Consoles` (the driver's socket): reads the `in` streams of the VMs the driver lists every 5 s, runs the open record's wait and the driver's answers beside the loop, holds each console as an async socket whose reads become `data`, and closes what an earlier proxy left open on start |
| `program` | The `nl-vm-console` program: `Start`, off unless `NINELIVES_VM_CONSOLES` is exactly `on` (consoles are off by default until their rights can be limited to each machine's own VMs; off, it serves nothing and reaches nothing), its flags (`--socket`, the driver's console socket; `--namespace`, `system`), its environment (`FELIXD_NODE_ID` and Felix's settings, as the other compute services take them), and `serve`, which reads the session records until they read, closes this machine's leftovers as `restart`, then runs the service |

The VM driver serves the socket with `QemuHost::console`: a running VM's
serial console is a new connection to the socket QEMU listens on, and its
screen one end of a new socket pair whose other end goes to QEMU's VNC
server over QMP (`getfd`, `add_client`). `QemuHost` is the socket's
`Host`, and its `console_vms` the VMs `running` lists.

With the `felix` feature, `felix::FelixBus` is the `Bus` and `History` over a Felix connection
`felix::connect` makes as the proxy's own principal with `publishers: true`: each VM's `in` stream
from its tail, subscribed again if Felix drops it; records on
`plg.vm.console.sessions` acknowledged per message; `out` messages; and
`sessions()`, every record, for the start's `unclosed`. The binary,
`src/main.rs`, needs that feature: `cargo build --release --features felix
--bin nl-vm-console`.

`driver`, `service` and `program` are the default `host` feature's. With
`default-features = false` the crate is `wire`, `session` and `proxy` alone,
with no dependency: `fx vm console` builds the session messages and stream
names from it on any computer.

**Not yet:** the cluster's console setting at the issuer and the join, the program in the compute image, its identity at the issuer,
the creation of each VM's `in` and `out` and of `sessions`, `fx grant` for
`vm.console`, and mission control's console tab (vm-console.md, "Where it
runs, and as whom").

## Build and test

```sh
cargo test
```

The driver tests pass a real serial console through a real socket pair in a
temporary directory; the service's tests run the loop against a fake bus
and driver, with real socket pairs for the consoles; the program's run it
against fake Felix streams with the real driver socket and a fake QEMU's
listening socket behind it.

```sh
cargo test --all-features
cargo clippy --all-targets --no-default-features -- -D warnings
```
