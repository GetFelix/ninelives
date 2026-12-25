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

The VM driver serves the socket with `QemuHost::console`: a running VM's
serial console is a new connection to the socket QEMU listens on, and its
screen one end of a new socket pair whose other end goes to QEMU's VNC
server over QMP (`getfd`, `add_client`). `QemuHost` is the socket's
`Host`, and its `console_vms` the VMs `running` lists.

With the `felix` feature, `felix::FelixBus` is the `Bus` over a Felix
connection the caller makes with `publishers: true`: each VM's `in` stream
from its tail, subscribed again if Felix drops it; records on
`plg.vm.console.sessions` acknowledged per message; `out` messages; and
`sessions()`, every record, for the start's `unclosed`.

**Not yet:** the binary that makes the connection and runs the service
(with felixd's workload runtime on compute machines); `fx vm console`;
mission control's console tab.

## Build and test

```sh
cargo test
```

The driver tests pass a real serial console through a real socket pair in a
temporary directory; the service's tests run the loop against a fake bus
and driver, with real socket pairs for the consoles.
