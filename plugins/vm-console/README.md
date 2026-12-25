# nl-vm-console

The VM console proxy ([vm-console.md](../../docs/components/vm-console.md), #332):
a person reaches a VM's serial console or screen over Felix, with no port of
its own, and each session is recorded before a byte flows. Runs on compute
machines as its own user, with no capabilities.

| Module | What it is |
|---|---|
| `wire` | The VM driver's console socket: `console` (VM id, serial or screen), answered `opened` with the console as a descriptor or `refused` (not running here, layout, failed) |
| `driver` | Both ends of that socket: `ask` for the proxy, a connection per request with a 10 s limit; `listen` and `serve_one` for the driver, which drops any peer but the proxy's uid unanswered and answers from a function the driver gives it |
| `session` | The messages on a VM's `in` stream (`open`, `data` of up to 64 KiB, `alive`, `close`) and `out` stream (`opened`, `data`, `closed` with why), the session records, and `unclosed`, the sessions a machine's proxy left open |
| `proxy` | The sessions as a state machine with no I/O: the open record first, the console asked for only once Felix took it, bytes only from the principal that opened the session, one serial session per VM, ends on close, after 90 s idle, when the VM leaves, when the console closes or a step fails, each with its close record before `closed` |

The VM driver serves the socket with `QemuHost::console`: a running VM's
serial console is a new connection to the socket QEMU listens on, and its
screen one end of a new socket pair whose other end goes to QEMU's VNC
server over QMP (`getfd`, `add_client`).

**Not yet:** the service that reads and writes the Felix
streams around `Proxy`; `fx vm console`; mission control's console tab.

## Build and test

```sh
cargo test
```

The driver tests pass a real serial console through a real socket pair in a
temporary directory.
