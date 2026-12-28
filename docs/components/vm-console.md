# VM console (`nl-vm-console`)

Status: design, in review ([#332](https://github.com/GetFelix/ninelives/issues/332)). The proxy's sessions, its messages, and the driver's console socket with both consoles are built in [`plugins/vm-console/`](../../plugins/vm-console/), the VM driver and vm-qemu; the service on the Felix streams, `fx vm console` and mission control's viewer are not. The byte path is decided: console bytes travel over Felix (2026-12-25), not through a port of their own, so [plugins.md](../plugins.md)'s port 5901 row goes. The rest of the page is proposed.

## What it does

A person opens a VM's serial console or its screen from mission control or
with `fx vm console`. `nl-vm-console`, on the machine that runs the VM,
carries the bytes between QEMU and the person as Felix messages, so no
machine gains a listener (S7) and the console grant is Felix's grant on the
VM's console streams. Each session's open and close, with the principal
Felix stamped on the request, goes on a stream of its own before any byte
of the console flows.

## What it does not do

- Listen. Machines have no shell or remote login (S1), and this adds no
  port: not QEMU's VNC port, and not the port 5901 that
  [plugins.md](../plugins.md) set aside for a TLS proxy. That way would
  open a port on every compute machine to people's networks, need a
  certificate per person, and check the grant itself.
- Record what was typed or shown. A session's record is who, which VM,
  which console, and when it opened and closed.
- Copy files or a clipboard, or attach a USB device or a CD.
- Survive a move: a VM that moves to another machine ends its sessions,
  and the person opens a new one there.
- Touch QMP. The VM driver, which already holds QMP, hands the console over
  (below).

## Interfaces

### Two consoles per VM

- **serial**: the guest's first serial port, the chardev the driver already
  binds as a listening Unix socket in its run directory
  (`plugins/vm-qemu/src/command.rs`, `Fd::Console`). Bytes both ways.
- **screen**: QEMU's VNC server with no listener (`-vnc none`) and a
  display device (`-device bochs-display`, which OVMF drives, or a VGA card for a VM with BIOS;
  on an Arm machine `ramfb`, with a virtio keyboard and pointer). A client is
  added only through QMP's `add_client` with `protocol: vnc`,
  `skipauth: true` and a descriptor passed with `getfd`, so the only way to
  QEMU's screen is a descriptor the driver chose to pass. The person's
  client speaks RFB through the session; mission control carries a small
  RFB viewer.

### The console socket (driver to proxy)

The VM driver listens on a `SOCK_SEQPACKET` socket,
`/run/ninelives/vm-driver/console`, in a directory of a group only
`nl-vm-console`'s user is in, and checks the peer's uid with `SO_PEERCRED`.
One datagram each way, as the attach and taps sockets:

| Type | From | Body |
|---|---|---|
| `console` (1) | proxy | VM id (`u8` length and bytes), which console (`u8`: 0 serial, 1 screen) |
| `opened` (2) | driver | (empty); one end of a new `socketpair` as `SCM_RIGHTS` |
| `refused` (3) | driver | reason (`u8`): not running here, the console's layout, failed |
| `running` (4) | proxy | A VM id to go on after, or empty for the start |
| `running` (5) | driver | Up to 16 VMs it runs here now under their current claims, in id order (each a `u8` length and bytes; count `u8` first); and whether there are more (`u8`) |

For **serial**, the driver connects to the VM's console socket and passes
that connection. QEMU's socket chardev takes one client at a time, and a
second connection would wait unanswered, so the proxy, the only one that
asks on its machine, refuses a second serial session on a VM `busy`. For **screen**, the driver makes a
`socketpair`, gives one end to QEMU (`getfd`, then `add_client`) and
passes the other; QEMU's VNC server takes several clients.

The driver answers only for VMs it runs now, under their current claim,
and `running` lists exactly those: the proxy reads the `in` streams of
the VMs it lists, every few seconds, and ends the sessions of a VM that
leaves the list (`moved`).

### The session streams (person to proxy)

Per VM, in the plugin's namespace:

| Stream | Who writes | Who reads |
|---|---|---|
| `plg.vm.console.<vm>.in` | People with `vm.console` on `vm:<vm>` | `nl-vm-console` on the VM's machine |
| `plg.vm.console.<vm>.out` | `nl-vm-console` | People with `vm.console` on `vm:<vm>` |
| `plg.vm.console.sessions` | `nl-vm-console` | Cluster admins, mission control's audit view |

The `vm.console` grant is exactly `stream.publish` on the first and
`stream.subscribe` on the second, so Felix decides who reaches a console
and the proxy checks no grant of its own. The `in` and `out` streams are
in memory and kept for minutes; `sessions` is durable.

Messages on `in`, each with a 16-byte session id the person's client picks
at random:

| Message | Body |
|---|---|
| `open` | session, console (`serial` or `screen`) |
| `data` | session, up to 64 KiB |
| `alive` | session, sent every 30 s while the client is open |
| `close` | session |

and on `out`: `opened`, `data` and `closed` (with a reason: `closed`,
`idle`, `busy`, `moved`, `restart`, `failed`, `gone`), each with its session.

`nl-vm-console` subscribes to the `in` streams of the VMs running on its
machine, asking Felix to stamp each event with its publisher. On `open` it
writes the open record to `sessions` (session, its machine, VM, console,
principal, time) and waits for Felix's acknowledgement, then asks the driver for the
console, and only then answers `opened`. From then on it accepts `data`,
`alive` and `close` for that session only from the same principal, and
drops any other principal's. A session ends on `close`, after 90 s without
`alive` or `data` (`idle`), when the VM stops or leaves the machine
(`moved`), or when the console's descriptor closes (`gone`); each end writes the
close record before `closed` goes out. A session that ends while its open
record is still on its way is closed once that has landed, so the stream
never holds a close first. The close names the machine too: a client picks
the session's id and everyone who reads the VM's `out` sees it, so the same
id on another machine is another session. A VM has at most 16 sessions at a
time; one more is refused `busy`.

On start, the proxy reads `sessions` for sessions its machine opened with
no close record and writes one for each (`restart`): their descriptors went with
the old process.

### fx

`fx vm console <vm> [--screen]` opens a session and connects it to the
terminal (serial), or prints a local RFB address for a viewer of the
person's choice to connect to, bound to 127.0.0.1 on the person's
computer (screen). `Ctrl-]` closes a serial session.

## Invariants

- **C1.** No machine gains a listening socket for consoles beyond the
  driver's Unix socket, and QEMU listens on no TCP port.
- **C2.** Bytes reach a console only from a principal Felix allowed to
  publish on that VM's `in` stream, and only into a session that principal
  opened.
- **C3.** Every session that carried a byte has an open record written
  before the first byte, and a close record once it ends, written by the
  proxy that opened it or by its next start.
- **C4.** `nl-vm-console` holds no capability, no QMP connection and no
  descriptor of a VM it was not handed one for.
- **C5.** The driver hands a console only for a VM it runs under its
  current claim.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| The proxy crashes | Its descriptors close; QEMU drops those clients; the next start closes the open records as `restart` | The person reopens; the record stays whole |
| The person's computer goes away | No `alive` for 90 s: the session ends `idle` | A console left open is not a door left open |
| Felix cannot take the open record | The session is not opened (`failed`) | C3 comes before the console |
| The VM moves or stops | Its sessions end `moved` | The new host's proxy serves a new session |
| A flood of input, or a guest that does not read | Up to 64 `data` messages wait for the guest; one more ends that session `failed` | One person's paste cannot starve other VMs' sessions |
| A guest that prints without end, or Felix takes a VM's `out` slowly | The proxy reads that console only as fast as Felix takes its bytes, four reads at a time | Every VM has its own way to Felix, so no other waits |
| A second serial session while one is open | Refused `busy` by the proxy | QEMU's socket chardev takes one client, and a second connection would wait unanswered |

## Security

- **Runs as.** `nl-vm-console`, its own user, no capabilities, on compute
  machines. It reaches Felix and the driver's console socket only.
- **Trusts.** Felix's authorization of publishers on `in` and its stamp of
  the publisher; the driver's word on which VMs it runs. Nothing a person
  sends is parsed beyond the four message types: `data` is bytes for the
  guest.
- **Requirements.** S1 (no shell: a console is the guest's, never the
  host's), S7 (no listener added), and the record #332 asks for.
- **Threats.** T86 is unchanged: the guest's own console is what a person
  reaches, and RFB is parsed by QEMU as it would be on a listening port,
  but only after Felix authorized the sender. A person with `vm.console`
  on one VM reaching another VM's console is C2; one who holds the grant
  injecting into someone else's session is C2's second half.

## Test plan

| Test | Where |
|---|---|
| The message codecs, each refusal and the session state machine (open record before `opened`, other principals dropped, idle, close) | Unit, against fake streams and a fake driver |
| The driver answers `console` only for a VM it runs; `screen` adds a VNC client through `add_client` | Unit, against the driver's fakes |
| A serial session in the test image: the login prompt comes back over `out` | The test image, with the driver, the proxy and a broker |
| A screen session gets an RFB handshake | The test image |
| Someone without `vm.console` publishing on `in` is refused by Felix; a second grantee's `data` to the first's session is dropped | Integration against a broker |
| A proxy killed mid-session leaves an open record that its next start closes as `restart` | Integration |

## Open questions

- Whether mission control's RFB viewer is built in Dioxus or taken from an
  existing viewer compiled to WebAssembly.
- Whether a screen session should be view-only unless asked, so a second
  viewer cannot type by accident.
