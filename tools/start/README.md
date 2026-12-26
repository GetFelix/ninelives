# ninelives-start

Starts a workload on a NineLives cluster and says what became of it, and
sends the typed requests that make volumes, networks and VMs, attach them
and change them. It holds what a start may write to Felix, what is checked before, and the wait
for admission's answer and the controller's. It is a library on the user's own computer:
[`fx`](../fx/) uses it for `fx run`, `fx library start`, `fx volume`, `fx network`
and `fx vm`, and mission control's desktop app for its forms that do the same, so
both ask for the same thing and give the same reasons.

| Call | Does |
|---|---|
| `connect(conn)` | Connects as the person: what reads the log, and what writes a start |
| `library::list(control)`, `library::find(control, publisher, name)` | The entries of the cluster's own library, read in `system`: each from its manifest, whose sha256 is checked, with whether it is still offered. Or why this build can't use one |
| `Start::never(module)`, `Start::problems()` | What is wrong with the entry or with what was filled in. Needs no cluster |
| `ready(log, start, module)` | Whether the cluster could start it now, and everything that is missing. Writes nothing, so a page may ask as often as it likes |
| `start(log, intake, start, module, wait)` | Checks both again, asks once, and waits for admission's decision and the spec record |
| `run::look(log, ask, module, caller)`, `run::run(log, intake, ask, module, caller, upload)` | A module of one's own, as `fx run`: every reason it would be refused, writing nothing; then the checks again, the upload and one request. The caller checks the module first |
| `contract::read(bytes)`, `contract::check_settings(contract, settings)` | A module's workload contract, read without compiling it, or why felixd would not load it |
| `ask(log, intake, module, request, wait, as_asked)` | One request on `sys.intake` and its answer, for a caller that makes its own request |
| `typed::send(control, intake, request, wait)` | One typed request on `sys.intake` in `system`, admission's decision, and the answer of the controller that carries it out (`vm-placement` or `ipam`), keyed by the decision's offset; a refusal's word and reason |
| `Request::shown()` | The request as it is published, laid out for a person to read |
| `Answer::host()`, `Answer::passed()` | The machine the controller chose, and those it passed over with why |
| `given` | What a person gives, checked before anything is sent: names, sizes, addresses. And the requests made of it: `volume_create`, `Network::body`, `vm_start`, `vm_stop`. A message names what was given, `fx`'s flag or a form's field |
| `describe::described(name, flags, keys)`, `describe::check(body)` | A VM's description from flags as `fx vm create` takes them, and whether `vm-placement` takes one |
| `vm::changed(control, vm, change)` | Reads the VM's description and makes the request below of it |
| `vm::Known::read(control, vm, volumes)`, `Known::changed(vm, change)` | The same in two parts, for a form that makes the request anew as it is filled in: the first reads, the second does not |
| `restart::attach(control, drivers, intake, asked, waits, tell)` | A volume attached to a VM that runs: a stop, the attach once the VM is seen off, and a start once its entry has the disk. Each names the one before it as its `if`. It ends at the first step that is refused, not answered or not seen, and says which |
| `restart::shown(vm, volume, serial, known)` | That attach, or what `vm-placement` or the machine would refuse of it, from what was read. Reads nothing |
| `vm::reconfigure(vm, described, disks, change)` | The `ninelives:vm/reconfigure@1` that attaches or detaches one volume or network, or sets another number of vCPUs or MiB: the VM's description whole, each disk by its volume, with `if` |
| `vm::by_volume(described, disks)` | The description as a reconfigure names it, every disk by its volume, for `fx vm describe` |

A `Reason` is a word for programs (`Reason::word`) and a sentence for people
(its `Display`). `Ready::unchecked` lists what could not be checked, such as
the machines when the person may not list them; a start goes ahead with those.

## What it promises

- It has three writes: a module's hash-named values in the `modules` cache,
  one conditional publish on `sys.intake`, and one on `sys.intake` in
  `system` for a typed request. Tests read the source for any other, for any
  file but `ask.rs` that calls the first two, and any but `typed.rs` that
  calls the third (I13 of [fx.md](../../docs/components/fx.md)). A refused
  start writes nothing.
- A request whose answer was lost is never sent again.
- What admission accepted is compared, as JSON, with what was sent. An older
  felixd drops settings it does not know, and the start says so.
- A module the cluster keeps in the `chunks` cache is started only by a felixd
  that reads it from there (record level 13). `ready` looks for its last
  chunk and `start` at all of them. A person who may not read that cache is
  told which grant it takes. A caller that has the module puts it again.
- It cannot run the module on its settings. `Start::spec` gives a caller with a
  Wasm engine what to run it with, and `start_checked` gives it the cluster's
  copy of the module before anything is asked, as `fx library start` uses both.

Not here: compiling a module. That takes a Wasm engine, which a desktop app
should not carry, so a caller that uploads one compiles it first. Changing or
stopping something that was started is not built.

What it returns came from the log and may be hostile. A program escapes it
before showing it.

## Building and testing

It is a member of fx's workspace and has no lock file of its own:

```sh
cd tools/fx
cargo test --workspace
```

The tests run on a log in memory, with felixd's own admission deciding what
lands on it.
