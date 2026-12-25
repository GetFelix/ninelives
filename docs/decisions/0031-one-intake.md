# 0031: Requests about machines go through the same intake as every other request

**Status:** Accepted, 2026-12-25. It replaces the stream `sys.nodeops` in
[0014](0014-mission-control-manages-machines.md) with `sys.intake`. Everything
else in 0014 holds: who may ask, who carries out what, what admission refuses and
what `nl-ops` checks before it acts. Admission's typed requests
([#504](https://github.com/GetFelix/ninelives/issues/504)) need it.

## Context

0014 put machine operations on a stream of their own, `sys.nodeops`, and has
admission decide them. Since then admission has got typed requests for VMs, apps
and library entries, all on `sys.intake`, in one form.

Admission is a workload. felixd can't give one a second input once it has
written output, because every replay of its past would have to know where the new
stream comes in. So a cluster that runs admission today could take `sys.nodeops`
only by starting admission's history again. A second stream also means a second
form for the same thing: a request, a grant, a decision.

## Decision

**A request to reboot, power off, power on or reimage a machine is a typed request on `sys.intake`, such as `ninelives:node/reboot@1` with
the machine's id as its key. Admission decides it by the grant 0014 names for it
and writes the decision where it writes all of them. `nl-ops` and the drivers act
on an accepted decision and nothing else. There is no `sys.nodeops`.**

The body holds the boot id and the deadline. The decision holds the type, key and
body whole, and who asked, as the broker recorded it. So `nl-ops` reads
decisions only, and never compares a request with an answer. It tells requests
apart by the decision's offset, which nobody can choose, in place of an id that
the sender picked.

## Options considered

- **Start admission's history again with two inputs.** It loses which request
  every running workload came from, on every cluster, to keep a stream's name.
- **A second admission for machines.** Two programs that each know half of what a
  cluster can lose. The rule about a majority needs one that knows all of it.
- **A workload that copies `sys.nodeops` to `sys.intake`.** The copier would be the
  publisher, so the person who asked would be a field in a record again.

## Consequences

- **Admission is the only check on a request about a machine.** With a stream of its own, Felix refused someone without a
  grant on `sys.nodeops` before admission saw the request. Now anyone who may
  publish on the intake can write a request to reboot a machine, and admission is
  what refuses it, recorded with its reason. A mistake in admission's rule for
  `node.*` is no longer caught by Felix.
- `nl-ops` may read every decision in the system programs' namespace
  ([0019](0019-system-programs-namespace.md)), which tells it about VMs and apps
  too. It is on every machine, and other services there read the same stream
  already.
- One form, one place to look: `fx why` and the audit read one stream for who
  asked for what.
- `ops/`, `fx` and Mission Control hold the older text form and change with
  admission's typed requests. Nothing has run with it.

## Reopen when

- felixd can give a running workload another input.
- A deployment has to keep people who manage machines from publishing where
  everyone else does.
