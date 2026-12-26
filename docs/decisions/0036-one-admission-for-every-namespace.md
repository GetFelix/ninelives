# 0036: One admission decides for every namespace

**Status:** Proposed. It answers a question that
[0019](0019-system-programs-namespace.md) and
[0025](0025-apps-are-directories.md) leave between them: in which namespace the
programs of an app run, and who decides that they may. It changes one sentence of
0019: `system`'s admission decides for the other namespaces of the cluster tenant
too, and they have none of their own. It needs a change in felixd, which nobody has
started.

## Context

A felixd namespace has its own streams, its own nodes and its own admission. 0019
puts NineLives' system programs in one, `system`, whose nodes are core machines
only. Programs that people start belong in the cluster's other namespace, `default`,
whose nodes are all machines (core machines only where
[0018](0018-workloads-on-core-machines.md)'s `core_workloads` allows it).

People ask for VMs, volumes, networks and apps in `system`, because `vm-placement`
and `ipam` run there and may only act on decisions that no worker can forge. An app
holds both kinds of part, and 0025 wants one decision for all of them. So
`app/start` is decided in `system`, by an admission that accepts an app's Wasm
programs as workloads of its own namespace. Built that way:

- a person's program runs on a core machine, beside the controllers, whatever
  `core_workloads` says;
- it can read the streams of `system` that aren't a workload's, such as every
  machine's reports;
- the same is open to anybody who may ask for a VM, without an app: a felixd workload
  request on that intake is decided as in any namespace.

No image runs this admission yet, so nothing is exposed today.

Having two admissions has an older fault too. In `default` every machine is a node,
and any node may hold admission's lease and write its decisions. A worker that is
broken into can so have any program started there in anybody's name.

## Decision

**One admission, in `system`, decides every request in the cluster, and each
workload it accepts names the namespace it runs in. `default`, and a plugin's
`plugin.<id>`, have no admission: their nodes run a workload only if a decision in
`system` accepted exactly that spec for exactly that namespace.**

- **Asking.** There is one intake, `system`'s `sys.intake`
  ([0031](0031-one-intake.md)). A workload in a request has a field `namespace`. A
  person who leaves it out means `default`. Only an operator starts a program in
  `system`.
- **Who may.** Running a program needs a grant, `workload.run`, on
  `<namespace>.<id>`, written as an image's name is. So `workload.run=default.shop-.*`
  is every program in `default` whose name begins with `shop-`, and says nothing of
  `system`. Without the grant a workload request is refused, a plain felixd one too.
- **What a program may read** is checked against the streams of its own namespace.
  It can't name another's.
- **Writing it down.** The machine that holds `system`'s admission also writes the
  accepted specs of the other namespaces, each on that namespace's `sys.specs`, and
  makes their streams. It alone holds the credential for that. No worker does.
- **Checking it.** A node of `default` reads the decision in `system`, with a right to
  read that one stream, and compares the spec and the namespace before it runs it.
  This is the check felixd has, reading elsewhere.
- **Everything else stays where it is.** Leases, epochs, assignments, snapshots,
  modules, a program's own streams and what the drivers see are the namespace's own,
  and so is its scheduler.
- **An app stays one decision.** Its programs go to `default` and its VMs to
  `vm-placement`, and all of it is accepted or none.

Until felixd can do this, a program in an app is accepted in `system` only from
somebody who holds `workload.run` there, so from an operator. An app of VMs needs
nothing of this.

## Options considered

- **Hand the programs on.** `system` decides the app and a service asks
  `default`'s admission for each program. The order of trust is right, since `system` is
  the stronger one. But the second admission can refuse, or its lease can be lost,
  after the first has accepted, so half an app can run: what 0025 set out to prevent.
  The service, not the person, would be who asked, and felixd has no way to say for
  whom. The workers' hold on `default`'s decisions stays.
- **Decide apps in `default`** and hand the VMs on to `system`. Turned down on
  trust: a worker can forge a decision in `default`, and would so make VMs, attach
  volumes and join networks in anybody's name. 0019 exists to prevent it.
- **Leave programs in `system`** and keep core machines apart by labels. A Wasm escape
  on a node of `system` can write every controller's decisions.
- **Two admissions that agree** on an app before either accepts. It holds up both on
  each other, needs a time limit and a way back, and gives nothing that one admission
  doesn't.

## Consequences

- felixd needs: a namespace in a workload's item, in the owner's table and in the
  spec check; the check and the writer of specs reading decisions from the namespace
  that the cluster names; and a grant for workload requests. The spec record and the
  decision's form get one more field, so it is a level of their formats. It is one
  setting of an agent, and a felixd without NineLives keeps an admission in each
  namespace.
- **A worker that is broken into can't start a program any more.** It can still do
  harm to those it runs, and take over leases in `default`, until a lease has a
  token of its own ([felixd#74](https://github.com/GetFelix/felixd/issues/74)).
- **Nothing new starts while no core machine runs admission.** What runs keeps
  running, and its scheduler still moves it. Felix itself is gone when the core
  machines are, so this adds no new way to fail.
- **Every machine can read every decision**, the ones about VMs, networks and apps
  too, since it checks its programs against them. A decision carries what was asked
  for, so a request may name a secret but never hold one, and what a machine
  shouldn't know of other machines' work has to stay out of a request.
- One program decides everything, so its speed bounds the cluster's requests, and a
  mistake in it reaches further. Its rules are plain functions that are replayed over
  the past before an update ([admission.md](../components/admission.md)).
- `fx`, Mission Control and `felixd run` send to one place. `fx why` on a program goes
  from its spec in `default` to a decision in `system`, as it does for a VM.
- Enabling a plugin ([0015](0015-plugins.md)) can start its controllers in
  `plugin.<id>` in the same decision that accepts it.
- A cluster that has run an admission in `default` keeps its history there. The first
  decision about each of its programs in `system` takes it over, which has to be a
  step of the upgrade. No NineLives cluster is in use yet.

## Reopen when

- A second tenant that doesn't trust this cluster's operators needs to decide for
  itself what runs in its namespace.
- Admission's rate is what holds a cluster back.
