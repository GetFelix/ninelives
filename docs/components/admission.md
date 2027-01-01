# Admission

Who may do what, decided once and written down: felixd's admission, with a rule
for each request that is not about a felixd workload.

**Status:** built in [`system/admission/`](../../system/admission/)
([#504](https://github.com/GetFelix/ninelives/issues/504)). It needs a felixd
release with typed requests before a cluster runs it. Decisions:
[0025](../decisions/0025-apps-are-directories.md),
[0031](../decisions/0031-one-intake.md),
[0032](../decisions/0032-volumes-and-networks-stand-alone.md).

## What it does

Everything a person asks of the cluster is a record on `sys.intake`, and
admission is the felixd workload that answers each one on `wl.admission.out`. A
client, `fx` or Mission Control, holds no right of its own and calls nobody. What
carries a request out, felixd, `vm-placement`, the address controller, `nl-ops`,
`nl-credentials` or the `library` and `alerts` programs, reads accepted decisions and
nothing else. The policy shares that stream with every workload, which felixd's own module does not.
It shows nobody more: who may submit a request may read the decisions.
Apart from its own and its owner's workload streams, a workload that somebody
asks for reads no other stream there: the rest of `system` is what the machines
say of everybody's VMs, volumes and networks.

The cluster's own programs do read it, and each other's outputs. felixd runs
nothing in a namespace with admission but what admission accepted, so an operator
starts them by a request too, and the policy has a table of them
(`PROGRAMS`): the id each runs under, the streams it may read and the effects it
may ask for. The id is what the rule goes by. Whoever asked first owns an id for
good, and an operator asks for these when the cluster is set up, before anybody
else holds a right in `system`. When that operator goes, the programs stay.

felixd's own module decides requests about workloads. This one is built from the
same code (`felixd_core::admission`), decides those the same way, and has a table
of [rules](#requests) beside it. A cluster runs one or the other, and can go from
felixd's to this one by an upgrade of its module, `felixd run --id admission
--upgrade-at`: it takes over the state.

## What it does not do

- **Say whether a VM, a volume or a network is there.** Their controllers do. A VM
  that was accepted may have found no room, and only `vm-placement` knows.
- **Say whether there is room.** Room changes between the decision and the act.
- **Carry anything out,** or know whether it was.
- **Keep who holds which grant.** That is Felix's, and a copy of it is on the log.
- **Decide a change of a program that runs.** An app's update that has one is refused:
  felixd takes no request for it yet ([apps.md](apps.md#open-questions)).
- **Count for a quota.** It decides who may set one. `vm-placement` and the address
  controller keep to it, since they know what there is
  ([volumes-and-networks.md](volumes-and-networks.md#quotas)).

## Interfaces

### A request

```json
{"format": 2, "type": "ninelives:vm/create@1", "key": "db", "if": 4711, "body": {…}}
```

`key` is the name of the thing. `if`, which may be left out, is the `request` of the
decision that the person was looking at. Who asks isn't in it: that is who the
broker says published the record. The forms are felixd's
([records.md](https://github.com/GetFelix/felixd/blob/main/docs/records.md#requests-and-decisions)).

### Requests

Each body is read by the crate that acts on it, so what admission accepts is what
the other side takes.

| Type (`ninelives:…@1`) | Grant on the key | Also a grant on what it names | Body read by |
|---|---|---|---|
| `vm/create`, `vm/reconfigure` | `vm.create`, `vm.reconfigure` | `network.attach` on each network, `volume.attach` on each volume that exists, `volume.create` on each new one that is given a name, `image.read` on each image, `storage.use` on each storage box | `nl-vm-placement` |
| `vm/start`, `vm/stop`, `vm/delete` | `vm.start`, `vm.stop`, `vm.delete` | | `nl-vm-placement` |
| `vm/restart` | `vm.stop` | `vm.start` on the same VM | `nl-vm-placement` |
| `volume/create`, `volume/grow`, `volume/delete` | `volume.create`, `volume.grow`, `volume.delete` | `image.read` on the image it is filled from, `storage.use` on the storage box it is on, `volume.snapshot` on the volume whose snapshot it is made from | `nl-vm-placement` |
| `volume/snapshot`, `volume/delete-snapshot`, `volume/rollback` | `volume.snapshot`, the same, `volume.rollback` | | `nl-vm-placement` |
| `storage/add`, `storage/remove` | `storage.add`, `storage.remove` | `credential.use` on the credential with the box's password | `nl-vm-placement` |
| `image/create`, `image/finish`, `image/upload-links` | `image.upload` | | `nl-vm-images` |
| `image/delete`, `image/delete-link` | `image.delete` | | `nl-vm-images` |
| `volume/use-copy` | `volume.force`, on the volume's name | | Here: `{"machine", "confirmed_off"}`, and `confirmed_off` must be true. `volume-copies` carries it out ([storage-replicated.md](storage-replicated.md), `use-copy`) |
| `network/create`, `network/change`, `network/delete` | `network.create`, `network.change`, `network.delete` | `network.lan` for one on the machines' own wire, `network.vlan` to name a VLAN | `nl-ipam` |
| `node/reboot`, `node/poweroff` | `node.reboot`, `node.poweroff` | | `nl-ops`' checks |
| `node/forget` | `node.forget` | | Here: an empty body. `nl-vm-placement` refuses a machine it has heard from lately ([vm-placement.md](vm-placement.md#a-machine-gone-for-good)) |
| `machine/labels` | `machine.labels`, on the machine's name | | `nl-vm-placement`: `{"labels": {"<label>": true, false or null}}`, 1 to 64 labels. `vm-placement` carries it out and says whether the machine is there ([vm-placement.md](vm-placement.md#labels-an-operator-sets)). It decides where VMs may go, so it is an operator's grant |
| `library/offer`, `library/withdraw` | `library.offer` | | `nl-library` |
| `app/start`, `app/stop`, `app/update` | `app.start`, `app.stop`, `app.update` | Those of each item, by its own type, and `workload.run` for each felixd workload that is started | `nl-library` |
| `app/step` | `app.step`, for the service that asks for [`apps`](apps.md#an-updates-steps) alone | Those of the program's item, of whoever asked for the update | `nl-library` |
| `app/copy` | `app.copy`, on the copy's name | `app.copy` on the app, and on the name of each network that is made for the copy | `nl-library` |
| `app/keep`, `app/end` | `app.copy` | | `nl-library` |
| `vm/copy`, `vm/keep`, `vm/end`, `network/copy` | `app.copy` | Only as an item of the three above ([below](#a-copy-of-an-app)) | `nl-vm-placement`, `nl-ipam` |
| `alert/set`, `alert/delete` | `alert.set`, `alert.delete` | `node.view` on the machine for a rule about one, and on all of them for `node/*` | `nl-figures` |
| `quota/set`, `quota/delete` | `quota.set` | | `nl-quota` |
| `trust/set`, `trust/delete` | `trust.set` | | Here: `{"class", "labels", "principals"}` — required exclusive placement labels (`tenant=*`, `trust=*`, `dedicated=*`) per principal, named tenant, namespace (`ns.<name>`), or `everyone` ([#348](https://github.com/GetFelix/ninelives/issues/348)) |
| `credential/set`, `credential/make`, `credential/end` | `credential.set` | `credential.cluster` to make a key of the cluster's own | `nl-credentials` |
| `credential/delete` | `credential.delete` | | `nl-credentials` |

A grant is a Felix rule of `stream.publish` on `<namespace>.sys/ask.<grant>=<key>`.
`ask.vm.create=.*` is every VM, and `ask.vm.create=web-.*` each whose name begins
with `web-`. An image is written `<namespace>_<name>`, or
`<namespace>_<id>` where it is asked for by its id, so `ask.image.read=public_.*` is all of
`public`. A `.` in a pattern is any character: with one between the two, that grant would
reach `public-2` too. A grant on all machines is
one that reaches the key `_every`, which no machine can be called.

`workload.run` is on `<namespace>_<id>`. A program that this admission accepts runs in
its own namespace, `system`, so on core machines, beside the controllers. Only an
operator holds `workload.run=system_.*`, and anybody else's app has VMs alone. Decision
0036, proposed, has one admission for every namespace, so that an app's programs run
where people's programs do. A request for a workload by itself is felixd's own form and
asks for no grant yet: that takes a change in felixd, and no cluster should run this
admission before it.

For a stored credential the grant here is not enough, and is not what counts. Each core
machine checks the person's signature and asks its own control plane for the same grants
([credentials.md](credentials.md#whose-value-it-is-the-signature-and-the-book)), since a
storage machine could write "granted" on the log. Admission refuses what they would
refuse anyway, at once and where the person looks. It can't check a signature: the crypto
library doesn't build for WebAssembly.

### An app

`app/start` holds the app whole, and admission decides each of its programs as if
the person had asked for it alone: by its own type's rule and with their own grants.
All are accepted or none is, and the refusal names the one it was for. Then the
app's decision is followed by one for each program, and felixd and `vm-placement`
act on theirs without knowing of apps.

- A program whose name is taken by something the app didn't start is refused as
  `exists`. It would be changed into the app's, and stopped with it.
- `app/stop` stops each program, with the asker's own grants. A workload is stopped
  by who owns it, so by who started the app.
- Started again after a stop, each workload goes on from its own streams. A VM is
  asked for with a `create` and a `start`: if there was no room for it the first
  time it is made now, and otherwise `vm-placement` answers `exists` to the first
  and does the second.

- `app/update` starts and stops nothing by itself. All that it will do is tried, and
  undone again, so that it is refused now if a step would be. Then `apps` asks for its
  steps one by one. Each is taken once, in its order, and only for the update that is
  under way.
- A step is decided as whoever asked for the update, with their grants of that moment.
  Somebody who lost a grant since has the update go back.

### A copy of an app

`app/copy` ([copies-and-undo.md](copies-and-undo.md#requests)) is decided with one
`network/copy` for each private network that the app's VMs are on, and one `vm/copy` for all
its VMs. `app/keep` and `app/end` have one item each, `vm/keep` and `vm/end`.

- **The items are taken only in such a request.** Asked for alone, whoever asks, they are
  refused as `not_by_itself`: a VM copied without its app would be of no app, and nothing
  would say that it ended.
- **A copy holds all that the app does,** so `app.copy` on the app is as strong as reading its
  disks. It takes no `vm.create` or `network.create`. The copy's own name and its networks'
  begin with it, so a grant is given as `app.copy=shop.*`, for copies called `shop-try`.
- **A network on the machines' own wire isn't copied.** Admission keeps of a network whether it
  is one, from the request that made it.
- **It goes without a request,** when its time is over or a machine needs the room. So nothing
  is kept here of its VMs and networks, and `if` says nothing about them. That the copy itself
  is gone, the service that asks for `apps` says, with a step `gone`. Then its name is free.
- **It is started again with its own VMs or not at all.** A VM of the same description made
  anew would have empty disks and be on the app's own networks. For the same reason an update
  that brings a VM into a copy is refused as `not_supported`.

### Refusals

`reason` is felixd's: `no_grant`, `unknown_type`, `invalid_id`, `unreadable`,
`over_limit`, or `refused` when a rule said no. Then `word` says why:

| Word | When |
|---|---|
| `invalid_body`, `invalid_key` | It doesn't read, or has a field nothing here knows. A request never means less than the person asked |
| `not_supported` | The form has room for it and nothing does it yet: an app's update that would change a program that runs. Somebody who asked would believe it was done |
| `changed_since` | A later request about the key was accepted than the one in `if` |
| `one_at_a_time`, `past` | A machine: [below](#invariants). Its deadline has passed |
| `not_by_itself` | A part of an app's copy that was asked for alone |
| `trust_class` | A VM, volume, app, or running Wasm workload omitted its tenant's required exclusive placement label (`tenant=*`, `trust=*`, `dedicated=*`) or claimed one assigned to another tenant ([#348](https://github.com/GetFelix/ninelives/issues/348)) |
| `exists`, `no_such`, `not_running`, `another_entry`, `is_copy`, `not_a_copy`, … | An app, a library entry or an alert rule: these are admission's decisions and nothing else, so it knows ([apps.md](apps.md#starting-and-stopping), [library.md](library.md#requests)) |

### State

For each thing: the latest accepted request about it, and who made it. For an app
also what it is, every program it had and what it is a copy of, for an entry the manifest of each version,
for a machine its deadline. A VM's description isn't kept. `felixd inspect admission`
shows it.

## Invariants

- **A1.** Nothing is accepted without the grant of its type on its key, held by who
  the broker says asked, directly or through a role.
- **A2.** Nothing named in a body is reached without a grant on that too.
- **A3.** An app is accepted whole or not at all, and a refusal leaves the state as it
  was.
- **A4.** The same records give the same decisions, from any snapshot.
- **A5.** While one machine may be away, by a request it was sent, no other machine is
  sent one: until 10 minutes after its deadline, the latest of them if it was sent several.
- **A6.** A version of a library entry stands for one manifest for good.
- **A7.** Two grants are never told apart by a character that a pattern takes for
  another: `vm.create` as a pattern would also reach `vm-create`.
- **A8.** No request of a valid size takes more than a quarter of a step's fuel in a tenant with
  200 apps and 1,000 programs. A step that runs out stops admission for everybody.

## Failure modes

| What fails | What happens |
|---|---|
| The machine it runs on | Another takes over from a snapshot, as with any workload. Requests wait on the log |
| It is down | Nothing new starts, stops or changes. What runs goes on |
| No copy of the tenant's rules has come yet | Every request in the table is refused as `no_grant`, and says that there is no copy |
| A grant was given a moment ago | It reaches admission within felixd's poll, 2 seconds |
| A rule here has a mistake | It is the only check there is for the table's requests ([0031](../decisions/0031-one-intake.md#consequences)). A changed module is tried first on the requests of the past, with `felixd replay --what-if` |
| A machine never comes back from a reboot | The next one can go 10 minutes after the first one's deadline. Admission reads no facts about machines, so whoever asks has to look |

## Security

It is a felixd workload: no network, no files, no clock of its own. It takes the copy
of the grants only from the principals in its `copiers` setting, which `felixd init`
writes. Everybody who may publish on `sys.intake` can hand it bytes, so its code
indexes nothing, unwraps nothing and does no unchecked arithmetic on them (lints),
and every list in a body has a length that ends.

It widens nothing. Someone who starts an app needs the grants of all that is in it,
so an app can't be used to reach what its person can't.

`node.view` is a grant of admission's here, and of Felix's for reading a machine's
figures ([figures.md](figures.md#who-may-read)). Whoever hands out one should hand
out the other.

## Test plan

| What | Where |
|---|---|
| A1, A2: each type without its grant, and with all but one of what it names | `tests/rules.rs` |
| A3: felixd-core's own tests compare the state after each kind of refusal; here, an app with a VM its person may not make | `tests/rules.rs` |
| A4: a day of requests in felixd's runtime, from a snapshot before each one, against the rules run natively | `tests/replay.rs` |
| A5, A6, A7 | `tests/rules.rs` |
| A8 | `tests/replay.rs` |
| It goes on from the state of felixd's own admission | `tests/replay.rs` |
| An entry that ships, as a client starts it | `tests/rules.rs` |
| On a broker, with a node killed between a decision and its record | felixd's `tests/admission.rs`, for the same code |

## Open questions

- **Which machines the control plane needs.** With facts about them admission could
  let two compute machines go at once, and refuse a core machine that a majority
  needs. felixd can't give a running workload another input. Until it can, one at a
  time is safe and slow. Decided when an update of all machines is built.
- **Stopping somebody else's app.** felixd lets the owner of a workload or an operator
  named in the module stop it. Whether `app.stop` should be enough is decided with
  the first person who needs it.
- **The publishers that sign an index** are a list in the module, `getfelix` alone. It
  becomes a setting when a second one comes.
