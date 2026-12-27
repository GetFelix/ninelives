# Cluster formation

Status: **Accepted**, 2026-12-25, with the picks under [Decided](#decided); amended and
accepted the same day by Gabriel for [a storage machine joined after
formation](#a-storage-machine-joined-after-formation) (pick 5). Slices 2 and 3
are built (the issuer, the join's checks, `fx issuer form` and `nl-form`), and slice 4's
services are in the production image, `nl-form` and a broker for each role among them; only
a qemu formation (slice 5) shows them working together. Slice 6 is built:
the issuer's assertions for operators, `fx cluster token` and
`fx cluster init`, with the operator's client certificate from `nl-people`
([Operators' Felix access](#operators-felix-access)); `nl-people` is not in
the issuer image yet ([issuer design](issuer.md#nl-people-beside-the-issuer)). Part of
[#6](https://github.com/GetFelix/ninelives/issues/6) (Felix and felixd in
the image) and the formation row of the join design's
[Changes this design needs elsewhere](join.md#changes-this-design-needs-elsewhere).
The choices are at the end, each with its pick.

The join gives a machine certificates and a role
([join design](join.md)). It deliberately leaves out everything that makes
those machines one Felix cluster: the control plane's Raft group, the
cluster tenant, the issuer as that tenant's identity provider, and the
grants machines act under. This page is that part. Its companion,
[Felix tokens for machine services](felix-tokens.md), is how a service
turns its certificate into Felix tokens once the cluster exists.

NineLives is a distributed operating system in the spirit of Plan 9, whose
programs keep their state on the log. Formation is the moment the log
comes into being, so it should need as little from the operator as
possible and nothing the operator can get subtly wrong: no hand-typed
peer lists, no secret copied between machines.

## What it decides

| Question | Answer here |
|---|---|
| Which core machines form the first Raft group | The founding set the operator names at the issuer with **Form**, 1, 3 or 5 core nodes |
| Their Raft member numbers and addresses | The issuer assigns numbers; the operator gives each core machine's address when making its token |
| A broker's own address | The same fixed address, given with a core or storage machine's token, which the issuer turns into the broker's advertised addresses ([below](#a-brokers-own-address)) |
| How Raft peers authenticate | Mutual TLS with the Raft certificate, which now carries Felix's member name (felix#2802, in Felix 0.8.0). No peer token, so Fetch goes away |
| Who creates the cluster tenant and registers the issuer | `nl-form`, a once service on every core machine, through its own control plane's bootstrap listener on loopback |
| What the tenant starts with | The issuer as identity provider (inline keys, single-use `jti`, 60 s), and grants to the issuer's groups |
| How operators get Felix admin | Operators ask the issuer for an assertion with group `operators`, which the tenant makes tenant admin |
| `felixd init` | An operator runs it once after formation, with that admin token |

Out of scope: storage brokers' shard placement (Felix's), adding a core
member after formation (a later slice, below), the network design, and the
operator tool's commands beyond naming them.

## The founding set

Felix forms a Raft group only when every configured member answers and is
empty, and only with `FELIX_RAFT_INITIAL_CLUSTER_STATE=new`
([Felix's metadata Raft design](https://github.com/GetFelix/felix/blob/v0.8.1/docs/metadata-raft-design.md),
"First boot"). Every member must be named in every member's
`FELIX_RAFT_PEERS`, by a numeric member id, at an address of its own. So
the group is fixed before the first core machine starts its control plane,
and the issuer, which already decides every name a machine gets, decides
it.

1. The operator makes the core tokens as today, and gives each the
   machine's address (`fx issuer make-token core core-1 --address 10.0.0.11`). The
   issuer records the address with the node. A core token without one is
   refused once this design is in.
2. The operator sends **Form** with the founding node ids in order: 1, 3
   or 5 of them, each a core node with a token, none joined yet. The issuer
   gives them member numbers 1 to N in that order and records the set as
   a `Formed` registry entry. Form is accepted once per cluster: a second
   Form is refused, and Form after any core node has joined is refused.
3. A core join is held until Form exists, as approval already holds it
   ([join design](join.md#the-exchange-with-the-issuer), "Core joins wait
   for an operator"). Approval and
   Form are separate so that the set can be chosen after the tokens are
   made and before anything starts.
4. A core node joined after Form gets the next unused member number and
   `existing`. Adding it to the group is a membership change through
   Felix's operator API (a later slice, with the operator tool). Member
   numbers are never reused, as node ids are not.

Why numbers from the issuer: Felix's member id is a `u64` and NineLives'
node id is a DNS label. The issuer is the one place that sees every core
node, so it keeps the mapping, and the Raft certificate carries it, so no
machine can claim another's number.

Why addresses from the operator: the join's source address at the issuer
can be a NAT's, and a core machine's address must be stable, since every
member and every broker names it. Core machines therefore have fixed
addresses, and storage machines too, since their brokers are named the same
way ([A broker's own address](#a-brokers-own-address)); workers run no
broker and need none.

## What a core machine is given

The issuer adds these to a core node's Issued answer, beside the values it
already makes (`FELIXD_NODE_ID`, `FELIX_BROKERS`). Like those two, the
issuer refuses them in the cluster's `config` env:

| `join/env` name | Value |
|---|---|
| `FELIX_RAFT_NODE_ID` | The member number |
| `FELIX_RAFT_PEERS` | Every member of the group as `<number>=<address>:9444`, comma-separated, in number order |
| `FELIX_RAFT_INITIAL_CLUSTER_STATE` | `new` for a founding member, `existing` for any other |
| `FELIX_NODE_ID` | The node id, which the broker reads (every role with a broker, not only core) |

`FELIX_RAFT_CLUSTER_ID` and `FELIX_AUTH_TENANT` come from the cluster's
`config` env, as the other shared values do. A founding member that is
wiped and rejoins keeps `new`: Felix's first-boot rule sees that the group
exists and the member follows instead of forming, so `new` cannot make a
second group (Felix's model checks this, `FelixRaftPlacementFormAfterWipes`).

The Raft certificate changes. Today it carries `DNS = node id`
([join design](join.md#certificates-per-role)). It gains:

- the URI SAN `felix:principal:raft-member:<cluster id>:<member number>`,
  which Felix 0.8.0 requires under peer mTLS and checks against every
  vote, append and forming record, so a member cannot speak for another;
- an IP SAN with the machine's address, because Felix's peer client checks
  the server name against the address in `FELIX_RAFT_PEERS`.

The control-plane API certificate gains the same IP SAN, so brokers and
helpers can reach `https://<address>:8443` and check it.

With peer mTLS, `FELIX_RAFT_PEER_TOKEN` is not set. The issuer's Fetch
command and its RaftToken entry, which carried an operator-sealed peer
token until felix#2802 ([issuer design](issuer.md#fetch-the-raft-peer-token)),
are retired: the issuer design said they go when felix#2802 lands, and it
has.

## The cluster tenant

Felix creates a tenant, its signing keys, its identity providers and its
first grants in one atomic step, the bootstrap
(`POST /internal/bootstrap/tenants/{t}/initialize`), exactly once per
tenant across every control-plane replica; every later call gets 409
([Felix auth](https://github.com/GetFelix/felix/blob/v0.8.1/docs/auth.md#bootstrap-mode-day-0)).

**The bootstrap listener.** Every core machine's control plane runs with
`FELIX_BOOTSTRAP_ENABLED=true` on `127.0.0.1:9095`, loopback only, and a
bootstrap token, until the cluster has chosen to turn it off once formed
([below](#the-bootstrap-listener-after-formation)). The token is 32 random bytes the join makes on a core
machine and writes to `join/env` as `FELIX_BOOTSTRAP_TOKEN`, a fourth
value of the join's own beside the `NINELIVES_*` lines
([renewal design](renew.md#its-files)). It never leaves the machine and is
different on every member; each member's call reaches the same Raft store,
so the first wins and the others get 409. The init passes it only to the
services that list it in `join_env`: the control plane and `nl-form`.

**`nl-form`.** A `once` service on the core role, phase 4, after the
control plane, at a uid of its own, `form` (below). It waits until its
control plane answers on `127.0.0.1:9095`, then sends the seed below with
the token in `X-Felix-Bootstrap-Token`, as the whole body of one
bootstrap call. That one call is every step: Felix 0.8.1 creates the
tenant and its signing keys, registers the issuer with its inline keys,
writes the seed's rules and groupings, the cluster-scope ones included,
and makes `group:<issuer>#operators` tenant admin in one atomic store
operation (felix-controlplane-service, `api/bootstrap.rs`), so there is no
half-formed tenant to finish and nothing a second call could add.

- 200, or 409 with Felix's code `already_initialized`: the tenant exists.
  It writes `form/formed` in its state directory, records the cluster's
  choice for the bootstrap listener ([below](#the-bootstrap-listener-after-formation))
  and exits 0; on every later boot it sees the file, records the choice
  again if it must, and exits 0 without a connection. A call
  whose answer was lost, after a timeout or Felix's 503 "may still have
  committed", settles as 409 on the next one. If the file cannot be
  written it exits 75, and the next run gets 409 and writes it.
- 400, 401, 404, 405, 415 or 422: a wrong token, seed or listener, which
  no retry changes. It exits 78 and writes nothing.
- Anything else, a refused connection or a 409 with another code included:
  it tries again every 5 seconds for as long as another call (at most 35
  seconds) still ends within 270 seconds, then exits 75 under its
  `run_timeout_s` of 300, and the init starts it again after the usual
  backoff. Before the founding set has all started, the control plane has
  no leader and answers 503, which is this case.

A core machine joined after formation has `existing` and no seed: it says
so, records the bootstrap listener choice and exits 0. A seed beside any state but `new`, `new` without a seed,
or a seed and no token, means the join's files disagree, and it exits 78.
It checks the tenant, the token (64 lowercase hex digits) and the seed
(printable ASCII from `{` to `}`, at most Issued's 16 KiB) before
anything is sent, and never prints the token.

Why a uid of its own. `nl-form` needs the token and the seed, and the
design first put it at the control plane's uid for them, which `init check`
allows only a renewal helper. It needs neither of the control plane's
files: the init gives it the token from `join/env` in its environment
(`join_env`), as it gives the control plane, and the join installs the
seed in `credentials/form`, which only `form`'s group reads, since the
control plane never reads the seed itself. So it runs as `form`, with
Landlock reading only that directory and writing only its state
directory, and `connect_local = ["tcp/9095"]`: the packet filter lets its
uid out on loopback to that port and nowhere else
([firewall](firewall.md#the-ruleset)), and Landlock lets it connect to
that port alone. The address is fixed in the program. At the control
plane's uid it would also have held the control plane's keys and Raft
store, and the control plane could have rewritten its record.

**The seed.** Built by the issuer and delivered in a founding member's
Issued answer as `credentials/form/seed.json`, so it is the same
on every member and no machine composes it:

| Field | Value |
|---|---|
| `display_name` | The cluster name: its `FELIX_RAFT_CLUSTER_ID`, the one name the issuer keeps for the cluster |
| `idp_issuers` | One entry: `issuer` the cluster's issuer name, `audiences` the control-plane name, `jwks` the active and standby assertion public keys, `single_use_jti: true`, `max_token_lifetime_seconds: 60`, `claim_mappings` `sub` and `groups` |
| `initial_admin_principals` | `group:<issuer name>#operators` |
| `groupings` | `group:<issuer name>#felixd` to felixd's node role, `role:felixd.default.node` (NineLives runs felixd in the `default` namespace, [felixd-contract.md](../felixd-contract.md)); `group:<issuer name>#broker` to `role:ninelives.broker`; `group:<issuer name>#operators` to `role:ninelives.operator`; `group:<issuer name>#<service>` to `role:ninelives.<service>` for the machine's own services, `credentials`, `figures`, `tunnel`, `vm-qemu`, `storage-local`, `storage-replicated`, `storage-box`, `guest-dhcp`, `vm-console`, `links` and `apps`; for `apps` also to felixd's viewer roles in `system` and `default`, since it looks at how an app's programs do as a person may; and for the drivers, `vm-qemu`, `storage-local`, `storage-replicated` and `storage-box`, also to felixd's role for a plugin's drivers, `role:felixd.default.driver-<plugin>`, for `storage-local` that of `vm-backup` too, whose steps on a machine its program does; `group:<issuer name>#felixd-core` to felixd's node role in the namespace `system`, `role:felixd.system.node`, and `group:<issuer name>#felixd-system`, which has the same members, to its admission role there, `role:felixd.system.admission` ([felix-tokens.md](felix-tokens.md#two-tokens-for-one-service)), and to `role:ninelives.felixd-system`; for each founding node, `group:<issuer name>#node-<id>` to `role:node-<id>` |
| `policies` | `node.view` over `cluster:*` for `role:ninelives.broker`, which a broker's credential needs for Felix's catalog feeds, and for `role:ninelives.felixd-system`, which felixd needs for Felix 0.8.1's feed of revoked principals (admission stops their programs); `tenant.manage`, `node.view`, `node.manage`, `rbac.policy.manage` and `rbac.assignment.manage` over `cluster:*` for `role:ninelives.operator` (the last two for node grants after formation: [below](#a-storage-machine-joined-after-formation)); `node.manage` over `node:<id>` for each founder's `role:node-<id>`. In the namespace `system` ([0019](../decisions/0019-system-programs-namespace.md)), `stream.publish` on `inputs.figures` for `role:ninelives.figures`; and for `role:ninelives.tunnel`, `stream.publish` on `inputs.tunnel`, `stream.subscribe` on `wl.tunnel.out` and `cache.read` on the one key `tunnel/out/machines` of `views`; and for `role:ninelives.vm-qemu` and `role:ninelives.storage-local`, `cache.read` on the plugin's keys in `vm-placement`'s view `desired`, `stream.subscribe` on `wl.vm-placement.out` and `stream.publish` on `obs.<plugin>` ([vm-placement.md](vm-placement.md)), and for the disks' driver the images' records and `stream.publish` and `stream.subscribe` on the two streams it gets a link to one by ([vm-images.md](vm-images.md)), and the same three for the plugin `vm-backup` and that controller's view and output ([vm-backup.md](vm-backup.md)); and for `role:ninelives.storage-replicated`, the same three for its plugin and `volume-copies`' view and output ([storage-replicated.md](storage-replicated.md)); and for `role:ninelives.storage-box`, the same three for its plugin in `vm-placement`'s, and an ask to `nl-credentials` as for `role:ninelives.links` below ([storage-box.md](storage-box.md)); and for `role:ninelives.guest-dhcp`, the same view's `vm-qemu` keys and stream, `cache.read` on `ipam`'s view and `stream.subscribe` on `wl.ipam.out`; and for `role:ninelives.felixd-system`, `stream.subscribe` on `wl.admission.out`, one of the many reads its node role gives it later, and the same for `role:ninelives.apps`; and for `role:ninelives.vm-console`, `stream.create` over a namespace of its own, `system-consoles`: Felix takes that right for one stream or for a whole namespace, so in `system` a machine that runs VMs could take the name of a program's stream before the program has it. What it reads and writes there comes with its machine's token ([vm-console.md](vm-console.md)); and for `role:ninelives.links`, `wl.admission.out`, the images' records, the links' two streams the other way round, an ask to `nl-credentials` for the bucket's key, and `cache.read` on `state/` of the cache `credentials`, which says what there is to ask for ([vm-images.md](vm-images.md)); and for `role:ninelives.credentials`, its streams and its cache ([credentials.md](credentials.md#on-the-log)), `stream.subscribe` on `wl.admission.out`, and `rbac.view` over the tenant, and `cache.read` on `vm-placement`'s entries for volumes on storage boxes and `stream.subscribe` on `wl.vm-placement.out`, by which it knows which machine may ask for a box's password. For each founding node one rule says that it is core, for `role:ninelives.machines`, which has no members, so it allows nothing to anyone ([credentials.md](credentials.md#which-machines-are-core)). Felix gives no token to a principal without a right, so a service's rules are here from the first day. Felix lets only the bootstrap write cluster-scope rules ([Felix control plane](https://github.com/GetFelix/felix/blob/v0.8.1/docs/control-plane.md#metadata-api-authorization), "Day 0"), so they are here or nowhere |

felixd's node role gets its policies from `felixd init` (below), and so do the
roles for drivers; a grouping may name a role before it has policies.

**Open: how soon felixd starts after `felixd init`.** Felix refuses an
exchange that would give a token with no permissions (403, "no
permissions"), so until `felixd init` every machine's `renew-felixd` is
refused, and each try costs an assertion. It waits longer after each, up to
an hour, so felixd on a machine may start up to an hour after `felixd init`,
and after about half an hour the issuer's `assertions` alert goes off. One
way out is a permission of no use to anyone in the seed for felixd's role,
so that the first exchange works and a refresh picks up what `felixd init`
adds. The system programs' felixd has one, in a role of NineLives' own
beside felixd's (`felixd init` refuses a rule that it didn't write in one of
its roles), so it holds a token from formation on and the full rights at
most ten minutes after `felixd init`. The other felixd refreshes for itself
once it runs, which it doesn't before `felixd init`, so there it would not
be enough.

**Storage machines joined after formation.** Settled on 2026-12-25:
[A storage machine joined after formation](#a-storage-machine-joined-after-formation).

### The bootstrap listener after formation

Once the tenant exists, Felix answers every bootstrap call for it with
409, but the listener stays up, and a caller with the token could still
make another tenant (the threat model, "A second bootstrap"). Whether it
stays is the cluster's choice, made once, at provisioning ([#64](https://github.com/GetFelix/ninelives/issues/64)): on, the
default, or off.

**The choice.** `NINELIVES_BOOTSTRAP_LISTENER` in the issuer's config env,
the values every machine gets ([issuer](issuer.md#provisioning-an-issuer)):
`on` or `off`, exactly; the issuer refuses a request with anything else
(`nl-test-ceremony request --env NINELIVES_BOOTSTRAP_LISTENER=off` asks for
off). Every machine's Issued answer carries it like any other config
value, and the join refuses an answer whose value is neither. A config
without one, or an issuer older than the choice, sends none; then the join
writes `NINELIVES_BOOTSTRAP_LISTENER=on` to `join/env` itself, beside its
own lines, wherever the image lists the name, because `nl-form` lists it in
its `join_env` and the init refuses a join env that lacks a value a service
lists. Absent is on. The choice is fixed with the rest of the config: no
command changes it later.

**`nl-form` records it.** When formation is done from its machine's view,
and never before, `nl-form` writes `form/bootstrap-off` in its state
directory for `off` (to a temporary name, synced, renamed, the directory
synced) and removes it for `on`. Done means: the tenant made (200) or found
made (409), `form/formed` there from an earlier start, or a core member
joined after formation (`existing`, no seed). A formation that has not
finished, a founder still waiting for its leader, a permanent error, or
`form/formed` that could not be written, leaves the listener as it is, so
a later run can still finish. A record that cannot be written is said on
its output and the run still exits 0: the tenant exists, felixd waits for
this service, and the next start tries again.

**The init drops the listener's settings.** The control plane's service in
the image names the record as its `env_unless` file, with two of its
bootstrap settings: `FELIX_BOOTSTRAP_ENABLED` and `FELIX_BOOTSTRAP_TOKEN`
([init](init.md#the-config)). `FELIX_BOOTSTRAP_BIND_ADDR` stays, since the
init's check holds it to loopback whenever it is set, and nothing binds it
once the listener is off. PID 1 looks for
the file once a boot, as root, before it forks the control plane's
launcher, counts only a regular file beneath `$DATA` reached without a
link, and records `env_unless` with the service's name on the console when
it finds one. Every start of the control plane that boot then leaves the
three out. Felix's default without `FELIX_BOOTSTRAP_ENABLED` is off, so
nothing binds `127.0.0.1:9095`. `listen_local` still names the port; with
nothing bound it lets nothing through.

**When it takes effect.** At the control plane's first start on a boot
after the record was written: the next boot, not a restart in the same
boot, since the file is read once a boot and PID 1's loop never waits on
the disk. The control plane re-reads its certificates and does not restart
on its own, so on a founder, whose `nl-form` writes the record on the first
boot, the listener goes at the second. A core machine joined after
formation starts its control plane (phase 3) before `nl-form` (phase 4) on
its first boot, so its listener also goes at its next boot. Until then it
is on, on loopback, as it is on a cluster that keeps it.

**Safety.** A founder's listener never goes before the tenant exists from
its view, so a half-done formation keeps every founder's listener and can
finish. A machine that replaces a core machine joins with `existing`, has
no seed and never calls the bootstrap; it records `off` at once. Losing the
record only turns the listener back on from the next boot, which is the
default; writing it needs `form`'s uid or root, since the init holds the
file to `form`'s state directory, and all it can do is take the listener
away.

**What fx shows.** `fx issuer list env` lists the config's env as the
issuer holds it, one `env NAME=value` line each, then `bootstrap listener
after formation: on` or `off`: the config's value, or `on` where it has
none ([issuer](issuer.md#admin-commands)).

## A broker's own address

Felix starts a broker with `FELIX_NODE_ID` only beside
`FELIX_NODE_ADVERTISE_ADDR`, the address and internal port its peers reach
it on, as an IP address and port; a storage broker, which serves clients,
also needs `FELIX_CLIENT_ADVERTISE_ADDR`, the address and port clients reach
it on (felix-broker-service, `config/membership.rs`, Felix 0.8.1). Decided
on 2026-12-25 ([Decided](#decided), pick 2): a storage machine gets a fixed
address with its token, as a core machine does.

- **The token.** `fx issuer make-token storage store-1 --address 10.0.0.21`.
  The issuer requires a usable address (not unspecified, multicast or
  broadcast) on a core or storage token and refuses one on a worker's. It
  also refuses an address that another machine has: a joined node that isn't
  revoked, a founder, or an open token's. A joined machine's address can't be
  changed later, so a copied command line would cost a new node id. A revoked
  node's address is free for its replacement, and loopback for a one-machine
  cluster under test. A
  storage token without one is refused at Make token; one made before this
  change is refused at the join (`token_refused`), and a new token is
  needed.
- **The Issued answer.** Beside `FELIX_NODE_ID`, the issuer adds:

  | `join/env` name | Value | Role |
  |---|---|---|
  | `FELIX_NODE_ADVERTISE_ADDR` | `<address>:5001`, the broker's internal port, which the image binds (`FELIX_INTERNAL_BIND`) | core and storage; on core, the member address the peer list gives it |
  | `FELIX_CLIENT_ADVERTISE_ADDR` | `<address>:<port>`, the client port of the issuer's config, the one `FELIX_BROKERS` names | storage only |

  An IPv6 address is in brackets. Like the Raft values, the cluster's
  `config` env may not carry either. The join checks that each is an
  address a connection can go to, at those ports, spelled as the issuer
  writes it, only on the roles above, the client address only beside the
  peer address and at the same IP address, and on a core machine at its
  member address ([join design](join.md#the-exchange-with-the-issuer), "What the join checks in the answer").
- **Certificates.** The broker's internal certificate carries the address as
  an IP name on both roles, and a storage broker's client listener
  certificate carries it too, so whichever address a peer or a client dials
  is named in the certificate it is shown. Felix checks a peer by its node
  id and a client checks the cluster's broker name, so the IP name is the
  certificate saying where the broker is, as the control plane's do, not a
  name Felix 0.8.1 requires.
- **Two services.** A core broker and a storage broker differ
  (`FELIX_NODE_ROLE=internal` and no client port on core, [join
  design](join.md#core-machines-are-internal-only)), and one init service
  has one env and one port list on every role. So the image runs the
  broker as two: `broker` on core and `broker-storage` on storage, the init's
  role variants ([init design](init.md#role-variants)). They run one
  program at one account and share the credential directory the join writes,
  `credentials/broker`, and its renewal helper, but each has its own env,
  ports and state directory, and no machine runs both.

The broker therefore no longer exits at start for want of its address once a
real Issued answer is in place. An unprovisioned machine still starts
neither, since both need the role and the join's values.

## A storage machine joined after formation

Accepted on 2026-12-25 by Gabriel (pick 5 under [Decided](#decided)).

A storage machine's broker registers only with `node.manage` over its own
node. A founder's comes from the seed. A storage machine made after
formation gets its grant from the operator's token command: `fx issuer
make-token storage` writes, at the control plane and before it asks for
the token, `node.manage` over `node:<id>` for `role:node-<id>`, then the
grouping of `group:<issuer name>#node-<id>` to `role:node-<id>`. That is
the shape the seed uses for a founder, and fx writes nothing else
([fx](fx.md#fx-issuer)).

**What Felix needs for that.** Felix 0.8.1 writes a rule only for a caller
with `rbac.policy.manage` over a scope holding the rule's object, and
assigns a role only for a caller with `rbac.assignment.manage` over a
scope holding every object the role's rules name
(felix-controlplane-service, `auth/admin.rs` and
`auth/rbac/authorize.rs`). This design first said that a node scope is
held by no other scope, `cluster:*` included. That was wrong: Felix's
`object_within_scope` lets `cluster:*` hold every `node:<id>`, which is
what an operator managing the fleet holds. What was missing was the right
itself. Felix's bootstrap gives the tenant's initial admins, the
operators, `rbac.policy.manage` and `rbac.assignment.manage` over
`tenant:<t>` only, which holds no node, and only the bootstrap writes a
cluster-scope rule. So after formation nobody could write a node grant.

**The pick.** The seed gives `role:ninelives.operator`
`rbac.policy.manage` and `rbac.assignment.manage` over `cluster:*`,
beside the `tenant.manage`, `node.view` and `node.manage` it already
had there. Nothing else changes: no other right, scope or role, and no
machine's group holds either right (the seed's tests check its role
table, and the qemu formation test checks that a storage machine's own
token is refused when it tries to write a rule or a grouping).

**The cost, as accepted.** The two rights are not limited to node grants.
A stolen operator token can grant any cluster-wide right, to itself or
anyone, such as managing tenants or reading the audit log, and can write
any cluster-scope rule or grouping. What already bounds an operator
token still does: it is useless without the operator's client
certificate and its key (S10), its access token lives 15 minutes, and
removing the operator revokes `op/<name>` in Felix ([Operators' Felix
access](#operators-felix-access)). A stolen operator token already held
tenant admin and `tenant.manage`, `node.view` and `node.manage` over the
cluster before this.

**Until Felix has a narrower right.** The right Felix should have is one
that lets a caller grant one node's `node.manage` only to that node's own
group, and nothing over any other object. Once Felix has it, the operator
role should hold that right in place of these two, and the seed should
drop them.

**fx does not read first.** An operator's `rbac.view` is over the tenant,
and Felix lists a rule over a node, and a grouping to a role whose rules
name one, only to a caller who can view a scope holding the node. So fx
cannot see whether the grant is there, and a second run writes the rule
and the grouping again. Felix keeps every copy it is given; a copy grants
nothing the first did not, and removing a rule or a grouping removes every
copy. Giving operators `rbac.view` over `cluster:*` to avoid that would be
a third cluster-scope right for no gain in safety, so it was left out.

Other ways that were weighed:

- A broker role with `node.manage` over `cluster:*`: a broker that can
  manage every node is what Felix's node scope exists to prevent.
- Writing grants at the bootstrap for nodes not made yet: the bootstrap
  runs once per tenant, and the issuer cannot know later node ids.
- Waiting for the narrow Felix right: until then no storage machine could
  join after formation, so a cluster could not grow its storage.

## Operators' Felix access

Formation, `felixd init`, granting a new storage node, revoking a
principal and membership changes all need a Felix admin token. Felix
mints tokens only by exchange from a trusted identity provider, and the
only one the tenant trusts is the issuer. So the issuer answers Assert on
an Admin connection too: an operator connected with a listed key
([issuer design](issuer.md#operators)) gets an assertion with
`sub` `op/<operator name>` and `groups` `["operators"]`, and exchanges it
for a `felix-controlplane` token. The tenant makes that group tenant
admin at formation.

Assertions for operators are counted and alerted on like any other, and a
removed operator gets none. Removing an operator at the issuer does not
end a refresh chain Felix already gave them; the operator tool's removal
also revokes `op/<name>` in Felix, as revocation already does for
machines.

Built ([issuer design](issuer.md#assertions), [fx](fx.md#fx-cluster)):

- The issuer reads an Assert's client certificate as Admin does, against
  the operator list, before the machine checks. A removed operator's key,
  or any listed key once the list has run out, is refused `token_refused`.
  The count is per `op/<name>`, 24 a day, with the `assertions` alert on the
  sixth.
- `fx cluster token --audience controlplane|broker` keeps the operator's
  token good and prints its file; `fx cluster init` gets both and runs
  `felixd init` with them; `fx issuer remove-operator` removes at the
  issuer, then at `nl-people`, then revokes `op/<name>` in Felix.
- Both `fx cluster` commands first get the operator's client certificate
  from `nl-people` (below) and keep it beside the tokens as
  `operator.pem`, asking for a new one when it has less than 10 minutes
  left.
- **Where an operator's refresh token lives.** A machine's helper writes
  its tokens and leaves refreshing to its service (felix-tokens.md). On a
  person's computer fx is the only user of its files, so fx refreshes. It
  keeps one chain per audience in `<token-dir>/<tenant>/`, by default
  `$XDG_STATE_HOME/ninelives-fx` or `~/.local/state/ninelives-fx`:
  `controlplane.jwt`, `controlplane.refresh`, `broker.jwt` and
  `broker.refresh`. The directories are 0700 and the files 0600, the user's
  own, refused otherwise; each is replaced whole, the refresh token first.
  A lock file keeps two fx from spending one refresh token. A refresh whose
  answer was lost is set aside, never sent again, since Felix ends a chain
  when a spent token comes back. Why keep it at all: an exchange's access
  token lives no longer than its assertion, 60 seconds, and without a
  refresh token every command costs an assertion, which the issuer alerts
  on at six a day. The refresh chain lasts as long as Felix's refresh
  lifetime (30 days by default), so removal revokes it in Felix.

**An operator's client certificate.** The control plane and the brokers
take the exchange, and every refresh and call after it, only over a client
certificate issued to the token's principal (S10): for an operator,
`felix:principal:` and the SHA-256 of `<iss>|op/<name>`. `nl-people` on the
issuer machine signs it under the People CA, for the operator's own listed
key and that one principal, for an hour, with possession proven by the TLS
handshake; `nl-issuer` signs none ([sign-in, Operators'
certificates](sign-in.md#operators-certificates), amended 2026-12-25). The
operator tool gets a new one when the one it holds has less than 10
minutes left, and sends a new operator list and Remove operator to
`nl-people` as well as the issuer. `fx cluster` and `fx issuer
remove-operator` do.

## `felixd init`

`felixd init` creates felixd's namespaces, caches and system streams and
its roles' policies ([felixd-contract.md](../felixd-contract.md)). It runs
once, after the tenant exists, with an admin token. It is an operator's
step: `fx cluster init` runs it from the operator's own device with their
token. Until it has run, felixd on every machine starts, fails to find its
namespace, and is restarted, which the init's backoff handles. It never
passes `--grant-trim` (threat model T28).

It runs for `system` first, where `fx cluster init --programs` also starts the
programs that place VMs, give out addresses and keep the list of the tunnel's machines
([fx](fx.md#fx-cluster)), then for `default`. A storage machine has to be up,
since the streams are made there, and Felix turns a fleet feature on only with
a broker that has it.

## The order of a first start

```mermaid
sequenceDiagram
    participant O as operator
    participant I as issuer
    participant C as core 1..N
    participant S as storage
    O->>I: core tokens with addresses
    O->>I: Form [core-a, core-b, core-c]
    C->>I: join (held for approval)
    O->>I: approve each fingerprint
    I-->>C: Issued: certificates, Raft env, seed, bootstrap token
    Note over C: control plane: wait for every member, form
    Note over C: nl-form: bootstrap, 200 on one, 409 on the rest
    Note over C: renew-broker: exchange, broker starts
    O->>I: Assert (operators)
    O->>C: storage node's grant (fx issuer make-token storage)
    S->>I: join (storage token, with its address)
    Note over S: renew-broker, renew-felixd: exchange; broker, felixd start
    O->>C: fx cluster init for system (felixd init, the programs)
    O->>C: fx cluster init for default (felixd init)
    Note over C: felixd-system: runs admission, ipam and vm-placement
```

Every step after Form is automatic except approving core joins and
`felixd init`, which are the two places an operator's judgment belongs.

## Threat model

New assets and where they sit:

| Asset | Where | Who can use it |
|---|---|---|
| Bootstrap token | `join/env` on each core machine, passed to the control plane and `nl-form` | Root, init, the control plane's uid and `form`'s on that machine |
| Founding set, member numbers, addresses | Issuer registry | Operators, through Form and token commands |
| Seed | `credentials/form/` on founding members | `form`'s group; the join writes it, and `nl-form`'s Landlock rules only read it |
| Operator assertions | The issuer, per Admin connection | Listed operators |
| An operator's Felix tokens | fx's token directory on the operator's own computer, 0700, files 0600 | That operator, with their client certificate's key |
| An operator's client certificate, one hour | `nl-people`, per Certify ([sign-in](sign-in.md#operators-certificates)); `operator.pem` in fx's token directory | The holder of that operator's listed key |

| Threat | What stops it |
|---|---|
| A rogue machine joins the founding set | Form names node ids, each needs a core token and an approved fingerprint ([join design](join.md#the-exchange-with-the-issuer)); a joined node cannot be added to Form |
| A member speaks for another in Raft | The member name in its Raft certificate, which only the issuer signs, checked on every message by Felix |
| A forged peer list or address | The list comes in the Issued answer over the pinned issuer connection; a man in the middle cannot change it, and a wrong address only fails the handshake, since the certificate names the address |
| A broker advertised at another machine's address | The advertised addresses come from the operator's token in the Issued answer, over the same pinned connection, and the join refuses one on a role without a broker, at another port, or on a core machine away from its member address. Peers check a broker by the node id in its certificate and clients by the cluster's broker name, so an address that is wrong only fails the connection: the machine there cannot show that node's certificate |
| Two groups formed (split brain) | Felix's first-boot rule: every member must answer empty; the forming mark is on disk before a vote |
| A second bootstrap with another identity provider | Felix's bootstrap is once per tenant: 409. A new tenant could be created with the token, so the token never leaves the machine and is readable only by the control plane's uid, `form`'s, init and root. Code running as the control plane's uid already holds the store, so the token adds no power there. `form`'s uid runs only `nl-form`, once a boot, which sends the issuer's seed and nothing else |
| `nl-form` sends the token somewhere else | The address is fixed in the program, `127.0.0.1:9095`; its uid's only packet filter line is out on loopback to tcp/9095, its Landlock rules connect to that port alone, and its seccomp profile allows IPv4 TCP sockets only |
| A tampered seed | The issuer builds it and the join installs it from the pinned connection, in `credentials/form`, which `nl-form`'s Landlock rules only read; `nl-form` sends it verbatim and composes nothing |
| Bootstrap reached from the network | It listens on 127.0.0.1 only |
| The bootstrap listener after formation, on the same machine | On by default: a caller needs the token, which only the control plane's uid, `form`'s, init and root read, and Felix answers the formed tenant's bootstrap with 409; with the token, a new tenant could still be made. A cluster provisioned with `NINELIVES_BOOTSTRAP_LISTENER=off` has no listener from each core machine's next boot after formation ([above](#the-bootstrap-listener-after-formation)) |
| The issuer is compromised | It already yields every machine identity (0008, 0009). Formation adds the founding set and the seed, which are the same power: it could name its own machines as founders of a new cluster, but not take over a formed one, whose Raft group refuses unknown members |
| An operator key is stolen | Removing the operator at the issuer and at `nl-people` stops new assertions and certificates; the tool also revokes the Felix principal. After revocation, what is left is the access token's own lifetime, 15 minutes by Felix's default, and a certificate already signed lasts an hour at most |
| An operator's Felix token is stolen, with the key of their client certificate | It holds tenant admin and, over `cluster:*`, `tenant.manage`, `node.view`, `node.manage`, `rbac.policy.manage` and `rbac.assignment.manage`: so it can grant any cluster-wide right to anyone, such as managing tenants or reading the audit log, and write any cluster-scope rule or grouping (accepted 2026-12-25, [A storage machine joined after formation](#a-storage-machine-joined-after-formation)). Removing the operator revokes `op/<name>` in Felix, and the access token lives 15 minutes; grants it wrote stay until removed. A narrow Felix right for node grants should replace the two RBAC rights |
| felixd's system service's Felix token is stolen, from a core machine | Beside what admission and the system programs do, it reads Felix's catalog and its feed of revoked principals over `cluster:*` (`node.view`), as the broker on the same machine already can. It writes no rule and manages nothing; the feed names principals and times, not grants |
| An operator's token files are copied off their computer | Felix binds the exchange and every refresh to the client certificate's principal, so the files alone are useless without that certificate's key, which is the operator's listed key. With the key as well, removing the operator revokes `op/<name>` in Felix, which ends the chain |
| A founding member never comes up | The group does not form and nothing is written; the operator wipes and rejoins it, or issues new tokens and a new cluster. Form cannot be redone, deliberately |

## Slices

1. This design, then its acceptance.
2. Issuer: core addresses, Form, member numbers, the four new `join/env`
   values, the Raft and API certificates' new SANs, the seed, retiring
   Fetch; the join writes `FELIX_BOOTSTRAP_TOKEN` on core machines.
3. `nl-form`, in `join/` beside `nl-renew`, and its seccomp profile.
   *Built.*
4. The image: control plane, broker and felixd services in
   `images/production/init.toml` with these settings, `nl-form`. *Built,*
   with the init's `connect_local` for `nl-form`, and the broker as a core
   and a storage service at their machines' fixed addresses ([A broker's own
   address](#a-brokers-own-address)); the storage node grant is fx's, with
   the operator role's cluster-scope rights ([A storage machine joined
   after formation](#a-storage-machine-joined-after-formation)).
5. A qemu test: one founding core machine and a test issuer, formed,
   bootstrapped, a token exchanged; then three. *Built:*
   `scripts/formation_test.py`, CI's `formation` job, with one and
   three founders and a storage machine. The issuer image is provisioned
   through its config partition, the operator's steps go over its port,
   and the founders join, are approved from their consoles, form, make the
   tenant, exchange assertions, and their brokers register at their
   tokens' addresses. Then, as an operator with fx and the People
   certificate from `nl-people`: `fx issuer make-token storage` writes the
   storage machine's node grant and makes its token, the storage machine
   joins after formation and its broker registers ([A storage machine
   joined after formation](#a-storage-machine-joined-after-formation)),
   `fx cluster init` runs `felixd init` with felixd's release and an
   admission module built from its source, the storage machine's felixd
   takes its tokens and writes itself to felixd's nodes cache, and a record
   published through the storage broker with felixctl is read back. A
   storage machine's own token is refused when it tries to write a rule or
   a grouping. The founders' felixd is not waited for: it was refused
   before `felixd init` and backs off (the open point above).
6. Operator assertions at the issuer and `fx cluster init`. *Built,* and
   run by the qemu test above.
7. Adding a core member after formation.

## Decided

Accepted on 2026-12-25 with the pick in each row; the other options are kept for the record.

1. **Who fixes the founding set.** Pick: the operator sends **Form** to the
   issuer with the founding node ids, after making their tokens. Why: one
   explicit act, recorded at the issuer, and nothing can join the group
   uninvited. The other way, the first core machine to join founding a
   one-member group and every later one added by membership change, needs
   no Form but makes every cluster start as one member, with no
   redundancy until an operator acts.
2. **Core machines' addresses.** Pick: the operator gives each core
   machine's fixed address with its token, and certificates carry it as an
   IP address. Why: Felix checks the peer's name against its address, and
   NineLives has no DNS for machines before Felix runs. The other way is
   the address the issuer saw at the join, which breaks behind NAT.
   Extended on 2026-12-25: **a storage machine gets a fixed address given
   with its token, the same as core machines already do**, and the issuer
   gives a core or storage broker its advertised addresses from it ([A
   broker's own address](#a-brokers-own-address)). Why: Felix starts a
   broker only with an address it can advertise, an IP address and port,
   and the same reasons hold: no DNS before Felix runs, and the join's
   source address can be a NAT's. A worker runs no broker and still gets
   none.
3. **How the tenant is created.** Pick: `nl-form` on every core machine
   calls its own control plane's bootstrap on loopback, with a token made by
   the join, and the bootstrap listener stays on loopback afterwards unless
   the cluster was provisioned with it off, an operator's choice since
   [#64](https://github.com/GetFelix/ninelives/issues/64) ([The bootstrap listener after formation](#the-bootstrap-listener-after-formation)). Why:
   no secret is copied between machines and no operator step is needed.
   The other way is an operator calling bootstrap from their device, which
   needs the bootstrap listener reachable from the network.
4. **Operators' Felix admin.** Pick: the issuer signs operator assertions
   with group `operators`, made tenant admin at formation. Why: the issuer
   is already the only identity provider and already knows the operators;
   anything else adds a second identity provider to trust.
5. **A storage machine joined after formation.** Pick, accepted on
   2026-12-25 by Gabriel: the operator role gets `rbac.policy.manage` and
   `rbac.assignment.manage` over `cluster:*` in the seed, so an operator can
   write a new storage machine's node grant, and fx writes only that one
   node's `node.manage` rule and its grouping. Why: without it no storage
   machine can join after formation, and Felix has no narrower right yet.
   The cost: a stolen operator token can then grant any
   cluster-wide right, such as managing tenants or reading the audit log.
   The other ways are under [A storage machine joined after
   formation](#a-storage-machine-joined-after-formation). Replace the two
   rights with a narrow Felix right, granting one node's `node.manage` to
   that node's own group only, once Felix has one.
