# Replacing a compromised machine

What the cluster does once a machine is believed compromised: cut it off,
end everything it held, wipe it from outside and let it join again as a new
machine (requirement S25). Tracked in
[#75](https://github.com/GetFelix/ninelives/issues/75).

Status: proposed here. `fx node replace` previews the steps (slice 2), and
with `--yes` runs the issuer's part of slice 3 for a worker or storage
machine: the role from the issuer, step 1 on the person's word
(`--cut-off`), step 2 checked at the issuer before and after, step 3's
wait, and with `--control-plane` step 4's revocation of each of the
machine's principals (`felixd`, `broker` on storage, and one for each other service
that reaches Felix), computed from the issuer's name and the node's current incarnation,
and the rule that it has left. It leaves the
`node-<id>` group's grant: Felix cannot tell an IdP group's members, so
removing a group's grant revokes every principal of the tenant, which
would make every machine authenticate again in the middle of an incident.
Only the issuer can assert the group, and it refuses the revoked node, so
the grant is no use to anyone without the issuer's key, which yields every
node's grant anyway. Whether to remove it later is an open question below.
The run stops at the first step it does not run, and step 9 is
`fx issuer make-token`. A core machine is refused,
since it must leave Raft before step 2. A second run checks the issuer. The pieces it orders are designed
elsewhere: revocation and the wipe in [join.md](join.md#wipe-and-rejoin-s25),
the issuer's Admin commands in [issuer.md](issuer.md#admin-commands), and
operations from mission control and `fx` in
[0014](../decisions/0014-mission-control-manages-machines.md). This page
puts them in one order, per role, adds the steps nothing owns yet, and
makes the whole thing one command.

## Why

Root on a machine can plant files the services read at every start
(configs, CA bundles, join output) or crafted filesystem metadata. noexec,
dm-verity and encryption at rest do not remove these (T19), so recovery is a
wipe, not a clean-up. And a machine holds credentials that outlive it: its
own certificates for up to 24 hours, the refresh chains of its principals,
and on a core machine the Raft peer token and every tenant's signing-key
seeds (A2). A wipe ends none of those. Each step that ends one has to run,
in the right order, every time, under pressure. One command that runs them
and records each is safer than a runbook.

## What it does

`fx node replace <id>` runs the steps below for the machine's role, in
order. Each step is a request the person's own credentials make (0014), is
recorded, and is idempotent, so a run that stops can be run again. The
records only guide a second run: before it skips a step, it checks that
step's real state at its owner (the issuer, the control plane, the Raft
members, the target), since after a core compromise the thief can mint any
tenant's tokens and write "done" for a step it never let happen. Mission control's node page offers the same
command, with every step previewed before anything is sent.

### Every role

1. **Cut it off.** Through the machine's BMC or hypervisor driver, fenced
   (0013): power it off hard, or, where the driver supports it, take its
   network ports down and keep it running for forensics. This comes first
   because every later step ends something the machine could otherwise
   still use while the steps run. The driver's lease holder must be another
   machine, since a machine asked to cut itself off can ignore the request
   and record "done"; and the result must be seen by something other than
   the machine being replaced: the BMC's or hypervisor's own power state,
   or the switch's port state, read by the command. If neither holds, or
   the machine has no driver, the person cuts it off by hand and confirms
   that it is off or unplugged, and the command records that as their
   word. Step 1 stops the machine itself, not a copy of its keys elsewhere,
   which only expiry ends (What it does not do).
2. **Revoke at the issuer**: Admin command 4, revoke node. Renewals and
   assertions stop at once, and its current serials are refused (join.md,
   step 1).
3. **Wait out assertions**: 150 seconds, as join.md step 2 says, until Felix
   refuses old assertions itself
   ([felix#2839](https://github.com/GetFelix/felix/issues/2839)).
4. **Revoke at the control plane**: each of the machine's service
   principals, which ends their refresh chains and the broker streams their
   tokens opened, and remove the `node-<id>` group's grant (join.md, steps
   3 and 4). And write the rule that the machine has left, by which
   `nl-credentials` gives it nothing any more: its certificates work for some
   hours yet, and it signs asks for stored passwords with one
   ([credentials.md](credentials.md#which-machines-are-core)). `fx` writes it, since
   adding a rule disturbs nobody.
5. **Confirm its work moved.** Its leases lapse by their own time to live,
   usually before steps 1 to 4 are done; removing it from felixd's `nodes`
   would not end them sooner. This step waits only until every lease the
   machine held has lapsed, then lists where each workload went and which
   have no other node to run on. Those do not hold up the steps after it: an
   exposed credential matters more than a workload waiting for room. Effects it had in flight are fenced at their targets
   (0013).
6. **Rotate what it could resolve**: every actuation credential the machine
   could resolve, because its role served that kind (a BMC password, a
   hypervisor API key, a storage token), is rotated at its target and in
   the credential store. The command lists them from the machine's role and
   the kinds it served, and stops until each is marked rotated, since only
   the target's owner can rotate it.
7. **Keep evidence, if asked**: a disk snapshot through the hypervisor or
   storage driver, before the wipe. Off by default; a snapshot is the
   attacker's planted files, and it is kept out of every machine's reach.
8. **Wipe**: a reimage through the driver, which rewrites the data
   partition and zeroes the config partition (join.md).
9. **Rejoin as a new machine**: a new token for a **new node id**, since a
   revoked id is never reused, and a new incarnation and keys. The command
   makes the token only when the person asks, since a machine may be
   retired instead.

### Storage machines, in addition

Between steps 5 and 8:

- **Replace its replicas.** Every shard replica it held is reassigned to
  another storage machine, and the new replica copies from honest ones.
  Felix's replication compares bytes and refuses a conflict, so records the
  attacker rewrote on this machine do not spread
  ([threat model](../threat-model.md#what-one-compromised-machine-can-do)),
  but a shard whose only in-sync replicas include this one is reported, not
  trusted: its records are checked against the security log's chain where
  they are security records, and otherwise named to the operator.

### Core machines, in addition

A core machine holds the control plane's secrets, so everything those
secrets protect must change.

- **Leave Raft membership first**, right after step 1 and before step 2,
  since step 4 and everything after it need the remaining members to
  agree, and the machine must not vote on them (S25). With three core
  machines, two remain: the cluster keeps a quorum but survives no further
  loss until the replacement joins.

Between steps 4 and 8:

- **Rotate the Raft peer token** on every remaining member. Today that means
  restarting every member together
  ([felix#2813](https://github.com/GetFelix/felix/issues/2813)), which is a
  short control-plane outage; the command says so before it starts.
- **Rotate every tenant's signing key.** The machine held every seed (A2),
  so every token any tenant holds may be forged. Each tenant's key is
  replaced with no verify-only window, since the thief can mint tokens with
  a fresh issue time (0008), and every client re-exchanges. Expect a short
  authentication outage for every tenant.
- **Re-issue the cluster-admin and bootstrap credentials** it held while
  the cluster formed, if any are still valid.
- **If it was also an issuer**: this is an issuer compromise. Its
  intermediates are stolen, and only new roots end their trust: the trust
  updater's rotation ([trust-updater.md](trust-updater.md)), not this
  command.

## What it does not do

- **It does not decide that a machine is compromised.** A person does,
  from an alert, the security log ([security-log.md](security-log.md)) or
  anything else. The command asks for a reason, which it records.
- **It does not end the machine's certificates before they expire.** Felix
  has no certificate revocation, so a certificate the thief copied works on
  mutual TLS for up to 24 hours. Step 1 is what stops the machine itself;
  a copy elsewhere is stopped only by expiry (T31).
- **It does not take back the brokers' lease keys.** A core or storage
  machine had them, and their replacement isn't built
  ([join](join.md#the-lease-keys)). Alone they open no connection: a copy
  also needs a client certificate, which ends as above.
- **It does not close a broker that cannot reach the control plane.**
  Felix's revocation fails open there until the feed returns.
- **It does not repair.** A half-finished replacement is finished by
  running the command again, never by undoing steps.

## Interfaces

```
fx node replace <id> --role <core|storage|worker> --reason <text>
    [--keep-evidence] [--retire] [--json] [--yes [--cut-off]]
```

- `--role` is given by the person, since the preview reads nothing from the
  cluster. A run reads the role from the issuer's records first and refuses
  a `--role` that disagrees, before it sends anything.
- `--cut-off` is the person's word that they cut the machine off by hand
  and saw it off from outside it. Until a driver does step 1, a run without
  it stops there with exit 2 and sends nothing.
- Without `--yes` it prints every step for the machine's role, the request
  each makes and the grant each needs, and sends nothing, like `fx run`'s plan.
- With `--yes` it runs them in order, printing each as it completes. A step
  that needs a person (cutting off a machine with no driver, rotating a
  credential at its target) stops the run with exit 2 and says what to do;
  running the command again continues.
- `--retire` skips step 9.
- The run keeps no record of its own state. A second run, from `fx` or mission
  control, asks each step's owner what was done before it skips the step: the
  issuer, the control plane, and admission's decisions for the steps that are
  requests on `sys.intake` ([0031](../decisions/0031-one-intake.md)).

Grants: the issuer operator certificate for step 2, the control plane's
`tenant.manage` and `rbac.*` for step 4, `node.power` or `node.reimage` on
`node:<id>` for steps 1 and 8, and for a core machine the cluster tenant's
`tenant.manage` for the key rotations. No one grant does all of it, and the
command does not ask for one.

## Invariants

- **R1.** Nothing the machine held stays valid after the run, apart from
  certificates that expire within 24 hours of step 2.
- **R2.** The machine is cut off before any step that its cooperation could
  undo.
- **R3.** A run stopped at any step and run again ends in the same state as
  a run that never stopped, whatever the step records say, since each step
  is skipped only once its owner shows it done.
- **R4.** A revoked node id never joins again.

## Failure modes

| What | What happens | Why |
|---|---|---|
| The driver cannot reach the BMC or hypervisor | Step 1 stops the run and asks for the machine to be cut off by hand | Revoking while it still runs leaves it 24 hours of certificates and open streams |
| The run stops partway | The next run reads the step records, checks each at its owner, and does what is not done | R3 |
| Step records were forged | The check at the owner finds the step not done, and the run does it | Records are a guide, not proof |
| A core replacement while another core machine is down | Refused before step 1 unless forced: leaving Raft would lose quorum | A forced run is the operator's choice to take the control plane down |
| A credential's owner cannot rotate it now | The run waits at step 6, and the node page shows the credential as exposed | Skipping it leaves a working credential with the attacker |

## Test plan

| What | Proves | Where |
|---|---|---|
| Each role's step list, and that the order puts cutting off first | R2 | fx unit test |
| A run killed after each step, then run again | R3 | fx unit test against a fake issuer, control plane and driver |
| A worker replaced on a qemu cluster: its workloads move, its tokens are refused, it rejoins under a new id | R1, R4 | qemu cluster test |
| A core machine replaced: quorum kept, peer token and tenant keys rotated, old tokens refused | R1 | qemu cluster test, once felix#2813 lands |

## Slices

1. This proposal.
2. `fx node replace` as a preview only, listing the steps per role.
3. Steps 2 to 5 and 9, which need the issuer and the control plane only.
4. Steps 1, 7 and 8 through the drivers (#264).
5. Storage replicas and the core steps, as Felix's rotation lands.

## Open questions

| Question | Who decides | By when |
|---|---|---|
| Whether step 1 powers off by default or keeps the machine up with its network cut, for forensics | Gabriel | Before slice 4 |
| Whether a replaced core machine's tenant key rotation should be done per tenant, in waves, to spread the authentication outage | Gabriel | Before slice 5 |
| Whether step 4 removes the `node-<id>` group's grant, which revokes every principal of the cluster tenant, or leaves it until Felix can revoke a group's members only | Gabriel | Before a storage machine is replaced for real |
