# 0014: Mission control manages machines through recorded requests

**Status:** Accepted, 2026-12-23. Widens the writes [0012](0012-mission-control-is-a-dioxus-client.md)
allows mission control. The node pages in mission control depend on it.
**Superseded in one part, 2026-12-25:** requests go on `sys.intake`, and there is
no `sys.nodeops` ([0031](0031-one-intake.md)).

## Context

The [mission control design](../components/mission-control.md) says it does
not administer machines: no join, revoke, reboot or replace, because those are
operator tooling, which is not designed. That line was a deferral, not a
security finding. 0011 and 0012 settle whose authority a client uses and that
its writes go through admission; neither says a client must never act on a
machine.

A cluster people run day to day needs its machines managed from the same
place they watch them: drain one before maintenance, reboot it, power off a
dead one, issue a join token for a new one, revoke one that is compromised.
Proxmox, the platform NineLives is measured against for a small cluster,
does all of this from its web UI. Leaving it to a separate tool means people
watch the cluster in one program and change it in another, and the second
program gets none of mission control's previews.

The parts already exist or are designed, each with its own authority:

- **Drain and return** are a mark in felixd's `drains` cache, written by
  `felixd drain` under a grant to write `drains`
  ([felixd design](https://github.com/GetFelix/felixd/blob/main/docs/design.md#operating-a-cluster)).
- **Reboot and power off** are a byte on the init's request FIFO or a signal
  to PID 1 ([init](../components/init.md)). Nothing on the log reaches them.
- **Join tokens, core-join approval and revocation** are the issuer's Admin
  commands, taken only from an operator certificate whose key is on a list
  signed by the offline issuer root ([issuer](../components/issuer.md#admin-commands)).
- **Power on, hard power off and reimage** are BMC or hypervisor actions,
  which [0013](0013-actuation-contract.md) puts behind a driver fenced at its
  target.
- **Replacing a compromised machine** (S25) runs from outside it: revoke at
  the issuer, then wipe through the hypervisor, BMC or a reimage.

What is missing is a way for a person's request to reach a machine's init
without a shell (S1), a new listener (S7) or root after boot (S24).

## Decision

**Mission control manages machines. Every machine operation it offers is a
request made with the person's own credentials, recorded, and decided by the
same authority that decides it from the command line; mission control holds
no authority of its own and never acts with a machine's credentials.
Operations on the log (drain, return, reboot, power off, BMC power and
reimage) are typed requests on `sys.nodeops`, checked by admission against a
grant per operation kind, and carried out by the component that owns the
action: felixd for drains, a capability-less `nl-ops` service on the target
machine that turns an admitted reboot or power-off into a byte on the init's
request FIFO, and the BMC or hypervisor driver under 0013 for power and
reimage. Operations that belong to the issuer (join tokens, core-join
approval, token and node revocation) are the issuer's Admin commands, sent
directly with the person's operator certificate, and are offered only where
that key can live outside the page: the desktop and mobile builds, from the
platform's key store or a hardware key, never the web build. Every operation
mission control offers exists first as an `fx node` command on the same path,
so the screen never has a power the command line lacks.**

| Operation | Request | Carried out by | Who may |
|---|---|---|---|
| Drain, drain with return, undrain | Mark in `drains` (as `felixd drain`) | felixd agents | Grant to write `drains` |
| Reboot, power off | `sys.nodeops` request | `nl-ops` on the target, via the init's FIFO | Admission, grant `node.reboot` or `node.poweroff` |
| Power on, hard power off, reimage | `sys.nodeops` request | BMC or hypervisor driver, fenced (0013) | Admission, grant `node.power` or `node.reimage` |
| Join token, approve core join | Issuer Admin command | Issuer | Operator certificate on the signed list |
| Revoke token, revoke node | Issuer Admin command | Issuer | Operator certificate on the signed list |
| Replace a compromised machine (S25) | Revoke node, then reimage | Issuer, then driver | Both of the above |

Admission refuses an operation that would leave the cluster unable to work:
a reboot, power off or drain that takes the control plane below a majority,
or takes more machines out at once than the cluster can lose, the same rule
S22 sets for updates. A person can see that answer before sending, because
mission control plans the request against admission the way Run does today.

`nl-ops` runs on every machine as its own user with no capabilities (S6),
in the group that may write the init's FIFO, with outbound access only to the
cluster's Felix ports (S18). It reads `sys.nodeops` for its own machine id
only, with its machine's credentials, which grant subscribe on that stream
and nothing else. It acts on a request only if admission's answer for it is
on the log, the request names this machine and this boot (the boot id the
init reports), its deadline has not passed, and it has not acted on that
request id before. It records what it did before it writes the byte, so a
request is acted on at most once per boot.

Still ruled out: a shell or host console from mission control, any listener
on a machine for it, mission control served by a machine (0012), mission
control or `nl-ops` holding any credential that reaches beyond its own
reads, and any operation that skips admission or the issuer's operator list.

## Options considered

**Keep machine management in a separate operator tool.** Simplest to secure,
since mission control would never hold an operator key. Turned down: the
tool would make the same requests with the same credentials, so the
separation adds no protection, and people would lose the capacity and
quorum previews mission control already draws at the moment they need them.

**A management server that mission control calls, holding admin
credentials.** The way most dashboards work, Proxmox's included. Turned down:
it acts with its own authority for whoever asks, the confused deputy 0011
and 0012 turn down, and it is one more privileged listener whose compromise
reaches every machine.

**A small authenticated API on each machine.** Direct and fast. Turned down:
a new listener per machine (S7), a second authentication path beside Felix's,
and a remote control surface on a machine that S1 keeps without one.

**Have felixd act on reboot requests.** felixd already reads the log on every
machine. Turned down: felixd runs workloads, and giving it the FIFO group
lets any compromise of the workload runtime reboot the machine. A separate
service that does one thing keeps that power apart.

## Consequences

- People who manage machines need operator credentials, and who issues them
  is still the operator tooling design. This record does not settle it; it
  sets what those credentials are used for.
- The web build cannot revoke or issue tokens. Teams that only use a browser
  do those from the desktop app or `fx`. When the browser credential question
  (0012) is settled, it may also settle whether an operator key can be used
  from a page.
- A new service, `nl-ops`, ships in the image, with its isolation tests (S6),
  its ports (S7, S18) and a fault test: a request replayed after a reboot,
  past its deadline, for another machine or without an admission answer is
  not acted on.
- A new stream, `sys.nodeops`, and grants per operation kind. Admission gains
  the quorum and loss-budget checks above.
- Every machine operation is a record or an issuer Admin entry with the
  operator's name, so `fx why` explains a reboot the way it explains a
  workload's output, and an auditor gets one history for both.
- The mission control design's line "It does not administer machines" is
  replaced by a pointer to this record.

## Reopen when

- The operator tooling design lands and chooses a different home for
  operator credentials.
- Felix can check a request's authority per record, so `nl-ops` no longer
  needs to read admission's answer itself.
- The browser credential question is settled in a way that lets an operator
  key be used safely from the web build.
