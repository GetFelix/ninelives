# 0034: Credentials are sealed to the core machines, which give each one only where it is used

**Status:** Accepted, 2026-12-25. Not built. It answers the open question on the
cluster's secret source in [plugins.md](../plugins.md),
[vm-backup.md](../components/vm-backup.md) and
[vm-images.md](../components/vm-images.md). It adds an eighth certificate kind to
[0008](0008-ca-keys-and-machine-certificates.md) and changes S8. The design is
[credentials.md](../components/credentials.md).

## Context

A request names a credential and never holds one (0013). Nothing says yet where the
value is. Five designs wait for that: a storage box's sign-in
([volumes-and-networks.md](../components/volumes-and-networks.md#storage-on-another-box)),
the backup bucket's key, the images key, a web call's key
([felixd#455](https://github.com/GetFelix/felixd/issues/455)), and any plugin that calls
an outside service.

What is wanted:

- A person types a password once, in `fx` or Mission Control. A machine that joins next
  month can use it without the person.
- It is on no stream in the clear, in no log line and in no file that is backed up.
- A machine that is taken over gives away what it was using, not everything.
- A VM can start after a power cut with nobody there.

## Decision

**A credential's value is sealed on the person's own device to the core machines' keys.
The sealed form is kept in a Felix cache. `nl-credentials`, a small service on each core
machine, opens it for one service on one machine at a time, only when the log says that
this machine has work that needs it, and sends it sealed to a key made for that one
question. The service keeps it in memory.**

- **A credential says where it may be sent**, with address, and that can't be changed
  without giving the value again. So nobody gets a password by pointing a box's name at
  a machine of their own.
- **The person signs what they set**, and each core machine checks the signature and the
  grant itself before it writes the version in a book of its own. A version is used when
  more than half of them have it. The log carries the request, but a forged record on it
  can't put another value in.
- **Nobody can read one back**, operators included. It can be replaced, one version can
  be ended while the next is in use, or all of it deleted.
- **Every time one is given out is on the log**: which version, to which machine, for
  what. When a machine is taken over, that list says what has to be changed.
- **The core machines' sealing keys are vouched for by a certificate kind of their
  own**, under a root of its own, for the reason 0029 gives.

## Options considered

- **On the issuer machine.** It holds the cluster's most valuable keys already and runs
  least. It is also one machine, and the cluster is built to go on without it for a day.
  A VM on a storage box couldn't start elsewhere while it is down.
- **On storage machines, beside `nl-links`.** They see every record as it is, so today's
  rule that a sealed value is safe from a broker would go.
- **Core machines, chosen.** Someone who has one can already make tokens for anybody
  (T24), and could ask for any credential in another's name. So holding them there gives
  away little more. When Felix closes that gap, this service is what is left, and 0034
  is to be looked at again.
- **Believing the accepted record, with no signature.** Simpler, and what every other
  request does. But storage machines hold the `system` namespace's records, so one that
  is taken over could swap the backups' key for its own. Reading a secret is bad, and
  that would be worse.
- **Sealed to every machine that may need it, with no service in between.** Nothing to
  run. Each new or replaced machine then needs somebody to type every password again.
- **A secrets server in a VM**, such as OpenBao. More than is needed here, and a VM
  can't hold what is needed to start VMs. A company that has one could be a source
  later.
- **In each image or on each machine's config partition.** A changed password would mean
  every machine is touched, and every machine would hold everything.

## Consequences

- The yearly ceremony signs one more intermediate, and core machines join with one more
  certificate.
- Core machines keep a small file that isn't on the log: the books. It is the one place
  where this design departs from "state is on the log", because the log is what it
  guards against. Losing one costs nothing while the others are there.
- Setting needs more than half of the core machines, as the control plane does.
- S8 said that credentials are never written to Felix streams. It now says "never in the
  clear".
- Sealed values outlive their deletion on old disk blocks and in copies of a broker's
  disk. Only a core machine's key opens them. So when a core machine is taken over,
  every credential changes, which `fx node replace` lists.
- If every core machine is lost, the values are gone, unless the operator keeps the
  recovery key that is made with the cluster.
- NFS has no password. A box trusts an address, and nothing here changes that.

## Reopen when

- Records on Felix are signed, so that a broker can't forge an accepted one. The books
  can then go.
- Felix no longer keeps every tenant's signing keys on core machines (T24).
- A company needs its own secrets server to be the only source.
- Machines have a TPM-sealed key (S16), which could hold the sealing key.
