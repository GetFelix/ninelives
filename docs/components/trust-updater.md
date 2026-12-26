# Trust updater

How a running machine's trust roots change: a single-purpose updater,
`nl-trust`, the only writer of `$DATA/trust/` after the join, that installs
a new set of roots only when the offline issuer root signed it and only if
it is newer than the set it has. Tracked in
[#107](https://github.com/GetFelix/ninelives/issues/107).

Status: designed here, partly built. The set's format and checks are
`join/src/trustset.rs`, and the install into `trust/g<generation>/` with
`current` switched in one rename, and the inboxes, are
`join/src/trustdir.rs`. `nl-trust` as a service, the join writing the
first set into this layout, and delivery are not built yet. Decided in the join design: the trust
update path is a signed single-purpose updater, built in M4
([join.md, Trust](join.md#certificates-per-role)).

## Why

Every machine holds six roots in `$DATA/trust/`: issuer, cluster, internal,
Raft, storage
([0029](../decisions/0029-storage-peer-certificates.md)) and credentials
([0034](../decisions/0034-credentials-are-sealed-to-the-core-machines.md)), one file each, written by the join and writable by nothing
afterwards (0008 step 5). That keeps a network-facing renewal helper from
widening what its service trusts, but it makes replacing a root a cluster
rebuild. A machine on a new root and one still on the old reject each other
on mutual TLS, so they cannot move one at a time
([0008, Recovery](../decisions/0008-ca-keys-and-machine-certificates.md)).
Two events need a root replaced: an issuer compromise, after which its
intermediates are stolen and only a new root ends their trust, and the
roots' 10-year expiry. Both are rare, so a path that is not built is a path
that fails the one time it is needed.

## What it does

- **One writer.** `nl-trust` runs at a uid of its own, the only uid that
  can write `$DATA/trust/` after the join. No renewal helper, no service and
  no other part of the image can write there. It has no network rights: its
  seccomp filter has no `socket`, and its Landlock rule set gives it
  reading and removing files in its inbox (below) and writing only under
  `$DATA/trust/`.
- **Signed by the offline issuer root.** A root set is the six roots, each
  file holding one or two certificates, with a generation number. It is
  installed only if it is signed by the issuer root that the installed set
  names as the signer of the next one. The issuer root has no online
  intermediate (0008), so an issuer compromise does not give the thief this
  key.
- **One step at a time.** A set's generation must be exactly one higher
  than the installed one. The installed set offered again is a no-op. A
  replayed old set cannot bring back a removed root, and one set with a
  huge generation cannot lock out the sets after it. A machine that missed
  steps takes each one in turn (Delivery).
- **Staged rotation.** 0008's steps with two roots per file for a while:
  1. Generation n+1 adds the new root beside the old in each file that
     changes. Every machine installs it and restarts its Felix services,
     since Felix reads CA files at startup
     ([felix#2816](https://github.com/GetFelix/felix/issues/2816)).
  2. The issuer reissues every certificate under the new root, at each
     machine's next renewal, within 24 hours.
  3. Generation n+2 removes the old root. Every machine installs it and
     restarts its services again.

  Rotating the issuer root itself works the same way: generation n+1 is
  signed by the old issuer root, holds both issuer roots, and names the new
  one as the signer of n+2.
- **Atomic.** A set is written to `$DATA/trust/g<generation>/` (the four
  files and the signed set itself), synced, and only then does a rename
  point the symlink `$DATA/trust/current` at it. A power cut leaves either
  the old set current or the new one, never a mix. Services' CA settings
  name `$DATA/trust/current/<root>.pem`. The previous generation's directory
  is kept until the next install, and older ones are removed.
- **Landlock on the directory.** The init makes Landlock rules by opening
  each path with symlinks refused (sandbox/linux.rs, `NO_SYMLINKS`), and a
  rule made when a launcher starts would otherwise stay on the old
  generation's directory. So each service's rule is read access on
  `$DATA/trust` itself, which covers every generation; the service follows
  `current` when it opens its CA file, and the file it reaches is beneath
  the rule. This loosens one thing: each service can now read all four
  roots, not only its own. They are public certificates, read-only to it,
  so nothing it trusts changes.

## What it does not do

- **It does not survive a stolen issuer root.** Whoever holds the offline
  key can push any roots. That is the same trust the join already places in
  it, since every token pins its fingerprint.
- **It does not stop a freeze.** Someone who can stop new sets reaching a
  machine keeps it on its current roots. A set has no expiry on purpose: a
  set that expired while the issuers were down would take the whole cluster
  off mutual TLS. Instead each machine reports its generation (in its boot
  record, [security-log.md](security-log.md)), and mission control and
  `fx` show machines that are behind.
- **It does not restart services itself.** An install takes effect at the
  next restart of each Felix service. Restarts are an operator's rolling
  reboot (0014), until Felix reloads CA files without a restart.
- **It does not end a stolen intermediate's trust before step 3.** Felix
  has no revocation; until the old root is removed, the old intermediates
  still chain.

## Interfaces

### The signed set

Records in the issuer's encoding, as the operator list and break-glass
authorizations are:

| Tag | Field |
|---|---|
| 1 | Version, `1` |
| 2 | The cluster's issuer name, so one cluster's set is refused by another |
| 3 | Generation, 8 bytes |
| 4 | Issuer roots, one or two DER certificates |
| 5 | Cluster roots, one or two |
| 6 | Internal roots, one or two |
| 7 | Raft roots, one or two |
| 8 | Storage roots, one or two ([0029](../decisions/0029-storage-peer-certificates.md)) |
| 9 | Credentials roots, one or two ([0034](../decisions/0034-credentials-are-sealed-to-the-core-machines.md)) |
| 10 | The SubjectPublicKeyInfo of the issuer root that must sign the next generation |
| 11 | The 64-byte P-256 signature, by the key tag 10 of the installed set names, over `ninelives trust-set v1\0` and every byte before it |

A set is 1 to 16 KiB on the wire. The domain string keeps a signed set from
reading as an operator list or a break-glass authorization, and the other
way round. The ceremony that makes the roots signs generation 1, and the
issuer keeps every set it was given. A joining machine installs the
issuer's current set from Issued, as signed, with its own generation, after
checking that tag 4 holds the issuer root its token pinned and that the
answer's certificates chain to the set's roots. A cluster made before this
design has no signed set: its machines' join writes one from the roots it
received, unsigned, as generation 1, naming the pinned issuer root in tag 9.

### Checks before an install

In order, each refusing the set and leaving the installed one current:

1. It parses within the bounds above, with each tag once and in order. If
   its signed part (everything but tag 10) is the installed set's, it is the
   installed set again: a no-op, with no further checks. The installed
   bytes are trusted, and an ECDSA signature has a second valid form, so
   the signed part is what is compared.
2. Tag 2 is this cluster's issuer name.
3. Tag 10 verifies against the key the installed set's tag 9 names.
4. Tag 3 is exactly the installed generation plus one.
5. Every certificate is a self-signed P-256 CA certificate, and each root
   file holds one or two. A root new to this machine must be valid now; a
   root it already holds is kept even after it expires, so a late rotation
   can still overlap it.
6. Each of tags 4 to 8 keeps at least one root that the installed set
   holds for the same CA, so no CA's roots are all new. A step that
   replaces a root outright, with no overlap, would cut the machine off its
   peers, so the updater refuses it. And tag 9 names the key of one of the
   set's own issuer roots, so a set cannot hand the next signature to a key
   it does not trust.

### Delivery

The set is signed, so any channel can carry it:

- The operator hands a set to an issuer with a new Admin command, Trust
  set, which checks it as above against the issuer's own view and
  records it in the registry. Joins from then on include it in Issued.
- Machines fetch sets through `nl-renew`, which already talks to the
  issuer. A renewal request carries the machine's installed generation, and
  the answer carries the issuer's current one. A helper that sees a higher
  one fetches the set for exactly the installed generation plus one, which
  the issuer serves from its registry, and drops it into its inbox. Once
  `nl-trust` installs it, the next renewal fetches the one after, so a
  machine that was off during a rotation takes every step in order.
- Each renewal helper has its own inbox, `$DATA/trust-inbox/<service>/`,
  writable only by that helper's uid, and keeps at most one file there,
  written to a temporary name and renamed. A compromised helper can fill
  only its own inbox with one file and cannot remove another helper's.
- `nl-trust` watches the inboxes. It opens each file without following
  links and without blocking (`O_NOFOLLOW`, `O_NONBLOCK`), takes it only if
  `fstat` says it is a regular file of at most 16 KiB, checks it, installs
  or refuses it, and removes it.

Every file is checked against the offline key, so the channel needs no
trust.

### Who says a step is done

Steps 2 and 3 must wait until every machine runs on the step before, or a
machine is cut off its peers:

- Each renewal reports the installed generation and when it was installed.
  The init reports each service's last start in its state, so `fx trust
  status` and mission control show, for every active node, whether each
  Felix service started after the install.
- The issuer refuses to activate an intermediate under a new root (step 2)
  until every active node has renewed with the generation that adds that
  root, and refuses a Trust set Admin command for the generation that
  removes a root (step 3) until every active node has renewed with the one
  before. A machine that never reports holds the rotation until it is
  revoked or comes back.

## Changes this design needs elsewhere

| Where | Change |
|---|---|
| Join | Install the issuer's current set from Issued into `$DATA/trust/g<generation>/` and `current`; for a cluster with no signed set, write an unsigned generation 1 |
| Init and image | `nl-trust` as a service with its own uid, seccomp filter and Landlock rules; every service's Felix CA settings point at `$DATA/trust/current/`, with each service's Landlock read rule on `$DATA/trust` itself; service start times in the init's state |
| Issuer | Trust set Admin command; the current set in Issued and in renewal answers; the registry entry type |
| Felix | Each CA setting must take a file with two certificates; felixd's agent already does. Reloading CA files without a restart ([felix#2816](https://github.com/GetFelix/felix/issues/2816)) makes the restarts unnecessary |
| Ceremony | Steps to sign a set, kept with the root ceremony, and a rehearsal on a test cluster |
| Threat model | T19 and T71 rows point here |

## Invariants

- **U1.** After the join, only `nl-trust` writes `$DATA/trust/`.
- **U2.** An installed set verifies against the key the previous set named.
- **U3.** Installed generations increase by exactly one at a time.
- **U4.** `current` always names a complete set.
- **U5.** No install leaves a root file whose roots are all new.

## Failure modes

| What | What happens | Why |
|---|---|---|
| A set fails a check | It is removed from the inbox; the reason goes to the init's log and the boot record counts it | A forged or stale set is the finding |
| Power cut during an install | The old set or the new is current | The rename is the commit |
| A machine is off during a rotation | When it is back, its renewals fetch n+1, then n+2, and it installs each in turn | The issuer serves every set after the machine's generation, and each step checks only against the installed set |
| A machine misses step 1 entirely and step 3 is done | Its peers reject it; it is wiped and rejoined (S25) | The same cost as today, only for that machine |
| The new root is wrong | Step 1 adds it beside the old, so nothing breaks; a further set removes it | The overlap is what makes a mistake recoverable |

## Test plan

| What | Proves | Where |
|---|---|---|
| Each check refuses its case: bad signature, other cluster, lower or replayed generation, a second new root, a root file emptied | U2, U3, U5 | unit tests |
| A parser fuzz target over the set's records | Bounded parsing | fuzz, in CI |
| An install killed at every step leaves a complete set | U4 | unit test with a fault switch |
| A full rotation of the cluster root on a three-machine test cluster: add, reissue, remove, with mutual TLS working at every step | The steps | qemu cluster test |
| A renewal helper's uid cannot write `$DATA/trust/` | U1 | boot test |

## Slices

1. This design.
2. The set format, checks and fuzz target, as a library.
3. `nl-trust` and the join's new layout. The install and the inboxes are
   built as a library; the service under the init and the join's switch to
   this layout come with the init's next changes.
4. Delivery through the issuer and `nl-renew`.
5. The rotation rehearsal on a test cluster.

## Open questions

| Question | Who decides | By when |
|---|---|---|
| Whether the broker and control plane take two certificates per CA file today, or need a Felix change | Checked in slice 3 | Before slice 3 |
| Whether a set should also be able to restart services, through the init's request FIFO, so a rotation needs no reboots | Gabriel | Before slice 4 |
| How a set carries the People root, which the join writes only into `trust/client-ca.pem` after the cluster root ([join.md, The People root](join.md#the-people-root)), and how an install rewrites that bundle, so a machine joined before 2026-12-25 can get the root without a rejoin | Design, with slice 3 | Before slice 3 |
