# Trust updater

How a running machine's trust roots change: a single-purpose updater,
`nl-trust`, the only writer of `$DATA/trust/` after the join, that installs
a new set of roots only when the offline issuer root signed it and only if
it is newer than the set it has. Tracked in
[#107](https://github.com/GetFelix/ninelives/issues/107).

Status: designed here, not built. Decided in the join design: the trust
update path is a signed single-purpose updater, built in M3
([join.md, Trust](join.md#certificates-per-role)).

## Why

Every machine holds four roots in `$DATA/trust/`: issuer, cluster, internal
and Raft, one file each, written by the join and writable by nothing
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
  seccomp filter has no `socket`, and its Landlock rule set reads its inbox
  and writes only `$DATA/trust/`.
- **Signed by the offline issuer root.** A root set is the four roots, each
  file holding one or two certificates, with a generation number. It is
  installed only if it is signed by the issuer root that the installed set
  names as the signer of the next one. The issuer root has no online
  intermediate (0008), so an issuer compromise does not give the thief this
  key.
- **Only forward.** A set's generation must be higher than the installed
  one. A set with the same generation must be byte for byte the installed
  set, which is a no-op. A replayed old set cannot bring back a removed
  root.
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
  point `$DATA/trust/current` at it. A power cut leaves either the old set
  current or the new one, never a mix. Services read
  `$DATA/trust/current/<root>.pem`. The previous generation's directory is
  kept until the next install, and older ones are removed.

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
| 8 | The SubjectPublicKeyInfo of the issuer root that must sign the next generation |
| 9 | The 64-byte P-256 signature, by the key tag 8 of the installed set names, over `ninelives trust-set v1\0` and every byte before it |

A set is 1 to 16 KiB on the wire. The domain string keeps a signed set from
reading as an operator list or a break-glass authorization, and the other
way round. The join writes generation 1 from the roots it receives, with
tag 8 naming the issuer root the token pinned, and no signature, since the
join's own checks stand for it.

### Checks before an install

In order, each refusing the set and leaving the installed one current:

1. It parses within the bounds above, with each tag once and in order.
2. Tag 2 is this cluster's issuer name.
3. Tag 9 verifies against the key the installed set's tag 8 names.
4. Tag 3 is higher than the installed generation; or equal and the bytes
   are the installed set's, which is a no-op.
5. Every certificate is a CA certificate with the key usages 0008 gives
   roots, unexpired, and each root file holds one or two.
6. Each of tags 4 to 7 keeps at least one root that the installed set
   holds for the same CA, so no CA's roots are all new. A step that
   replaces a root outright, with no overlap, would cut the machine off its
   peers, so the updater refuses it. And tag 8 names the key of one of the
   set's own issuer roots, so a set cannot hand the next signature to a key
   it does not trust.

### Delivery

The set is signed, so any channel can carry it:

- The operator hands a set to an issuer with a new Admin command, Trust
  set, which checks it as above against the issuer's own view and
  records it in the registry. Joins from then on include it in Issued.
- Machines fetch it through `nl-renew`, which already talks to the issuer:
  the renewal answer carries the issuer's current generation, and a helper
  that sees a higher one fetches the set and drops it into
  `$DATA/trust-inbox/`, a directory only renewal helpers write and only
  `nl-trust` reads.
- `nl-trust` watches the inbox, checks each file, installs or refuses it,
  and removes it.

A helper that is compromised can only drop files, and every file is checked
against the offline key.

## Changes this design needs elsewhere

| Where | Change |
|---|---|
| Join | Write `$DATA/trust/g1/` and `current`, and the generation 1 set |
| Init and image | `nl-trust` as a service with its own uid, seccomp filter and Landlock rules; every service's Felix CA settings point at `$DATA/trust/current/` |
| Issuer | Trust set Admin command; the current set in Issued and in renewal answers; the registry entry type |
| Felix | Each CA setting must take a file with two certificates; felixd's agent already does. Reloading CA files without a restart ([felix#2816](https://github.com/GetFelix/felix/issues/2816)) makes the restarts unnecessary |
| Ceremony | Steps to sign a set, kept with the root ceremony, and a rehearsal on a test cluster |
| Threat model | T19 and T71 rows point here |

## Invariants

- **U1.** After the join, only `nl-trust` writes `$DATA/trust/`.
- **U2.** An installed set verifies against the key the previous set named.
- **U3.** Installed generations only increase.
- **U4.** `current` always names a complete set.
- **U5.** No install leaves a root file whose roots are all new.

## Failure modes

| What | What happens | Why |
|---|---|---|
| A set fails a check | It is removed from the inbox; the reason goes to the init's log and the boot record counts it | A forged or stale set is the finding |
| Power cut during an install | The old set or the new is current | The rename is the commit |
| A machine is off during a rotation | It installs n+1 and n+2 in turn when it is back, if both are in the inbox, or the latest if n+1's overlap holds | Each step checks only against the installed set |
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
3. `nl-trust` and the join's new layout.
4. Delivery through the issuer and `nl-renew`.
5. The rotation rehearsal on a test cluster.

## Open questions

| Question | Who decides | By when |
|---|---|---|
| Whether the broker and control plane take two certificates per CA file today, or need a Felix change | Checked in slice 3 | Before slice 3 |
| Whether a set should also be able to restart services, through the init's request FIFO, so a rotation needs no reboots | Gabriel | Before slice 4 |
