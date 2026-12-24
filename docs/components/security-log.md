# Security log

The cluster's security history as records on the log: every token, join,
issuance, renewal, revocation, approval and alert the issuer records, signed
by the issuer and chained so a gap or an edit shows, and each machine's
per-boot record of what it runs and what it dropped. Tracked in
[#269](https://github.com/GetFelix/ninelives/issues/269).

Status: designed here, partly built. The issuer's mirror records, the
redaction and the signed head are `issuer/src/mirror.rs`; the log key, named
in Start, and the Log Admin command are in the issuer. Until the operator
list names each operator's allowed commands, Log is a command any listed
operator may send, as it only reads. The relay's rounds are
[`security-relay/`](../../security-relay/): it publishes each record at the
`security.registry` offset equal to its registry index, so Felix refuses a
second write of any record, and it checks each record and head against the
log key before publishing. The service that runs it, the boot reporter and
the Audit page are not built.

## Why

The issuer already keeps this history: its registry is an append-only log of
entries, each chained by SHA-256 to the one before
([issuer.md, The registry](issuer.md#the-registry)). But it lives on the
issuer machines, which hold no Felix token (0009) and which the operator
reaches only with the Admin commands. Nobody else can see who joined, which
certificates are current, or that a revocation happened, and nothing ties a
machine's own account of its boot to the issuer's account of its identity.
`fx why` and mission control's Audit page read the log; this puts the
security history where they read.

## What it does

- **Mirrors the registry, signed.** Each registry entry is published as a
  record on the stream `security.registry`, with the entry's chain hash,
  the chain hash before it and a signature by the issuer's log key. A
  reader checks the signature and each record's link to the one before, so
  the relay that publishes the records cannot forge or reorder them, and a
  missing entry shows as a break in the links.
- **Its own namespace.** Both streams are in a namespace of their own,
  `security`, in the cluster tenant: not felixd's namespace or its `.sys`,
  where every node role may read every stream. Only operators and auditors
  are granted reads there.
- **Says when it is current.** The issuer signs its head (the index and
  chain hash of its latest entry, and the time) in every Log answer, and
  the relay publishes that signed head to `security.head` every 60
  seconds, even when nothing changed. A reader flags a head older than
  three minutes, so a relay that stopped, or one that withholds entries,
  shows: the head names an index the reader has not seen, or the head
  itself goes stale.
- **Leaves secrets out.** TokenMade carries the token's id, role, node,
  expiry and operator, never the secret's hash. RaftToken carries the node
  and incarnation, never the ciphertext. The mirror record names the
  fields it left out, and its chain hash is the registry's, computed over
  the whole entry, so a reader can still check the chain against an Admin
  read of the issuer's own log.
- **Records each boot.** After the privilege drop, a small service on each
  machine publishes one record to `security.boots`, keyed by node id: the
  boot id, the image's version and UKI hash, the kernel config hash, the
  hashes of the seccomp filters and firewall rules the init loaded, the
  privilege state the init reports (the uids, the capabilities PID 1 kept,
  the locked securebits), and the hash of the same node's previous boot
  record. It is signed by the machine's node key.
- **Shows it.** Mission control's Audit page reads both streams beside the
  control plane's audit log ([mission-control.md](mission-control.md#interfaces)),
  and `fx` reads them as any stream.

## What it does not do

- **It does not make the issuer's history true.** A compromised issuer signs
  whatever it likes. What the chain gives is that an entry, once published
  and seen, cannot be changed or removed without the change showing.
- **It does not make a boot record honest.** A compromised machine signs a
  false record about itself. The record shows what a healthy machine
  reported and lets a reader see when a machine stops reporting or its
  chain breaks. A boot record backed by a TPM quote comes with the attested
  join ([attested-join.md](attested-join.md)) and M4.
- **It is not a certificate transparency log.** A rogue certificate signed
  outside the registry does not appear in it. With every issued serial
  published, a monitor that compares the certificates brokers see against
  the log finds one; that monitor needs Felix to report the serials it
  accepts, which it does not.
- **It publishes nothing outside the cluster.** No entry, head or
  signature goes to a public transparency log such as Rekor (decided
  2026-12-23). The relay posts signed heads to `security.head` only. So
  the cluster's operator, who controls the streams, could drop and rewrite
  history and no one outside would see it; a reader who kept an earlier
  head still sees the fork. Reopened when an operator needs a history that
  even they cannot rewrite.

## Records

**`security.registry`**, one record per registry entry, in the registry's own
record encoding:

| Tag | Field |
|---|---|
| 1 | Format, `1` |
| 2 | The entry's index in the registry, from 0 |
| 3 | The entry type and its fields, with secret-bearing fields removed as above |
| 4 | The list of field tags removed, empty for most entries |
| 5 | The entry's chain hash, as the registry computes it over the whole entry |
| 6 | The previous entry's chain hash |
| 7 | The log key's id: SHA-256 of its SubjectPublicKeyInfo |
| 8 | Its ECDSA P-256 signature over `ninelives security-log v1\0` and tags 1 to 7 |

The log key is the issuer's own, made at provisioning beside the assertion
keys, with its public key in the Start entry and in the operator tool's
config. Rotating it is a registry entry signed by the old key.

**`security.head`**, one record a minute: the issuer's name, the index and
chain hash of its latest entry, the time the issuer read them, and the log
key's id and signature over `ninelives security-head v1\0` and those
fields. Its own domain string keeps a head from reading as an entry's
record.

**`security.boots`**, keyed by node id, one record per boot:

| Tag | Field |
|---|---|
| 1 | Format, `1` |
| 2 | Node id, incarnation and boot id |
| 3 | Image version and the UKI's SHA-256 |
| 4 | The kernel `.config` SHA-256 and the command line's |
| 5 | The SHA-256 of each loaded seccomp filter and firewall rule set, by name |
| 6 | The privilege state: no uid or gid 0 outside kernel threads, PID 1's kept capabilities, the locked securebits, `ptrace_scope` |
| 7 | The SHA-256 of this node's previous boot record, or zeros for the first after a join |
| 8 | The reporter certificate's serial and an ECDSA signature by its key over tags 1 to 7 |

The boot reporter runs at a uid of its own, and join.md gives each
certificate's key only to its own service and helper, so no existing key is
the reporter's to sign with. It gets a certificate kind of its own,
`report`, issued at the join and renewed like the others, with an EKU only
for signing boot records. That is a change to the issuer, the join and the
renewal helpers, and L4 depends on it. Signing with felixd's key instead
was turned down: it would give the reporter felixd's identity on the
broker.

## Who writes and reads

| Principal | Grant |
|---|---|
| The relay (`nl-security-relay`, on core machines) | Read the issuer's registry through a new read-only Admin command, Log, with a cursor and the signed head; publish to `security.registry` and `security.head`. Nothing else |
| Each machine's boot reporter | Publish to `security.boots`; its records are keyed by its own node id, which brokers cannot enforce, so readers check the reporter certificate's serial against the issuer's records |
| Operators, auditors | Read the three streams in `security` |
| Every felixd node role, every other service | Nothing in `security` |
| Tenants | Nothing |

The relay holds no issuer key and cannot sign; it can only withhold or
delay, which a reader sees from the signed head. Log is an
operator-certificate command like the others. The relay's entry on the
signed operator list carries a new field naming the only commands it may
send, Log alone. The operator list refuses tags it does not know, so the
field needs a new version of the list, and the issuer refuses any
certificate whose list entry it cannot read rather than treating it as
unlimited.

**What a reader can and cannot check.** For an entry with a field removed,
a reader cannot recompute the registry's chain hash: only the log key's
signature says the visible fields belong to it. The links still show a
removed or reordered record, since each record names the hash before it and
the next names this one. Comparing a hash with the registry itself needs an
Admin read of the issuer.

## Changes this design needs elsewhere

| Where | Change |
|---|---|
| Issuer | The log key, made at provisioning, its public key in the Start entry; the redaction; the Log Admin command with a signed head; a new operator list version with each operator's allowed commands; the `report` certificate kind |
| Join and `nl-renew` | The `report` kind's key and certificate, at the join and at renewal |
| Init | A privilege report the boot reporter can read: the uids, PID 1's kept capabilities, the securebits and the hashes of the filters it loaded, all of which it already holds after the drop |
| Image and join | The relay as a service on core machines, the boot reporter on every machine, each with its own subject and grant |
| Mission control | The Audit page reads both streams and checks the chain |
| Threat model | Rows for a withheld or forged history and a false boot record, pointing here |

## Invariants

- **L1.** Every registry entry appears on `security.registry` at least
  once, with the registry's chain hash; readers keep the first by index.
  The relay publishes each at the offset equal to its index, so from the
  relay it appears exactly once, at that offset. That holds while nothing
  but a relay publishes there: only the relays' principals are granted it.
- **L2.** No record on `security.registry` holds a token secret, its hash, or a
  Raft token ciphertext. A reader checks it too: the removed tags must be
  exactly the entry type's secret fields.
- **L3.** A reader that checks signatures and links from index 0 finds any
  removed, reordered or changed record, and from the signed head, a history
  that stops short.
- **L4.** A boot record's signature verifies against a `report`
  certificate whose serial the issuer's records show current at that time.

## Failure modes

| What | What happens | Why |
|---|---|---|
| The relay is down | Records and heads stop; the issuer keeps working; readers flag the head older than three minutes | Publishing is a mirror, never on the issuer's path |
| The relay withholds entries | The signed head names an index readers have not seen | The head is the issuer's word, which the relay cannot change |
| The relay publishes a record twice | Readers keep the first by index | Felix publishes are at least once |
| A record does not verify | The reader stops at it and raises it | A forged or damaged history is the finding |
| Something other than the relay published to `security.registry` | Its record sits at the offset of a registry entry, which is then missing: readers stop there, and the relay reports the stream ahead when it holds more than the registry. Take the publish grant away, make the stream again, and the relay fills it from index 0 | The issuer's registry is the source, and the stream a copy of it |
| A machine's boot record is missing | The Audit page shows the machine with no record for its current boot | A machine that does not report is worth a look |
| A boot record's previous hash does not match | Shown as a break for that node | A wiped and rejoined machine starts at zeros; anything else is a finding |

## Test plan

| What | Proves | Where |
|---|---|---|
| A registry with every entry type mirrored and verified from index 0 | L1, L3 | issuer unit test |
| TokenMade and RaftToken records have no secret fields | L2 | issuer unit test |
| A removed, reordered or edited record is found | L3 | reader unit test |
| A boot record from the test image, signed, with the previous hash across two boots | L4 | qemu boot test |

## Slices

1. This design.
2. The issuer's log key, the redaction and the Log Admin command.
3. The relay and `security.registry`.
4. The boot reporter and `security.boots`.
5. The Audit page reads both.

## Open questions

| Question | Who decides | By when |
|---|---|---|
| Whether the scheduler refuses nodes whose boot record does not match an allowed image (the conformance check #269 names) | Gabriel | After slice 4 |
