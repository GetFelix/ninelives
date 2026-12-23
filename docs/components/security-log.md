# Security log

The cluster's security history as records on the log: every token, join,
issuance, renewal, revocation, approval and alert the issuer records, signed
by the issuer and chained so a gap or an edit shows, and each machine's
per-boot record of what it runs and what it dropped. Tracked in
[#269](https://github.com/GetFelix/ninelives/issues/269).

Status: designed here, not built.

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
  record on the stream `sys.security` in the cluster tenant, with the
  entry's chain hash and a signature by the issuer's log key. A reader
  checks both, so the relay that publishes the records cannot forge or
  reorder them, and a missing entry shows as a break in the chain.
- **Leaves secrets out.** TokenMade carries the token's id, role, node,
  expiry and operator, never the secret's hash. RaftToken carries the node
  and incarnation, never the ciphertext. The mirror record names the
  fields it left out, and its chain hash is the registry's, computed over
  the whole entry, so a reader can still check the chain against an Admin
  read of the issuer's own log.
- **Records each boot.** After the privilege drop, a small service on each
  machine publishes one record to `sys.security.boots`, keyed by node id: the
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
  join ([attested-join.md](attested-join.md)) and M3.
- **It is not a certificate transparency log.** A rogue certificate signed
  outside the registry does not appear in it. With every issued serial
  published, a monitor that compares the certificates brokers see against
  the log finds one; that monitor needs Felix to report the serials it
  accepts, which it does not.

## Records

**`sys.security`**, one record per registry entry, in the registry's own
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

**`sys.security.boots`**, keyed by node id, one record per boot:

| Tag | Field |
|---|---|
| 1 | Format, `1` |
| 2 | Node id, incarnation and boot id |
| 3 | Image version and the UKI's SHA-256 |
| 4 | The kernel `.config` SHA-256 and the command line's |
| 5 | The SHA-256 of each loaded seccomp filter and firewall rule set, by name |
| 6 | The privilege state: no uid or gid 0 outside kernel threads, PID 1's kept capabilities, the locked securebits, `ptrace_scope` |
| 7 | The SHA-256 of this node's previous boot record, or zeros for the first after a join |
| 8 | The node certificate's serial and an ECDSA signature by its key over tags 1 to 7 |

## Who writes and reads

| Principal | Grant |
|---|---|
| The relay (`nl-security-relay`, on core machines) | Read the issuer's registry through a new read-only Admin command, Log, with a cursor; publish to `sys.security`. Nothing else |
| Each machine's boot reporter | Publish to `sys.security.boots`; its records are keyed by its own node id, which brokers cannot enforce, so readers check the signature's serial against the issuer's records |
| Operators, auditors | Read both streams |
| Tenants | Nothing |

The relay holds no issuer key and cannot sign; it can only withhold or
delay, which a reader sees as the chain stopping short of the issuer's
latest entry. Log is an operator-certificate command like the others. The
relay's entry on the signed operator list carries a new field naming the
only commands it may send, Log alone, which the issuer checks before any
other, so the relay can read and do nothing else.

## Changes this design needs elsewhere

| Where | Change |
|---|---|
| Issuer | The log key, made at provisioning, its public key in the Start entry; the redaction; the Log Admin command; a per-operator list of allowed commands on the operator list |
| Init | A privilege report the boot reporter can read: the uids, PID 1's kept capabilities, the securebits and the hashes of the filters it loaded, all of which it already holds after the drop |
| Image and join | The relay as a service on core machines, the boot reporter on every machine, each with its own subject and grant |
| Mission control | The Audit page reads both streams and checks the chain |
| Threat model | Rows for a withheld or forged history and a false boot record, pointing here |

## Invariants

- **L1.** Every registry entry appears on `sys.security` exactly once, in
  order, with the registry's chain hash.
- **L2.** No record on `sys.security` holds a token secret, its hash, or a
  Raft token ciphertext. A reader checks it too: the removed tags must be
  exactly the entry type's secret fields.
- **L3.** A reader that checks signatures and the chain from index 0 finds
  any removed, reordered or changed record.
- **L4.** A boot record's signature verifies against a node certificate
  whose serial the issuer's records show current at that time.

## Failure modes

| What | What happens | Why |
|---|---|---|
| The relay is down | Records stop; the issuer keeps working; the Audit page shows the last index and its age | Publishing is a mirror, never on the issuer's path |
| The relay publishes a record twice | Readers keep the first by index | Felix publishes are at least once |
| A record does not verify | The reader stops at it and raises it | A forged or damaged history is the finding |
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
3. The relay and `sys.security`.
4. The boot reporter and `sys.security.boots`.
5. The Audit page reads both.

## Open questions

| Question | Who decides | By when |
|---|---|---|
| Whether the scheduler refuses nodes whose boot record does not match an allowed image (the conformance check #269 names) | Gabriel | After slice 4 |
| Whether to publish into a public transparency log (Rekor) as well, so a history cannot be rewritten even by the cluster's operator | Gabriel | Before slice 3 |
