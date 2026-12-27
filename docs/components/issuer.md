# Machine certificate issuer (`nl-issuer`)

Status: design in review. Answers what [0008](../decisions/0008-ca-keys-and-machine-certificates.md)
and [0009](../decisions/0009-node-tokens-from-felix-exchange.md) leave to the
issuer's own design, and is the issuer half of
[#73](https://github.com/GetFelix/ninelives/issues/73). The
[join design](join.md) already fixes the join's side of the exchange and the
ten checks the issuer runs before it signs. This page refers to them as join
check 1 to 10 and does not repeat them.

## What it does

`nl-issuer` is a long-running Rust service on an issuer machine, and on a
development machine's single core. It holds the five machine intermediates
(cluster, internal, Raft, storage, credentials; [0029](../decisions/0029-storage-peer-certificates.md),
[0034](../decisions/0034-credentials-are-sealed-to-the-core-machines.md)) and the assertion-signing key. It keeps a registry
of tokens, nodes, incarnations and current serials in one append-only file
on its data partition. It serves one TLS port, with five kinds of request on
it:

- **Join.** It redeems a join token for the first certificates of one node,
  with the exchange in the [join design](join.md#the-exchange-with-the-issuer).
- **Renew.** It renews a service's certificates while they are still current.
- **Assert.** It signs a 60-second assertion that a service exchanges at the
  Felix control plane for its tokens.
- **Fetch.** It tells a machine the storage brokers as they are now. It once
  handed a new core member the Raft peer token too, which is retired.
- **Admin.** It takes operator commands: tokens, approvals, revocations, the
  alert feed.

It signs nothing whose names come from a request. Every name, lifetime and
group comes from the registry and the node's role.

## What it does not do

- **No offline keys.** The roots stay at the ceremony. The issuer holds
  only intermediates and one assertion key, and nothing on the machine can
  make a second issuer: the issuer root has no online intermediate (0008).
- **No Felix calls.** The issuer holds no Felix token and never connects to
  the control plane. Felix grants, revocation cutoffs and the cluster
  tenant's identity-provider config are the operator tool's and formation's
  (0009, [join design](join.md#renewal-and-revocation)).
- **No second issuer in M1.** One issuer per cluster. Two issuers would have
  to share the registry, which 0008 leaves undesigned. An issuer outage gives
  12 to 24 hours before certificates expire (0008, Consequences).
- **No certificate revocation lists or OCSP.** Felix checks neither. A
  certificate dies at its 24-hour expiry, and the issuer refuses to renew it.
- **No ACME, SSH or OIDC discovery.** The issuer publishes no JWKS URL. Felix
  takes the assertion keys inline (0009), and the operator tool exports them.
- **No TPM or cloud instance identity in M1.** Both come later and add a
  proof to Join and Renew (0008, "Later proofs of identity").
- **No shell.** An issuer machine runs `nl-issuer` and the time client,
  nothing else. It runs no diagnostics service (0008).

## Interfaces

### Where it runs

An issuer machine has a fifth role, `issuer`, that the join never assigns.
The issuer machine is provisioned at the ceremony, not joined (see
[Provisioning](#provisioning-an-issuer)). The init runs two services on it:
chrony in phase 1 and `nl-issuer` in phase 3. There is no join, no Felix and
no felixd. The image fixes the role, `machine.role = "issuer"` in its init
config, so PID 1 reads no role file ([init design](init.md#a-fixed-role)).

On a development or test image, a `core-dev` machine also runs `nl-issuer`.
It runs as its own service, at its own uid, started in phase 1 before the
join, so the machine's own join reaches it on loopback. Production images
have neither the `core-dev` role nor `nl-issuer`'s development mode, so they
cannot start an issuer on a core machine.

| Path | Mode | Holds |
|---|---|---|
| `$DATA/issuer/keys/` | 0700, `nl-issuer` | `server.pem` and `server.key` (the issuer leaf and its key), `cluster.key`, `internal.key`, `raft.key`, `storage.key`, `credentials.key` (the provisioned intermediates' keys), `<ca>-<hash>.key` (later intermediates' keys and each CA's next key), `assert-<kid>.key` (one or two assertion keys), `log.key` (the [log key](security-log.md#records), in an issuer provisioned with one), `lease.keys` (the brokers' [lease keys](join.md#the-lease-keys)) |
| `$DATA/issuer/` | 2750, `nl-issuer`, group init, so the init can read `block` (0640; every other file here is 0600) | `ca.pem` (each CA's intermediate then its root: cluster, internal, Raft, storage, credentials), `people.pem` (the People root alone, from 2026-12-25), `registry`, `state`, `config`, and `request` and `block` while a provisioning awaits its answer |
| `$DATA/trust/` | 0755, read-only | The roots, as on every machine |

Decided: the issuer port is **TCP 7443**, on S7's list for the `issuer` role
and, on development images, for `core-dev`. Felix's ports are 7000 and 8443,
so a firewall rule never confuses the two.

### The connection

TLS 1.3 only, through rustls with ring, with no session resumption and no
early data. This is the same stack and the same rules as the join's side.
The server presents `server.pem`: its leaf, then the issuer root.

A client certificate is optional at the TLS layer. The first message decides
what is required:

| First message | Client certificate |
|---|---|
| Join | Must be absent (join check 1) |
| Renew, Assert, Fetch | A current certificate of an active node, as in [Which certificates are current](#which-certificates-are-current) |
| Assert | Or an operator certificate, as for Admin ([Assertions](#assertions)) |
| Admin | An operator certificate, as in [Operators](#operators) |

rustls checks only that a client certificate chains to the cluster, internal,
Raft or storage root and is valid now, or that it is a lone self-signed P-256
certificate whose signature its own key made, as an operator's is. A
certificate under the credentials root completes no handshake here: its service
connects with its Felix one. The
issuer then checks every certificate against the registry before acting on
anything: an Admin's key against the operator list, everything else against
the issuer's own CAs.

Each connection carries one request and its answer. The only exception is a
Join, which is the Join, Challenge and Proof exchange. The issuer then closes
the connection. Reads and writes may block for 60 seconds each. A connection
that has not sent its first message 10 seconds after the handshake is closed
without an answer.

Decided, for the port:

- The 10 seconds for the first message, and the 60 seconds for the Proof
  and for the handshake, are deadlines, not limits on each read, so a client
  that sends a byte at a time cannot stretch them.
- Join check 2 counts failed attempts per source over a sliding minute. An
  IPv6 source is its /64, since a machine is usually handed a whole /64. A
  failure is an answer of `token_refused` or `bad_request`; a `retry` (a
  late Proof, a full disk, the limit itself) is not the client's failure.
- A join is in flight from check 2 until its connection closes, so the cap
  of 64 also bounds connections waiting before their Join. The counts live
  in memory and start afresh when the issuer restarts.
- Check 3 runs again when the Proof arrives: the clock may have lost its
  sync since the Join.
- The registry is held for one step of a join at a time, never while a
  machine works out its Proof.

### Frames and records

Every message is one frame: a 4-byte length of at most 64 KiB, then records
in the config body's encoding ([join design](join.md#the-config-partition)).
Tag 1 is one byte naming the message. Hello to Refused, types 1 to 7, are
the join's, unchanged. The types below are new and the same rules apply:
fields at most once and in tag order, exact lengths, and unknown tags
refused. A message type the issuer does not expect at that point closes the
connection with Refused(`bad_request`).

The issuer sends Hello only on a connection that presented no client
certificate, so only a joining machine gets it. A Renew, Assert, Fetch or
Admin client has already authenticated the issuer through the issuer root in
`$DATA/trust/`, and gets its answer with no Hello before it. Join check 3
still applies to every request: while the issuer's clock is
unsynchronized, every request gets Refused(`retry`).

| Message | Type | Fields |
|---|---|---|
| Renew | 8 | Tag 2, 1 to 3 entries of 263 bytes, kinds strictly increasing: the kind, 1 byte; the current serial, 16 bytes; the current public key as a P-256 SubjectPublicKeyInfo, 91 bytes; the new public key, 91 bytes; the new key's signature `r ‖ s`, 64 bytes. Tag 3, the same number of 64-byte signatures by each current key, in the same order. Tag 4, only from a node that joined with attestation: the cluster key's `TPMT_SIGNATURE`, 1 to 256 bytes ([attested join](attested-join.md#renewal)) |
| Renewed | 9 | Tag 2, repeated once per kind as in Issued's tag 9. Tag 3, the issuer's time, 8 bytes |
| Assert | 10 | No fields |
| Assertion | 11 | Tag 2, the JWT, 1 to 2048 ASCII bytes. Tag 3, the issuer's time, 8 bytes |
| Fetch | 12 | Tag 2, what to fetch, 1 byte: `1` Raft peer token, retired: always refused with `bad_request`; `2` the storage brokers |
| Fetched | 13 | Tag 2, the value, 1 to 4096 bytes: for `2` the list as `FELIX_BROKERS` has it |
| Admin | 14 | Tag 2, the command, 1 byte. Tags 3 and up, its arguments, in [Admin commands](#admin-commands) |
| AdminAnswer | 15 | Tag 2, the outcome, 1 byte: `1` done, `2` refused, `3` not found. Tags 3 and up, its results |

Decided, for the wire: these messages live with the join's in the join
crate's `wire` module, so `nl-renew` and the issuer share one parser. A
Renew's tag 3 must hold exactly one signature per tag 2 entry. Renewed
carries 1 to 3 kinds, since no service holds more, and only Renewed may
repeat its tag 2. An assertion is visible ASCII only (`!` to `~`), which a
JWT's base64url and dots always are. A Renew entry carries the current
public key as well as the new one: the registry keeps only each key's
SHA-256, and the issuer cannot check a signature against a hash. It checks
the key against the recorded hash, then the signature against the key.

Refused, type 7, answers any of them, with the join's three codes. `retry`
is for anything that clears by itself: the clock, a rate limit, a full
registry disk. `token_refused` means the request was understood and is
refused for good, whatever it was for. `bad_request` means it did not read.

### Joins

The Join, Challenge and Proof exchange and the ten checks are the join
design's ([What the issuer checks before it signs](join.md#the-exchange-with-the-issuer)).
Decided, for the issuer's side:

- Checks 4 and 5 run at the Join, before any Challenge, and again at the
  Proof, so a token revoked or used by another connection in between is
  refused. Nothing but an alert is written before the Proof.
- Every `retry` asks for 30 seconds. A Proof later than 30 seconds after its
  Challenge is a `retry`, not `token_refused`: nothing was committed, and a
  slow machine should not need a new token. Proof kinds that are not the
  Challenge's are `bad_request`; every other refusal of a token or its keys
  is `token_refused`.
- `FELIX_BROKERS` is every active storage broker as `<address>:<port>`,
  at the fixed address its token gave it ([formation](formation.md)), an
  IPv6 one in brackets, comma-separated, in node id order, with the client
  port from `config`. A node id is no address a client can reach. A storage
  machine whose token carried no address, one made before storage tokens
  did, is left out. A
  node is active while it is not revoked and holds a certificate that has
  not run out. The list is a seed list, so when it would pass the 1023 bytes
  an env value may hold, it stops at the last broker that fits. A core join
  before any storage machine gets it empty, never not at all, and [asks again](#fetch-the-storage-brokers)
  later: felixd lists it on every role, and the init refuses a machine's whole join env when a
  value its role's services list is missing. `FELIXD_NODE_ID` is the node id, and so
  is `FELIX_NODE_ID` on every role that runs a broker (core and storage).
  On those roles `FELIX_NODE_ADVERTISE_ADDR` is the machine's fixed address
  at the broker's internal port, 5001, and on storage
  `FELIX_CLIENT_ADVERTISE_ADDR` is the same address at the client port from
  `config` ([formation](formation.md#a-brokers-own-address)); a core
  machine's is its Raft member address. A storage token without an address,
  one made before storage machines had one, is refused with
  `token_refused`, and the token stays open.
  Every other value comes from `config`, which may not use those names, the
  Raft values below, or the join's own (`NINELIVES_*`,
  `FELIX_BOOTSTRAP_TOKEN`). The image must list `FELIX_NODE_ID` and the
  advertised addresses in a service's `join_env` before machines join an
  issuer that sends them.
- A re-delivery signs each certificate again with the same serial, key,
  incarnation and validity: `notBefore` and `notAfter` are worked out from
  the Joined entry's time, so the to-be-signed bytes are those of the first
  answer, and only the signature differs. It writes nothing. If the
  intermediate changed since, so that the same validity cannot be signed,
  the retry is refused.
- A used token presented after its expiry raises `token-reuse`, as one
  redeemed with other keys does. An unknown, expired or revoked token, a
  revoked node and a node with an active incarnation are refused with no
  alert; the issuer's output names which.
- A core join waits for Form (following
  [cluster formation](formation.md#the-founding-set)). With approval, it is
  held as before and answered AwaitingApproval until it is both approved
  and formed, in either order. A development issuer has nothing to approve,
  so a core join before Form is a `retry`. A core node that joins after Form
  is given the next Raft member number, once per node id; numbers are never
  reused.
- Following [formation](formation.md#what-a-core-machine-is-given),
  a core join after Form also gets `FELIX_RAFT_NODE_ID` (its member
  number), `FELIX_RAFT_PEERS` and `FELIX_RAFT_INITIAL_CLUSTER_STATE`. A
  founder gets exactly the founding set at the addresses Form recorded, so
  every founder's list is the same, and `new`. Any later core node gets
  `existing` and every numbered member that is not revoked, at the address
  Form recorded for a founder and its token's for the rest, with itself.
  Each peer is `<number>=<address>:9444`, an IPv6 address in brackets, in
  number order. A list past 1023 bytes, or one naming an address twice, is
  refused (`token_refused`, logged as a peer list). A later core node whose
  token has no address, one made before formation, is refused for a new
  token.
- A core or storage machine's Issued answer also carries the brokers' lease
  keys, tag 15, from `issuer/keys/lease.keys`
  ([join](join.md#the-lease-keys)). The issuer makes them when it is
  provisioned; without the file it does not start.
- Those values and the certificates below name the Raft group by
  `FELIX_RAFT_CLUSTER_ID`, which comes from `config` with the other shared
  values: 1 to 63 letters, digits, `-`, `.` or `_`, checked at startup. A
  core join after Form on an issuer without it is a `retry`, logged, until
  an operator adds it; Form itself does not check it.
- A founder's Issued answer also carries the control plane's bootstrap
  seed, tag 12, which the join installs as
  `credentials/form/seed.json` for `nl-form`. The issuer writes it as
  [formation](formation.md#the-cluster-tenant) gives it, from Start's
  names, the cluster id as `display_name`, the active then the standby
  assertion key as the inline JWKS, and the founding set; the same bytes
  for every founder. It grants felixd's node role,
  `role:felixd.default.node` (felixd's name for its node role in the
  `default` namespace NineLives uses), and two roles of NineLives' own
  with cluster-scope rules, which only the bootstrap can write:
  `role:ninelives.broker` (`node.view`) and `role:ninelives.operator`
  (`tenant.manage`, `node.view`, `node.manage`, and since 2026-12-25
  `rbac.policy.manage` and `rbac.assignment.manage`, for node grants after
  formation: [formation](formation.md#a-storage-machine-joined-after-formation)),
  and `role:ninelives.felixd-system` (`node.view`, so that felixd reads
  Felix 0.8.1's feed of revoked principals and admission stops their
  programs; it can go once a Felix with each tenant's own feed is in the
  image).
  Each of the machine's own services has a role too, with all it does and
  nothing else ([formation](formation.md#the-cluster-tenant)).

### Renewal

`nl-renew` runs at the service's uid and holds that service's certificates
([init design](init.md#programs-it-starts)). At half life, which is 12 hours
plus up to an hour of jitter from issue (0008), it does three things:

1. It generates one new key per kind the service holds, and saves them as
   `renew/pending.key` in the service's directory before it connects. The
   save is so that a lost answer can be retried with the same keys (below).
2. It connects with the service's client certificate. That is the felixd
   client for felixd, the broker internal certificate for a broker, the
   Raft certificate for a control plane, the storage peer certificate
   for storage-replicated, and the Felix client certificate for the
   machine's other services. Each has the client EKU.
3. It sends one Renew for every kind the service holds.

Each entry's two signatures are made over the same 158 bytes: the 18-byte
label `ninelives-renew-v1`, 32 bytes of TLS exporter output (label
`EXPORTER-ninelives-renew`, empty context), the kind, the current serial and
the new public key. The new key's signature proves possession of the new
key. The current key's signature proves possession of the certificate being
renewed, including a server-only certificate like the broker's client
listener, which TLS cannot present as a client certificate. The exporter
ties both signatures to this connection.

The issuer renews only if every one of these holds:

- The TLS client certificate is current (see below), and it belongs to the
  same node, incarnation and service as every entry.
- The entries are exactly the kinds that service holds, with no kind left
  out. A service's certificates renew together, so they never drift apart in
  age.
- Each entry's serial is current for that node and kind, is not on the
  refused list, and is unexpired. Its current key, which the entry
  carries, hashes to the key the registry recorded for that serial, and
  both signatures verify.
- No new key has been seen before (join check 6), none equals another, and
  none equals a current key.
- For a node that joined with attestation, the cluster key the registry
  recorded signed for this connection (tag 4,
  [attested join](attested-join.md#renewal)).
- No new leaf would outlive its intermediate (join check 8).

The issuer then makes one durable write recording each new serial and key
hash as current, and the old serials as superseded. Only after that write
does it sign and answer Renewed. The new certificates have the same CA,
kinds, names, node, incarnation and service as the old ones (0008).

**A lost Renewed.** If the answer is lost, the old serial is now superseded,
and a superseded serial is refused and raises a compromise alert (0008).
That would turn a dropped connection into a false alarm and a machine that
cannot renew. So the issuer keeps the rule the join already has for
re-delivery: a Renew presenting a just-superseded serial, signed by the
same old key, and naming exactly the new public keys already recorded for
it, gets the same certificates again. Any other use of a superseded serial
is refused, and raises the alert. This holds until the new certificates'
own half life. After that, the old certificate has expired anyway or is
about to.

`nl-renew` writes the new keys and certificates as 0008 says, then deletes
`renew/pending.key`.

**A lost Renewed and an expiry.** A machine that cannot reach the issuer for
24 hours holds only expired certificates. As 0008 says, it is re-enrolled as
a new incarnation, or it is renewed under break-glass after an issuer
outage.

Decided, for renewal:

- A connection with a client certificate is a renewal connection. Join
  there is out of turn (check 1). Assert and Fetch are served there too;
  Admin gets `bad_request` until it is.
- The client certificate must be one this issuer signed: its serial and
  key are the ones the registry recorded, and it verifies under the CA's
  active intermediate, or under the intermediate an activation superseded
  until it is retired.
- The client's own entry must renew the very certificate it presented,
  the same serial and current key. A service cannot renew with another
  service's certificate, or with an older one of its own.
- Both signatures on every entry are checked before any alert is written,
  so a stranger without the keys cannot raise one. The alert for a
  superseded serial names the client's serial.
- Re-delivery is judged by the time each certificate was signed, kept in
  the folded state from the Joined or Renewed entry that recorded it. No
  log format changes. A re-delivery writes nothing; it signs the same
  serials, keys and validity again.
- Failed renewals count against the source like failed joins, 10 a minute.
  That also bounds how fast a source can make the issuer write alerts.
  Renewals are not counted in flight.
- Refusals are `token_refused`, except a full disk or an intermediate that
  cannot sign, which are `retry`, since they clear without the machine
  doing anything different.

### Which certificates are current

A certificate is current when all of these hold:

- it chains, through the issuer's own intermediate of the right CA, to the
  root 0008 names for its kind;
- its node id and incarnation, read from the certificate (below), name an
  active node in the registry, at its current incarnation;
- its serial is the current one for that node and kind, and is not on the
  refused list;
- it has not expired.

A certificate signed by a superseded intermediate is current until it
expires, as long as its serial is current. That is 0008's taint step: it is
renewed under the new intermediate at its next renewal.

### Assertions

`nl-renew` asks for an assertion only when its service has no working Felix
refresh chain ([join design](join.md#felix-tokens-after-the-join)). It sends
Assert over a connection with the service's `felix:principal:` client
certificate: the felixd client for felixd, the broker control-plane client
for a broker, and the one client certificate that each of `credentials`,
`figures`, `tunnel`, `vm-qemu`, `storage-local`, `storage-replicated`, `storage-box`, `guest-dhcp`,
`felixd-system`, `vm-console`, `links` and `apps` has. The control plane asks for none.

An operator asks for one too, over a connection with their operator
certificate, as for Admin ([formation](formation.md#operators-felix-access)):
it is how an operator gets a Felix token, since the issuer is the only
identity provider the cluster tenant trusts.

The issuer answers only for a current certificate of one of those kinds,
or for a listed operator. It answers with an ES256 JWT, signed by the active
assertion key, with:

| Claim | Value |
|---|---|
| header `kid` | The active key's id: the first 16 bytes of `SHA-256` of its SubjectPublicKeyInfo, base64url |
| `iss` | The cluster's issuer name, the one on `server.pem` |
| `sub` | `nl/<node id>/<incarnation>/<service>`, the incarnation as 32 lowercase hex. `op/<operator name>` for an operator |
| `aud` | The cluster's control-plane name, from `config` |
| `groups` | The service's name: `["felixd"]`, `["figures"]`, `["tunnel"]`, `["guest-dhcp"]`, `["links"]`, `["apps"]` or `["credentials"]`. `["broker", "node-<node id>"]` for a broker, `["vm-qemu", "vm-qemu-node-<node id>"]` for the driver of a machine's VMs, the same with `storage-local`, `storage-replicated` and `storage-box` for those of its disks and with `vm-console` for the consoles ([join.md](join.md#felix-tokens-after-the-join)). `["felixd-system", "felixd-core"]` for a core machine's felixd that runs the system programs: `felixd-core` is the group of the nodes of their namespaces ([0019](../decisions/0019-system-programs-namespace.md)), and no other service is in it. `["operators"]` for an operator, which the cluster tenant makes tenant admin ([formation](formation.md#the-cluster-tenant)) |
| `iat`, `exp` | The issuer's time in seconds, and that plus exactly 60 |
| `jti` | 16 random bytes, base64url |

The service name in `sub` comes from the certificate's kind, never from the
request. Decided: assertions are not recorded in the registry. Each is good
for 120 seconds at most, and Felix records its `jti` (0009). The issuer
allows 24 assertions per principal in any 24 hours and refuses beyond that
with `retry`. It alerts on the sixth in 24 hours, because a service with a
working refresh chain needs none. The counts are in memory and start again
when the issuer restarts, which is rare enough not to matter.

**Two assertion keys.** The config may name a second, standby key. The
issuer signs only with the active one. The operator tool exports both public
keys for Felix's inline `jwks`. Switching which key is active is an admin
command, run once Felix trusts both. Retiring the old one from Felix is the
planned cluster-wide re-exchange in the [join design](join.md#felix-tokens-after-the-join).

Decided, for assertions:

- The client certificate is checked as for a renewal: current, unrefused,
  unexpired, and this issuer's. A superseded one is refused and raises
  `serial-superseded`, since `nl-renew` asks with the newest certificate.
  Any other kind than the felixd client or the broker control-plane
  client is refused with `token_refused`.
- The principal counted is the `sub`, so a renewed service keeps its count
  and a felixd and a broker on one node count apart.
- Only issued assertions count. The 25th waits until the oldest leaves the
  24 hours, and `retry` carries that wait, at most the hour the wire
  allows. A refusal for the count is not a failed request against the
  source; any other refusal is.
- The JSON is written by hand in the order of the table, with no
  whitespace. Every value is a DNS name, a node id, hex, digits or
  base64url, so nothing needs escaping; the issuer and audience names are
  checked for that when the issuer starts.
- An operator's certificate is read as Admin reads it, under the
  registry's lock: its key's SHA-256 against the current list. A key on
  no list is read as a machine's certificate, so a stranger's self-signed
  one is refused as a foreign certificate. A listed key that was removed,
  or any listed key once the list has run out, is refused with
  `token_refused` and counts as a failed request against the source, so a
  removed operator gets none (formation.md). The machine checks never
  read an operator's certificate.
- An operator's assertions are counted and alerted on as a machine's are:
  the principal is `op/<name>`, 24 in any 24 hours, an `assertions` alert
  on the sixth, whose subject is that `sub`. The issuer's log line names
  the operator, as for Admin. Nothing is written to the registry, as for a
  machine: the alert is the record.
- An operator's Activate key writes KeyActive, so it outlives a restart:
  the issuer signs with the key the registry last made active, and stops
  at start if the config no longer holds that key. With no KeyActive, the
  active key is the one the config names first.

### Fetch: the storage brokers

A join writes `FELIX_BROKERS` once. The first core machine joins before any
storage machine, whose token needs a formed cluster, so its list is empty;
and a machine whose every broker was replaced has none that is left. So a
machine's `nl-renew` sends Fetch(`2`) with its service's certificate
([renew.md](renew.md#the-brokers)), and the issuer answers with the list
that a join would get now. Decided:

- The certificate is judged as for an Assert: a current one of an active
  node, of a kind that is a Felix principal. A refusal counts against the
  source as an Assert's does. No operator needs it.
- With no active storage broker the answer is `retry` with 60 seconds, which
  is no failed request.
- It writes nothing and isn't counted: the list holds addresses that every
  machine was given at its join.

An older issuer reads `2` as no message it knows and answers `bad_request`,
and the machine keeps what it has.

### Fetch: the Raft peer token

Retired, following [formation](formation.md#what-a-core-machine-is-given):
Felix 0.8.0 has Raft peer mTLS
([felix#2802](https://github.com/GetFelix/felix/issues/2802)), whose
certificates name each member, so there is no peer token. Fetch(`1`) is
answered `bad_request` and is not counted as a failed request; Store Raft
token is answered `refused` and writes nothing. The wire still reads both,
and the registry still reads RaftToken entries written before, so an old
registry opens. What follows is the design as it was.

Until [felix#2802](https://github.com/GetFelix/felix/issues/2802), the
operator encrypts the Raft peer token to a new core member during core
approval, and the issuer relays only the ciphertext
([join design](join.md#the-exchange-with-the-issuer)). The control plane's
`nl-renew` sends Fetch(`1`) with its Raft certificate. The issuer returns
the ciphertext stored for that node's current incarnation in Fetched. If
there is none yet, it answers Refused(`retry`) with a delay of 3600 seconds,
and the helper asks again then. The
issuer cannot decrypt it.

Decided: the ciphertext is HPKE (RFC 9180) base mode, with DHKEM(P-256,
HKDF-SHA256), HKDF-SHA256 and AES-128-GCM. It is sealed to the Raft
certificate's public key, with `info` set to
`ninelives-raft-token-v1 ‖ node id ‖ incarnation`. This keeps it within the
P-256-only rule and needs no second key on the machine. The Raft key is a
TLS key used for one more purpose. That is accepted because the token's only
use is to be read by that member's control plane, which holds the key
anyway. When felix#2802 lands, this command and the field go away.

Decided, for Fetch:

- The certificate is judged as for a renewal, and must be the node's Raft
  certificate. Any other kind gets `token_refused`. A superseded one is
  refused and raises `serial-superseded`.
- The RaftToken entry is kept on the node with its incarnation, and only
  for an active core node at that incarnation. A rejoin starts the node
  with none, so a Fetch never returns a token sealed to a key the machine
  no longer has. A second RaftToken for the same incarnation replaces the
  first.
- `retry` for nothing stored yet is not a failed request against the
  source.

### The certificates it signs

| Field | Value |
|---|---|
| Version | 3 |
| Serial | 16 bytes from `getrandom`, first bit cleared, so a positive integer of at most 128 bits (RFC 5280: 20 octets at most) |
| Signature | ECDSA with SHA-256, by the intermediate of the kind's CA |
| Issuer | The intermediate's subject, byte for byte |
| Validity | `notBefore` the issuer's time minus 5 minutes. `notAfter` the earlier of the issuer's time plus 24 hours, and the intermediate's `notAfter`. A development issuer whose provisioning request named a shorter leaf lifetime (10 minutes to 24 hours, for a test of renewal: renew.md) uses it in place of 24 hours; a production issuer refuses such a request |
| Subject | `CN=<node id>, serialNumber=<incarnation as 32 lowercase hex>` |
| Public key | The proven P-256 key |
| Extensions | `basicConstraints` critical, `cA` false. `keyUsage` critical, `digitalSignature` only. `extendedKeyUsage` as the [kind's row](join.md#certificates-per-role), in that order. `subjectAltName` as the kind's row: a principal's one URI and nothing else, or the DNS names, and for a Raft member the names below. `authorityKeyIdentifier` the intermediate's key id |

Following [formation](formation.md#what-a-core-machine-is-given),
a core node that is a Raft member (it has a member number and an address)
gets more names, at its join and every renewal: the Raft certificate
`DNS = node id`, then the URI
`felix:principal:raft-member:<cluster id>:<member number>`, then an IP
address with the node's address; the API certificate its two DNS names,
then the same IP address. Without `FELIX_RAFT_CLUSTER_ID` such a renewal is
a `retry` and writes nothing. A core node that joined before formation keeps
the names it had.

Decided: the node id and incarnation go in the subject, not in a second
subject alternative name. Felix binds a client certificate to its token by
the `felix:principal:` URI, and a second URI in the same extension would be
one more thing its matching has to get right. The subject is a field no TLS
stack on the path reads for authorization. RFC 5280's `serialNumber`
attribute (2.5.4.5) is a printable string meant for a device's serial
number, which an incarnation is.

Decided: the intermediate's key id is its `subjectKeyIdentifier`. The
issuer refuses at startup an intermediate that has none, that is not a CA,
that its root did not sign, or whose key is not the one it was given, and a
root whose public key is not the one Start pins. `extendedKeyUsage`,
`subjectAltName` and `authorityKeyIdentifier` are not critical: RFC 5280
requires that of the last, and of a subject alternative name beside a
subject that is not empty, and leaves the first to the issuer. The CN is a UTF8String and the
`serialNumber` a PrintableString, the types RFC 5280 and X.520 give them.

The issuer's encoder writes only this profile. It has one code path per
field and no options. Its output is parsed back with the join's own
certificate reader and checked field by field before it is sent (I5):
the join's reader for the fields the joining machine reads, the issuer's own for the
serial, the subject and each extension, ring for the signature, and webpki
for the chain and each DNS name, as a TLS peer will check them. A mismatch
stops the issuer with exit 78.

### The registry

`$DATA/issuer/registry` is an append-only log of entries. Each entry is one
frame (4-byte length, at most 64 KiB) of records in the same encoding, then
32 bytes: SHA-256 of the previous entry's 32 bytes and this entry's frame.
The first entry chains from 32 zero bytes. Every write is appended,
`fdatasync`ed, and only then acted on.

| Entry | Type | Fields |
|---|---|---|
| Start | 1 | Version `1`; the cluster's issuer name, broker name and control-plane name; the six roots' fingerprints, the storage ([0029](../decisions/0029-storage-peer-certificates.md)) and credentials ([0034](../decisions/0034-credentials-are-sealed-to-the-core-machines.md)) roots' last; the log key's public key (tag 8, absent in registries provisioned before it); the People root's fingerprint (tag 9, absent in registries provisioned before it: [The People root](#the-people-root)). Written once, at provisioning |
| TokenMade | 2 | Token id; SHA-256 of the secret; role; node id; expiry; source range, if any; operator; time; for a core token, the EK's pin, if any ([attested join](attested-join.md)); for a core or storage token, the machine's address, tag 11, 4 or 16 bytes, absent in core tokens made before it and storage tokens made before storage machines had one, never on a worker's ([formation](formation.md)) |
| TokenRevoked | 3 | Token id; operator; time |
| Held | 4 | Token id; the proven kinds and public keys; time; for an attested join, the cluster key |
| Blocked | 5 | Token id; time |
| Approved | 6 | Token id; the fingerprint the operator typed, the first 16 bytes the console shows; operator; time |
| Joined | 7 | Token id; node id; role; incarnation; for each kind, the serial, the SHA-256 of the public key, and `notAfter`; time; for an attested join, the EK's pin and the cluster key |
| Renewed | 8 | Node id; for each kind, the old serial, the new serial, the SHA-256 of the new key, and `notAfter`; time |
| NodeRevoked | 9 | Node id; operator; time |
| SerialRefused | 10 | Serial; operator; time |
| RaftToken | 11 | Node id; incarnation; ciphertext; operator; time |
| Operators | 12 | The root-signed operator list ([Operators](#operators)), or the name one operator removed; operator; time |
| KeyActive | 13 | Assertion key id; operator; time |
| Intermediate | 14 | The CA; the new intermediate's certificate; its state: `prepared`, `active` or `retired` (0008's steps); operator; time |
| BreakGlass | 15 | The root-signed authorization; operator; time |
| Alert | 16 | The alert's kind, below, and its subject: a token id, node id or serial; time |
| ImageAllowed | 17 | The UKI's Authenticode hash; its PCR 11; its name; operator; time; the kernel's hash, if the firmware measures it |
| ImageRemoved | 18 | The UKI's hash; operator; time |
| AttestationFailed | 19 | Token id; the number of the check that failed; time. It closes the token |
| Formed | 20 | The founding set, one record (tag 2, repeated) per member in order: its 8-byte member number (1 to N), its address's length (4 or 16) and address, then its node id; operator; time. Written once ([formation](formation.md)) |

Every public key the registry has ever seen is in a Held, Joined or Renewed
entry, so join check 6 and the renew check need no separate list.

The registry is mirrored, signed and with secrets removed, to the log as
the cluster's security history ([security-log.md](security-log.md)).

**At startup** the issuer reads the whole log, checks every length, record
and hash, and folds it into memory. A final entry that is short is a write
that power cut off before its `fdatasync` returned. Nothing acted on it, so
the issuer truncates it and alerts. Any other fault, such as a bad hash, a
bad record or a short entry before the last, stops the issuer with exit 78
(`failed`, no restart). An operator then restores the registry from a copy
or rebuilds the issuer. That is by design: a registry that does not read
cannot say which serials are current, and an issuer that guessed would renew
the wrong ones.

**Size.** A Renewed entry is under 300 bytes. A thousand machines with three
services, renewing twice a day, add under 2 MiB a day, so a year is under
1 GiB. Decided: the issuer writes a snapshot, `state`, of what it folded at
startup, once a day, through a temporary file, `fdatasync` and a rename. It
records the hash of the last entry it covers. A later startup reads `state`
and only the log after that hash. The log itself is never rewritten, so the
hash chain from the first entry stays whole, and the whole history of every
identity the cluster ever had can be audited. Archiving or trimming the log
is left to M2, when the first cluster gets old enough to need it (see
[Open questions](#open-questions)).

### Admin commands

| Command | Code | Arguments | Result |
|---|---|---|---|
| Make token | 1 | Role; node id; lifetime in minutes, `1..=60`; source range, optional; for a core token, the EK's pin, optional ([attested join](attested-join.md)); the machine's fixed address, required on a core or storage token and refused on a worker's ([formation](formation.md)) | The join config blob, ready for the config partition; refused for a core or storage token without a usable address (not unspecified, multicast, broadcast, IPv6 link-local or an IPv4 address written as IPv6) or with one another machine has ([formation](formation.md#a-brokers-own-address)), or for a founder at another address than Form recorded |
| Revoke token | 2 | Token id | done, also if it was revoked already; not found; refused once the token is used or blocked |
| Approve | 3 | Token id; the fingerprint the operator read on the console: the first 16 bytes of the held keys' SHA-256, all the console shows | done; not found; refused if no Held matches, if the token is Blocked, or if the 16 bytes differ from the first 16 of the Held keys' fingerprint |
| Revoke node | 4 | Node id | done, also if it was revoked already; not found. Its current serials are refused from then on |
| Refuse serial | 5 | Serial | done, also if it was refused already; not found if the issuer never signed it |
| Store Raft token | 6 | Node id; the ciphertext | Retired with [Fetch](#fetch-the-raft-peer-token): refused, nothing written |
| List | 7 | What: tokens, nodes, intermediates, allowed images or the env every machine gets; a cursor, optional | Up to 100 rows and the next cursor; refused if the cursor is not shaped like the table's keys |
| Alerts | 8 | A cursor, optional: the hash of the last alert's entry read | The alerts after it, up to 100, oldest first, and the next cursor; not found if no alert has that hash |
| Export keys | 9 | None | Both assertion public keys, with their ids, and which is active |
| Activate key | 10 | Key id | done, also if it is active already; refused if the key is not in `config` |
| Intermediate | 11 | The CA; a step: key, prepare (with the certificate), activate or retire | key: the CA's next key; done; refused if out of 0008's order |
| Break glass | 12 | The root-signed authorization | done; refused if it does not verify or has expired |
| Operators | 13 | The root-signed operator list | done; refused unless newer than the current one |
| Remove operator | 14 | An operator's name | done; not found if the name is not on the list or was removed already; refused for the sending operator's own name |
| Log | 15 | The index of the last entry read, optional; the most entries wanted, `1..=100` | The entries after it as signed mirror records, oldest first, at most 100 and 48 KiB, and the signed head ([security-log.md](security-log.md#records)); not found past the last entry; refused when Start names no log key |
| Allow image | 16 | The UKI's Authenticode hash; its PCR 11; a name; optionally the kernel's Authenticode hash, where the firmware measures it after the UKI | done, also if allowed already with the same PCR 11 and kernel; refused for another PCR 11 or kernel, or past 64 images ([attested join](attested-join.md#allowed-images)) |
| Remove image | 17 | The UKI's hash | done, also if removed already; not found if never allowed |
| Form | 18 | The founding core nodes, in order: 1, 3 or 5 node ids, none twice ([formation](formation.md)) | done, writing Formed with member numbers 1 to N in that order and each node's address from its tokens; refused if formed already, once any core node has joined, when two nodes share an address, since Form cannot be sent again, or for a node without an unrevoked core token, with one of another role too, or whose tokens disagree on its address |

Decided, for the Admin wire:

- Arguments take tags 3 to 6 in the table's order. The cursors of List,
  Alerts and Log are optional, and so are two of Make token's: tag 5, the
  lifetime, 1 byte, and tag 6, the source range
  as the registry's TokenMade keeps it (the family, `4` or `6`, the address,
  then the prefix length). Without tag 5 the issuer's default applies.
- Make token's address is tag 8, 4 bytes for IPv4 or 16 for IPv6. Form's
  node ids are tag 3, as records from tag 1, one node id each, in member
  order.
- A node id is checked as the join checks one, and an operator name on the
  wire is 1 to 64 bytes of visible ASCII; which names a list may hold is
  the issuer's to check.
- Make token's result is AdminAnswer tag 3: the config partition's header,
  body and digest, at most 4144 bytes. The operator tool pads it with zeros
  to the partition's size, which is too large for a frame. It holds the
  token secret, so it is zeroed when dropped and never printed. Only a
  `done` answer carries it.
- An operator list on the wire is 1 to 16 KiB, read by the issuer.
- List's table is tag 3, 1 byte: `1` tokens by token id, `2` nodes by node
  id, `3` intermediates (cluster, internal, Raft, storage, credentials), `4`
  allowed images by the UKI's hash, `5` the env every machine gets by name. Tag 4, optional, is the
  cursor: the key of the last row read, 1 to 63 bytes. A page is
  AdminAnswer tag 4, the rows, each a record whose tag is the table's code
  and whose fields are records from tag 1; and tag 5, only when more rows
  follow, the last row's key.
- A token row is its id, role, node id, expiry and state (open, held,
  approved, joined, revoked or blocked, the first that holds counting from
  revoked). A node row is its id, role, current incarnation, the latest
  `notAfter` of its current certificates and whether it was revoked. An
  intermediate row is its CA, its certificate's SHA-256 and its `notAfter`.
  Times are milliseconds.
- The env table's rows are of kind 8, since kind 5 is a key's: a name and a
  value, the config's `env` as provisioning set it, the values every
  machine gets ([provisioning](#provisioning-an-issuer)), each checked
  both ways as the join checks a `join/env` line. It lists no value the
  issuer adds per machine (`FELIX_BROKERS`, the node id, the Raft values)
  and no line the join writes itself. Every machine already holds these
  values and the admin port is an operator's, so the values are shown, not
  only the names. The config holds at most 24, so the table is one page.
  The operator tool's `fx issuer list env` prints them and then the
  cluster's choice for the bootstrap listener after formation,
  `NINELIVES_BOOTSTRAP_LISTENER`, `on` where the config has none
  ([formation](formation.md#the-bootstrap-listener-after-formation)).
- A page holds one table's rows. The largest row of the paged tables, a
  token's with the longest node id, is 113 bytes, so a page of 100 is about
  11 KiB. An env row is at most about 1.1 KiB, and 24 of them about 27 KiB.
- A cursor need not name a row that exists: the page starts after it in
  the table's order, so a row removed between pages loses nothing after it.
- List reads the registry and writes nothing, and each one is still logged
  with its operator like any command.
- Alerts' cursor is tag 3, 32 bytes. Its page is List's layout with rows
  of kind 4: the entry's hash, the alert's code from the table under
  [Alerts](#alerts), the subject (1 to 64 bytes) and the time. An alert
  row is at most 125 bytes, the largest of any row.
- The operator tool keeps the last row's hash and polls with it. A cursor
  names an alert entry only; another entry's hash, or one the registry
  never held, answers `not found`, so a tool pointed at the wrong cluster
  learns it rather than reading from the start.
- The registry keeps every alert with its entry's hash in memory, read
  back when it opens. Alerts are rare, and each is already an entry on
  disk.
- Export keys answers a page of rows of kind 5, active key first: the
  key's 16-byte id (the `kid` before base64url), its SubjectPublicKeyInfo,
  and whether it is active. The operator tool writes the JWKs for Felix's
  inline `jwks` from these, so no JSON crosses the wire.
- Activate key takes the 16-byte id. Activating the key already active
  answers `done` and writes nothing. Otherwise the KeyActive entry is
  written first and the issuer switches keys only once it is on disk, so
  a disk that fails answers `retry` and leaves the key as it was.
- KeyActive is entry type 13: the key's id, the operator and the time.
- Log's cursor is tag 3, the 8-byte index of the last entry read; without
  it the page starts at Start. Tag 4 is the most entries wanted, 2 bytes.
  Its result is AdminAnswer tag 6, the signed head, and tag 7, the mirror
  records, each a record of tag 1; tag 7 is absent when the cursor is the
  last entry. Log reads the registry and writes nothing.

**Replacing an intermediate** runs 0008's prepare, activate, taint and
revoke as the Intermediate command's steps, one CA at a time. Decided, for
Intermediate:

- The intermediate's key is made on the issuer, as at provisioning, so the
  ceremony needs its public key first. That is a fourth step, `key`, before
  prepare: it makes the CA's next key once, keeps it, and answers a page of
  one row of kind 6, the CA and the key's SubjectPublicKeyInfo. Asking again
  shows the same key until a prepare uses it. Writing a key changes nothing
  the cluster relies on, so the step writes no entry.
- On the wire: tag 3 the CA (`1` cluster, `2` internal, `3` Raft, `4` storage, as List);
  tag 4 the step (`1` key, `2` prepare, `3` activate, `4` retire); tag 5, only
  with prepare, the certificate, 1 to 2 KiB.
- Prepare takes the certificate only for the next key, under the root Start
  pins for that CA, a CA with a key id, valid now and for no longer than 400
  days: the same checks provisioning makes. It is kept unused.
- Activate makes the prepared intermediate the one that signs. The one it
  supersedes is kept: its leaves stay current until they expire, and
  Renew accepts them, so every machine moves to the new intermediate at its
  next renewal (0008's taint step).
- Retire deletes the superseded intermediate's key. It is refused until 24
  hours and 5 minutes after the activation, past the end of any leaf the
  old one signed, so no current leaf is left under it. That makes
  0008's taint step a rule the issuer keeps, not a wait the operator has to
  remember.
- The steps run in order and one rotation at a time per CA: prepare is
  refused while one is prepared or a superseded one is not retired,
  activate without a prepared one, retire without a superseded one. A
  key is never used twice: the registry keeps the hash of every prepared
  key and refuses one seen before.
- Intermediate is entry type 14: the CA, the certificate, its stage
  (`1` prepared, `2` active, `3` retired), the operator and the time. A
  retire names the superseded certificate, the provisioned one from
  `ca.pem` included. The issuer changes its CAs only once the entry is on
  disk.
- Keys after provisioning are `<ca>-<hash>.key` in `issuer/keys/`,
  the hash the first 8 bytes of the SHA-256 of the public key in hex. At
  start the issuer loads the CAs the registry describes and deletes the key
  of any intermediate that was retired, so a retire whose delete did not
  happen is finished then.
- List still shows each CA's active intermediate. Each Intermediate entry
  records the steps, with who sent them, for an audit.

**Break glass** opens 0008's window for renewing certificates that
expired while every issuer was down. Decided, for break-glass:

- An authorization is records, as an operator list is: tag 1 the version,
  `1`; tag 2 the issuer root's SubjectPublicKeyInfo; tag 3 the issuer's DNS
  name; tag 4 when the window opens and tag 5 when it closes, both
  milliseconds in 8 bytes; and last, tag 6, the root's 64-byte P-256
  signature over `ninelives break-glass v1\0` and every byte before it. The
  distinct domain keeps a signed operator list from reading as one, and the
  other way round. On the wire it is 1 to 1 KiB; a real one is under 300
  bytes.
- A window closes after it opens and lasts at most 72 hours: time to bring
  an issuer back and let every machine renew once, and short enough that a
  window nobody closes closes itself. It needs no sequence number: an old
  authorization replayed is refused once its window has closed, and one
  still open does nothing a second time.
- The issuer reads one only if tag 2 hashes to Start's issuer root and tag 3
  is Start's issuer name. One that does not verify, is another cluster's,
  or has closed by the time it arrives is `refused`. One accepted is
  BreakGlass, entry type 15: the authorization as sent, the operator and the
  time. Windows add up: renewal past expiry is open while any accepted
  window holds the time.
- While a window is open, Renew takes a presented certificate past its
  `notAfter` if everything else about it is current: it chains, its serial
  and incarnation are the node's current ones, the node is not revoked and
  the serial is not refused. A superseded serial past its expiry is still
  refused, so re-delivery gains nothing. The new certificates are ordinary
  ones. Each such renewal writes a `break-glass` alert naming the node.
- Assert and Fetch never take an expired certificate, window or not.
- TLS checks a cluster certificate that has expired again as of its last
  valid second, so it must still chain through an intermediate that was
  valid then. The handshake cannot see the window; the request refuses it
  outside one.

**Make token** applies 0008's rules. The node id must be free: never active
and never revoked (join check 5). The default lifetime is 15 minutes, or 60
for a core role. `core-dev` is refused unless the issuer runs in development
mode. A core or storage token also needs the Felix grant the operator tool
then writes: `node.manage` over `node:<id>` for `role:node-<id>`, and
that role's grouping for `group:<iss>#node-<id>` (0009; formation.md, "A
storage machine joined after formation"). The issuer does not write it.

**Revoke node** is step 1 of the operator tool's revocation
([join design](join.md#renewal-and-revocation)). Renewals, assertions and
fetches for that node stop at once.

### Operators

Decided: an operator is a P-256 key, generated on the operator's own device
(ideally a hardware key), and listed by name and SubjectPublicKeyInfo
fingerprint in an **operator list** signed by the issuer root at the
ceremony. The operator presents a self-signed certificate for that key as
the TLS client certificate. The issuer accepts it if its key's fingerprint
is on the current list, and it is used only for Admin.

- The list carries a sequence number and an expiry of at most 13 months.
  The issuer accepts a new list only with a higher number, so an old,
  leaked list cannot be replayed to bring back a removed operator.
- Adding an operator is a ceremony step, because it needs the issuer root.
  Removing one is not: any listed operator may remove another with
  **Remove operator**, so a lost or stolen operator key is cut off at once.
  A removal holds until a root-signed list with a higher sequence number
  says otherwise. No command adds an operator without the root.
- Every Admin command is recorded with the operator's name, so the log says
  who did what.

Decided, for operators:

- The list is records, as the wire's are: tag 1 the version, `1`; tag 2
  the issuer root's SubjectPublicKeyInfo; tag 3 the issuer's DNS name;
  tag 4 the sequence number and tag 5 the expiry in milliseconds, both
  8 bytes; tag 6 once per operator, the key's 32-byte SHA-256 fingerprint
  then the name; and last, tag 7, the root's 64-byte P-256 signature over
  `ninelives operator list v1\0` and every byte before it.
- The issuer reads a list only if tag 2 hashes to Start's issuer root and
  tag 3 is Start's issuer name, so a list for another cluster never reads.
- A list holds 1 to 64 operators, sorted by name, each name and key once.
  Names follow the registry's operator-name rule.
- A list's expiry must fall after the time it is written and at most
  13 × 31 days after it. A newer list replaces the old one and clears the
  removals made under it.
- Once the list has expired its operators may still send the next list and
  nothing else: every other command is refused until one arrives.
- An Admin from a certificate that does not read, or whose key is not on
  the list or was removed, is refused `token_refused` before its command
  runs, and counts as a failed attempt against its source. A disk that
  fails answers `retry`.
- Make token draws a fresh 16-byte token id and 32-byte secret, writes
  TokenMade with the secret's SHA-256, and answers the config: Start's
  issuer name and roots, and the addresses the issuer was started with.
  The secret is in the answer and nowhere else, and is wiped once it is
  encoded. A random source that fails answers `retry`, as a disk does.
- A node id is free if it never joined. One that only another, unused
  token names is still free: whichever token joins first takes it, and the
  join's own check refuses the other.
- The join's roles have no `core-dev` yet, so Make token has none to
  refuse. The rule applies once the role exists.
- The answer carries the config and nothing else. The operator tool knows
  the role and node id it sent, so it writes the Felix grant from those,
  and the issuer prints nothing.
- A revocation or refusal that already holds answers `done` and writes
  nothing, so the operator tool can repeat a step it is unsure of. A token
  that was used or blocked is not open, so revoking it is refused.
- Store Raft token sealed to the node's current incarnation, the one its
  Raft certificate carries, so a ciphertext stored before a rejoin was
  never relayed to the new incarnation. It is retired and refused now.
- The handshake does not read the operator list. It lets any lone
  self-signed P-256 certificate through to the request, and the request
  refuses one that is not a listed operator's, counting it against its
  source. So the list is read in one place, under the registry's lock, and
  a removal takes effect on the next connection with no TLS state to reset.
- An operator certificate's dates are not checked. Operators make their own
  certificates, and the list's expiry and removals are what bound them.
  TLS still has the client prove it holds the key.
- The join crate's `client_config_as` is the client side: the join's own
  pinned check of the issuer, with a client certificate, for the operator
  tool and for `nl-renew`.

Why not an operator CA: an intermediate on the issuer that signs operator
certificates would let a compromised issuer mint operators. A signed list
cannot be extended by anyone without the offline root. Why not Felix
credentials: the issuer must work before the cluster exists, and must not
trust the system it issues identities to.

An operator's own Felix access needs a client certificate for their Felix
principal, `op/<name>` under the cluster issuer, which Felix's listeners
trust. The issuer signs none: `nl-people`, beside it on the issuer machine,
certifies a listed operator's key for that principal under the People CA
([sign-in, Operators' certificates](sign-in.md#operators-certificates)).
That certificate is never an operator credential here: the issuer's Admin
takes only the self-signed certificate of a listed key, and the People CA is
not among the roots it takes client certificates under.

### Alerts

An alert is a registry entry, so it survives a restart, and one line of the
issuer's output, which the init captures like any service's output
([init design](init.md#state-reports)).
The operator tool polls Alerts with a cursor. M1 has no push.

| Alert | Raised when |
|---|---|
| `token-reuse` | A used token is redeemed again with keys that are not the recorded ones (join check 4, 0008 step 4) |
| `wrong-secret` | A known token id comes with the wrong secret |
| `token-blocked` | A second key set reaches a held core token |
| `serial-superseded` | A superseded serial is presented for renewal, outside re-delivery: two holders of one certificate (0008) |
| `serial-refused` | A refused serial, or a revoked node's certificate, is presented |
| `assertions` | The sixth assertion for one principal in 24 hours, a machine's service or an operator (`op/<name>`) |
| `intermediate-expiry` | Daily, from 90 days before an intermediate expires (0008) |
| `operators-expiry` | Daily, from 30 days before the operator list expires |
| `registry-torn` | A torn final entry was truncated at startup |
| `break-glass` | A break-glass renewal was made |
| `attestation` | An attested join failed a check after its EK matched, and the token is spent; or a node that joined with attestation asked to renew without a good signature by its cluster key |
| `ek-mismatch` | A join for a token with an EK pin came with another EK, with no attestation, or with a live node's EK; the token stays open |

### Provisioning an issuer

Decided: an issuer's keys are made on the issuer machine and never leave
it. The ceremony sees only public keys, and signs them. This keeps 0008's
custody rule: an intermediate's key is online only on its issuer.

1. The issuer image boots with its config partition holding a
   **provisioning request** from the ceremony tool: the cluster's names,
   the roots' fingerprints, and a one-time code. It is the same raw
   layout as the join config, with magic `NLISSU01`.
2. `nl-issuer provision` generates the server key, the five intermediate
   keys and the first assertion key. It writes them, and prints on the
   console one block holding the public keys, the one-time code and a
   fingerprint of the whole block.
3. At the ceremony, `nl-ceremony` reads that block from a photo, a typed
   copy or the hypervisor's serial log. The operator checks the fingerprint
   against the console. The tool then signs the server leaf under the issuer
   root, and the five intermediates under their roots, with 0008's
   lifetimes. It also signs the first operator list.
4. The signed certificates go back to the issuer the same way the request
   came: written to the config partition as a **provisioning answer**. The
   issuer checks that every certificate matches a key it made and a root it
   was told to trust, writes them, writes the Start and Operators entries,
   zeroes the partition and starts serving.

Decided, for provisioning:

- Both partitions use the join config's raw layout (8-byte magic, 2-byte
  version `1`, 2 bytes of flags `0`, 4-byte body length, the body, the
  SHA-256 of all before it, zeros to the 1 MiB end), with their own magic
  and limit: the request is `NLISSU01` with a body of at most 4 KiB, the
  answer `NLISSA01` with a body of at most 64 KiB, room for fourteen
  certificates and a 16 KiB operator list. A flipped byte anywhere,
  padding included, refuses the whole partition.
- The request's records: tag 1 the issuer name, 2 the broker name, 3 the
  control-plane name (DNS names); 4 to 7 the issuer, cluster, internal and
  Raft roots' SHA-256 fingerprints; 8 the 16-byte one-time code; 9 the
  storage brokers' Felix client port; 10 development, `0` or `1`; 11,
  repeated, `NAME=value` for the env every machine gets, by the join
  policy's rules (among them `NINELIVES_BOOTSTRAP_LISTENER`, `on` or `off`
  and nothing else: [formation](formation.md#the-bootstrap-listener-after-formation)); 12, repeated one to four times, the addresses machines
  reach the issuer at, written and checked as a join config's; 13 the
  storage root's SHA-256 fingerprint ([0029](../decisions/0029-storage-peer-certificates.md));
  14 the People root's (2026-12-25: [The People root](#the-people-root)); 15 the
  credentials root's ([0034](../decisions/0034-credentials-are-sealed-to-the-core-machines.md)). These are
  what `config` holds, so the ceremony sets them and nothing on the
  machine can.
- The block's records: tag 1 the code, then the SubjectPublicKeyInfos of
  the server key (2), the cluster, internal and Raft intermediate keys (3
  to 5), the first assertion key (6), and the storage (7) and credentials (8)
  intermediate keys. The console shows a first line,
  `nl-issuer provisioning block v1`, the records in base64url at 64
  characters to a line, and `fingerprint` with the first 16 bytes of the
  records' SHA-256 in eight groups of four hex digits. The fingerprint
  covers the code, so a block from another provisioning never matches.
- The answer's records: tag 1 the code; 2 the server leaf; 3 the issuer
  root's certificate; 4 and 5 the cluster intermediate and root; 6 and 7
  the internal pair; 8 and 9 the Raft pair; 10 the first operator list;
  11 and 12 the storage pair; 13 the People root, alone (2026-12-25); 14 and 15
  the credentials pair.
- The issuer refuses an answer whose code is not the request's, any
  certificate that is not for a key it made, a root whose key is not the
  fingerprint the request pins, an issuer certificate not valid now or
  valid for more than 400 days (0008's year and a month for a late
  ceremony), a server leaf that is not a server certificate for the
  issuer's name under the issuer root, and an operator list that is not
  this cluster's or not valid now. The intermediates go through the same
  check the issuer makes at every start. The People root is checked as the
  issuer root is: a CA that names itself, with the pinned key.

- On the issuer, provisioning is one step run over whatever the
  partition holds. A request makes the keys once, writes them, then keeps
  the request in `$DATA/issuer/request`, whose presence means the keys are
  all there; the same request again shows the same block, and another one
  is refused until `$DATA` is emptied. A zeroed partition while a request
  is kept shows the block again. The answer, checked, writes `server.pem`,
  `ca.pem`, `people.pem` and `config`, then the registry with its Start and its first
  Operators entry (operator `ceremony`) under a new name, renamed into
  place, so the registry never exists without its operator list. Then the
  request goes and the partition is zeroed. A registry on disk means
  provisioned; a partition still holding the answer then (a power cut
  before the zeroing) is zeroed and nothing else changes.
- `config` is records, as everything else the issuer keeps: the version
  `1`, the brokers' client port, development, the env, the addresses, and
  the assertion key ids, one or two, the first signed with until an
  operator activates the other. Keys are PKCS#8 in PEM, mode 0600;
  `assert-<kid>.key` names an assertion key by its id in hex.
- The program has two commands, run as two services of the `issuer`
  role. `nl-issuer provision --data PATH` gets the config partition on fd 3
  and runs that one step: exit 0 once the registry exists, 75 while it
  waits for the answer, 78 when the partition is refused. `nl-issuer serve
  --data PATH [--listen ADDR]` (default `[::]:7443`) opens the registry,
  checks the files against its Start, and serves until a stop; a restart
  cannot clear a stop, so it exits 78. Both exit 75 while the clock is not
  synchronized, since provisioning checks dates and the registry's times
  are real.
- Once the registry exists the init passes no partition, and `provision`
  exits 0 at once, so `serve` starts on every later boot. An answer a
  power cut left on the partition after the registry was made then stays
  there unzeroed. It holds only certificates and the operator list, all
  public, and nothing reads the partition again.
- The keys live in `$DATA/issuer/keys/`, inside the issuer's own
  directory, not under `$DATA/credentials/`: that directory is the init's
  and the join's, and on a machine without a join the init makes it
  root's, so the issuer could not write there.
- While it waits, provisioning writes the block's exact text to
  `$DATA/issuer/block` and removes it once provisioned. Its output goes to
  its file like any service's, so the init shows that file on the console
  as it shows the join's fingerprint: a fixed form, read after each exit 75.

Decided, for the binary: provisioning is a step that exits rather than a
loop that polls, so it is retried, logged and shown with the machinery the
join already has (the partition fd, exit 75, a fixed-form file for the
console), and `serve` never holds the partition. The registry is created as
`registry.new`, removed first if an earlier attempt left one, and renamed
into place with the directory synced.

A development image runs the same steps with `nl-ceremony --dev` on the
developer's machine, which also makes throwaway roots. The tool writes both
the issuer's provisioning answer and the dev machine's join config before
first boot, so a development cluster uses the same code path as production.

Ceremony tooling beyond these steps, such as the yearly intermediates,
operator lists and break-glass authorizations, is `nl-ceremony`'s. It is
offline, signs files and talks to no network.

### A test ceremony

Until `nl-ceremony` exists, tests provision a real `nl-issuer` with
`nl-test-ceremony`, a throwaway ceremony in `issuer/` (`src/ceremony.rs`,
`src/bin/nl-test-ceremony.rs`):

- `request` makes six root keys (the People root among them) and one
  operator key on the spot, keeps them in a state directory (0700, files
  0600), and writes the 1 MiB provisioning request for the issuer's config
  partition. Its addresses
  are the ones every join config will carry.
- `answer` reads the block exactly as the issuer wrote it
  (`$DATA/issuer/block`, or the console's copy), refusing anything whose
  fingerprint or line breaks are not the issuer's, and writes the 1 MiB
  answer: the server leaf, the five intermediates and the seven roots,
  valid from a day back for 365 days, and an operator list naming its one
  operator, `test`, for 300 days.
- `make-token` is that operator's Make token over the issuer's port,
  through the join crate's own pinned TLS client with the operator's
  self-signed certificate, as `fx issuer make-token` sends it, with the
  machine's fixed address for a core token. It writes
  the config padded to 1 MiB to a new file, mode 0600.
- `form` and `approve` are the same operator's Form, with the founding
  core nodes in member order, and Approve, with a held join's token id and
  the fingerprint its console showed, over the same connection.
- `request` takes the brokers' client port (`--broker-port`, Felix's 7000
  unless given) and the env every machine gets (`--env NAME=value`,
  repeated), so a test that boots the production image can ask for the
  port its storage broker binds, 5000, and the cluster's names
  (`scripts/formation_test.py`).
- `people-request`, `people-answer` and `certify` do the same for
  `nl-people` ([below](#nl-people-beside-the-issuer)): its request pinning
  the issuer and People roots, the answer for the block it wrote, and the
  operator's Certify over its port, writing the leaf and the intermediate
  as PEM to a new file.

The issuer cannot tell these roots from a ceremony's, so a test takes the
production code path from the request to the join. `scripts/join_test.py
host` uses it ([join design](join.md#test-plan)).

Decided, for the test ceremony:

- **Behind a feature, never in an image.** The module and the binary exist
  only with the crate's `test-ceremony` feature (the binary's
  `required-features`, and `autobins = false` so no file becomes a program
  by being in `src/bin/`). The image build asks for `--bin nl-issuer` with
  no features (`scripts/init-build.sh --issuer`) and copies that one
  binary, and the image's executable list would refuse any other. A unit
  test (`scripts/tests/test_join_test.py`) holds both rules. Its keys are
  made where it runs, for one test cluster, and are in no build input.
- **Its own TLS client, not `fx`.** `fx` is the operator tool, but it links
  felixd's runtime, which is far more to build in the issuer's CI job than
  one Admin command needs. The client side is the same code `fx` uses
  (`ninelives_join::tls::client_config_as`, the wire's Admin), and the
  issuer side is the real port, so what the test leaves out is `fx`'s
  argument parsing and preview.
- **Not `nl-ceremony --dev`.** It makes no development cluster: it writes
  no development machine's config and runs offline steps and an online one
  in one tool, which `nl-ceremony` must not. It is what that tool's
  certificate code can start from.

### `nl-people` beside the issuer

`nl-people` ([sign-in design](sign-in.md#nl-people)) runs on the issuer
machine at its own uid, from this crate's code but none of its files: it
keeps everything under `$DATA/people/`, 0700, files 0600, and `nl-issuer`
keeps everything under `$DATA/issuer/`, so neither uid reads the other's
keys. It is a second program, `nl-people`, with the same two commands.

| Path | Holds |
|---|---|
| `people/keys/server.key`, `intermediate.key` | Its server key and the People intermediate's key, PKCS#8 in PEM, made there |
| `people/server.pem` | Its server leaf, then the issuer root |
| `people/ca.pem` | The People intermediate, then the People root |
| `people/roster` | Its copy of the operator list and the removals made under it |
| `people/request`, `people/block` | While a provisioning waits for its answer |
| `people/config` | The issuer's name and the two root pins; written last, so its presence means provisioned |

Decided, for `nl-people`:

- **Provisioning is the issuer's, with its own formats.** A request
  (`NLPEOU01`: the issuer's name, the issuer root's and the People root's
  fingerprints, a one-time code), a block (`nl-people provisioning block
  v1`: the code, its server key and the intermediate's key) and an answer
  (`NLPEOA01`: its server leaf under the issuer root, the issuer root, the
  intermediate under the People root, the People root and the operator
  list), in the partition layout above. The answer is refused unless the
  server leaf is for `people.<issuer name>` and not valid for the issuer's
  own name, so `nl-people`'s certificate can never pass a joining machine's
  check of the issuer.
- **Its port, 7444,** takes no client certificate but a lone self-signed
  P-256 one, and trusts no CA for its clients. Certify and Admin (Operators
  and Remove operator only, by the issuer's rules) read the roster under
  one lock, so a removal holds from the next connection. Every other
  message and command is `bad_request`. A refusal of the client's own
  counts against its source, 10 a minute, as at the issuer.
- **What it signs** is one profile, read back and checked, chain included,
  before it leaves: sign-in.md's, for an operator one hour and for a person
  12, never past the intermediate.
- **Built:** the formats and the provisioning step, the roster, Certify,
  the certificate profile, Person's checks of an ID token as a pure
  function, the port, the `nl-people` program, the test ceremony's side,
  and the issuer image's entries (below). **Not built:** Person on the
  wire, the identity provider registry and its Admin commands (Trust IdP,
  Keys, Untrust).

**How `nl-people`'s provisioning reaches it.** Its keys must be made where
they are used, so `nl-issuer` never holds the People key, and its block on
the console must be its own. Decided: **a second partition for a second
provisioning service.** The issuer image's disk has `ninelives-people`, 1
MiB of zeros after the config partition, with a type of its own; the init
opens it by that name for the one service that names it
(`partition_label = "ninelives-people"`) while `$DATA/people/config` is
absent, hands it to that service's launcher alone on fd 3, and shows that
service's block on the console under its own header
([init design](init.md#the-config-partition-for-provisioning)). One
partition, one holder, as for the config partition; the ceremony writes
two, the issuer's request on `ninelives-config` and `nl-people`'s on
`ninelives-people` (the test ceremony's `request` writes both). Turned
down: two `config_partition` services holding one partition in turn, told
apart by their magic, which breaks the one-holder rule and has the
ceremony come back between the two; and `nl-issuer provision` passing
public files across through a directory the init shares between the two
uids, which keeps the keys apart but lets `nl-issuer`, which would put
`nl-people`'s public keys on the console, swap them.

The issuer image runs, beside the issuer's two:

- `nl-people` (`nl-people provision`, `once`, phase 2, `state_dir =
  "people"`, `config_partition = "people/config"`, `partition_label =
  "ninelives-people"`) as `nl-people`, uid and gid 1202. The init makes
  `$DATA/people` 2750 with group init, as `issuer/`, so PID 1 can read
  `people/block` (0640); `nl-people` makes `people/` itself only where it
  is not there, and everything else it keeps is 0600 or 0700.
- `nl-people-serve` (`nl-people serve`, phase 3, `state_of = "nl-people"`,
  `listen = ["tcp/7444"]`), as the same user: S7's row for 7444 on the
  `issuer` role is this `listen`, from which the packet filter opens it.
- Both on `issuer.bpf`, the issuer's allow-all program, until `nl-issuer`
  has a profile of its own ([#272](https://github.com/GetFelix/ninelives/issues/272)):
  the two programs come from one crate with the same calls, so they get
  their profiles together. Landlock: read-write on `$DATA/people` and
  read on `/usr` and `/etc`, nothing else, so `issuer/` is closed to it
  by the rules as well as by its mode.

Decided: both provisioning services in phase 2, so one ceremony round
provisions both and the console shows both blocks at once. The cost is
that `nl-issuer-serve`, in phase 3, waits for `nl-people` to be
provisioned too, which only matters until the ceremony is done: after it,
`nl-people provision` finds `people/config` and exits 0 at once on every
boot.

A ceremony that wrote the two partitions the wrong way round is caught by
each service, not the init, which never reads a partition: each refuses
the other's request or answer by its magic, by name ("holds the issuer's
provisioning", "holds nl-people's provisioning"), exits 78 without reading
on or zeroing it, and is retried, so the console shows both crash-looping
and no block. The ceremony then writes them again the right way round.

**An issuer provisioned before this** has no `ninelives-people` on its
disk. An image update writes a root slot and never the partition table
(image.md, "Partition layout"), so it cannot gain the partition in place,
and `nl-people`'s keys cannot be made anywhere but on it. It needs a new
install of the issuer image and a new ceremony, which writes both
partitions. The test ceremony's `people-request` still writes `nl-people`'s
request alone from a ceremony state that has none, for a disk that has the
partition. Were an image with `nl-people` ever put on a disk without it, the
init records `config partition: not found` under `nl-people`, which gets
no fd 3 and is retried, and since both provisioning services are in phase
2, the issuer would stop serving until it was reinstalled: the M3 updater
([#8](https://github.com/GetFelix/ninelives/issues/8)) must refuse such an
image for such a disk.

### The People root

Amended 2026-12-25; Gabriel accepted this change to the accepted design on
that date: machines learn the People root through the join
([join design](join.md#the-people-root)), so the issuer carries it, and
only carries it.

- The ceremony pins it in the provisioning request (tag 14) and puts the
  certificate in the answer (tag 13), beside the five CAs' pairs; it is the
  same root `nl-people`'s answer carries, and its intermediate is
  `nl-people`'s, never the issuer's. Provisioning checks it against the pin,
  writes it alone to `issuer/people.pem` (0600), and Start keeps its
  fingerprint (tag 9).
- At every start, `load` reads `issuer/people.pem` only when Start pins a
  People root, and refuses a file that holds anything but that one root.
  The root sits beside the CAs for the join to send, and is never one of
  the issuer's client roots: those stay the cluster, internal, Raft and
  storage roots, so a People certificate completes no handshake on 7443,
  for Renew or anything else (sign-in.md, I7). The issuer holds no key
  under it and signs nothing with it.
- Make token pins it in each join config (config tag 10) and every Issued
  carries it (tag 13).

An issuer provisioned before this change has no tag 9 in Start and no
`issuer/people.pem`: it loads and serves as before, its configs carry no
tag 10 and its Issued no tag 13, and the machines that join it trust the
cluster root alone for clients ([join design](join.md#the-people-root)).
Provisioning happens once, so such an issuer gets the People root only by a
new install and ceremony, as for `nl-people` itself (above).

### Changes this design needs elsewhere

| Where | Change | Status |
|---|---|---|
| [init design](init.md) | An `issuer` role with chrony, `nl-issuer provision` (one-shot, after chrony) and `nl-issuer serve` (long-running, after provisioning exits 0), and no join | Built: `machine.role = "issuer"` fixes the role in the image, so PID 1 reads no role file and runs no join ([A fixed role](init.md#a-fixed-role)); the issuer image runs `nl-issuer provision` as `nl-issuer` (phase 2, `once`) and `nl-issuer serve` as `nl-issuer-serve` (phase 3, `state_of = "nl-issuer"`, the same uid: [Serving the provisioned state](init.md#serving-the-provisioned-state)). Not built: chrony, which needs its own lock change |
| [init design](init.md) | On development and test images, provisioning and the issuer started in phase 1 on `core-dev`, before the join | Not built: decided with the development image |
| [init design](init.md) | Boot step 4 opens `ninelives-config` for `nl-issuer provision` as it does for the join, when `$DATA/issuer/registry` is absent, with the same size and overlap checks; the launcher passes it as fd 3 and closes it once provisioning exits 0. I11 and I20 name this second exception | Built, as the service option `config_partition = "issuer/registry"` ([init design](init.md#the-config-partition-for-provisioning)); a config has it or a join, not both |
| [init design](init.md) | After each exit 75 of `nl-issuer provision`, the worker thread reads `$DATA/issuer/block` as it reads `join/fingerprint` (at most 1 KiB) and shows it only in its exact form: the header line, base64url lines of 64 characters, and `fingerprint` with eight groups of four hex digits. Anything else is recorded as malformed and never shown | Built, read from the service's `state_dir` (`issuer/block`) and shown a record a line ([init design](init.md#the-provisioning-block-on-the-console)) |
| This design, `nl-issuer provision` | Once the registry exists the init gives provisioning no fd 3, so it looks for the registry before it reads the partition, and an answer left on the partition by a power cut after the registry was made is not zeroed by a later run | Not built |
| [image design](image.md) | An issuer image, or the `issuer` role in the production image, with `nl-issuer` and `nl-ceremony`'s provisioning formats | Built: the `issuer` variant (`NL_VARIANT=issuer`, `images/issuer/`), with `nl-issuer` built from the commit by the init's pinned toolchain, built by `image-issuer` and booted by `boot-issuer`, and on aarch64 by `image-issuer-aarch64` and `boot-issuer-aarch64`, which check that provisioning holds the partition, exits 75 and is retried, and that serving waits ([image design](image.md#building-the-root), "Variants"). `nl-issuer` is built twice and compared with the init in `image-compare` ([Reproducibility](image.md#reproducibility)). Not built: chrony; until chrony, provisioning waits at the clock |
| S7's port list, [packet filter](firewall.md) | TCP 7443 inbound on `issuer` (and `core-dev` on development images); outbound TCP 7443 for the join's and every `nl-renew`'s uid | With the issuer's code |
| [join design](join.md) | The `nl-issuer` design row of its own table points here | This change |
| `issuer/`, CI | A test ceremony to provision a real issuer and make tokens for join tests ([A test ceremony](#a-test-ceremony)) | Built, behind the `test-ceremony` feature; the `issuer` job lints and tests it with the feature and runs `scripts/join_test.py host` |
| [init design](init.md), the issuer image | `nl-people`'s provisioning partition, then its two services, user, executable and seccomp program, and S7's 7444 on `issuer` ([`nl-people` beside the issuer](#nl-people-beside-the-issuer)) | Built: `partition_label` and `ninelives-people` in the init ([init design](init.md#the-config-partition-for-provisioning)), the partition on the issuer image's disk, `nl-people` and `nl-people-serve` as uid 1202 on `issuer.bpf`, 7444 from their `listen`; `boot_image.py --issuer` writes a request on each partition and asks for both blocks |
| M3 updater ([#8](https://github.com/GetFelix/ninelives/issues/8)) | Refuse an issuer image with `nl-people` for a disk without `ninelives-people` ([`nl-people` beside the issuer](#nl-people-beside-the-issuer)) | With the updater |
| `nl-renew` design | Renew, Assert and Fetch as fixed here; `renew/pending.key`; which certificate each service presents | Written: [renew.md](renew.md), in review |

## Invariants

- **I1.** No certificate is signed before the registry entry that names its
  serial has been `fdatasync`ed.
- **I2.** At any time, each node and kind has at most one current serial,
  and each node at most one active incarnation.
- **I3.** A token produces at most one Joined entry. A second Joined for
  the same token id never appears, re-delivery included.
- **I4.** Every name in a signed certificate is a function of the registry
  and the kind alone: the same node, incarnation and kind always give the
  same subject, SAN and EKUs.
- **I5.** Every certificate the issuer sends parses with the join's reader
  and matches the profile above field for field. One that does not is never
  sent: the issuer stops with exit 78.
- **I6.** No certificate's `notAfter` is later than its intermediate's,
  or more than 24 hours and 5 minutes after its `notBefore`.
- **I7.** No public key appears in two Joined or Renewed entries, or twice
  in one.
- **I8.** A revoked node id or a refused serial is never current again, and
  a revoked node id is never in a later TokenMade.
- **I9.** Every assertion's `sub` and `groups` are those of the certificate
  on the connection that asked for it, and its `exp - iat` is exactly 60.
- **I10.** The registry's hash chain verifies from the first entry to the
  last on every startup, or the issuer does not start.
- **I11.** The issuer answers nothing but Refused(`retry`) while the kernel
  says its clock is unsynchronized.
- **I12.** No private key and no join token secret is ever written to the
  registry, the output or any file outside `$DATA/issuer/keys/`.
- **I13.** Only Admin makes or revokes tokens, approves, revokes nodes,
  refuses serials, or changes operators, intermediates or the active
  assertion key. A Join, Renew, Assert or Fetch never does.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| The issuer crashes or its machine reboots | The init restarts it with backoff. Joins and renewals get no answer and retry: the join exits 75, `nl-renew` tries again in 10 minutes. Held redemptions and the in-memory rate limits are rebuilt from the registry or start fresh | Certificates have 12 hours left at renewal time |
| Power cut during a registry write | The torn final entry is truncated at startup, with an alert. Nothing acted on it (I1) | The client retries, and the write happens again |
| Power cut after the write, before the answer | The client retries with the same keys and gets the same certificates (re-delivery) | No false compromise alert and no lost incarnation |
| The registry is corrupt (bad hash, bad record) | The issuer exits 78 and stays down | Restored from a copy or rebuilt. An issuer that guessed would renew the wrong serials |
| The data partition fills | Every write fails, so every Join and Renew gets `retry`. Assertions still work, as they write nothing | The init's state reports show the full disk. Renewals resume once space is freed |
| The issuer's clock is unsynchronized | Refused(`retry`) for everything (I11) | Better late than certificates the cluster rejects |
| The issuer is down for more than 24 hours | Every certificate expires. Machines stop. Break-glass renews current serials after expiry (0008) | 0008's accepted cost of one issuer |
| An intermediate expires without a ceremony | The issuer cuts leaves short in the last 24 hours, then signs nothing under it (0008) | Alerted daily from 90 days out |
| A flood of connections | 256 connections at once; beyond that, new ones are closed after accept. Failed attempts are limited per source address (10 a minute) and in-flight joins capped at 64 (join check 2) | A flood delays joins and renewals; it does not make the issuer sign anything |
| A hostile client sends a malformed frame | Refused(`bad_request`) and close. The parser is the config parser, with its limits | One small parser, shared with the join, fuzzed (see Test plan) |
| The issuer panics | The init restarts it. No partial state: every effect is one appended entry | As above |

## Security

**Runs as** `nl-issuer`, its own uid and gid, with no capabilities, in the
sandbox the init's launcher builds from the image's init config
([init design](init.md#launchers)): Landlock read-write on
`$DATA/issuer/`, read-only on `$DATA/trust/`,
and nothing else; a seccomp filter with no `execve`, no `ptrace` and no
socket family but `AF_INET` and `AF_INET6`. The packet filter accepts TCP 7443 from the
network, and lets the issuer's uid make no outbound connection at all (S7,
S18).

The issuer image ships a looser sandbox for now, each point to tighten as
its piece lands. Landlock is narrow already: each service gets
read-write on its own directory under `$DATA` and reads only `/usr` and
`/etc` besides, since `$DATA` itself is held as a path only (`O_PATH`)
and never opened to read, so `nl-people` cannot read `issuer/` and
`nl-issuer` cannot read `people/`, whatever the file modes say. The
seccomp program is allow-all until `nl-issuer` has a profile of its
own ([#272](https://github.com/GetFelix/ninelives/issues/272)); and no
image loads a packet filter yet, so TCP 7443 and the empty outbound list
are in the config (`listen`, no `connect`) but enforced only once the
firewall service ships.

**What it holds.** The intermediates' keys can mint any machine's identity,
and the assertion key any of the issuer's groups' Felix grants (0009). So an
issuer compromise is the one case that needs a new ceremony (0008,
Recovery). Everything below is about making that unlikely, and making it
visible when it happens.

**What it trusts.**

- For Join: only the token's hash in its registry, and the proofs.
- For Renew, Assert and Fetch: only certificates that are current in its own
  registry. Chaining to the right root is necessary and never enough.
- For Admin: only operator keys on a list signed by the offline issuer root.
- Nothing from Felix, the cluster, DNS or the request's own names.

**Requirements and threats.**

| Requirement or threat | How |
|---|---|
| S19, one machine, its own credentials | One registry row per node, one incarnation, one current serial per kind, renewed only for the current holder |
| S20, an authenticated join | Join checks 1 to 10; the token stored only as a hash; single use (I3) |
| S24, no root after early boot | Its own uid, no capabilities |
| S25, replace, don't clean | Revoke node, refused serials, new node id for a rejoin (I8) |
| T5, stolen token | Join design; the issuer's part is single use, the hash, and the alerts |
| T65, join flood | Join check 2's limits |
| T4, any Raft certificate speaks for any member | Not fixed here (felix#2802). The issuer at least puts the node id and incarnation in every certificate, so the check can be added on Felix's side |
| An operator key stolen | Removed by any other operator without a ceremony; every command it made is in the log with its name |
| A compromised `nl-renew` on one machine | Can renew that service's own certificates and get its own assertions. It cannot renew another kind (the entries must match the service), another node, or a superseded serial without an alert |

**Code size.** The issuer reuses the join's crate for the frame and record
parser, the wire messages, the certificate reader and the TLS setup, so the
parsers a hostile network reaches are the ones already fuzzed for the join.
New code is the certificate encoder, the registry, the JWT signer and the
admin commands.

## Test plan

| Test | Where | Proves |
|---|---|---|
| Every join-design test row that names a test issuer runs against the real `nl-issuer` instead, provisioned by the test ceremony. *Built so far:* a storage machine's happy path with the real programs and no image (`scripts/join_test.py host`); the qemu rows wait on the production image's network and `join_env` ([join design](join.md#test-plan)) | host, then qemu | Join checks 1 to 10 |
| Kill the issuer after the registry write and before the answer, at every request type: the retry gets the same answer, and the registry has one entry | unit (a fake disk that fails at a chosen write) and fault test | I1, I3, re-delivery |
| Truncate the registry at every byte of its last entry: startup truncates and alerts. Flip any byte before it: startup exits 78 | unit | I10, torn writes |
| Every signed certificate is reparsed by the join's reader and compared to the profile; a property test over random registries and kinds | unit | I4, I5, I6 |
| Renew with a superseded serial (alert), a refused serial (alert), a revoked node, an expired certificate, a missing kind, a kind of another service, a reused key, a wrong current-key signature, a signature from another connection's exporter | unit | Renewal checks, I7 |
| Lose a Renewed answer, then renew again with the same keys: same certificates, no alert; with different keys: refused and alerted | unit and qemu | Re-delivery |
| An assertion's claims for felixd and a broker; a control-plane certificate is refused; a 25th assertion is refused and the sixth alerted | unit | I9, limits |
| A listed operator's assertion names `op/<name>` in group `operators`, is counted and alerted as a machine's; a removed operator's, or any once the list has run out, is refused; a self-signed certificate off the list is refused as foreign | unit | formation.md, operators' Felix access |
| A Felix control plane, with the issuer's exported keys inline, accepts an assertion's exchange and refuses one 121 seconds old | qemu, with the pinned Felix | 0009 end to end |
| Admin without an operator certificate, with one off the list, with an old list replayed, with a removal-only list sent by another operator | unit | Operators |
| Make, approve and redeem a core token; a mismatched fingerprint is refused; a second key set blocks the token | unit and qemu | Join check 9 |
| The issuer with an unsynchronized clock answers only `retry` | unit and qemu | I11 |
| Search the registry, output and data partition for a planted token secret and every private key | qemu | I12, S8 |
| Fuzz every message the issuer parses (the shared frame and record parser, Renew, Admin, the operator list, the break-glass authorization) | CI and scheduled fuzzing: `join/fuzz` covers the frames, Renew and Admin; the operator list and the break-glass authorization (`Authorization::read`) have no target yet | Hostile input |
| Provisioning: a request and answer through the config partition give a serving issuer; an answer with a certificate for a key the issuer did not make is refused | unit and qemu | Provisioning |
| The People root: the request's tag 14 and the answer's tag 13 are required and read back; a root of another key, the cluster root or an intermediate in its place is refused; provisioning writes it alone and Start keeps its pin; `load` gives it to the CAs and never to the client roots, refuses another root in its file, and loads a Start without it; Make token pins it and Issued carries it, and neither does for a Start without it; a People chain fails the issuer's client verification | unit | [The People root](#the-people-root), sign-in.md I7 |
| An operator's People certificate is refused in the handshake at 7443 and at `nl-people`'s 7444 | qemu (`scripts/formation_test.py`) | sign-in.md I7 |
| Replacing an intermediate: the steps out of order, a certificate for another key or root, a reused key, a retire before the taint ends; a leaf under the superseded intermediate renews under the new one; a restart loads what the registry says | unit | 0008's rotation |
| The issuer's process holds no capability, makes no outbound connection, and cannot open a file outside its directories | qemu (test image) | Security |

## Open questions

| Question | Who decides | By when |
|---|---|---|
| How the registry log is archived or trimmed once it is large, without losing the hash chain | The issuer's owner | M2, before any cluster is a year old |
| A second issuer sharing the registry, so an issuer outage is not a 24-hour clock | 0008's owner | After M2, with the first production cluster |
| Push for alerts instead of polling | The operator tooling design | With that design |

The operator tool's own design (the Felix steps of revocation, and the
operator's Felix certificate) stays open in the [join design](join.md#changes-this-design-needs-elsewhere).
No new Felix issue is needed. What the issuer needs from Felix (inline keys,
single-use `jti`, the internal role, client certificates on the API) is
filed and in v0.8.0-preview.1 (0009, Amended).
