# 0029: The storage peer link has a certificate kind and a root of its own

**Status:** Accepted, 2026-12-25. It adds a seventh certificate kind to
[0008](0008-ca-keys-and-machine-certificates.md) and the join's table, for
[0022](0022-vm-disks-on-two-machines.md)'s link between a volume's two copies.

## Context

`nl-storage-replicated` sends every write of a VM's disk to the machine that
keeps the other copy, over TLS 1.3 with both machines' certificates
([storage-replicated.md](../components/storage-replicated.md), "Between
machines"). The keeper takes a session only from the record's holder at that
epoch, and it learns who is calling from the certificate. So the certificate
has to name the machine, and nothing but this service may hold one.

None of the six kinds fits:

- **Broker internal** names the node and carries both EKUs, but its root is
  for core and storage machines only, and 0008 says a worker's certificate
  must not chain to it. The VMs, and so the copies, are on compute machines.
  Handing this service the broker's certificate would also let a break-in
  here speak to brokers as one.
- **felixd client** and the other cluster-root certificates are on every
  machine. A keeper that trusted the cluster root would rest on the name check
  alone, which is the lesson 0008 draws from CVE-2021-37219.
- **Raft and issuer** are for core and issuer machines only.

## Decision

A seventh kind, **storage peer**, under a new **storage root**:

| Kind | CA | Names | EKU | Service | Files in `$DATA/credentials/storage-replicated/` |
|---|---|---|---|---|---|
| Storage peer | storage | DNS = node id | server, client | `storage-replicated` (worker machines, whose image carries the plugin) | `peer.pem`, `peer.key` |

- **Its own root**, `trust/storage.pem`, as 0008 gives the Raft and issuer
  their own: the keeper trusts only this root, so whether a caller is a
  storage peer is a question of which key signed, not of a name check. The
  yearly ceremony signs one more intermediate.
- **Issued only to machines whose image carries the plugin**, from the
  issuer's registry like every other kind, never from the request. A machine
  without the plugin never holds one. The registry knows a machine by its
  role, and the VMs, so their disks' copies, run on workers, whose one
  image carries the plugin: so the rule is the worker role. Core and
  storage machines hold none.
- **24 hours, renewed at 12**, like every machine certificate (S19), by the
  same `nl-renew` the other services use.
- **The keeper checks more than the chain:** the certificate's node id must be
  the record's holder at the epoch the hello names (storage-replicated.md,
  Security). The chain says "a storage peer"; the record says "this one".
- **Wire:** kind `7` in the join's messages, after the six of
  join.md's table, and a matching row in the issuer's kinds.

## Considered

- **The cluster root with a name of its own** (`nl-storage:<node>`): no new
  root or ceremony step, but every machine holds a cluster-root leaf, so the
  link's safety would rest on the keeper's name check and the issuer never
  signing that name for anything else. Turned down for the reason 0008 gives
  the issuer its root.
- **The internal root on compute machines too:** brokers would then trust
  every compute machine's certificate on their internal port, which has no
  per-request authorization yet (felix#2819).
- **No TLS, a pre-shared key per volume in the record:** the record is
  readable by more than the two machines, and a key there is a key for every
  reader.

## Consequences

- The join's table, the issuer's kinds and its wire gain a row; images with
  the plugin gain a credentials folder and a Landlock rule for
  `trust/storage.pem`.
- The ceremony signs a fourth intermediate.
- Until this is accepted and built, the peer link isn't built, and neither is
  anything that needs two copies to count.
