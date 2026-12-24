# Renewal helper (`nl-renew`)

Status: design, in review. Part of S19, one machine with its own credentials
([#63](https://github.com/GetFelix/ninelives/issues/63)).

`nl-renew` keeps one service's certificates alive after the join. The
issuer's side of every message is fixed in the [issuer design](issuer.md#renewal)
and the certificate rules in [0008](../decisions/0008-ca-keys-and-machine-certificates.md);
this page is the machine's side: which files it reads and writes, when it
runs, what it presents, and how it fails. Where this page and those two
differ, they win.

## What runs

One `nl-renew` per service that holds certificates, started by the init as
a long-running service at that service's uid and gid
([init design](init.md#programs-it-starts)):

| Service | Helper | Kinds it renews, in kind order | Certificate it connects with |
|---|---|---|---|
| felixd | `renew-felixd` | felixd client | felixd client (`client.pem`) |
| broker | `renew-broker` | broker client listener, broker internal, broker control-plane client | broker internal (`internal.pem`) |
| control plane | `renew-controlplane` | control-plane API, control-plane Raft | control-plane Raft (`raft.pem`) |

`nl-renew <service> --data PATH`. The service name picks the row; nothing
else on the command line or in the environment changes what it renews.
Each certificate it connects with has the client EKU, which is why it is the
one presented.

It holds nothing its service does not already hold: the same uid, the same
credential directory. What it adds is the connection to the issuer and,
on an attested core machine, `nl-tpm`'s socket.

## Its files

All under `$DATA`, through one directory fd, every open beneath it with no
links followed:

| Path | Read or written | Why |
|---|---|---|
| `credentials/<service>/*.pem`, `*.key` | Read; written at a renewal | The certificates and keys it renews |
| `credentials/<service>/renew/pending.key` | Written before connecting; removed after the new files are in place | The new keys, so a lost answer is retried with the same keys ([issuer design](issuer.md#renewal)) |
| `trust/current/issuer.pem` | Read | The issuer CA root the issuer's server certificate must chain to |
| `trust-inbox/<service>/` | Written | A newer trust set for `nl-trust` ([trust updater](trust-updater.md)); not in the first slice |
| `join/env` | Not read | The issuer's addresses come as `join_env` (below) |

`renew/` is made by the helper itself, 0700, in the credential directory,
which is the join's with the service's group, setgid, 2770 (join.md). The
service runs at the same uid, so the mode keeps out only other services.

**The issuer's addresses.** The config partition, where the join read
them, is zeroed after the join. Decided: the join also writes
`NINELIVES_ISSUERS` to `join/env`, the config's issuer addresses joined by
commas in the config's order, and the server name as
`NINELIVES_ISSUER_NAME`; each helper's service entry lists both in
`join_env`, so the init passes them at start as it passes Felix's values.
The helper connects to the first that answers, in order, as the join does.
A cluster that moves its issuers rejoins machines or, later, carries new
addresses in Renewed; that is an open question below.

## When it renews

A renewal is due at half life of the oldest certificate it holds: from its
`notBefore`, half of `notAfter − notBefore`, plus a jitter of up to an
hour picked once per start (0008: 12 hours plus up to an hour on a 24-hour
certificate). The time is read from the certificates on disk at each
start and after each renewal, so a restart, a reboot or a crash picks the
same schedule back up with nothing else saved.

- **Due, and the issuer answers Renewed:** install (below) and schedule
  the next.
- **Refused(`retry`):** wait the delay it carries, at most an hour, then
  try again with the same pending keys.
- **No answer, a lost connection, or a TLS failure:** try again in 10
  minutes ([issuer design](issuer.md#failure-modes)), with the same keys.
- **Refused(`token_refused`) or `bad_request`:** record it and try again
  in an hour. The issuer refused for good, so the reason is the operator's
  to see (a refused serial, a revoked node); retrying slowly costs
  nothing and picks up an operator's fix.
- **Every certificate it would present has expired:** nothing can renew
  it any more (0008: no grace). It records that and stops trying; the
  machine is re-enrolled or renewed under break-glass.

The clock is the machine's wall clock, read as the join reads it: no
renewal is attempted while it is unsynchronized, since the issuer would
answer `retry` anyway.

## One renewal

1. If `renew/pending.key` exists and holds one key per kind, use those keys.
   Otherwise make one P-256 key per kind, write them to
   `renew/pending.key.tmp`, sync, rename to `renew/pending.key`, sync the
   directory.
2. Connect to the issuer, TLS 1.3 only, verifying its server certificate
   under `trust/current/issuer.pem` for `NINELIVES_ISSUER_NAME`, and
   presenting the service's connecting certificate from the table.
3. Read 32 bytes of exporter output, label `EXPORTER-ninelives-renew`,
   empty context. Build each entry and its two signatures over the 158
   bytes the issuer design fixes, the current key's from the installed
   `.key` file and the new key's from `pending.key`.
4. On an attested core machine (below), ask `nl-tpm` for the cluster key's
   signature over the exporter, and send it as tag 4.
5. Send Renew, read one answer, close.
6. On Renewed: check each certificate before anything is written. Its
   public key is the pending key for its kind, its kind, names, node id and
   incarnation are the current certificate's, it chains to the root for
   its kind in `trust/current/`, and its validity has started by the
   issuer's time in the answer. Any mismatch is the issuer's fault: record
   it, keep the old files and the pending keys, and retry in an hour.
7. Install, per kind in kind order: write `<name>.key.tmp` and
   `<name>.pem.tmp` (0640; the directory's setgid bit gives the service's
   group), sync both, rename the key then the certificate over the old
   ones. Felix's 30-second reload keeps the old pair if it reads the two
   files between renames (0008). Then sync the directory and remove
   `renew/pending.key`.

A crash anywhere before step 7 leaves the old files and the pending keys,
and the next attempt sends the same Renew, which the issuer answers again
as a re-delivery. A crash inside step 7 can leave some kinds new and some
old, and one kind with its new key beside its old certificate. The next
start pairs each certificate on disk with whichever of its installed and
pending keys matches it, connects with that pair, and finishes from a
re-delivered Renewed; a kind counts as installed only when both its files
hold the pending key. Only once every kind is installed is `pending.key`
removed.

## The cluster key's signature

A core machine that joined with attestation renews only with its cluster
key's signature ([attested join](attested-join.md#renewal)).
The helper does not know whether its machine attested; it asks `nl-tpm`
whenever `/run/ninelives/tpm/sign` exists, and sends tag 4 only with an
answer:

- Connect, send the 32 exporter bytes, read a 2-byte length and that many
  bytes, or a single zero byte. One second for all of it.
- No socket: send no tag 4. A machine that joined without attestation has
  no `nl-tpm` running and renews as before.
- A refusal or no answer: do not send Renew; retry in 10 minutes. Sending
  without the signature would be refused and raise an alert at the issuer
  for a machine that is only busy.

`nl-tpm` signs at most once a second for the whole machine, so the helpers
of one machine renewing in the same second would collide; their jitter
makes that rare, and the retry covers it.

## The control plane's restart

Felix reads the Raft certificate only at start until
[felix#2815](https://github.com/GetFelix/felix/issues/2815) lands, so after
installing a new Raft certificate the control plane's helper asks the init
to restart the control plane (0008). The request goes over the init's
request FIFO as a new request byte, `c`, that the init takes only from the
control plane helper's uid; that is the init's part and a design change
there, not built in the first slice. Until it is built, the new Raft
certificate takes effect at the control plane's next restart.

## Privileges

| | |
|---|---|
| uid, gid | The service's ([init design](init.md#programs-it-starts)) |
| Landlock read | `/usr/lib/ninelives/nl-renew` and its libraries, `$DATA/credentials/<service>`, `$DATA/trust/` |
| Landlock write | `$DATA/credentials/<service>`, `$DATA/trust-inbox/<service>` |
| Network | TCP to the issuer port (7443) only (S7); the `nl-tpm` socket, a Unix socket, needs no network rule |
| Seccomp | Its own profile, recorded as the join's is |

## Slices

1. The design (this page).
2. `join`: write `NINELIVES_ISSUERS` and `NINELIVES_ISSUER_NAME` to
   `join/env`; the image config's helpers list them in `join_env`.
3. The library: the schedule, `pending.key`, building Renew, checking
   Renewed and installing, each against a fake issuer and a fake disk.
4. The binary: TLS to the issuer, the exporter, `nl-tpm`, retries; against
   the test issuer in the join crate.
5. The image: `nl-renew` installed, its seccomp profile, a qemu test that
   renews felixd's certificate.
6. Assert and Fetch, the trust inbox, and the control plane's restart.

## Open questions

- Issuers that move. A machine keeps the addresses it joined with; a
  cluster that changes its issuers' addresses needs Renewed to carry the
  current list, or the machines rejoin. Not needed for M1.
- Whether a refused renewal should also stop the service it renews before
  the certificate runs out, so a refused machine is seen to fail early.
  Today the service runs until its certificate expires.
