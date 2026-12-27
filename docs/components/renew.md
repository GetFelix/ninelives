# Renewal helper (`nl-renew`)

Status: design, in review. Part of S19, one machine with its own credentials
([#63](https://github.com/GetFelix/ninelives/issues/63)). Slices 2 to 4 are
built in [`join/`](../../join/): the join's three `NINELIVES_*` lines
(`exchange::issuer_lines`), the library (`renewal.rs`) and the `nl-renew`
binary (`renewd.rs`). The production image runs `renew-controlplane`,
`renew-broker` and `renew-felixd` and lists the names in `join_env`
(`images/production/init.toml`). Slice 5's qemu renewal test is the
formation test's renewal run (`scripts/formation_test.py --leaf-lifetime-s`,
CI's third formation job): every renewal helper on a core and a storage
machine must renew before its certificate runs out. For it, a development issuer may be provisioned with a shorter leaf lifetime
(the request's optional last record, 10 minutes to a day; a production
issuer keeps 24 hours), and the helper's jitter is at most a quarter of a
certificate's life. A 15-minute certificate lives 20 minutes with its
5-minute backdate, so it is renewed 5 to 10 minutes after it was signed.
Slice 6, the broker's restart after a renewal, is built in the init and
the helper ([below](#the-services-restart)).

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
| storage-replicated | `renew-storage-replicated` | storage peer, storage-replicated client | storage-replicated client (`client.pem`), [0029](../decisions/0029-storage-peer-certificates.md) |
| storage-box | `renew-storage-box` | storage-box client | storage-box client (`client.pem`) |
| credentials | `renew-credentials` | credentials, credentials client | credentials client (`client.pem`), [0034](../decisions/0034-credentials-are-sealed-to-the-core-machines.md) |
| figures | `renew-figures` | figures client | figures client (`client.pem`) |
| tunnel | `renew-tunnel` | tunnel client | tunnel client (`client.pem`) |
| vm-qemu | `renew-vm-qemu` | VM driver client | the same (`client.pem`) |
| storage-local | `renew-storage-local` | disk driver client | the same (`client.pem`) |
| guest-dhcp | `renew-guest-dhcp` | guest DHCP client | the same (`client.pem`) |
| felixd-system | `renew-felixd-system` | system felixd client | the same (`client.pem`) |
| vm-console | `renew-vm-console` | VM console client | the same (`client.pem`) |
| links | `renew-links` | links client | the same (`client.pem`) |
| apps | `renew-apps` | apps client | the same (`client.pem`) |

`nl-renew <service> --data PATH [--restart FIFO]`. The service name picks
the row; nothing else on the command line or in the environment changes
what it renews. `--restart` names the service's restart FIFO, for a service
that reads a certificate only at start ([below](#the-services-restart)).
Each certificate it connects with has the client EKU, which is why it is the
one presented.

It holds nothing its service does not already hold: the same uid, the same
credential directory. What it adds is the connection to the issuer and,
on an attested core machine, `nl-tpm`'s socket.

The helper of a service that reaches Felix also keeps its token chain alive:
once a minute it checks it and, only when it is dead, exchanges an issuer
assertion for a new one. The broker and felixd refresh their own tokens; for
the others the helper does that too
([Felix tokens for machine services](felix-tokens.md)). That needs
`FELIX_CONTROLPLANE_URL` and `FELIX_AUTH_TENANT` from the join; without
them the helper says so once and renews certificates only. The token
check and the certificate schedule share one thread, so the seccomp
profile has no thread calls.

## Its files

All under `$DATA`, through one directory fd, every open beneath it, and
with no links followed but one, `trust/current`, which `nl-trust` switches
in one rename ([trust updater](trust-updater.md)):

| Path | Read or written | Why |
|---|---|---|
| `credentials/<service>/*.pem`, `*.key` | Read; written at a renewal | The certificates and keys it renews |
| `credentials/<service>/renew/pending.key` | Written before connecting; removed after the new files are in place | The new keys, so a lost answer is retried with the same keys ([issuer design](issuer.md#renewal)) |
| `credentials/<service>/renew/renewed.pem` | Written when the answer has been checked, before any installed file is touched; removed last | The new certificates, so a crash during the install is finished from the disk |
| `trust/current/issuer.pem` | Read | The issuer CA root, or either of two while it is rotated ([trust updater](trust-updater.md)), that the issuer's server certificate must chain to |
| The other roots in `trust/current/` | Read | What each new certificate must chain to |
| `trust-inbox/<service>/` | Written | A newer trust set for `nl-trust` ([trust updater](trust-updater.md)); slice 7 |
| `join/env` | Not read | The issuer's addresses come as `join_env` (below) |

`renew/` is made by the helper itself, 0700, in the credential directory,
which is the join's with the service's group, setgid, 2770
([join design](join.md#files-the-join-writes)). The service runs at the same uid, so the mode keeps out only other services.

**The issuer's addresses.** The config partition, where the join read
them, is zeroed after the join. Decided: the join also writes
`NINELIVES_ISSUERS` to `join/env`, the config's issuer addresses joined by
commas in the config's order, and the server name as
`NINELIVES_ISSUER_NAME`; each helper's service entry lists both in
`join_env`, so the init passes them at start as it passes Felix's values.
The helper connects to the first that answers, in order, as the join does.
M1 has one issuer, so more than one address is more than one way to it.
A cluster that moves its issuer rejoins machines or, later, carries new
addresses in Renewed; that is an open question below.

The join writes a third value, `NINELIVES_ATTESTED`, `1` or `0`: whether
this machine joined with attestation
([below](#the-cluster-keys-signature)). These are the join's own, as is
`NINELIVES_INCARNATION`, which no helper needs. It
refuses an Issued whose env names any of them, since the image's `join_env`
now lists names the issuer has no business setting.

Following [formation](formation.md#the-cluster-tenant), a
core machine's join writes a fourth, `FELIX_BOOTSTRAP_TOKEN`, 32 fresh bytes
in lowercase hex, for the control plane and `nl-form` only. It is the
join's own in the same way: the issuer's `config` may not set it, and an
Issued that does is refused. No renewal helper reads it.

The init refuses `join/env` whole when a service of the role lists a name
the file does not give, and then starts no service with a `join_env` list.
So a machine that joined under an image from before slice 2 cannot take one
from after it without a rejoin. No image runs the join yet; slice 2 lands
before one does.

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
- **The certificate it connects with has expired:** the issuer renews it
  only while a break-glass window is open (0008: no grace otherwise). It
  records that and goes on trying once an hour: the window is the
  issuer's, and a helper that stopped would leave the operator to restart
  every machine to use it. With no window the machine is re-enrolled.

- **The service has a directory and no certificate:** the machine joined with
  an image that had no such service, so the join installed none and there is
  nothing to renew. The helper says so, in words that name the service, and
  looks again in an hour. The machine has to
  [join again](join.md#wipe-and-rejoin-s25).

The clock is the machine's wall clock, read as the join reads it: no
renewal is attempted while it is unsynchronized, since neither the
schedule nor the check of the issuer's certificate means anything then.

## One renewal

1. If `renew/renewed.pem` exists, an install was cut short: go to step 8.
   If `renew/pending.key` exists and holds one key per kind, use those keys.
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
   incarnation are the current certificate's, it chains to a root for
   its kind in `trust/current/`, and its validity has started by the
   issuer's time in the answer. Any mismatch is the issuer's fault: record
   it, keep the old files and the pending keys, and retry in an hour.
7. Write all the new certificates, in kind order, to
   `renew/renewed.pem.tmp`, sync, rename to `renew/renewed.pem`, sync the
   directory. From here on the renewal is finished from the disk.
8. Install, per kind in kind order: write `<name>.key.tmp` and
   `<name>.pem.tmp` (0640; the directory's setgid bit gives the service's
   group) from `pending.key` and `renewed.pem`, sync both, rename the key
   then the certificate over the old ones. Felix's 30-second reload keeps
   the old pair if it reads the two files between renames (0008). Sync the
   directory, remove `renew/pending.key`, sync, then remove
   `renew/renewed.pem`.

**A crash.** Decided: the install does not depend on the issuer.

- Before `renewed.pem` is in place, the installed files are the old ones,
  whole. The next attempt sends the same Renew with the pending keys, and
  if the first was signed the issuer answers it as a re-delivery.
- After it, step 8 runs again from its start, at the next start and before
  anything else. Every write in it gives the same files however often it
  runs. It checks the certificates again as step 6 does, by its own clock,
  but installs ones that expired while the machine was off: the ones they
  replace expired first, and the issuer knows only the new ones as current,
  so a break-glass renewal has to present those.
- `renewed.pem` with no `pending.key` means every kind is installed, and it
  is removed. The keys go first because the other order could leave
  `pending.key` beside certificates that already use its keys, and a Renew
  that names a current key as new is refused.

Asking the issuer again could not finish an install. A re-delivered Renew
must be signed by the old key of every kind, and renaming the first new key
into place has already destroyed one; a request with one kind's new serial
and another's old one is no re-delivery either, and raises the compromise
alert for the old one.

## The cluster key's signature

A core machine that joined with attestation renews only with its cluster
key's signature ([attested join](attested-join.md#renewal)).
The join knows whether its machine attested and leaves the answer in
`NINELIVES_ATTESTED`. With `0` the helper sends no tag 4 and never looks
for `nl-tpm`. With `1` it asks `/run/ninelives/tpm/sign`:

- Connect, send the 32 exporter bytes, read a 2-byte length and that many
  bytes, or a single zero byte. One second for all of it.
- No socket, a refusal or no answer: do not send Renew; retry in 10
  minutes. Sending without the signature would be refused and raise an
  alert at the issuer for a machine that is only busy or still starting.

A missing socket cannot stand for "joined without attestation": the
helpers and `nl-tpm` start in the same phase, so a helper whose renewal is
due at boot can look before `nl-tpm` has made it.

`nl-tpm` signs at most once a second for each helper, so one machine's
helpers do not wait for each other.

## The service's restart

Built in slice 6. A Felix broker reads its control-plane client certificate
only at start until
[felix#2837](https://github.com/GetFelix/felix/issues/2837) lands, so after
installing a renewal the broker's helper asks the init to restart the
broker. The request is a byte on a FIFO of the broker's own,
`/run/ninelives/init/restart-broker`, that only the broker's gid may write
(the init's, group the broker's, 0620). The init's request FIFO cannot take
it: a FIFO does not say who wrote, and whoever may write that one may also
reboot the machine. Any byte there means one restart; the bytes the init
reads at one wakeup are one request.

- **Who has one.** A service with `restart_fifo = true` in `init.toml`
  ([init design](init.md#signals-and-stop-requests)). A role variant's FIFO
  is named after the service it varies, so `broker` and `broker-storage`
  share `restart-broker`, and `renew-broker`, which serves both, need not
  know which runs. `init check` holds every form of a service to the same
  setting, and lets a renewal helper's Landlock write list hold its
  service's FIFO and nothing else outside its credential directory.
- **The helper.** `nl-renew broker --data PATH --restart
  /run/ninelives/init/restart-broker`. After each renewal it installs,
  including one finished from the disk after a stop, it opens the FIFO
  non-blocking, checks that it is one, and writes one byte. It never waits
  or retries: a full FIFO already holds a request, and with no reader, or
  any failure, it says so and the broker loads the certificate at its next
  start.
- **The init.** A request to a running broker that has run for 60 s sends
  `SIGTERM`, gives it its `stop_timeout_s`, kills it at the deadline, waits
  for its group to empty, and starts it again at once: no backoff, and not
  counted toward `crash-looping`. A request to a broker that is starting or
  has run less waits until it has run 60 s, so one that lands just as the
  broker starts, which may have read the old files, is not lost, and a
  writer that loops on the FIFO restarts it at most once a minute. In any
  other state the request is ignored: the next start reads the new files
  anyway. During a shutdown it is ignored, and a stop that comes during a
  restart wins.
- **The cost.** A broker restart drops its connections for a moment, once
  per renewal: about twice a day per broker. Clients reconnect, and Quorum
  streams ride it out on the other brokers.

The control plane has no restart FIFO. 0008 planned one for its Raft
certificate, read once at start
([felix#2815](https://github.com/GetFelix/felix/issues/2815)), with Raft
renewals staggered by member 2 hours apart so only one member was ever
down. Felix 0.8.1, which the image pins, re-reads the Raft certificate
every 30 s as it does its listeners', so a restart would cost an election
twice a day per member for nothing, and neither the restart nor the
stagger is built. Should a Felix that reads it once be pinned again,
`restart_fifo = true` on `control-plane` and `--restart` on
`renew-controlplane` turn the restart on, but not the stagger: with each
member's jitter of up to an hour, two members could then restart close
together, which a three-member group survives only if the third answers
throughout.

## The brokers

A service that is a client of the storage brokers starts from
`FELIX_BROKERS` in `join/env`, written once at the join. Its helper asks the
issuer for the list as it is now ([issuer.md](issuer.md#fetch-the-storage-brokers)):
at its start, each minute while there is no storage broker yet, and else
every hour. It keeps the answer in the service's credential directory, as
`credentials/<service>/brokers`, replaced whole, and only when it differs.
The service's launcher puts it in the place of the join's value at the next
start ([init.md](init.md#launchers)), so a service that runs isn't disturbed:
it learns of new brokers from the ones it is connected to.

This is what starts the first core machine's programs. Its felixd exits
without a broker and is started again within 30 seconds, and one of those
starts, after the first storage machine has joined, finds the list.

The helper takes only addresses with ports, and so does the launcher. A
refusal, or an issuer that is away, leaves the list as it is. Nothing
depends on the answer being right: a broker has to show a certificate of the
cluster's.

## Privileges

| | |
|---|---|
| uid, gid | The service's ([init design](init.md#programs-it-starts)) |
| Landlock read | `/usr/lib/ninelives/nl-renew` and its libraries, `$DATA/credentials/<service>`, `$DATA/trust/` |
| Landlock write | `$DATA/credentials/<service>`, `$DATA/trust-inbox/<service>`; the broker's helper also its restart FIFO, `/run/ninelives/init/restart-broker` |
| Network | TCP to the issuer port (7443) only (S7), and for the broker's and felixd's helpers the control plane's API port (8443, [felix-tokens.md](felix-tokens.md#privileges)); the `nl-tpm` socket, a Unix socket, needs no network rule |
| Seccomp | [`images/seccomp/renew.toml`](../../images/seccomp/renew.toml): recorded from a real renewal ([init design](init.md#service-profiles)); `socket` Unix, IPv4 or IPv6 streams only, no `listen` |

## Slices

1. The design (this page).
2. `join`: write `NINELIVES_ISSUERS`, `NINELIVES_ISSUER_NAME` and
   `NINELIVES_ATTESTED` to `join/env`, and refuse them from the issuer; the
   image config's helpers list them in `join_env`.
3. The library: the schedule, `pending.key`, building Renew, checking
   Renewed and installing, each against a fake issuer and a fake disk that
   stops at each write in turn; every stop must end in the new pair for
   every kind after a restart.
4. The binary: TLS to the issuer, the exporter, `nl-tpm`, retries; against
   the test issuer in the join crate.
5. The image: `nl-renew` installed, its seccomp profile, a qemu test that
   renews felixd's certificate.
6. The restart after a renewal, for the broker (built). The control
   plane's, with the stagger by member, is not needed with Felix 0.8.1
   ([above](#the-services-restart)).
7. Assert and Fetch, and the trust inbox. Fetch for the storage brokers is built.

## Open questions

- Issuers that move. A machine keeps the addresses it joined with; a
  cluster that changes its issuers' addresses needs Renewed to carry the
  current list, or the machines rejoin. Not needed for M1.
- How the control plane's helper would learn its member's place for the
  stagger, should a Felix that reads the Raft certificate once be pinned
  again. The issuer knows every active control-plane node and could give it
  in Issued, but members join one after another and are replaced, so a
  place given once can be shared by two later; `FELIX_RAFT_NODE_ID` is a
  member number that only grows, so it does not give the place either.
- Whether a refused renewal should also stop the service it renews before
  the certificate runs out, so a refused machine is seen to fail early.
  Today the service runs until its certificate expires.
