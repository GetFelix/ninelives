# Felix tokens for machine services

Status: **Accepted**, 2026-12-25, with the picks under [Decided](#decided). Slices 2 and 3
are built (`join/src/felixtoken.rs`, `nl-renew`), and the production image runs `renew-broker`
and `renew-felixd` with what the exchange needs; slice 4's qemu test is not. Part of
[#6](https://github.com/GetFelix/ninelives/issues/6), and the `nl-renew`
row of the join design's
[Changes this design needs elsewhere](join.md#changes-this-design-needs-elsewhere)
("Assertion request, token exchange, felixd refresh"). The choices are at
the end, each with its pick.

The join gives each service certificates. Felix wants tokens: a broker
needs a `felix-controlplane` token for its node credential, and felixd a
`felix-broker` token to connect. [0009](../decisions/0009-node-tokens-from-felix-exchange.md)
and the join design fix the route
([Felix tokens after the join](join.md#felix-tokens-after-the-join)): the
service's renewal helper asks the issuer for a 60-second assertion, and
exchanges it at the control plane, presenting the service's certificate.
This page is the helper's side of that: when it does it, what it writes,
and how it shares the files with the service, which refreshes its own
tokens from then on.

The issuer's side (Assert, the claims, the counts) is built and in the
[issuer design](issuer.md#assertions). Cluster formation, which creates the
tenant this exchanges into, is [formation.md](formation.md).

## Which services

| Service | Helper | Certificate presented, to the issuer and the control plane | Audience | Token file | Refresh file | Refreshed by |
|---|---|---|---|---|---|---|
| broker | `renew-broker` | Broker control-plane client (`cp-client.pem`) | `felix-controlplane` | `credentials/broker/node.jwt` (`FELIX_NODE_TOKEN_FILE`) | `credentials/broker/node-refresh.jwt` (`FELIX_NODE_REFRESH_TOKEN_FILE`) | The broker |
| felixd | `renew-felixd` | felixd client (`client.pem`) | `felix-broker` | `credentials/felixd/token.jwt` (`FELIX_AUTH_TOKEN_FILE`) | `credentials/felixd/refresh.jwt` (`FELIXD_REFRESH_TOKEN_FILE`) | felixd ([felixd#276](https://github.com/GetFelix/felixd/issues/276), released) |
| credentials, felixd-system and vm-console (which have [two](#two-tokens-for-one-service)), figures, tunnel, vm-qemu, storage-local, storage-replicated, storage-box, guest-dhcp, links, apps | `renew-<service>` | The service's Felix client (`client.pem`) | `felix-broker` | `credentials/<service>/token.jwt` (`FELIX_AUTH_TOKEN_FILE`) | `credentials/<service>/refresh.jwt` | The helper |

The control plane holds no Felix principal and gets no token. The
renewal design already says the broker's helper connects to the issuer
with the broker internal certificate for renewals; for Assert it presents
the control-plane client certificate, because that is the one whose
`felix:principal:` name the assertion and the exchange are bound to
([issuer design](issuer.md#assertions)). So `renew-broker` holds two
client configurations.

### Two tokens for one service

`felixd-system` is the felixd of a core machine that runs the system programs
([0019](../decisions/0019-system-programs-namespace.md)). Any core machine's
may hold the lease of `system`'s admission, and the one that does writes what
admission accepted: records at the brokers, and streams at the control plane.
Felix's tokens are for one or the other, so this service has a pair of files
for each, on one certificate:

| Token | Audience | Token file | Refresh file |
|---|---|---|---|
| For the brokers | `felix-broker` | `credentials/felixd-system/token.jwt` (`FELIX_AUTH_TOKEN_FILE`) | `refresh.jwt` |
| For the control plane | `felix-controlplane` | `credentials/felixd-system/controlplane.jwt` (`FELIX_CONTROLPLANE_TOKEN_FILE`) | `controlplane-refresh.jwt` |

`renew-felixd-system` refreshes both, since felixd refreshes only its broker
token and there is no use in two that take turns.

`nl-credentials` has two in the same way: it reads the tenant's rules at the control
plane on its own machine ([credentials.md](credentials.md#which-machines-are-core)), with
`credentials/credentials/control.jwt` and `control-refresh.jwt`. Felix ties a refresh
token to one audience and answers 400 to a refresh for another, so one chain can't serve
both. An assertion buys either.

`nl-vm-console` is the third, with the same two file names in `credentials/vm-console/`.
Nobody else makes the streams of a VM's console, so it does, at the control plane. Its
right there is `stream.create` over the namespace `system-consoles` and no more
([formation.md](formation.md#the-cluster-tenant)).

Decided: `felixd-system` is one principal, in two groups. felixd's own setup keeps a node and
admission on two principals, so that a node that is broken into can't write
what admission alone may. In `system` every node is a core machine that runs
admission when its turn comes, so the one process would hold both credentials
on every one of them, and the second principal would keep nothing from anyone.
It would cost a second certificate for the brokers, which felixd has no
setting for. Each group has one of felixd's roles: `felixd-core` the node role,
as 0019 has it, and `felixd-system` admission's.

## When it exchanges

A helper exchanges only when its service has no working chain. The
service owns its tokens after the first exchange: Felix spends a refresh
token when it is used, and a second user of the same file would present a
spent one, which Felix treats as a replay and answers by revoking the
whole chain. So for the broker and felixd the helper never refreshes, and it
writes the files only when the service plainly cannot.

The helper checks every 60 seconds, alongside its certificate schedule.
The chain is dead when any of these holds:

1. there is no token file or no refresh file (first start after a join);
2. the token's `exp` passed more than 10 minutes ago, and the refresh file
   has not changed in those 10 minutes.

The helper reads `exp` from the token's payload without checking the
signature: it is used only to time the helper's own action, never to trust
anything. A broker and felixd refresh well before `exp`, so a token 10
minutes past `exp` with an unchanged refresh file means the service tried
and failed (the chain ended, was revoked, or the files were lost).

## The services that don't refresh

`nl-credentials`, `nl-figures`, `nl-tunnel`, `nl-guest-dhcp`, `nl-vm-console`, `nl-links`,
`nl-apps`, the machine's drivers and `felixd-system` read their token file each time Felix asks them for a token, and do no more. Their helper is the only one that
spends the refresh token. At its check each minute it:

- **exchanges** when a file is missing, or the refresh file holds no token;
- **refreshes** once the token has 5 minutes or less left, a third of the 900
  seconds that Felix gives one: `POST {control plane}/v1/tenants/{t}/token/refresh`
  with the refresh token and the audience, over TLS with the service's
  certificate, and the answer written as an exchange's is. Right after an
  exchange as well, because that first token lives only as long as the
  assertion did, a minute;
- **exchanges after a refresh that Felix refused** with 400, 401 or 403: the
  token was spent, ran out or was revoked. If the chain was never refreshed yet,
  the principal itself is the likelier cause, and it waits as after any other
  failure, so that a revoked machine doesn't use up its assertions;
- **tries again in a minute** when nobody answered. That costs the issuer nothing.

An answer that was lost on the way does no harm: Felix 0.8.1 takes the same
refresh token again for a moment, and after that the helper exchanges.

One more process with its own certificate and key per service would be the
other way, and each service doing it itself a third. This one adds no code to
them, and the helper already has all it needs.

## One exchange

1. **Is the tenant there?** `GET {control plane}/v1/tenants/{t}/.well-known/jwks.json`,
   which Felix serves without a token. Anything but 200, or no answer,
   means the cluster has not formed yet, and the helper looks again at the
   next check without asking the issuer. It never waits longer, so a machine
   takes its tokens within a minute of its cluster forming. This keeps a machine that joined before formation
   from spending its daily assertions (24 per principal) on a control plane
   that cannot use them.
2. **Assert.** Over a new issuer connection with the certificate in the
   table, as a renewal connects. The answer is a JWT that is good for 120
   seconds at most.
3. **Exchange.** `POST {control plane}/v1/tenants/{t}/token/exchange`,
   `Authorization: Bearer <assertion>`, body `{"audience": "<audience>"}`,
   over TLS with the same client certificate. The server certificate must
   chain to `trust/cluster.pem` and name the control plane's host. Felix
   binds the exchange to the principal the certificate names
   ([felix#2821](https://github.com/GetFelix/felix/issues/2821)), so a
   stolen assertion is useless without the certificate's key.
4. **Write.** The refresh token first, then the access token, each to a
   temporary name in the credential directory, `fsync`ed, renamed into
   place, directory `fsync`ed; both 0640, group the service's. Refresh
   first because Felix's own rule is to store the replacement before using
   the new access token; a crash between the two writes leaves a working
   refresh token and a stale access token, which the service refreshes.
5. The broker watches its token file for changes made outside it
   (Felix's `node_token_file`), so it takes the new chain without a
   restart. felixd reads its files at start. Whether it also takes a change
   while running is checked in slice 2; if it does not, the path is
   felixd's exit on a refused connection and the init's restart, and slice
   2 tests that the restart starts on the new files.

`{control plane}` is `FELIX_CONTROLPLANE_URL` and `{t}` is
`FELIX_AUTH_TENANT`, both in the helper's `join_env`.

**Failures.** A 401 or 403 from the exchange (the tenant does not trust
the issuer yet, the principal is revoked, the certificate does not match)
is logged with Felix's message and retried at the next check, with the
same doubling backoff as a failed renewal, up to an hour. A refused Assert
follows the issuer's `retry` delay. Nothing is written on any failure. A
failure that lasts is logged once. A request to the control plane, its
connection and handshake included, ends within a minute whatever the server
does, since the helper's certificate renewals wait behind it.

## Privileges

Added to the renewal design's [Privileges](renew.md#privileges):

| | |
|---|---|
| Landlock write | The token files are in `$DATA/credentials/<service>`, which it already writes |
| Network | TCP to the control plane's API port (8443), beside the issuer's 7443 |
| Seccomp | No new calls: the exchange is the same TLS client as Assert |

## Threat model

| Threat | What stops it |
|---|---|
| Someone else's process exchanges as this service | The exchange needs both a fresh assertion, which the issuer gives only to a holder of the service's current certificate, and that certificate's key on the exchange connection. Both are in the service's directory, readable only by its uid and group |
| A stolen assertion | Good for 120 s, single use across the control plane (`single_use_jti`), and useless without the certificate's key |
| A stolen refresh token | It lets the holder refresh once; the service's next refresh then presents a spent token and Felix revokes the chain, which is noisy and ends the theft. The helper's next check exchanges again |
| The helper and the service write at once | The helper writes only after 10 minutes in which the service changed nothing and its token expired; the service at that point is not refreshing |
| A revoked node keeps exchanging | The issuer refuses Assert for a revoked node, and Felix refuses a revoked principal; [replace-compromised.md](replace-compromised.md) orders the two |
| The issuer is unreachable | Services keep refreshing on their own; only a dead chain waits for the issuer |
| Assertion budget burned before formation | Step 1 asks the issuer only once the tenant exists |
| A compromised helper | Same uid as its service: it already holds everything the service holds. It adds no reach to another service |

## Slices

1. This design, then its acceptance.
2. The library, in `join/src/renewal.rs`'s neighbour: the dead-chain rule,
   the JWKS check, the exchange request and answer, the two writes, against
   a fake issuer, a fake control plane and a fake disk that stops at each
   write.
3. The binary: `nl-renew` does it for `broker` and `felixd`.
4. In the image's qemu join test, after formation: the broker and felixd
   start on exchanged tokens.

## Decided

Accepted on 2026-12-25 with the pick in each row; the other options are kept for the record.

1. **Who refreshes.** Pick: the service refreshes its own tokens (the
   broker and felixd both can) and the helper only replaces a dead chain.
   Why: a refresh token can be used once, so one owner per file; the
   services already do it well. The other way, the helper does every
   refresh and the service only reads, needs no dead-chain rule but makes
   every service depend on its helper every 15 minutes.
2. **When a chain is dead.** Pick: token expired more than 10 minutes ago
   and the refresh file unchanged for those 10 minutes. Why: it never races
   a working service and recovers within about 11 minutes. Shorter is
   faster to recover but risks writing over a refresh in flight.
3. **Before formation.** Pick: check the tenant's public keys before
   asking the issuer, so machines waiting for formation spend no
   assertions. Why: the issuer allows 24 a day per principal and alerts at
   six; machines that join an hour before formation would trip the alert.
