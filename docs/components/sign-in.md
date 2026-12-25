# Sign-in through an identity provider

Status: **Accepted**, 2026-12-25, with the picks under [Choices](#choices)
(choice 5: by person); amended 2026-12-25: operators' certificates.
Partly built: `nl-people`'s provisioning, roster, Certify, certificate
profile, port and program, Person on the wire and the registry with its
Admin commands, and the issuer image's `nl-people` on its own provisioning
partition, `ninelives-people`, with 7444 open on the issuer
([issuer design](issuer.md#nl-people-beside-the-issuer)); `fx idp`, and
`fx login --idp` through the People certificate and the person's Felix
exchange and session for the brokers, which fx's other commands present
(steps 1 to 5 of the flow; [fx](fx.md#fx-idp-and-fx-login)). Not built:
mission control's side. Answers
[#338](https://github.com/GetFelix/ninelives/issues/338) and the "Sign-in" and
"Access" paragraphs of [mission control](mission-control.md#interfaces), under
[0016](../decisions/0016-mission-control-for-teams.md) and
[0020](../decisions/0020-browser-read-path.md). The choices
are at the end, each with a pick. Felix references are to the pinned v0.8.1
([`components.toml`](../../images/components.toml)).

**Amended 2026-12-25: operators' certificates.** Felix's control plane and
brokers take an operator's token exchange only over a client certificate
issued to the operator's Felix principal (S10), and nothing issued one
([formation](formation.md#operators-felix-access)). Decided: `nl-people`
signs it, under the People CA, on a second, narrow path beside the ID
token's: only for a key on the current, root-signed operator list, only for
the principal of the cluster issuer and `op/<name>`, for one hour, with
possession of the key proven by the TLS handshake. `nl-issuer` signs no
such certificate and still cannot read the People key. The path is under
[Operators' certificates](#operators-certificates); I3, the Person rule on
the cluster issuer's name, the threat table, the failure modes and the test
plan are amended to match. Nothing else in the accepted design changes.

## What it does

A person opens mission control on a desktop or phone, signs in with their
organisation's identity provider (IdP), and gets a Felix token carrying
exactly what Felix RBAC gives their IdP groups in one tenant, bound to a key
that never leaves their device. Felix verifies the IdP's token itself; a new
service on the issuer machine, `nl-people`, only certifies the device key so
the token can be presented over S10's mutual TLS. Two-factor comes from the
IdP and is checked before the key is certified. The Access page shows who
reaches what and changes it only through Felix's RBAC API. On a second,
narrow path `nl-people` also certifies a listed operator's own key for their
`op/<name>` principal, which is how an operator's tool presents the
issuer's assertions to Felix ([below](#operators-certificates)).

## What it does not do

- **No sign-in in the web build.** It stays the sample (0020).
- **No users, passwords or second factors of its own**, and no user sync: the
  IdP has them (0016).
- **No IdP refresh token kept.** The Felix refresh chain is the session.
- **No group-to-quota mapping.** Quotas protect the cluster and belong to
  tenants and namespaces; a person in two groups would get two answers.
- **No step-up per action** until Felix has it ([below](#two-factor-and-step-up)).
- **No IdP keys fetched by any machine.** Felix's control plane reaches only
  Felix ports (S18), so keys are held inline, as for the issuer (0009).

## Interfaces

### The flow

1. **Key and nonce.** A fresh P-256 key per sign-in, non-exportable where the
   platform offers it (Secure Enclave, Android Keystore, a TPM), otherwise in
   the platform key store; never in a file, and no key store means no
   sign-in. `nonce = b64url(SHA-256(salt ‖ SPKI))` commits to the key. The
   salt is 32 random bytes and the SPKI a P-256 one of 91, and `nl-people`
   refuses any other length, so the pair can be read only one way.
2. **Authorize.** A public client, authorization code with PKCE (S256),
   `state`, the nonce and `max_age` 43200, in the system browser, never an
   embedded view (RFC 8252). Redirect to `http://127.0.0.1:<random port>/cb`
   on desktop and to a claimed `https` app link on mobile, never a custom
   scheme another app could claim. The code buys an ID token.
3. **Person certificate.** `nl-people` checks the ID token (below) and signs a
   client certificate for the CSR's key: no CN or DNS name, one URI
   `felix:principal:<id>`, where `<id>` is Felix's own principal id, hex
   SHA-256 of `iss|sub` ([`principal.rs`](https://github.com/GetFelix/felix/blob/v0.8.1/services/felix-controlplane-service/src/auth/principal.rs)),
   EKU clientAuth only, 12 hours.
4. **Exchange.** `POST /v1/tenants/{t}/token/exchange` with the ID token as
   bearer, over mTLS with that certificate, which Felix binds to the principal
   the token resolves to ([`cert_binding.rs`](https://github.com/GetFelix/felix/blob/v0.8.1/services/felix-controlplane-service/src/auth/cert_binding.rs)).
   Once for `felix-broker`, once for `felix-controlplane`, each with
   `requested: []` and `permissions` set to the pairs the pages use, which
   Felix intersects with RBAC and never widens. A 403 "no permissions" for the
   control-plane audience means the person has no control-plane grants, and
   is not an error. The ID token is then dropped.
5. **Session.** Access tokens live in memory; refresh tokens in the key
   store. Refresh presents the same certificate (felix#2827). The chain ends
   after 12 hours (the issuer's `refresh_ttl_seconds`), with the certificate;
   then the person signs in again, usually silently through the IdP's session.
   Switching tenants exchanges again and goes through the IdP for a new ID
   token (0016, rule 3).

### `nl-people`

A service on the issuer machine at its own uid, port **TCP 7444**, holding
only the People intermediate's key, made there when the ceremony provisions
it through its own partition, `ninelives-people`
([issuer design](issuer.md#nl-people-beside-the-issuer)). It cannot read `$DATA/issuer/keys/`, and
`nl-issuer` cannot read its key. Its server certificate is under the Issuer
CA, so clients verify it with the root they already pin. It names
`people.<issuer name>`, never the issuer's own name, and is a server
certificate only, so it can never pass a joining machine's or `nl-renew`'s
check of the issuer, which wants the issuer's name. TLS 1.3, no client
certificate on Person (like Join), an operator certificate on Admin and on
Certify ([Operators' certificates](#operators-certificates)).

**People CA.** A sixth root, beside the storage root (0029), made at the ceremony (0008), its intermediate
online in `nl-people`. Only brokers' client listeners and the control-plane
API trust it, as a second certificate in their client CA bundles (Felix loads
all of them, [`client_ca.rs`](https://github.com/GetFelix/felix/blob/v0.8.1/crates/server/felix-common/src/tls/client_ca.rs)),
so every other listener refuses a person in the handshake. Decided over an
intermediate under the cluster root, which every listener would have to
refuse by name. Machines learn it through the join (2026-12-25): the issuer's
provisioning answer carries it, Issued carries it to each joining machine,
and the join writes it after the cluster root into `trust/client-ca.pem`,
the one file those two settings read and no other does
([join design](join.md#the-people-root)). A machine joined before then, or
under an issuer provisioned before then, trusts the cluster root alone for
clients until it joins again.

**Person** is answered only if all hold, else `refused` with the reason:
the tenant and `iss` are in its registry; the signature verifies with an
inline key of that issuer (ES256 or RS256, `kid` required); `aud` contains the
registered client id; `exp` is in the future, `iat` within 10 minutes and
`exp - iat` within the bound; `nonce` equals `b64url(SHA-256(salt ‖ SPKI))`
of the CSR, whose self-signature verifies; the issuer's two-factor rule holds;
`auth_time` is within 12 hours; `iss` is not the cluster issuer's name. So
Person never certifies a principal of the cluster issuer: the only way one
is ever certified is Certify, and only for a listed operator's `op/<name>`,
never a machine's. Trust IdP refuses an issuer holding
`|`, the separator in the principal id. At most 30 Persons per principal
per hour and 10 failures per source per minute.

**Registry**, an append-only file like the issuer's, changed only by Admin
commands with an operator key: Trust IdP (tenant, issuer, client id, inline
JWKS, lifetime bound, two-factor rule), Keys (replace the JWKS), Untrust. Its
log row for each Person holds principal id, issuer, serial, expiry and time,
never a name or address.

### Operators' certificates

An operator's Felix token starts as an assertion `nl-issuer` signs for
their listed key (`sub` `op/<name>`, `groups` `["operators"]`, `iss` the
cluster issuer: [formation](formation.md#operators-felix-access)), exchanged
at the control plane over mutual TLS. Felix binds the exchange, every
refresh and every call to the client certificate's
`felix:principal:` URI, so the operator needs a certificate for
SHA-256(`<cluster issuer>|op/<name>`) that the brokers' client listeners and
the control-plane API trust. `nl-people` signs it:

1. **Certify.** fx connects to `nl-people` on 7444, checks its server
   certificate as above, and presents the operator's self-signed
   certificate for their listed key, the same one Admin takes at the
   issuer. TLS 1.3's CertificateVerify proves possession of that key, so
   the request carries nothing: no CSR, no name and no principal.
2. **The checks**, under `nl-people`'s own copy of the root-signed operator
   list (Open questions), all of them, else `token_refused`: the
   certificate is a lone self-signed P-256 certificate; the list verifies
   against the issuer root `nl-people` was provisioned with and names its
   cluster issuer; the list has not run out; the SHA-256 of the presented
   key is on it; that operator has not been removed under it.
3. **Certified.** A certificate for the presented key itself, in the
   Person profile: no CN or DNS name, one URI
   `felix:principal:<id>` with `<id>` Felix's principal id of the cluster
   issuer's name (from `nl-people`'s provisioning, never from the request)
   and `op/` followed by the listed name, EKU clientAuth only, valid for one
   hour and never past the People intermediate. The answer carries the leaf,
   the intermediate and `nl-people`'s time.

Why this cannot certify a machine's principal: the subject is built by
`nl-people` from the list, and a listed name follows the registry's
operator-name rule (lowercase letters, digits, `.`, `-`, `_` and `@`, no
`/`), so it is always `op/` and one segment; every machine principal's
subject is `nl/<node>/<incarnation>/<service>`. Nor another issuer's: the
issuer part is the cluster issuer's name, fixed at provisioning.

Decided, for Certify:

- **The listed key, not a fresh one.** The operator's key is what the
  issuer's assertions are for, and what removal cuts off; certifying it
  adds no key to protect. A fresh key per certificate would need a CSR
  signed by the listed key and buy nothing, since a thief of the listed key
  can ask for either.
- **One hour.** fx asks for a new one whenever the one it holds has less
  than 10 minutes left, as it does for tokens, so a short life costs one
  connection an hour. It outlives a 15-minute access token and fx's
  10-minute margin, so a token fx prints works with the certificate printed
  beside it. Felix binds refresh to the principal, not to one certificate
  ([`cert_binding.rs`](https://github.com/GetFelix/felix/blob/v0.8.1/services/felix-controlplane-service/src/auth/cert_binding.rs)),
  so a new certificate carries on the same chain. A removed operator keeps
  at most an hour of a certificate they already hold, which is useless
  without a token, and removal revokes `op/<name>` in Felix as well.
  Persons keep 12 hours because their certificate is their session; an
  operator's is not.
- **Its own message.** Certify and Certified are new types on the join's
  wire, so Admin keeps meaning "a command to a registry". Certify writes
  nothing to the registry.
- **Limits.** 30 Certify per principal per hour, as Person; a refused one
  counts against its source, 10 a minute. Each log row holds the principal
  id, `op/<name>`, serial, expiry and time, as Admin names the operator.
- **The copy of the list.** The operator tool sends a new list and Remove
  operator to both services, `nl-issuer` first, and a removal to the issuer
  that reached `nl-people` only later still leaves the operator with no new
  assertion. An expired list certifies nothing, as at the issuer, while
  its operators may still send the next one.

### Registering an IdP

The IdP gets a client registration used only by NineLives clients, with only
the redirect URIs above. An operator then runs, from their own device:

`fx idp add --tenant T --issuer URL --client-id ID --groups-claim NAME --two-factor amr:mfa`

`fx` reads the IdP's discovery document and JWKS over HTTPS on the operator's
device, shows each key's `kid` and SHA-256, and on confirmation writes both
sides:

| Step | Felix | `nl-people` |
|---|---|---|
| Add | `POST /v1/tenants/T/idp-issuers` with `audiences` the client id, `jwks` inline, `max_token_lifetime_seconds` 3600, `refresh_ttl_seconds` 43200, `claim_mappings` `sub` and the groups claim. Needs `tenant.manage:tenant:T`, plus `tenant.manage:cluster:*` in the same token if another tenant trusts the issuer | Trust IdP |
| Rotate keys (`fx idp keys`) | The same POST with the new JWKS. Changing a trusted issuer needs `tenant.manage:cluster:*` in a token for T, and taking a key out revokes every principal in T | Keys |
| Remove (`fx idp remove`) | `DELETE .../idp-issuers/{issuer}`, same grants; revokes every principal in T | Untrust |

Felix 0.8.1 puts cluster scope only in the operator tenant, so today only the
operator (cluster) tenant can rotate or remove an IdP, and a new tenant has no
API route to its first admin. Sign-in ships for the operator tenant first,
which is the homelab case; other tenants wait on Felix change 1. The subject
claim is always `sub`, never an email, which an IdP can reassign.

### Groups, roles and felixd grants

Felix maps each group in the token to `group:<iss>#<name>`. A mapping is one
grouping line, such as
`g, group:https://idp.example#eng, role:felixd.default.submitter, T`, written
with `rbac.assignment.manage`, which Felix allows only when every policy of
the role is within the caller's scope. felixd's roles and mission control's
templates map the same way. No mapped group gives Felix's 403 "no
permissions". With Entra ID, use the `roles` claim: `groups` turns into an
overage reference past 200 groups and carries none, failing closed. An IdP
with no groups claim (Google) grants only by principal.

Admission's own grants (`node.reboot`, `vm.create`, plugin grants) go by
person: admission sees the publisher's principal, not their groups, and every
request is a typed request on `sys.intake`
([0031](../decisions/0031-one-intake.md)), so an operator assigns those
grants to a person's principal after their first sign-in. Groups reach
Felix's and felixd's roles, not admission's. Choice 5.

### When someone leaves, or the IdP is down

Felix records the groups at exchange and re-runs RBAC on them at each refresh
([`refresh.rs`](https://github.com/GetFelix/felix/blob/v0.8.1/services/felix-controlplane-service/src/auth/refresh.rs)),
so a grouping removed in Felix ends at the next refresh (15 minutes at most),
but removal from a group at the IdP shows only at the next sign-in, 12 hours
at most. That corrects 0016's "a removed group stops working at the next
refresh". To cut someone off now: remove them at the IdP, then **End
sessions** on the Access page (`POST /v1/tenants/T/refresh-tokens/revoke`,
`tenant.manage:tenant:T`): brokers end their streams within one sync and
control-plane tokens lapse within 15 minutes. End sessions alone is not a ban:
a fresh ID token still signs in.

Nothing in NineLives calls the IdP after sign-in, so an IdP outage stops only
new sign-ins. Operators keep the issuer's operator assertions
([join design](join.md#felix-tokens-after-the-join)) as their way in.

### Two-factor and step-up

Felix checks no `amr`, `acr` or `auth_time` (none appears in v0.8.1's auth
code). `nl-people` does, so without proof of a second factor there is no
certificate and so no exchange: per IdP, `amr` holding one of a list (Entra
and Okta send `mfa`), `acr` in a list (Keycloak's levels), or
`enforced-by-idp` for an IdP that asserts neither, recorded with the operator
who set it (Choice 3). Step-up before a reimage or revoke needs Felix to carry
`auth_time` into tokens and let a role require it recent (Felix change 2).

### The Access page

Under Access in [#507](https://github.com/GetFelix/ninelives/issues/507)'s
navigation, with tabs read through the control-plane token:

| Tab | Read from | Changes |
|---|---|---|
| Roles | `GET rbac/policies` (`rbac.view`) | Add or remove policy lines, `rbac.policy.manage` |
| Groups and people | `GET rbac/groupings`; names from `mc/people` (below) | Map or unmap, `rbac.assignment.manage`; End sessions, `tenant.manage` |
| Who reaches what | `src/access.rs` over both, per group or principal | None |
| Identity providers | Issuers named in groupings, until Felix can list them (change 3) | Shows the `fx idp` command; none sent |
| Quotas | Read-only: where each quota is set (Felix's per-tenant publish quota is a broker setting; felixd's quota model is open) | None |

Every change is shown as the exact `p,` and `g,` lines added and removed, and
sent only as shown. A grouping to a role holding any `cluster:*`,
`tenant.manage` or `rbac.*` grant is marked wide. Principal ids are hashes, so
each person, at sign-in, publishes `ninelives:access/person@1` (principal id,
issuer, the name and email in their ID token) to `stream:T/mc/people`; the
page keeps the newest per publisher, drops any naming another principal, and
shows names as the person's own claim. The Viewer template gains
`stream.publish` on that stream.

## Invariants

- I1. A person's token comes only from Felix's own check of an IdP token.
- I2. Every person token travels with a People CA certificate naming its
  principal, whose key was made in the key store and is in no file.
- I3. `nl-people` certifies a key only for an ID token whose nonce commits to
  it, from a registered issuer and client id, meeting the two-factor rule,
  never with the cluster issuer's name; or for a key on the current,
  unexpired, root-signed operator list whose operator was not removed, for
  the principal of the cluster issuer and `op/<listed name>` only, and
  never a machine's principal. (Amended 2026-12-25.)
- I4. A person's grants are exactly Felix RBAC's for their principal and
  groups in the tenant; mission control adds none.
- I5. No session outlives 12 hours from its sign-in.
- I6. No ID, IdP or Felix refresh token reaches a file, a log or a record.
- I7. A People CA certificate completes a handshake only on brokers' client
  listeners and the control-plane API.
- I8. An Access change sends exactly the lines it showed.

## Failure modes

| Failure | What happens |
|---|---|
| IdP down | No new sign-ins; sessions run to their end |
| IdP rotated its key | Both `nl-people` and Felix refuse the unknown `kid`; mission control says an operator must run `fx idp keys` |
| `nl-people` down | No new sign-ins; sessions run on |
| Clock off by more than 60 s | Felix and `nl-people` refuse; mission control shows the skew |
| No groups in the token (overage, scope missing) | 403 "no permissions"; the page names the claim it looked for |
| Certificate or chain ends mid-task | Mission control asks for sign-in 10 minutes before and keeps the page's state |
| Key store unavailable | No sign-in, with the reason |
| Operator removed | Certify is refused `token_refused` at once, at the next connection; a certificate they hold ends within the hour, and the removal's revocation in Felix ends their chains |
| Operator list ran out | Every Certify is refused until an operator sends the next root-signed list, as the issuer refuses Admin |
| `nl-people` down, for an operator | No new operator certificate: their Felix access ends within the hour, when the one they hold runs out. Admin at the issuer still works; restoring `nl-people` restores it |
| The two lists differ (a list or a removal reached one service only) | fx sends to both and says which one failed; a removal at the issuer alone already stops new assertions |

## Security

| Threat | What stops it |
|---|---|
| Stolen refresh token | Useless without the device key: Felix refuses refresh over a certificate not issued to its principal. Ends in 12 hours or at End sessions |
| Stolen ID token | Cannot be certified for another key (nonce), and cannot be exchanged without a certificate for that principal |
| Token replay at another service | Felix tokens are per audience and per tenant and bound to the certificate; ID tokens must name NineLives' own client id. A client id shared with another app would let that app's server choose the nonce, so `fx idp add` warns that the client must be NineLives' alone |
| IdP compromise | Yields grants made to that issuer's groups and principals in tenants that trust it, nothing scoped to another issuer, and no cluster scope unless mapped (Choice 4). `fx idp remove` revokes the tenant; Felix should revoke only that issuer's principals ([felix#2850](https://github.com/GetFelix/felix/issues/2850)) |
| A groups claim that grants too much | IdP group owners decide membership: the page marks wide mappings, and Choice 4 keeps groups off cluster scope |
| Confused deputy between tenants | A certificate binds a principal, not a tenant; each exchange needs the tenant to trust the issuer, and a second tenant can trust an issuer only with cluster scope. Revocation is per tenant, which the page says |
| Malicious IdP registered by a tenant admin | Felix lets `tenant.manage:tenant:T` add a new issuer, but its tokens never get a certificate, because only operators register issuers at `nl-people`; and its principals and groups are scoped by its `iss`, so it could reach only what that admin can grant anyway. A `jwks_url` it names is unreachable (S18) |
| `nl-people` compromised | Removes the device binding only: it can certify any principal's key, a machine's or an operator's too, on the two listeners that trust the People CA, but tokens still need an ID token or an assertion Felix verifies. It holds no Felix credential and no machine CA. The operator path adds nothing to that: what it signs in normal running is already within this |
| An operator's listed key stolen | The thief gets assertions from the issuer and certificates from `nl-people`, as the operator does. Remove operator at both services and the revocation in Felix stop both; a certificate already signed lasts an hour at most |
| A removed or unlisted key asks for an operator certificate | Refused before anything is signed, and counted against its source |
| `nl-issuer` compromised | Unchanged: it never had the People key, and signs no People certificate. It could already sign any certificate under the cluster CA and any assertion (0008, 0009), so the operator path gives it nothing |
| Code interception | PKCE, loopback or claimed `https` redirects, `state` |

Meets S10 for people, and for operators' own Felix access. Adds an S7 row
(7444 on the issuer role).

## Test plan

- Unit: nonce construction; the principal id matches Felix's `principal_id`
  on fixed vectors; each Person refusal; certificate profile; `access.rs`
  wide marking and line diffs (I3, I8).
- Unit, Certify (I3 as amended): a listed operator's key gets one
  certificate for itself, naming only the principal of the cluster issuer
  and `op/<name>`, one hour, clientAuth only; a removed operator, an
  expired list, a key on no list, a list signed by another root or for
  another issuer, no client certificate, and a chain in place of a lone
  self-signed certificate get nothing; a listed name cannot make a machine
  subject, and the cluster issuer's name and a name from the request are
  never mixed; Person refuses `iss` equal to the cluster issuer; the 31st
  Certify in an hour waits.
- qemu: an operator's certificate from `nl-people` carries the issuer's
  assertion through the exchange, and the same certificate with another
  operator's assertion is refused by Felix's binding; it is refused at
  `nl-ops` and at the issuer's Renew (I7).
- qemu, with a test IdP holding static keys: a person in `eng`, mapped to
  Viewer, subscribes and cannot publish (done-when for #338, I4); no group
  gives 403; removed from `eng` loses it at the next sign-in; End sessions
  drops a live subscription; refresh over another person's certificate, an
  exchange without a certificate, and a person certificate at `nl-ops` and
  the issuer's Renew all fail (I2, I7); a chain ends at 12 hours (I5).
- Mission control: the key store refuses export; no token in its files or
  logs after a session (I6).

## Changes this design needs elsewhere

- **Felix issues to file:** (1) an operator-tenant token with
  `tenant.manage:cluster:*` may change or remove another tenant's issuers and
  create a tenant with its first issuer and admin; (2) step-up: `auth_time`
  and `acr` carried into tokens and across refresh, and a role that requires
  a recent sign-in; (3) list a tenant's issuers (`GET .../idp-issuers`); (4) a
  read API for per-tenant quotas. Per-tenant audit reads stay open
  ([mission control](mission-control.md#open-questions)).
- **0008:** a People root and intermediate; **issuer design:** `nl-people`
  on the issuer machine; **formation seed and S10 settings:** the People root
  in brokers' and the control plane's client CA bundles.
- **Operators' certificates (amended 2026-12-25):**
  [formation](formation.md#operators-felix-access) and the
  [issuer design](issuer.md#operators) point here for an operator's client
  certificate; `fx cluster token` and `fx cluster init` get theirs from
  Certify and keep it beside their tokens; the operator tool sends a new
  operator list and Remove operator to `nl-people` as well as the issuer;
  the join's wire gains Certify and Certified.
- **`fx`:** `fx idp add|keys|remove|list`, `fx login --idp`; for operators,
  Certify in `fx cluster`.
- **Mission control ([#507](https://github.com/GetFelix/ninelives/issues/507)):** the sign-in screen and key
  store, the Access tabs above, End sessions, in #507's navigation.
- **0016:** the group-removal sentence above; the Viewer template's publish.

## Open questions

- `nl-people` keeps its own copy of the root-signed operator list, sent by
  the same Operators command; whether it should read `nl-issuer`'s instead is
  settled with the issuer design's next revision. Certify depends on the
  copy too, so until then Remove operator goes to both services.

## Choices

Accepted on 2026-12-25 with the pick in each, and choice 5 decided by person.

1. **Where device-bound person certificates come from.** Pick: `nl-people`
   on the issuer machine, a People root, ID tokens checked there with the
   nonce bound to the key. Why: S10's binding holds for people with no Felix
   change, and a compromise removes only the binding. Others: a Felix change
   to accept self-signed client keys bound by a token claim (RFC 8705's
   `cnf`), which loosens every listener's handshake; or a control-plane
   listener without client certificates for people, which drops S10.
2. **Session length.** Pick: 12 hours, a working day. Others: 8 hours; 7
   days, which leaves IdP group removals unseen for a week.
3. **Two-factor.** Pick: `nl-people` requires `amr` or `acr` proof, and an
   IdP that sends neither needs an operator to mark it `enforced-by-idp`.
   Other: trust the IdP's policy for every IdP.
4. **Groups and cluster scope.** Pick: mission control and `fx` refuse to
   map a group to a role with any `cluster:*` grant; such roles go to named
   principals only. Why: an IdP group owner would otherwise choose the
   cluster's operators. Other: allow it, marked wide.
5. **Groups and admission's grants.** Decided: **by person.** Admission's
   grants are assigned to a person's principal by an operator after their
   first sign-in; groups map to Felix's and felixd's roles only. Why:
   nothing new to trust, and `nl-people` holds no Felix credential. Cost: a
   group doesn't give admission grants, so an operator assigns them one
   person at a time, and removes them when someone leaves. Not chosen: a
   Felix change that stamps the publisher's roles on each record; and
   `nl-people` publishing a person's groups as a typed request on
   `sys.intake` for admission to fold, which would give `nl-people` a Felix
   credential.

   **Later, possibly:** groups reaching admission's grants, by either of
   those two ways, if assigning by person becomes a burden.
