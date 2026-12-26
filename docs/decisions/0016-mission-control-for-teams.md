# 0016: Mission control for teams: Felix's roles, tenants and sign-in, no server of its own

**Status:** Accepted, 2026-12-26. The access, audit and console pieces of
[mission control](../components/mission-control.md) depend on it. Builds on
[0011](0011-fx-is-a-client.md), [0012](0012-mission-control-is-a-dioxus-client.md),
[0014](0014-mission-control-manages-machines.md) (mission control manages
machines) and [0015](0015-plugins.md) (everything beyond running workloads
is a plugin). [0031](0031-one-intake.md) moved requests about machines to
`sys.intake`, and [0020](0020-browser-read-path.md) keeps a browser tab off a
live cluster; this record is written to both.

## Context

Mission control is meant to replace the Proxmox web interface for a small
cluster, and the clusters that would pay for that are run by teams: several
people with different jobs, often for more than one customer or department,
signing in with the company's identity provider and answering to an auditor.
The [Proxmox review](../components/mission-control.md#what-proxmox-gets-right-and-wrong)
lists what that means in practice: roles and permissions on paths, users and
groups from a directory or OIDC, resource pools, an audit trail, and bulk
actions.

Proxmox does all of this inside its own server: `pveproxy` holds the cluster's
authority, keeps users, groups and ACLs in `user.cfg`, and decides for whoever
signs in. 0011 and 0012 turned that shape down for NineLives: a client acts with
the person's own credentials, its changes are recorded requests that admission
decides, and nothing runs with authority of its own on anyone's behalf.

Felix already has the parts a team needs, enforced where the data is:

- **Tenants.** Every stream, cache and grant belongs to one tenant, and a token
  names one (`tid`). Cluster scope (`cluster:*`) sits outside every tenant and
  contains none of them
  ([Felix auth, cluster scope](https://github.com/GetFelix/felix/blob/main/docs/auth.md#cluster-scope)).
- **Roles.** Casbin roles per tenant, `p, role, tenant, object, action` and
  `g, subject, role, tenant`, with delegation bounded by the caller's own scope
  and an API split into `rbac.view`, `rbac.policy.manage` and
  `rbac.assignment.manage`.
- **Sign-in.** A tenant trusts one or more OIDC issuers. The control plane
  exchanges an IdP token for a Felix token, maps the IdP's `groups_claim` to
  `group:<issuer>#<name>`, and can narrow the token to named `action:object`
  pairs. Refresh re-reads current RBAC, so a grouping removed in Felix stops
  working at the next refresh. Removing someone from a group at the IdP shows
  only at their next sign-in.
- **Audit.** The control plane records every change through its API and every
  refused credential, gapless and committed through Raft, readable with
  `audit.view:cluster:*` from `GET /v1/audit`
  ([Felix audit log](https://github.com/GetFelix/felix/blob/main/docs-site/src/content/docs/security/audit-log.md)).

NineLives adds its own records on top: intake requests and admission's
answers, which since 0031 include 0014's requests about machines, what
`nl-ops` did with them,
0015's `sys.plugins` requests (install, enable, upgrade, disable, remove)
with admission's answers, and the issuer's Admin log, which also records
changes to the trusted publisher list.

What has to be settled before the pages are built is whose model mission
control shows and enforces, where a person's session lives, and what an audit
export is.

## Decision

**Mission control keeps no users, groups, roles, sessions or audit trail of
its own and runs no server. Its roles are Felix RBAC roles in the tenant, its
tenants are Felix tenants, its sign-in is the tenant's OIDC issuer exchanged
for a Felix token at the control plane, and its audit is the control plane's
audit log merged with NineLives' own records. Every check that matters is made
where it is made today, by Felix, admission or the issuer; mission control
only reads the person's permissions to show what they can do and why not.**

In detail:

1. **Roles are Felix roles.** Mission control ships role templates as
   ordinary Felix policy lines (Viewer, Operator, Machine operator, Tenant
   admin, Auditor; listed in the [design](../components/mission-control.md#roles)).
   The Access page shows a tenant's roles, assignments and who reaches what,
   and changes them only through Felix's RBAC API with the person's own
   `rbac.*` grants, after showing the exact lines it will add and remove. A
   template is a starting point a tenant admin applies, never a role mission
   control enforces. NineLives' admission grants (0014's `node.reboot` and
   the rest, and the grant names enabled plugins add, such as 0015's
   `vm.create` and `plugin.install`) are shown beside the Felix grants with
   their source. Enabling a plugin adds its grant names but gives them to
   nobody; a tenant admin adds them to a role.
2. **The screen follows the token, the server decides.** Mission control
   reads the permissions in the person's Felix token and admission's grant
   records, and greys out what they cannot do with the grant they lack named
   on the control. That is for something that exists: what an absent plugin
   would add is not shown at all (0015, rule 9). Hiding a control is a courtesy, never a check: every action
   is still a request that Felix, admission or the issuer refuses on its own.
   Its matcher follows Felix's documented rules (a `*` matches any run of
   bytes; `stream.subscribe` implies `group.consume`; `stream.manage` implies
   `group.manage` and `stream.trim`; cluster actions count only over exactly
   `cluster:*`) in its own code, because `felix-authz` is AGPL and not
   published. When the two disagree, Felix's answer is the one shown.
3. **A tenant is a Felix tenant.** A token names one tenant, so switching
   tenants exchanges again for the other one and drops the first token.
   Mission control never holds two tenants' tokens at once and never joins
   two tenants' data on one page. The Datacenter level (machines, the tenant
   catalog, the control-plane audit) is cluster scope, shown only to people
   whose operator-tenant token carries `cluster:*` grants, and shows no
   tenant's data.
4. **Sign-in is OIDC through Felix's exchange.** Mission control is a public
   OIDC client (no client secret) using the authorization code flow with PKCE
   against an issuer the tenant already trusts, then exchanges the IdP's token
   at the control plane, narrowed to the permissions the pages need. The
   desktop and mobile builds sign in and keep the Felix refresh token in the
   platform's key store. A browser tab reads no cluster (0020), so it signs
   in to nothing; if 0020's option B is ever built, its tokens stay in memory
   only, never in `localStorage`, cookies or the URL. Groups come from the IdP's `groups_claim`; there is
   no user sync, no local password and no second-factor store, because the
   IdP has them.
5. **An audit export is a read.** The Audit page merges the control plane's
   audit records with NineLives' records into one timeline and exports what
   the person can read, as JSON Lines (every field, with source and sequence
   number) or CSV (for a spreadsheet, with formula characters escaped). Each
   export starts with a manifest: the sources, the sequence range read from
   each, any gap (a range trimmed before it was read), who exported it and
   when, and a SHA-256 of the records. The export is built in the client;
   nothing is sent anywhere.
6. **A bulk action is many single requests.** Selecting twenty workloads and
   pressing Stop makes twenty stop requests, each planned against admission,
   shown as a table of verdicts before anything is sent, and sent one by one
   with the same credentials. A plugin's declared actions (stop twenty VMs)
   work the same way, one request per resource from its declaration.
   Machine operations in a bulk set carry one set id in each request's body
   (typed requests on `sys.intake`, 0031), and admission plans the set as a
   whole, so twenty drains that are each safe alone are refused when together
   they would take the control plane below a majority (0014's quorum rule,
   applied to the set). Admission does not read set ids yet; until it does,
   mission control sends no set larger than one machine.
7. **A saved view is a link.** A view (filters, columns, sort, the tree's
   grouping) is encoded in the page's address, so it can be bookmarked and
   shared and needs no storage. Team-wide views, when they come, are records
   in the tenant's own `mc.views` cache, written with the person's grants.
   Views never hold data, only how to ask for it.

## Options considered

**A mission control server with its own users, roles and sessions** (the
Proxmox shape, and most dashboards'). Turned down: it would hold authority
over every tenant to act for whoever signs in, the confused deputy 0011 and
0012 turned down, and a second permission model beside Felix's that has to
agree with it forever. Its compromise reaches everything its credentials do.

**Roles in mission control, mapped onto Felix grants.** A friendlier model
(Proxmox's paths and privileges) translated to policy lines. Turned down: the
translation is lossy in both directions, an admin could not tell from Felix
what a role allows, and a role changed in Felix by `felixctl` would show wrong
in mission control. The templates give the friendly names without a second
model.

**A browser session cookie held by a small gateway.** Keeps tokens out of the
page's JavaScript, which matters against cross-site scripting. Not turned
down, only not decided here: it is 0020's option B, which 0020 did not
choose, and a gateway that holds sessions has to be designed as a security
boundary.

**SAML and LDAP.** Proxmox supports LDAP and AD realms with group sync.
Turned down for now: Felix exchanges OIDC tokens only, and every common
directory (Entra ID, Okta, Google, Keycloak, Authentik) speaks OIDC. An LDAP
directory is put behind an OIDC provider such as Keycloak or Dex.

**Export the audit from a service that signs it.** A signed export would prove
it was not edited after export. Turned down for now: the signature would be a
key held by a service, and the records it signs are only as good as the
control plane's (a compromised member can leave records out, which Felix's
page says). The manifest's sequence ranges and hash let an auditor check an
export against the cluster again later.

## Consequences

- A tenant needs its IdP configured in Felix before anyone can sign in, and
  mission control needs a client registration at that IdP (public client,
  PKCE, redirect URIs for the web origin and the desktop's loopback). A
  setup guide for Entra ID, Okta, Google and Keycloak comes with the sign-in
  code.
- Tenant admins and auditors cannot read the control-plane audit log, which
  is cluster scoped. They see their tenant's NineLives records only. A
  per-tenant audit view is a Felix change; until it exists, the operator
  exports for them.
- Felix tokens are per tenant, so a person who works in three tenants signs in
  once at the IdP and exchanges three times. Switching takes about a second.
- The role templates are versioned with mission control. Applying a newer
  template is a policy change like any other, shown as a diff.
- The browser build's defence against a malicious script in the page is the
  content security policy, the escaping rule 0012's design already has (no
  record is ever rendered as markup) and tokens that are short lived and
  narrowed. A token stolen from a page works until it expires, as one stolen
  from `fx` would.
- Mission control adds no requirement to the image and no listener anywhere.
- Admission gains one rule to build: planning a set of machine operations as
  a whole. Until it has it, bulk machine operations go one machine at a time.
- Sessions through the web gateway ([0030](0030-web-software-in-a-vm.md))
  are NineLives records too; the Audit page reads them once the gateway
  writes them.
- The Access page reads admission's grant names from the base policy plus
  every enabled plugin's fragment (0015), so what it lists grows with the
  plugins a cluster runs and shows nothing for those it doesn't.

## Reopen when

- The browser decision ([0020](0020-browser-read-path.md)) is reopened and
  chooses a gateway (its option B): sessions may then move into it. Until
  then the browser build has no sign-in, and what this record says about
  the browser build's sign-in and script defence applies only if B is
  built.
- Felix gains per-tenant audit reads, SAML, or step-up authentication
  (`acr`/`max_age` checked at exchange), any of which changes what the Access
  and Audit pages can offer.
- A customer needs roles that Felix's grammar cannot say, such as a time
  window or a ticket number on a grant.
