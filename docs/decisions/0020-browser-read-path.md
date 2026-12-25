# 0020: Mission control reads a cluster from its desktop and mobile builds only, for now

**Status:** Accepted, 2026-12-23. Settles the open question in
[0012](0012-mission-control-is-a-dioxus-client.md),
[0016](0016-mission-control-for-teams.md) and
[mission-control.md](../components/mission-control.md#open-questions):
whether a browser gets a read path to a cluster, and how
([#274](https://github.com/GetFelix/ninelives/issues/274)).

## Context

Mission control is one Dioxus app built for the web, the desktop and phones
(0012). It reads the cluster as the person using it, with their own Felix
token and client certificate (0011, S10), as `fx` does.

The desktop and mobile builds are native programs. They can run
felix-client, speak QUIC to the brokers with a client certificate, and keep
the certificate's key and the refresh token in the platform's key store.

A browser page cannot do that:

- **No QUIC with a client certificate.** Felix's client port is QUIC with
  mutual TLS, and a page has no API for either. Reaching Felix from a page
  needs a protocol the brokers do not speak, or something in between that
  does.
- **No safe place for a key.** A page's memory is readable by every script
  it runs, and its storage outlives the tab. A certificate in the browser's
  own store is better kept, but it is not the page's alone: any site whose
  server asks for a client certificate from that issuer can have the person
  pick it, and a person who clicks through that prompt hands it over.

So every way of giving a browser live data either changes Felix, adds a
service in front of it, or moves credentials somewhere less safe. Each one
adds a boundary that the threat model does not have yet.

## What a browser read path risks

These hold for every option below that gives a browser live data.

- **Script in the page.** Injected script, a compromised dependency or a
  browser extension reads whatever the page holds: tokens, and every record
  the person can see. Escaping every record as text (I2) stops records from
  injecting script, but not an extension or a supply-chain change.
- **Ambient credentials.** A session cookie or a certificate in the
  browser's store is sent with requests the person did not make. Every
  endpoint needs cross-site request forgery protection and a strict origin
  check, or a hostile page can act as the person.
- **Look-alike origins.** A phishing page at a similar address takes a
  token, or a password at the IdP, and the person cannot tell the
  difference from the real app.
- **Data at rest on the person's computer.** Browsers cache responses and
  restore tabs; records with tenants' data stay on shared or kiosk
  computers unless every response says not to store it.
- **A new listener.** Anything that serves the browser is a port that takes
  input from any network that reaches it (S7). It cannot run on cluster
  machines (0012, S1), so it is one more host to harden and patch.
- **Concentration.** A shared service that holds people's sessions holds
  many people's grants at once. A compromise of it is a compromise of all of
  them for as long as their tokens live, which a single stolen desktop does
  not give.
- **Audit.** Every read and request must still carry the person's own
  principal, not the service's, or Felix's audit log names the wrong actor.

## Options

**A. Desktop and mobile only.** The native builds read the cluster; the web
build stays the sample, for demos and to try the screens. No new listener,
nothing between the person and Felix, the key in the platform's key store,
and exactly the trust model `fx` has. The cost is that a person must install
an app, and a team cannot share a link to a live page.

**B. A read-only gateway the operator runs outside the cluster.** It serves
the web build, signs people in with the tenant's IdP, exchanges for a Felix
token per session, and speaks QUIC to the brokers on their behalf with its
own client certificate, binding each request to the person's token. The
browser holds only an `HttpOnly`, `SameSite=Strict` session cookie. Reads
only at first; writes later, each the person's own request. Gives teams
links and phones without an app. Costs: a service that holds every signed-in
person's token (concentration), a new listener to harden, CSRF and origin
checks on every route, and Felix must accept the gateway's certificate
presenting other principals' tokens, which today's certificate binding
(S10) refuses: a Felix change or a weaker binding.

**C. A local helper on the person's own computer.** A small program, run by
the person, holds their key and token, speaks QUIC to Felix and serves the
web build on `127.0.0.1`. Keeps credentials in one person's hands. Costs: it
is an installed program, so it gains little over A; a page from any site can
reach `127.0.0.1`, so it needs a per-launch secret, a Host check against DNS
rebinding and strict origin checks; and it is easy to leave running.

**D. Felix serves browsers directly.** A WebTransport or WebSocket listener
on the brokers, with tokens in the page. Simplest for mission control.
Costs: a new listener on every broker that takes input from browsers (T8,
S7), tokens readable by any script in the page, and no client certificate
binding, so a stolen token is a bearer token again (T30). It is a Felix
change.

## Recommendation

**A now: mission control reads a cluster only from its desktop and mobile
builds. The web build stays the sample and says so on every page.** It is
the only option that adds no listener and no credential holder, keeps the
certificate binding S10 depends on, and matches `fx`. Security is
NineLives' first concern, and nothing in the first users' needs requires a
browser: an operator who manages machines already installs `fx`.

B is the option to design when a team needs live data in a browser. It
would get its own decision record and threat model rows first, and start
read-only. D is turned down: it weakens every broker for one client. C is
turned down: it is an installed program with more risk than A.

## Consequences

- The web build never fetches from a cluster, and a test checks no web-build
  module depends on a networking crate (I2 already does this for every
  build).
- The web build gets a content security policy,
  [`csp.txt`](../../tools/mission-control/csp.txt), sent as a header by
  whatever hosts the sample. CI opens every page under it.
  `script-src 'self' 'wasm-unsafe-eval'` is what a Wasm page needs to
  compile its module, and lets no string become code. `connect-src` is
  `'self'`: this record first said `'none'`, which also stops the page from
  loading its own module, so the app never starts. The page can load and
  fetch only from the host that served it; the policy does not stop a
  script from navigating away. `style-src` allows inline styles, which the
  charts and tables are drawn with; a style cannot run code.
- The desktop and mobile builds get the read path from #274: felixd's
  records crate, a read-only role and materialized views. Sign-in is OIDC
  with PKCE as a public client (0016), the refresh token and the client
  certificate's key in the platform key store.
- Mission control's phone layout stays: the mobile app uses it, and so does
  the sample on a phone's browser.
- 0016's open question about a gateway holding sessions is closed for now.
  This change updates 0016's reopen clause to name this record instead of
  #274.
- 0016's sign-in and script defence for the browser build no longer apply
  to a live cluster: under A the browser build has no sign-in at all, and
  its script defence matters only for the sample. And 0012 says a browser
  tab is where most people will first open mission control; under A they
  first install the desktop or mobile app, and the browser shows the
  sample only. Both records say so with this change.
- #338's sign-in and #339's graphs are built in the native builds first.

## Reopen when

- A team needs live cluster data in a browser, or on a device where it
  cannot install the app: design B.
- Browsers can hold a non-exportable key that a page can use for mutual TLS
  without offering it to other sites, which removes the main reason for B.
- Felix gains a way to bind a token to a key the browser holds that is not a
  client certificate (proof of possession), which changes D's cost.
