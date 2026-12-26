# Web gateway (`nl-web`, `nl-web-certs`)

Status: design, in review ([#548](https://github.com/GetFelix/ninelives/issues/548)). It builds on
[0025](../decisions/0025-apps-are-directories.md),
[0026](../decisions/0026-a-program-sees-its-names.md),
[0027](../decisions/0027-questions-are-records-first.md) and its exception
[0030](../decisions/0030-web-software-in-a-vm.md), and on felixd's
[requests with answers](https://github.com/GetFelix/felixd/blob/main/docs/proposals/457-requests-with-answers.md).
[`web/`](../../web/) reads a site and answers for its files, turns a view into
events, and gets a certificate from an authority. `nl-web`, its service, serves one
address to `anyone` with a certificate from a file (piece 1); see
[As built](#as-built-piece-1).

## What it does

It gives an app an address on the web. A person opens
`https://receipts.example.org`, signs in once, and uses a program that lives on
the log. The gateway ends TLS, checks who is there, writes each request to the
program's input as a call, waits for the answer, and sends it back. It keeps the
certificates valid. It holds nothing that the log doesn't have, so any number of
gateways can stand side by side, and one can be switched off at any time.

## What it does not do

- **Serve Mission control, `fx` or Felix.** A browser gets no way to the
  cluster's own records through it
  ([0020](../decisions/0020-browser-read-path.md)). It serves apps.
- **Hold a person's Felix token.** It never asks for one. It publishes as
  itself and says who it checked.
- **Balance, rewrite or cache.** No rules language, no header rewriting, no
  shared cache.
- **Put two apps on one host name.** A browser separates sites by host name, and
  two apps under one could read each other's pages.
- **Carry raw TCP or UDP.** A VM that serves something else has an address on its
  network, as today.
- **Replace felix-gateway.** That one gives a signed-in person's page a
  WebSocket to the streams of one scope, with the person's own Felix rights
  narrowed to it. It is right for a page that works on streams itself, such as a
  shared board. This one takes plain HTTP, from people and programs that Felix
  doesn't know, and gives them no Felix rights.
- **Call out.** That is `felixd-http` (felixd #455).
- **Record what people do in web software in a VM.** It lets them in and passes
  the connection on ([Web software in a VM](#web-software-in-a-vm)).

## Interfaces

### Where it runs

On machines of a profile of their own, `edge`: `base` with the plugin
`ninelives:web`, no VMs, no broker and no felixd. It is the one kind of machine
that strangers may reach, so what a break-in there gets is kept small. An edge
machine has two network cards: one on the machines' network, one facing out.
Ports 443 and 80 are open on the second only, the join and Felix's client on the
first.

It can be a very small machine. A home with a single machine has none, and keeps
to addresses inside until it adds one.

### Opening an address

A request to admission, like any other
([0025](../decisions/0025-apps-are-directories.md)):

```json
{"format": 2, "type": "ninelives:web/open@1", "key": "receipts.example.org",
 "body": {"app": "receipts",
          "site": "sha256:77c1…",
          "calls": [{"path": "/api/", "to": "desk", "what": "receipts:desk/web@1"}],
          "live": [{"path": "/live/totals", "program": "desk", "view": "totals"}],
          "who": {"groups": ["accounting"]},
          "limits": {"per_person_s": 20, "body_kib": 1024}}}
```

- The key is the whole host name. `ninelives:web/close@1` closes it.
- `site`: files the browser loads, fixed by their hash. Optional.
- `calls`: which program of the app hears what is under a path. The longest path
  wins.
- `live`: outputs of a program that a page may follow.
- `pages`: a VM of the app and one of its ports, `{"to": "cloud", "port": 80}`, in
  place of `site`, `calls` and `live`.
- `who`: `"anyone"`, `{"people": true}` for everyone who can sign in, or groups.
  There is no default. A request without it is refused.

Grants: `web.open` on the host name, so the policy says which team may use which
domain, and `app.update` on the app. A name another app holds is refused as
`exists`. The library fills in the body from the entry and the person adds the
host name and `who`.

The path of an open address is `/web/receipts.example.org`, computed from the
decision.

### A request becomes a call

For a request under a `calls` path the gateway publishes to the program's input
(457, section 2). The head is a call's, with what came from the web under `web`:

```json
{"call": 1, "id": "01JG…", "what": "receipts:desk/web@1",
 "by": 1798190400000000, "as": "p:okta|ana", "as_groups": ["accounting"],
 "web": {"method": "POST", "path": "/api/receipts", "query": "draft=1",
         "headers": [["content-type", "application/json"]]}}
```

- **`as`** is the person the gateway checked, under the same name Felix gives
  them ([#338](https://github.com/GetFelix/ninelives/issues/338)), or
  `anyone`. The program believes it because its settings name the gateway's
  principal, and from no other publisher. What a browser sends can't set it.
- **`as_groups`** is those of the person's groups that the address or the
  program's settings name, and no others.
- **`id`** is new for each request. If the page sent `Idempotency-Key`, it is the
  SHA-256 of the person, the host and that key instead, each with its length in
  front, so a page that tries
  again gets the first answer. For `anyone` the header is ignored, or a stranger
  could ask for another's answer.
- **`by`** is 30 s from now, or less if the address says so.
- **Headers** passed on: `accept`, `accept-language`, `content-type`,
  `if-none-match`, `if-match`, and those the address lists. Never `cookie`,
  `authorization` or the browser's address, since a call stays on the log.
- **The path, the query and the body do stay on the log**, for as long as the
  stream keeps them. The page that asks for the address says so. A program whose
  pages take passwords or put secrets in a link shouldn't be opened this way.
- **Bodies** are at most 1 MiB by default and 4 MiB at most. A larger file goes
  beside the log, which waits for the chunk store to take other writers
  (felixd #77).

The answer has a head `{"status": 200, "headers": [...]}` and the bytes.
`set-cookie` and the security headers below are dropped from it.

| What the gateway reads | What the browser gets |
|---|---|
| `answered` | The status, headers and body |
| `refused` | 409 with `code` and `detail` as JSON. 403 for the code `not_allowed` |
| `expired`, or nothing by `by` | 504 with the call's id. It says that the call may still be carried out if it was taken up in time |
| The publish was refused or unsure | 503 with the id |

A `GET` is a call like the others. A page that shows a lot should read a live
view, which costs the log nothing.

### Live views

`GET /live/totals` answers with server-sent events: the newest value of each key
of that output, then every change. The gateway follows the cache `views`, which
felixd already keeps. Nothing is asked of the program, so there is nothing to
record. The connection is closed after an hour and the browser opens it again,
so who may read is checked at least that often.

| Event | Data | Means |
|---|---|---|
| `start` | `{}` | Forget what you had. Each connection starts from the beginning |
| `value` | `{"key", "at", "value"}` | The newest value of a key, from the output record at offset `at`. JSON is passed on as it was written. Other text comes as `text`, other bytes as `hex` |
| `gone` | `{"key", "at"}` | The program took the key away |
| `ready` | `{}` | That was all there is now |

A page that reads slowly gets the newest value of a key and not the ones between.
A value too large for the cache comes as `"too_large": true`, since the gateway may
read no program's stream (W3). A view of more than 10,000 keys or 16 MiB isn't
followed, and its path answers 503.

This is one way only, for readers who have no rights in Felix. A page that needs
both ways uses felix-gateway, as 0027 says.

### Files

`site` is a tar of at most 32 MiB and 2,000 files, kept with the images
([vm-images.md](vm-images.md)) and fetched and checked by the gateway. Files are
sent with their hash as `etag`, and kept by the browser alone, which asks again each
time. `/` is `index.html`, and `/docs` is sent on to `/docs/` where that has one. There
is no directory listing. A tar that holds a link, a file whose name starts with a dot
(apart from `.well-known/`), a name twice, or anything after its end is refused whole,
with the file named, so nobody misses a file or finds one served that they didn't mean
to put there.

Every answer of every kind carries `strict-transport-security`,
`x-content-type-options: nosniff`, `referrer-policy: same-origin`,
`frame-ancestors 'none'`, and for files a `content-security-policy` that allows
only the address itself, so scripts and styles come from files and not from inside
the page. An entry that needs more says so, and the page that asks
for the address shows it.

### Web software in a VM

An address with `pages` passes whole connections to a program that is a web site
already, such as Nextcloud ([0030](../decisions/0030-web-software-in-a-vm.md)). The
person signs in at the gateway first, unless `who` is `anyone`. What they do after
that is not on the log, and every place that shows the address says so.

- **Only a VM.** The decision names a VM of the app. Admission refuses a workload
  there with `not_a_vm`.
- **The way in.** The gateway connects from the edge machine's outer card to the
  address that the VM's lease records, and to the one port. The guest network's
  rules stay as they are: a guest still can't open a connection to a machine. The
  edge machine's own filter takes answers to the connections it opened, and
  nothing else from guests. So `edge` can't have its outer card on a network that
  is listed in `guest.machines`.
- **Requests are written anew.** One HTTP/1.1 connection to the VM at a time per
  browser connection, with the request put together from what the gateway
  understood: one length, no `transfer-encoding` it didn't write, no header twice
  that may come once. What is unclear is answered 400. WebSockets are passed on
  after their first request.
- **What is taken out and put in.** The gateway's own cookies never reach the VM,
  and an answer can't set one with their names. `x-forwarded-for`, `-proto` and
  `-host` are the gateway's, whatever the browser sent. The program isn't told who
  signed in, since anyone else on its network could say the same.
- **Security headers** are left to the program, but for
  `strict-transport-security`.
- **Limits.** Bodies of any size, in both directions, 5 minutes with nothing sent,
  and 200 connections per person.
- **What is recorded:** each session's start and end per address, on
  `plg.web.sessions`, and counts per minute: requests, bytes, errors and times.

### Sign-in

The cluster's identity provider and its groups are #338's. The gateway is one
more client of that provider, with the code flow and PKCE.

1. A person without a session is sent to one host, `sign-in.<domain>`, and from
   there to the provider. So the provider knows one return address, whatever is
   opened later. The sign-in host sends people back only to a host that is open
   now, over HTTPS and to its fixed return path, so it can't be used to send them
   or their note anywhere else.
2. The sign-in host checks the provider's token and sends the person back to the
   app's host with a sealed note: who, their groups, the host it is for, valid for
   60 s, and tied to a cookie the app's host set at the start.
3. The app's host sets its own session cookie, `__Host-nl`, `Secure`, `HttpOnly`,
   `SameSite=Lax`: who, their groups, and when it ends, sealed with a key the
   gateways share. 12 hours, and groups are asked for again after one hour, or
   the session ends.

No gateway keeps a session. Signing a person out everywhere is a record,
`ninelives:web/sign-out@1` with a person and a time. Every gateway refuses
sessions older than it. A session of a person whose provider account is closed
ends within the hour.

A request that isn't `GET` or `HEAD` needs an `Origin` that is the address
itself, so another site can't act for a person who is signed in.

Programs that call without a browser use Felix, or a call of their own with a
token from the provider as `Authorization: Bearer`, checked for this address as
its audience.

### Certificates

`nl-web-certs`, a second service on the same machine with a user of its own,
gets certificates by ACME.

- **Each edge machine makes its own keys**, for its account and for each host
  name, and no key leaves it. So nothing secret is on the log, and a machine that
  is replaced takes nothing with it.
- **On disk** a certificate, those above it and its key are one file per host name,
  replaced whole, so `nl-web` never reads one with another's key. A renewal makes a
  new key. Before a certificate is kept it is checked: for this name alone, this key,
  a server, valid now, and no gap in its chain.
- **Terms.** An authority has terms, and a person agrees to them where the gateway is
  set up. Their address is kept. If the authority names others later, nothing is asked
  of it until someone has agreed again, and Mission control says so.
- **Port 80** answers nothing but an authority's question. Everything else there
  is sent to the same address on HTTPS, for a host name that is open. For any other
  there is nothing.
- **HTTP-01.** The authority asks for a file on port 80, and may ask any of the
  edge machines. The answer to it isn't secret, so the machine writes it as an
  observed record and all of them serve it.
- **DNS-01**, for a host that the internet can't reach: the machine writes the
  record it needs as an observed record, and a small workload for the DNS
  provider sets it by a web call. It is what makes a certificate possible for a
  name inside a home. Any machine may write observed records, so the workload
  sets nothing but `_acme-challenge.<host>` for an open address, holding a
  challenge's 43 characters, and deletes it once withdrawn. The provider's token
  is felixd-http's credential for the provider's address, so it is never on the
  log. Cloudflare is the first provider.
- It asks again when a third of the life is left, at a time chosen at random in
  that day, and orders at most 5 an hour. A name that fails is tried again after 10
  minutes, then after twice as long each time, up to a day. It uses the authority's test service
  until an address was opened successfully once.
- Each machine reports, per name, when its certificate ends and who issued it.
  Mission control warns when less than a fifth of its life is left.

Host names in public certificates are published in public logs. The request page
says so before it is sent.

## Invariants

- **W1.** A program does nothing for a request before the request is on its input
  stream, and a browser gets no program's answer that isn't on its output.
- **W2.** `as` is a person whose session or token this gateway checked for this
  host, or `anyone`.
- **W3.** A gateway can publish only to programs that an accepted `web/open`
  names, and can read only its own answers and the views named there.
- **W4.** No cookie, bearer token, client address or key is in a record.
- **W5.** Gateways hold no state that matters: stopping one loses at most the
  connections it had, and a page that tries again with its key gets its answer
  from another.
- **W6.** No private key leaves the machine it was made on.
- **W7.** An address is never open to `anyone` unless the request said so.
- **W8.** Nothing passes to a VM before the gateway has checked who is there, and
  only to a VM and port that an accepted `web/open` names. No workload is reached
  other than by a call.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| A gateway stops with requests waiting | The browser's connection breaks. The calls stand, and the program answers them | A page that sent a key asks again and gets the same answer |
| Felix can't be reached | 503. Files are still served | The gateway knows no other truth |
| A program is slow or down | 504 at `by`. At most 256 requests wait per address, then 503 at once | One slow app doesn't hold up the others |
| The identity provider is down | Nobody new signs in. Sessions last until their groups are due | As Mission control |
| The authority is down | Nothing until the certificate ends, which is weeks. Then the browser refuses the page | A warning has stood for days |
| A clock is wrong | S15's clock service comes first: without a checked time the gateway doesn't start | Sessions and certificates both need the time |
| A flood from outside | Limits per address and per person, a cap on open connections and header sizes, 10 s to send a head. Past that it is the network's | Behind it only the edge machine is slow |
| Someone opens a name that isn't theirs in DNS | The certificate is refused, and the address says so | The name's owner decides |

## Security

- **Runs as.** `nl-web`: a user of its own with the ports handed to it by the
  init, no capability, no file beyond its cache and its certificates' keys, which
  it can read and not write. `nl-web-certs`: another user, port 443 out to the
  authority, and no port in.
- **Reaches.** `nl-web`: Felix, the store of files, the identity provider. Not
  another machine's services or the deployment's other networks (S18). Of the
  guests, the address and port of those that an open address names.
- **Trusts.** Nothing from a browser. The HTTP parser is a widely used Rust one,
  behind size and time limits. Request smuggling needs two parsers that differ.
  For calls there is one, since what goes on is a record. For `pages` there are two,
  which is why each request is written anew.
- **What a break-in gets.** Whoever takes over an edge machine can act as anyone
  who may use the addresses there, towards those apps, and see what goes by until
  it is found, passwords for software in VMs included. They can't read other
  streams, start or stop anything, reach a guest beyond the open ports or sign in to
  Felix as a person. Every call they made is on the log with
  that machine as its publisher. The answer is to revoke the machine
  ([replace-compromised.md](replace-compromised.md)) and to change the key for
  sessions.
- **The key for sessions** is the one secret the edge machines share. Until the
  cluster has a source for secrets ([plugins.md](../plugins.md), open), one is
  put in the join configuration of edge machines. The join wipes that
  configuration once it has read it, so changing the key takes a new join of each
  edge machine: slow for the day it is needed most ([below](#open-questions)).
- **Requirements.** S7: two ports, on one interface of one profile. S8, S15, S18,
  S19.
- **Threats.** The threat model has no attacker who comes from the web, since
  nothing listened there. It gains one before anything here is built, with rows
  for a request that forges who sent it, an edge machine that is taken over and
  acts for people, and another site that acts for a person who is signed in.

## Test plan

| Test | Where |
|---|---|
| W1, W5: two gateways, one killed between publish and answer; the page's second try gets the first answer | felixd's test cluster |
| W2: every header and body that could set `as`; a session for one host used on another; a note used twice, late or without its cookie | Unit, and a browser in CI |
| W3: with the gateway's own token, publish to a program that isn't named and read another's answer | felixd's test cluster |
| W4: known secrets in cookies and headers, then a search of every record | felixd's test cluster |
| W6, renewal, a failed order, a wrong clock | Against a local ACME test server |
| W8: a VM that isn't named, a second port, a workload in `pages`; no session, and one for another host | felixd's test cluster, qemu |
| `pages`: a set of known smuggling requests; an upload of 5 GB; a WebSocket for an hour; Nextcloud's and Gitea's own web tests | Unit, CI, and by hand before it is offered |
| Sign-in, sign-out everywhere, a person taken out of a group | Against a small provider in the test |
| Limits: slow heads, large heads, many connections, a program that never answers | Load test in CI |
| Two ports open and no more, from both sides | qemu, `edge` image |
| What a request costs, browser to answer, and how many a small edge machine carries | Real hardware |

## Order of work

1. `nl-web` with one address, `anyone`, calls and answers, a certificate from a
   file. Needs requests with answers.
2. `web/open` and `web/close` in admission, the path, the page in Mission
   control.
3. Files and live views.
4. `nl-web-certs` with HTTP-01.
5. The `edge` profile and image.
6. Sign-in, after #338.
7. `pages`, after sign-in.
8. DNS-01, after web calls: the order and the record's checks first
   (`certs::dns`), then the provider's workload, on requests with answers.

## As built: piece 1

Piece 2 replaced the config's one address with admission's decisions; the rest
holds.

`nl-web <config.json>` serves one address, to `anyone`, with a certificate and
its key read from PEM files at start, a site's tar if the config names one, and
calls under its `calls` paths. It publishes each call to `wl.<to>.in` with its own
token and reads the answer from cache `views` under its principal, which the
config names. Where it differs from the text above, or says more:

- **Answers.** felixd's answer is a head with `outcome` and a body (#457). For
  `answered` the body is the web's own answer, framed the same way: a head with
  `status` and `headers`, then the bytes. Anything else is 502.
- **Refusals** are 409 with the program's numeric `code` and `detail`. The 403
  for `not_allowed` waits for that code to have a number. `unknown` is 502 with
  the call's id, saying that whether it was carried out is unknown.
- **Limits.** A head of at most 16 KiB and 100 headers, a target of 8 KiB;
  `transfer-encoding` is refused with 411 and a refused request ends its
  connection; 10 calls a second from one client address, 40 in a burst, then
  429; at most 256 calls wait at once, then 503; 1,024 connections, 1,000
  requests each, 10 s without a byte either way.
- **Not yet:** sign-in and `as` (piece 6), `Idempotency-Key` (with sign-in, as
  it is ignored for `anyone`), live views over the connection, renewal
  (`nl-web-certs`), and the `edge` profile's sandbox (piece 5).

## As built: piece 2

Admission's rules for `ninelives:web/open@1` and `web/close@1` are in
`system/admission/src/web.rs` ([admission.md](admission.md)). `nl-web` no longer
has an address of its own: it reads admission's output stream, `wl.admission.out`
in the system namespace, from its first record and then as decisions come
(`web/src/opened.rs`), opens each address that a granted `web/open` names and
closes it on `web/close`. felixd keeps that stream whole (`keeps_output`), so
every gateway that reads it agrees on what is open, and none needs anything but
its token to start. Where it differs from the text above, or says more:

- **Targets.** A call's `to`, and a live view's `program`, is the workload's id
  as the app's items name it (`receipts-desk`), and admission takes only the
  app's own.
- **The body**, beside the fields above: `headers`, the header names passed on
  beside the gateway's own (16 at most, in lower case, never `cookie`,
  `authorization`, `forwarded` or another that says who or where the browser
  is), and `limits`: `per_person_s`, calls a second from one person, which is a
  client address for `anyone` (10 by default, 100 at most, bursts of four
  seconds' worth); `by_s`, how long a call waits (30 by default and at most);
  `body_kib` (1,024 by default, 4,096 at most). Admission refuses anything else.
- **Checked twice.** The gateway reads each granted body again and serves
  nothing it wouldn't have let open: an address whose body doesn't read here, or
  whose `who` isn't `anyone`, stays closed and the service says why. A decision
  is applied once, so a copy of an old one changes nothing.
- **Certificates** are read from `nl-web-certs`' directory, `<host>.pem`, for the
  name the browser asks for and only while it is open, checked as `kept` checks
  them, and read again after a minute so a renewal needs no restart. A name with
  none gets no TLS at all.
- **Sites** are read from a directory as `<hex of the sha256>.tar` and served only
  if the hash matches. Until the tar is there the address serves its calls and
  `404` for files, and the gateway tries again every 30 s. Fetching it from the
  images' store comes with the `edge` image (piece 5).
- **Waiting calls**: 256 at most for the gateway, whichever addresses they are for.
- **Its grants**: `stream.publish` on the apps' `wl.<id>.in`, `cache.read` on
  `views`, and `stream.subscribe` on `wl.admission.out`, nothing more.
- **Live views** are kept with the address and not served yet (piece 3's half
  in `nl-web`).

## Open questions

- **Pages that do their own routing.** A page that shows `/orders/17` by itself needs
  that path to answer with `index.html`. Pick: the entry says so, for paths that no
  file has, so a wrong link elsewhere still answers 404.
- **Telling a program in a VM who signed in**, so that people sign in once. A
  signed header would do for programs that check one, and few do. Many can use the
  cluster's identity provider themselves, which needs nothing from the gateway.
- **Who writes the gateway's grants.** Each open address needs two: publish to
  the program's input, and read its answers for the gateway. A standing grant on
  every program would break W3. Pick: what acts on admission's decision writes
  them into one Felix role, and may change nothing but that role. Felix has to be
  able to limit it so.
- **How the key for sessions changes.** After a break-in it has to, within
  minutes and on every edge machine. It waits for the cluster's source for
  secrets, and sign-in isn't offered before there is a way.
- **A home with one machine.** `edge` and `compute` in one image would put the
  internet's port beside the VMs. Pick: not offered until someone has weighed it
  for that case, and a home starts with addresses inside its network.
- **felix-gateway on the same machines.** A path of kind `scope` could pass a
  WebSocket to a felix-gateway beside `nl-web`, so that a shared board and its
  sign-in have one address. Pick: after sign-in works, since both use the same
  provider.
- **Passkeys without an identity provider**, for a home that has none. The
  library has entries that are one. Left out.
