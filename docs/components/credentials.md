# Credentials: how a password reaches the service that uses it (`nl-credentials`)

Status: **Design accepted, 2026-12-25**
([0034](../decisions/0034-credentials-are-sealed-to-the-core-machines.md)). The library
is built in [`system/credentials/`](../../system/credentials/), and `nl-credentials`, the
service, in [`system/credentials-service/`](../../system/credentials-service/). The
production image runs it on core machines. `fx` and Mission Control can't set a credential
yet.
Its first user is storage on another box
([#586](https://github.com/GetFelix/ninelives/issues/586)). The probe behind it is
[storage-sign-in](../experiments/storage-sign-in/README.md).

## What it does

A person gives a password, a key or a token a name, once: `nas-login`. Requests and
descriptions use the name. The value reaches the one service that needs it, on the
machine that has the work, when it has the work. Nobody sees it again.

## What it does not do

- **Show a value.** Not to the person who typed it, not to an operator.
- **Replace machine certificates and Felix tokens.** Those are made on the machine and
  last a day (0008, 0009). This is for passwords that somebody else's system asks for.
- **Change a password at its source.** The owner does that on the box or the website.
- **Make a weak protocol strong.** iSCSI and NFS send data in the clear, whatever is
  done here.

## How it goes

```mermaid
flowchart LR
    p["fx or Mission Control"] -->|"sealed value"| c[("cache: credentials")]
    p -->|"credential/set: name, where to, hash, signature"| a["admission"]
    a --> l[("the log")]
    l --> k["nl-credentials on a core machine"]
    c --> k
    s["service on machine 2"] -->|"ask: nas-login v3, for volume pgdata"| k
    k -->|"sealed to the ask's own key"| s
    k -->|"given: v3, machine 2, pgdata"| l
```

1. **Set.** The person's device draws a data key, seals the value with it, and seals the
   data key to each core machine's key and to the recovery key. It puts the result in
   the cache and sends a request with the name, where the value may go, and the sealed
   value's hash, signed with the person's own key. Each core machine checks that and
   writes the version in its book.
2. **Use.** Somebody adds a box and names `nas-login`. That takes a grant on the
   credential too.
3. **Ask.** A VM with a volume on that box is placed on machine 2. The storage service
   there asks for the credential and adds a public key it made for this question.
4. **Give.** One of the core machines checks the ask, the log and its book, opens the
   value, seals it to that key and records that it did.

### Requests

| Type | Key | Grant | Body |
|---|---|---|---|
| `ninelives:credential/set@1` | name | `credential.set` | `version`; `for`: 1 to 8 targets; `sealed`: SHA-256 of the sealed value; `signature`; `note`, optional, at most 200 characters |
| `ninelives:credential/make@1` | name | `credential.set` | `version`; `for`; `bytes`, 16 to 64; `signature`. A core machine draws the value, so no person ever has it |
| `ninelives:credential/end@1` | name | `credential.set` | `version`, `signature`. That version is never given again, used or not |
| `ninelives:credential/delete@1` | name | `credential.delete` | `version`, the newest there is; `signature`. Ends every version up to that one, so an old `delete` that is shown again ends nothing newer. Refused while something names it, with the list |

For a key of the cluster's own, `credential.cluster` is needed as well, which is for
operators. A grant is written as admission has all of them
([admission.md](admission.md)): `ask.credential.set=<name>`, or a pattern. One that a
person holds only through a group of an identity provider doesn't count here, since who is
in that group can't be told from the rules.

A name is 1 to 64 bytes of `a-z`, `0-9` and `-`, as in 0013. Its full name is
`{tenant}/{namespace}/<name>`, where the namespace is the one that its request was made
in.
Whoever names a credential in another request, such as `storage/add`, needs
`credential.use` on it, the word felixd's [names in a
spec](https://github.com/GetFelix/felixd/blob/main/docs/proposals/454-names-in-a-spec.md)
uses. A description can name only credentials of its own namespace.

Each accepted `set` or `make` is the next version: 1, 2, 3. The one before stays usable,
since a change at the source takes a while, until somebody ends it.

**Ending a version** is for a password that leaked. Set version 2, then end version 1.
Services that hold version 1 are told on the plugin's output, drop it and ask for the
newest. That stops us from using it. Only a change at the box or the website stops
somebody else. The last usable version can't be ended, only the whole credential
deleted. A key of ours that images or backups are still encrypted with is refused, with
the list, since ending it would lose them.

**A target** is a kind and an address:

| Target | Who may ask |
|---|---|
| `{"storage": "iscsi", "address": "10.0.0.5:3260"}` | The storage service of a machine that has a volume on a box with that address |
| `{"storage": "ceph", "address": ["10.0.0.11:3300", "…"]}` | the same |
| `{"web": "https://models.example/v1/"}` | `felixd-http` on a machine that runs a workload whose spec binds it |
| `{"bucket": "https://s3.example/backups"}` | `nl-links`, on storage machines |
| `{"cluster": "images-key"}` | `nl-links`. For keys of ours: only `make` takes this target, and only from an operator |

Targets are bound into the sealed value. Changing them means giving the value again. So
a person who may edit a box can't send its password to another address: the credential
doesn't have that address, and `nl-credentials` refuses.

### The sealed value

| Field | Value |
|---|---|
| format | 1 |
| full name, version, targets | as in the request, and bound to the value (additional data) |
| commitment | A hash of the data key. AES-GCM alone would let whoever chooses two keys make one ciphertext that opens to a value under each (C8) |
| value | AES-256-GCM under a data key drawn for this value; 1 byte to 8 KiB |

It is kept in the cache `credentials` under its hash. Beside it is one entry for each
core machine and one for the recovery key: the data key, sealed to that key with HPKE
(the issuer's suite, DHKEM(P-256) and HKDF-SHA256, with AES-256-GCM). They are apart so
that a new core machine adds an entry and changes no hash.

`nl-credentials` refuses a value whose hash, name, version or targets differ from its
book. What no book names is deleted after a day.

**The log holds** who set which name, when, for which targets, and the hash. S8 forbids
them there in the clear.

### Whose value it is: the signature and the book

Anybody who knows the core machines' public keys can seal a value to them. And every
stream and cache of the cluster, the `system` namespace's too, is on storage machines,
since core brokers hold no shards ([join.md](join.md#core-machines-are-internal-only)).
So one storage machine that is taken over could write "accepted" beside a value of its
own. Under the backups' key, that would have every later backup encrypted with a key it
knows. The log's word is therefore not enough to take a value in.

**The signature.** The person's device signs the request's type, full name, version,
targets, hash, note and time with the key it signs in with, and adds its certificate from
`nl-people` ([sign-in.md](sign-in.md)): a person's lives 12 hours, an operator's one.
The signed bytes start with `ninelives credential v1` and a zero byte, so they can be
taken for nothing else that key signs.

**The book.** Each `nl-credentials` keeps a small file in its own directory on its core
machine: for each full name and version the hash, the targets, who signed, and whether
it was ended. It writes a version only when all of this holds:

1. the certificate chains to the People root and is valid now, and the signature fits;
2. the control plane on its own machine says that this principal holds the grant, asked
   for each request. That answer comes from the store that only core machines have, not
   from a stream;
3. the version is higher than every one in the book for that name, ended and deleted
   ones included, and at most 1,000 higher, so that one request can't use up the
   numbers;
4. for a target of kind `cluster`, the principal holds `credential.cluster` and the
   request is a `make`.

It publishes what it wrote, signed as a sealing key is (next section). **A version is
used when more than half of the core machines have it in their books with the same
hash.** Each writes one hash for a version, so two values can never both be in use. A
person sees "set" at that point, and "ended" once every core machine's book has it, with
the names of those that are missing.

**A core machine that was off** reads what the others wrote since. **One that is new, or
lost its book,** begins a new book with a number of its own, states that, and takes over
the others'. It believes an entry when more than half of the core machines state it, each
with a certificate valid now. Each statement names the new book's number, so a storage
machine can't show it an old one from before an end, and a version that any of them calls
ended is ended. Until more than half have answered it gives nothing and takes nothing in.
So a request that is older than its signer's certificate needs no second check.

It may have said yes to a value before it lost its book. Two rules keep it from saying yes
to a second one under the same version:

- A version that some state, but not more than half, is **burnt** in its new book: nothing
  is taken in under that number any more.
- Whoever answers it forgets what it said from its old book, for good. Each core machine
  puts beside what it states which books of the others it knows, so a third one that
  hears from it forgets too. These numbers are kept on the disk.

**A new cluster's first books.** Nobody has a book that a machine could take over. A core
machine begins an empty one when each of the others has said to it, under the number of
its new book, that it has none either, or an empty one. Until more than half of them have
a book, none takes a request in. So a storage machine that hides the others can delay a
new cluster, and can't get a machine that lost its book to begin an empty one while
others have something in theirs. A cluster with one core machine has nobody to ask.
There, a lost book begins empty, and what was set before is out of use until it is set
again.

**A value that is made.** `make` has no hash in it, because nobody has drawn the value
yet. The core machine that takes the request draws it, seals it as a device would and
offers its hash, signed, to the others. They take turns, 3 seconds apart, and the next one
draws only if nobody has. Two of them may still do so. Each core machine
books the first offer it sees and no other, so again at most one gets more than half. If
none does, because they split, they say so and the version stays empty: `make` is sent
again with the next number. Nothing is encrypted with a made key before that point.

### The core machines' keys

Each `nl-credentials` makes a P-256 key at its first start and keeps it in its own
directory. To be believed, a key needs a signature: core machines get an eighth
certificate kind, **credentials**, under a root of its own (DNS = node id, client only,
24 hours; `trust/credentials.pem` on every machine), and publish
`{node, incarnation, sealing key, time}` signed with it at each renewal. A client takes only statements that chain to that root and are under a day old.
A revoked core machine drops out by itself.

**A core machine joins or is replaced:** another one opens each data key and seals it to
the new machine's key too, within a second of hearing that one begins a book. The new one
takes it only if what it opens fits the hash in its book. Nobody types anything. With one
core machine that is replaced, the recovery key does it, and the operator signs the new
book.

### Which machines are core

"More than half" needs a list that no storage machine can change, so it isn't on a
stream. It is in the tenant's Felix rules, whose store only core machines have:

| Rule, for `role:ninelives.machines` | Written by |
|---|---|
| `stream.publish` on `stream:<tenant>/system.sys/ask.machine.core=<node>` | The issuer's seed for each founder ([formation.md](formation.md#the-cluster-tenant)). For one that comes later, the step that adds it to the control plane's own members |
| the same on `ask.machine.left=<node>` | `fx node replace`, in step 4 ([replace-compromised.md](replace-compromised.md)) |
| the same on `ask.credential.recovery=<the recovery key's public half, in hex>` | `fx credential recovery-key`, by an operator |

The role has no members, so the rules allow nothing to anyone: they are a list that
happens to be kept as rules. The core machines are those of the first kind without those
of the second. A rule is added and none is taken away, because Felix signs everybody of
the tenant out when one is. That a node's id is never used twice makes it right.

`nl-credentials` reads the rules each minute and before each request, with a token for
the control plane ([felix-tokens.md](felix-tokens.md#two-tokens-for-one-service)). It
does nothing by rules that don't name its own machine as core. A machine that left gets
nothing from the next reading on, also while its certificates still work.

A core machine that is on the list and not there yet counts as one that is missing. So
the rule for a later one is written when it becomes a member of the control plane, which
needs more than half of its members in the same way.

**The recovery key** is made on the operator's device by `fx credential recovery-key`, right
after the cluster is formed. The private half is shown once, to be kept off the cluster.
Everything is sealed to it as well, within minutes what is there already. More than one
can be made, and a lost one stays named, since a rule isn't taken away. It
is also how the backups' key survives the cluster, which [vm-backup.md](vm-backup.md)
asks for.

### An ask

A record on `plg.credentials.ask`:

| Field | Value |
|---|---|
| ask | 16 random bytes |
| asker | the service's subject at the issuer, `nl/<machine>/<incarnation>/<service>` ([0009](../decisions/0009-node-tokens-from-felix-exchange.md)) |
| credential | its full name, `{tenant}/{namespace}/<name>`, and the version the asker's work names, or the newest |
| target | the one it is about to connect to, whole |
| work | what needs it, by full name: `volume:{tenant}/{namespace}/pgdata`, `workload:…`, or nothing for a service that always may |
| key | a P-256 public key made for this ask only |
| signature | over all of the above and the time, with the certificate that the service reaches Felix with |

The core machines share the stream as one consumer group, so one of them takes it. It
gives the value if:

1. the signature's certificate is the asker's: it names Felix's hash of that subject. The
   ask is under 5 minutes old, the machine hasn't left, and the service is the one that
   the target's kind names;
2. the accepted records say that this machine has that work now, and that the work uses
   this credential. Work and credential are in the same tenant and namespace. For work
   on a storage box, the box is too. Another namespace's `nas-login` is never the
   answer: the ask is refused, not looked up elsewhere;
3. the version is in use and not ended, by the book, and it lists that target.

The answer on `plg.credentials.answer` is the value, sealed to the ask's key with the
ask's id, the version and the target bound in, or a reason. The core machine signs it
under the credentials root, and the asker takes no other: the ask's key is on a stream,
so anybody could seal an answer to it. The asker connects to that target and no other.
Asks and answers live for an hour. That one was given is `credential.given` on the
plugin's output and stays: credential, version, machine, work.

An ask doesn't rest on Felix's stamp of who sent it, which a broker could forge.

**Which work there is.** For a volume on a storage box, a core machine reads the volume's
entry in `vm-placement`'s view at the moment of the ask: the machine that sees to it, its
box and the name of the password ([storage-box.md](storage-box.md#what-it-is-told)). The ask
names the volume by its id. When a core machine can't read the entry, the ask goes to
another one, and is refused after five rounds. Which credential a workload binds isn't on
record yet, so those asks are refused.

**When one core machine can't answer.** It may be a moment behind the others, or have no
entry for its key yet. Then it hands the ask back for another one to take, and refuses
it only after five rounds. One that has no book takes no asks.

### On the machine

- **In memory only.** A service that restarts asks again. So does a machine that boots.
  Starting a VM needs the log and a core machine anyway. A VM that runs needs neither to
  go on.
- **Never on a command line, in the environment or in a file on a disk.**
- **A library does it** for our own services: `credentials` in
  [`system/machine-felix`](../../system/machine-felix/). For a service that reads a file, as
  `felixd-http` does, a helper under that service's own user writes it to
  `/run/credentials/<service>/`, which is memory.

## On the log

In the namespace `system`:

| Name | What | Kept |
|---|---|---|
| stream `plg.credentials.says` | What the core machines state to each other, signed | 7 days |
| stream `plg.credentials.out` | For people and pages, as JSON: `credential.version` when a version's state changes, `credential.refused` for a request that a core machine didn't take, `credential.given` | For good |
| streams `plg.credentials.ask`, `plg.credentials.answer` | The asks and the answers | 1 hour |
| cache `credentials` | `value/<hash>`: a sealed value. `entry/<hash>/<key id>`: its data key, sealed to one key. `key/<node>`: a core machine's sealing key, signed. `state/<full name>/<version>/<node>`: the newest `credential.version`, for a list, with the hash of the sealed value | Until it is ended everywhere |

A version's state is, on each core machine, `waits` (not in more than half of the books
yet), `in_use`, `another` (this machine's hash isn't the one in use), `split` (no hash can
get more than half any more), `ended` with the machines whose books don't say so yet, or
`burnt`.

Whoever sets a value puts it and its entries into the cache for a day. Once it is in a
book, a core machine puts them there for good, and seals the value to the recovery key too.
Every 10 minutes, and when there is a new recovery key, each core machine looks for entries
that are missing, and takes out what is ended in every book.

## The first user: a storage box

`ninelives:storage/add@1`:

```json
{"key": "nas", "body": {"kind": "iscsi", "address": "10.0.0.5:3260",
  "target": "iqn.2005-10.org.freenas.ctl:vms", "user": "nl", "credential": "nas-login"}}
```

The storage service on a machine ([storage-box.md](storage-box.md)) speaks iSCSI itself and
keeps the password in its memory only, because it signs in again by itself when the box
comes back. The box never gets it: it sends a challenge, and the service answers with a
hash over both. It asks for a password when a volume first needs one, and again when there
is a newer version. So a box that comes back while the log is away still gets its sign-in,
and `credential.given` has one line for each version and start of the service.

| Kind | What it signs in with | What that opens | On the wire |
|---|---|---|---|
| **iSCSI** | A user and a password (CHAP), 12 to 16 characters on many boxes | What the box gives that user: one target or all | The password isn't sent. The data is in the clear |
| **NFS** | **Nothing.** The box trusts the machine's address and a user number | The whole share, for anyone at an address it allows | In the clear |
| **Ceph** | A user and its key | What the key allows. One pool is enough: `profile rbd pool=vms` | Can be encrypted, by a setting of the connection |

So `storage/add` with `nfs` takes no credential and says why. For all three, the page
asks for a network of their own between machines and box, and warns when the box is on a
network that VMs are on too (0032's LAN).

**One password for one box opens every volume on it.** A machine with a single volume
there can then reach them all if it is taken over. Where that matters, add the box once
for each group of VMs, each with a user of its own that sees its own targets or pool.

**Changing a password.** Sessions that are open go on, since they are signed in. Set the
new one on the box, then here. In between, a volume that has to sign in waits. The
service hears of the newer version by itself and takes it for its next try. The VM's QEMU
waits at the socket meanwhile, as in
[0022](../decisions/0022-vm-disks-on-two-machines.md). If the newest fails too, the VM
waits, and its page says that the user or the password is wrong.

## In fx and Mission Control

```
fx credential set nas-login --for iscsi=10.0.0.5:3260      # asks for the value, shows nothing
fx credential ls                                           # names, targets, versions, who holds them
fx credential rm nas-login
fx credential recovery-key --yes                           # once, after the cluster is formed
```

`fx` reads the value from the terminal or from standard input, never from an argument
([fx.md](fx.md#fx-credential)). Built. Mission Control's part isn't.
In Mission Control the form for a box has the password in it, and sending it makes the
credential first. The credential's page has its targets, its versions, which machines
have which, and what uses it. `/credential/<name>` shows the same as a path.

**A machine was taken over.** `fx node replace`
([replace-compromised.md](replace-compromised.md), step 6) takes its list from
`credential.given`: every version that machine was ever given and that is still in use.
For a core machine the list is every credential.

## Invariants

- **C1.** A value is in the clear only on the device that sets it, in `nl-credentials`
  while it answers, and in the service that uses it.
- **C2.** No request, no way in `fx` and no page returns a value.
- **C3.** A value goes only to a machine's service whose work, by the accepted records
  at that moment, uses that credential with that target.
- **C4.** Targets don't change without the value being given again.
- **C5.** Every value that is given out has a `credential.given` record, written before
  the answer.
- **C6.** A client seals only to keys under the credentials root, signed in the last
  day.
- **C7.** A version is used only when more than half of the core machines have checked a
  person's signature and grant for it. No record on the log does that alone.
- **C8.** A full name and version has one value, forever.
- **C9.** A version that every core machine's book says is ended is not given again.
- **C10.** A service takes a value only from an answer that a core machine signed for
  its ask.
- **C11.** Work gets credentials of its own namespace only.

## Failure modes

| What fails | What happens | Why that is acceptable |
|---|---|---|
| Every core machine is down | No new sign-ins. Open volumes go on | Nothing new is placed without them either |
| A core machine dies between taking an ask and answering | The asker asks again after 5 s, with a new key. There may be two `given` records | One too many is safe for the list |
| The cache loses the sealed value | The service says so. The person sets it again, or the recovery key's copy does it | Machines that have it go on |
| An old sealed value, or somebody else's, is put in the cache | Its hash isn't the book's: refused | |
| Half of the core machines are down | What is in use goes on being given. Nothing can be set, and an end waits for the rest | The page says which machine is missing |
| A core machine loses its book | It gives nothing until it has the others' | |
| Two core machines of three have a version, and one of them is lost before the third caught up | The version is out of use, and its page says so. A person sets it again. For a key of ours the operator signs the entry that is left | Two failures within the seconds that catching up takes |
| A storage machine holds back a request | `set` or `end` doesn't finish, and the person sees that | It can delay, not change |
| The box refuses the password | The VM waits, and the page says why. Nothing is retried faster than every 30 s, since boxes lock users out | |
| A credential is deleted while used | Refused, with the list of what uses it | |

## Security

- **Runs as** its own user on core machines, no capability, no port. It reaches Felix and
  the control plane on its own machine only. Its book and its sealing key are in a
  directory of its own. The book is on the disk before anything that rests on it is said.
- **A worker that is taken over** has what its work uses. It can ask for the credentials
  of work it is given later, and for nothing else.
- **A storage machine that is taken over** (a broker) sees sealed values and can hold
  them back. It could also forge Felix's stamp, accepted requests and the records of who
  runs what. It can't put a value of its own in, or bring an ended one back: that takes
  a person's signature and the core machines' books. And an ask doesn't rest on the
  stamp: the service signs it with the certificate it reaches Felix with, and
  `nl-credentials` checks the chain, the machine and the service. A broker holds no
  worker's certificate. What is left is a broker and a worker taken over together, which
  get what any worker could be given.
- **A person's device that is taken over** can set what that person may set, while they
  are signed in. It can't read a value that is already there, and it can't touch the
  cluster's own keys unless it is an operator's.
- **A core machine that is taken over** has everything. Every credential changes.
- **Threats:** T79, T22 (values are in memory, so a crash dump has them), T24.
- **Requirements:** S8 as amended, S18, S19: a password that several machines use can't
  be one per machine, so it is listed in the threat model with how it changes.

## Test plan

| Check | Proves | Where |
|---|---|---|
| Seal and open; a changed name, target or hash, a key under another root, a statement a day old | C4, C6 | Unit |
| Every rule of an ask, each failing alone; an ask for work that moved away a moment ago; the same name in two namespaces; another machine's certificate; a machine that left | C3, C11 | Unit |
| Every rule of the book, each failing alone: no signature, another person's, a certificate that ran out, no grant, a version that is taken, `set` for a cluster's key | C7, C8 | Unit |
| Two core machines draw for one `make`, in every order of arrival, with one of three down | C8 | Model, every order |
| Three core machines as the service runs them, over a log and a cache in memory: set, end, make, refusals, a machine away for a day, one that lost its disk | C5, C7, C9, C10 | Unit, `system/credentials-service` |
| The same with three processes, certificates and tokens from `nl-issuer`, and a Felix 0.8.1 broker and control plane | The path of every part | By hand, 2026-12-26. Not in CI yet |
| Three to five core machines begin a cluster's books, lose them and restart, while a storage machine shows each of them any request and statement, late, twice or never | C8 | Model, thousands of random runs, and the one case they don't reach |
| A broker of ours writes an accepted `set` with its own value under the backups' key; puts an old value back after an end; answers an ask itself; shows a new core machine a statement from before an end | C7, C9, C10: none is ever used | qemu |
| A marked value set, used for a volume and replaced; then a search of every stream, log line, metric, process list and disk of the test cluster | C1, C2 | qemu |
| An iSCSI target that asks for a password: open, wrong password, a change while open, the box away for ten minutes | The table above | CI, with a real target |
| Ceph's smallest cluster with a user limited to one pool | The same | CI |
| A second core machine joins, the first is removed, a volume opens | No typing after a join | qemu |

## Order of building

1. The sealed value, the signature, the book's rules and the ask as a library, with
   tests. Built, but for the book that an operator signs.
2. The certificate kind, in the issuer, the join and the renewal. Built, with the
   certificate and the token that the service reaches Felix with.
3. `nl-credentials`. Built, and in the production image: the service `credentials` on core
   machines, with `renew-credentials`. Left: its streams on a new cluster.
4. `fx credential`, with the recovery key. Built. Left: the command that uses the recovery
   key, with the book that an operator signs. Until then, whoever keeps backups off the
   cluster has to keep the sealed value and its entry for the recovery key with them.
5. `nl-links` takes its keys from here, which lets backups leave a test cluster. Built
   ([vm-images.md](vm-images.md#signed-links-nl-links)).
6. The storage service and iSCSI (#586). Built ([storage-box.md](storage-box.md)).

## Open questions

- **What still uses a key of the cluster's own.** Nothing records that images or backups
  are encrypted with one, so `end` and `delete` are refused for all of them. With
  `nl-links`.
- **Programs that set credentials.** A pipeline has no person's certificate. It would
  need a kind of its own from `nl-people`, or an operator who does it.
- **A password that containers of one app share** ([app-runner.md](app-runner.md)). A
  target of kind `app`, given to the guest over the runner's channel. Left for that
  design.
- **A company's own secrets server** as a source, so that a value is asked for there and
  never kept here.
