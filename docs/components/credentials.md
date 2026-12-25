# Credentials: how a password reaches the service that uses it (`nl-credentials`)

Status: **Proposed**
([0034](../decisions/0034-credentials-are-sealed-to-the-core-machines.md)). Not built.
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
    p -->|"credential/set: name, where to, hash"| a["admission"]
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
   value's hash.
2. **Use.** Somebody adds a box and names `nas-login`. That takes a grant on the
   credential too.
3. **Ask.** A VM with a volume on that box is placed on machine 2. The storage service
   there asks for the credential and adds a public key it made for this question.
4. **Give.** One of the core machines checks the ask against the log, opens the value,
   seals it to that key and records that it did.

### Requests

| Type | Key | Grant | Body |
|---|---|---|---|
| `ninelives:credential/set@1` | name | `credential.set` | `for`: 1 to 8 targets; `sealed`: SHA-256 of the sealed value; `note`, optional, at most 200 characters |
| `ninelives:credential/make@1` | name | `credential.set` | `for`; `bytes`, 16 to 64. The first core machine to act draws the value, so no person ever has it |
| `ninelives:credential/delete@1` | name | `credential.delete` | none. Refused while something names it, with the list |

A name is 1 to 64 bytes of `a-z`, `0-9` and `-`, as in 0013. The grant's object is
`credential:{tenant}/{namespace}/<name>`. Whoever names a credential in another request,
such as `storage/add`, needs `credential.use` on it, the word felixd's [names in a
spec](https://github.com/GetFelix/felixd/blob/main/docs/proposals/454-names-in-a-spec.md)
uses.

Each accepted `set` is a new version, 1, 2, 3. The one before stays usable until the
owner deletes it or nobody holds it any more.

**A target** is a kind and an address:

| Target | Who may ask |
|---|---|
| `{"storage": "iscsi", "address": "10.0.0.5:3260"}` | The storage service of a machine that has a volume on a box with that address |
| `{"storage": "ceph", "address": ["10.0.0.11:3300", "…"]}` | the same |
| `{"web": "https://models.example/v1/"}` | `felixd-http` on a machine that runs a workload whose spec binds it |
| `{"bucket": "https://s3.example/backups"}` | `nl-links`, on storage machines |
| `{"cluster": "images-key"}` | `nl-links`. For keys of ours, made and never typed |

Targets are bound into the sealed value. Changing them means giving the value again. So
a person who may edit a box can't send its password to another address: the credential
doesn't have that address, and `nl-credentials` refuses.

### The sealed value

| Field | Value |
|---|---|
| format | 1 |
| name, tenant, namespace, targets | as in the request, and bound to the value (additional data) |
| value | AES-256-GCM under a data key drawn for this value; 1 byte to 8 KiB |

It is kept in the cache `credentials` under its hash. Beside it is one entry for each
core machine and one for the recovery key: the data key, sealed to that key with HPKE
(the issuer's suite, DHKEM(P-256) and HKDF-SHA256, with AES-256-GCM). They are apart so
that a new core machine adds an entry and changes no hash.

`nl-credentials` refuses a value whose hash, name or targets differ from the accepted
request. What no accepted request names is deleted after a day.

**The log holds** who set which name, when, for which targets, and the hash. S8 today
forbids credentials on Felix streams without exception. 0034 would change that to "in
the clear".

### The core machines' keys

Each `nl-credentials` makes a P-256 key at its first start and keeps it in its own
directory. To be believed, a key needs a signature: core machines get an eighth
certificate kind, **credentials**, under a root of its own (DNS = node id, client only,
24 hours), and publish `{node, incarnation, sealing key, time}` signed with it at each
renewal. A client takes only statements that chain to that root and are under a day old.
A revoked core machine drops out by itself.

**A core machine joins or is replaced:** another one opens each data key and seals it to
the new machine's key too. Nobody types anything. With one core machine that is
replaced, the recovery key does it.

**The recovery key** is made on the operator's device by `fx cluster init`. The private
half is shown once, to be kept off the cluster. Everything is sealed to it as well. It
is also how the backups' key survives the cluster, which [vm-backup.md](vm-backup.md)
asks for.

### An ask

A record on `plg.credentials.ask`, with Felix's stamp of who sent it:

| Field | Value |
|---|---|
| ask | 16 random bytes |
| credential, version | the version the asker's work names, or the newest |
| target | the one it is about to connect to, whole |
| work | what needs it: a volume, a workload, or nothing for a service that always may |
| key | a P-256 public key made for this ask only |
| signature | over all of the above, with a certificate of the asking machine |

The core machines share the stream as one consumer group, so one of them takes it. It
gives the value if:

1. the stamp and the signature name the same machine and service, and the service is the
   one that the target's kind names;
2. the accepted records say that this machine has that work now, and that the work uses
   this credential;
3. the credential lists that target.

The answer on `plg.credentials.answer` is the value, sealed to the ask's key with the
ask's id and the target bound in, or a reason. The asker connects to that target and no
other. Asks and answers live for an hour. That one was given is `credential.given` on
the plugin's output and stays: credential, version, machine, work.

### On the machine

- **In memory only.** A service that restarts asks again. So does a machine that boots.
  Starting a VM needs the log and a core machine anyway. A VM that runs needs neither to
  go on.
- **Never on a command line, in the environment or in a file on a disk.**
- **A library does it** for our own services. For a service that reads a file, as
  `felixd-http` does, a helper under that service's own user writes it to
  `/run/credentials/<service>/`, which is memory.

## The first user: a storage box

`ninelives:storage/add@1`:

```json
{"key": "nas", "body": {"kind": "iscsi", "address": "10.0.0.5:3260",
  "target": "iqn.2005-10.org.freenas.ctl:vms", "user": "nl", "credential": "nas-login"}}
```

The storage service on a machine starts one jailed QEMU storage daemon for each open
volume, on a socket for commands. It hands over the password there as a `secret` object,
opens the volume, and deletes the object. Tried: the password is not in the daemon's
command line or environment. One copy stays in its memory, because the iSCSI library
signs in again by itself when the box comes back.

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
new one on the box, then here. In between, a volume that has to sign in waits. When
sign-in fails, the service asks for the newest version and starts the volume's daemon
again with it. The VM's QEMU waits at the socket meanwhile, as in
[0022](../decisions/0022-vm-disks-on-two-machines.md). If the newest fails too, the VM
waits, and its page says that the box refuses the sign-in.

## In fx and Mission Control

```
fx credential set nas-login --for iscsi=10.0.0.5:3260      # asks for the value, shows nothing
fx credential ls                                           # names, targets, versions, who holds them
fx credential rm nas-login
```

`fx` reads the value from the terminal or from standard input, never from an argument.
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

## Failure modes

| What fails | What happens | Why that is acceptable |
|---|---|---|
| Every core machine is down | No new sign-ins. Open volumes go on | Nothing new is placed without them either |
| A core machine dies between taking an ask and answering | The asker asks again after 5 s, with a new key. There may be two `given` records | One too many is safe for the list |
| The cache loses the sealed value | The service says so. The person sets it again, or the recovery key's copy does it | Machines that have it go on |
| An old sealed value is put back | Its hash isn't the accepted request's: refused | |
| The box refuses the password | The VM waits, and the page says why. Nothing is retried faster than every 30 s, since boxes lock users out | |
| A credential is deleted while used | Refused, with the list of what uses it | |

## Security

- **Runs as** its own user on core machines, no capability, no port. It reaches Felix
  only.
- **A worker that is taken over** has what its work uses. It can ask for the credentials
  of work it is given later, and for nothing else.
- **A storage machine that is taken over** (a broker) sees sealed values and can hold
  them back. It could also forge Felix's stamp and the records of who runs what. So an
  ask doesn't rest on the stamp alone: the service signs it with a certificate of its
  machine, and `nl-credentials` checks the chain, the node and the service. A broker
  holds no worker's certificate. What is left is a broker and a worker taken over
  together, which get what any worker could be given.
- **A core machine that is taken over** has everything. Every credential changes.
- **Threats:** T79, T22 (values are in memory, so a crash dump has them), T24.
- **Requirements:** S8 as amended, S18, S19: a password that several machines use can't
  be one per machine, so it is listed in the threat model with how it changes.

## Test plan

| Check | Proves | Where |
|---|---|---|
| Seal and open; a changed name, target or hash, a key under another root, a statement a day old | C4, C6 | Unit |
| Every rule of an ask, each failing alone; an ask for work that moved away a moment ago | C3 | Unit |
| A marked value set, used for a volume and replaced; then a search of every stream, log line, metric, process list and disk of the test cluster | C1, C2 | qemu |
| An iSCSI target that asks for a password: open, wrong password, a change while open, the box away for ten minutes | The table above | CI, with a real target |
| Ceph's smallest cluster with a user limited to one pool | The same | CI |
| A second core machine joins, the first is removed, a volume opens | No typing after a join | qemu |

## Order of building

1. The sealed value, the statement and the ask as a library, with tests. Needs nothing.
2. The certificate kind, in the issuer and the join.
3. `nl-credentials`, and the requests (admission's typed requests).
4. `nl-links` takes its keys from here, which lets backups leave a test cluster.
5. The storage service and iSCSI (#586).

## Open questions

- **Which certificate signs an ask.** Every machine has a felixd client certificate, so
  that kind says nothing about the role. Workers alone hold the storage peer's (0029),
  which is for one other service. The clean answer is one more kind for plugin services,
  or a name in the felixd kind for each.

- **Its own root, or the Raft root,** which only core machines have today and which
  costs no new step in the ceremony. A leaf for this would then have to be refused by
  every Raft listener.
- **Whether two versions are enough.** A box with one password has no overlap at all. A
  bucket has two keys.
- **A password that containers of one app share** ([app-runner.md](app-runner.md)). A
  target of kind `app`, given to the guest over the runner's channel. Left for that
  design.
- **A company's own secrets server** as a source, so that a value is asked for there and
  never kept here.
