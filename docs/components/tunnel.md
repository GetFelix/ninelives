# Who is in the tunnel (`nl-tunnel`, `tunnel`)

Status: design, in review ([#585](https://github.com/GetFelix/ninelives/issues/585)). It
fills in one paragraph of [volumes-and-networks.md](volumes-and-networks.md#the-tunnel),
which is accepted. The report, the list and both programs are built:
[`system/tunnel/`](../../system/tunnel/) and the workload in
[`system/controllers/tunnel/`](../../system/controllers/tunnel/). They are in no image and no
cluster yet.

## What it does

A guest network without a VLAN goes between the machines through WireGuard, and
[net-bridge](net-bridge.md#the-tunnel) makes both ends of it. For that it has to know the
other machines: the public key and the address of each. This is how it hears of them.

1. Every machine that runs VMs has a small service, `nl-tunnel`. Every 30 seconds it says
   on the log which key the machine has and where it is.
2. A workload, `tunnel`, makes one list of what they all say, and writes it when it changes.
3. Every `nl-tunnel` reads the list and hands the others to net-bridge, which cuts off
   whoever isn't on it any more.

A key is made at each start of a machine, by net-bridge, and its private half never leaves
the kernel. So nothing here is secret, and no key is ever stored or handed out.

## What it does not do

- **Say who is in the cluster.** The issuer does. A machine that it removed can't write to
  the log any more, and so falls off the list.
- **Choose who may be on a network.** Every machine that runs VMs may have to run one of any
  network, as with VLANs, so all of them are in one tunnel.
- **Carry anything.** It hands over a list a few times a day. Traffic between VMs goes on
  while this service, the workload or Felix is down.
- **Reach machines behind a home router.** All machines reach each other at the address they
  have. Two sites need a design of their own
  ([volumes-and-networks.md](volumes-and-networks.md)).

## Interfaces

### The report

On the stream `inputs.tunnel` in the namespace `system`, at most 1,024 bytes:

```json
{"format": 1, "machine": "node-2", "incarnation": "0f1e2d3c…",
 "key": "9a0b1c…", "address": "10.0.0.12"}
```

`incarnation` is which joining of the cluster the machine is by, as in
[figures.md](figures.md#the-report), and `key` is the public key, 32 bytes in hex. `address`
is the one from which the machine reaches Felix's brokers.

### The list

The workload's output `out`, which is its view as well. It has one key, `machines`, and
its value is the whole list each time, so nobody ever acts on half of one:

```json
{"format": 1, "machines": {"node-1": {"key": "…", "address": "10.0.0.11"},
                           "node-2": {"key": "9a0b1c…", "address": "10.0.0.12"}}}
```

It is written when it changes, and once an hour anyway, so a log that is trimmed still has
one. Its one setting is `issuer`, the issuer's name, as for `figures`.

| What a machine says | What happens |
|---|---|
| The first time, or a new key or address | It is on the list from then on |
| Nothing for 5 minutes | It is off the list until it speaks again. Its key stays its own for 30 days |
| A key that another machine said first, or one that starts with the same 8 bytes | Refused. A machine's place inside the tunnel is made of those bytes |
| Another key or address within 10 seconds of the last | Refused. The next report counts |
| Something by a joining that a later one of the same machine replaced | Refused |
| Anything, with 1,024 machines on the list | Refused if it is new. net-bridge takes no longer list |

Two machines may say the same address. It happens when one is given the address of one
that just left. WireGuard's packets to it open for the machine with the right key alone.

### What `nl-tunnel` hands over

It asks net-bridge for the machine's key, and sends it the list without the machine itself
([net-bridge.md, "The taps socket"](net-bridge.md#the-taps-socket)): once at its start, then
when the others change, and again until net-bridge has it. It hands over no list that
doesn't have the machine itself with the key of this boot. Such a list is from before
the machine started, or from while it couldn't be heard, and then it can't say whom to cut
off.

It is started with felixd's own environment for reaching Felix, and the join's
`NINELIVES_INCARNATION`.

## Invariants

- **K1.** What net-bridge has is a list that the workload wrote and that has this machine on
  it, whole.
- **K2.** A machine that can't write to the log is off the list within 5 minutes, and then cut
  off by every other machine that can read it.
- **K3.** Nobody speaks for another machine.
- **K4.** A key belongs to the machine that said it first.
- **K5.** While Felix or the workload is down, nobody is taken off the list for it.
- **K6.** A joining of the cluster that a later one replaced never counts again.
- **K7.** No machine can bring an older list back.

K2 and K5 together need a clock that doesn't count an outage. The workload adds up the
time between one report and the next, a minute at most for each. While one machine at
least is speaking, that is the time that passes.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| `nl-tunnel` stops | The init starts it again. The machine keeps the list it has, and falls off the others' if it is away for 5 minutes | Two starts of the service in a row take seconds |
| Felix can't be reached from one machine for 5 minutes | The others cut it off, and its VMs are alone on their private networks until it is back | Its leases ran out long before, and its VMs start elsewhere |
| Felix is down for all | Everybody keeps the last list. VMs reach each other as before. A machine that starts meanwhile is alone until Felix is back | Nothing else starts then either |
| The workload moves to another machine | It goes on from its snapshot and the reports since. A change waits for that | A few seconds |
| net-bridge refuses the list, or stops half way | It gets it again, after 1 second and then every 8 at most. The line in the log says why | It finishes a list that was half done |
| The view is behind or broken | Once a minute the service reads the workload's output itself | |

## Security

- **Runs as.** `nl-tunnel`: a user of its own, no capability, no port. It connects to Felix
  and to net-bridge's socket, and is the only one that net-bridge takes a list from. A
  broken `nl-tunnel` can add a stranger to the tunnel of its own machine, or cut it off. It
  reaches no other machine's.
- **Who says it (K3).** The broker records who appended each report. The workload makes the
  same name from the report's own words, `nl/<machine>/<incarnation>/tunnel` with the
  issuer's name, and compares the two.
- **What a machine that was broken into can do.** Say a wrong address or key for itself, which
  cuts off itself. It can't take another's key, since that stays with its owner also while the
  owner is away, and it can't make the others work without end, since it counts once in 10
  seconds. It is on every private network that it is trusted with, until it is off the list
  (T101).
- **Taking a machine out** is revoking it ([join.md](join.md)). From then on Felix takes no
  report from it, and it is off the list 5 minutes later at the latest.
- **Why the output and not the view (K7).** Every node writes the cache that views are in, so
  a machine that was broken into could put an older list there and bring back one that was
  taken out. Only the workload's holder writes its output. The service takes from the view
  where to start reading, and reads the output from there to its end.
- **Grants.** `nl-tunnel` may append to `inputs.tunnel`, read `wl.tunnel.out`, and read the
  view. All three hold names, keys and addresses of machines, which tenants have no
  grant for.
- **Threats.** T100 and T101.

## Test plan

| Test | Where |
|---|---|
| K2 to K6, a full list, a machine that changes all the time, and a month of silence | Unit, `system/tunnel/list` |
| The same as a module in felixd's runtime, also from a snapshot after every record, and 1,024 machines that start at once: no step takes a third of the fuel | `system/controllers/replay` |
| K1: which lists reach net-bridge, once each, and again after a failure | Unit, `system/tunnel/service`, with a socket that answers as net-bridge does |
| Three services on a real broker: they find each other, one starts again with a new key while the workload's node is killed, a forged view changes nothing (K7), and one that stops is cut off | By hand. *Done* on Felix 0.8.1 with felixd's agent |
| Two VMs on two machines, on a network without a VLAN | The test image, once net-bridge and the VM driver are in it |

## Open questions

- **Five minutes** until a machine that was taken out is cut off. Pick: it stays, since the
  machine is stopped first ([replace-compromised.md](replace-compromised.md)). If a
  request to take a machine out comes to be decided by admission, the workload can read that
  decision and do it at once.
- **Its place in the image.** A certificate, a token and a renewal helper of its own, as
  `nl-figures` needs. Pick: together with that one.
