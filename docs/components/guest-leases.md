# Guest address leases (IPAM)

Status: design, in review ([#331](https://github.com/GetFelix/ninelives/issues/331)). The responder that hands leases to guests is [guest-network.md](guest-network.md)'s (accepted) and is built in `plugins/guest-dhcp/` with its read of the leases below (`nl-guest-dhcp`), not yet in an image; this page decides where leases come from. The controller is built in [`plugins/ipam/`](../../plugins/ipam/), and the felixd workload around it in [`system/controllers/`](../../system/controllers/). It isn't deployed: it needs NineLives' own admission ([#504](https://github.com/GetFelix/ninelives/issues/504)).

## What it does

An address a VM has is a record on the log, so `fx why` can say why the VM
has it: which request made the VM, which network it asked for, and which
lease the IPAM controller wrote. The controller is a deterministic
workload. It reads the requests about networks and the VMs' desired entries, picks each
NIC's address from its network's pool, and writes the lease. The guest
DHCP responder on the VM's machine reads the lease and answers the guest
with it; a guest with no DHCP client gets it by announcement, and a cloud
image gets it in its cloud-init seed as well.

## What it does not do

- Talk to a guest. The responder does (guest-network.md).
- Assign MACs. A NIC's MAC is in the VM's entry, from whoever made the VM
  (an import keeps the one it had, #341); the lease names it.
- IPv6, which guest-network.md leaves for later.
- Reach an external IPAM. A plugin can (0015's examples list one); it
  writes the same lease records.

## Interfaces

### A network

A network is a record of the controller's, `network/<name>`:

```json
{"format": 1, "kind": "private", "vlan": 4096, "subnet": "10.20.0.0/24",
 "gateway": "10.20.0.1", "dns": ["10.20.0.2"], "pool": ["10.20.0.10", "10.20.0.249"],
 "responder": "10.20.0.250", "cause": {"stream": "wl.admission.out", "offset": 8790}}
```

The controller writes it from a `network/create@1` or `network/change@1`
([volumes-and-networks.md](volumes-and-networks.md)): `vlan` is `0` for the
LAN, the VLAN named, the number the network had, or the lowest free one from
4096 up, which is a number of the tunnel
([volumes-and-networks.md](volumes-and-networks.md#the-tunnel)), and the
responder takes the last address of the pool asked for, so on a LAN it is in
the range set aside for NineLives too. A cluster has at most 4,096
networks, copies counted; one more is refused `too_many_networks`.

`pool` is the range the controller hands out, inside `subnet`, holding
neither the gateway nor the responder's address nor the subnet's own or
its broadcast. Addresses outside the pool are the network's own (routers,
appliances) or fixed ones a NIC asks for. A network's VLAN is unique among
networks.

An operator asks for a network to be made, changed or deleted, and the
controller decides, since it holds the leases the answer depends on. It is
the one writer of these entries. It refuses a second network on a VLAN, and
while a NIC holds a lease on a network, it refuses to delete it, to change
its VLAN, subnet or responder, or to leave a lease outside its pool or on its
gateway. While a NIC waits there for an address, it doesn't delete the network or change its
VLAN either, since that NIC's VM has the number. New DNS servers or a new gateway are in the network's record alone, and
the leases on it stand as they are. The request's form is in
[volumes-and-networks.md](volumes-and-networks.md#networks).

#### A copy's network

For a copy of an app ([copies-and-undo.md](copies-and-undo.md#cut-off)) the controller
makes a network from one that is there: the same range, pool, responder and DNS servers,
and `"copy": "<the copy's name>"`. It has no gateway. Its number is the lowest from 4096
up that no network has and on which no address is in quarantine, so a second try right
after the first can have the same addresses. Its range may be another network's, but
not one's of the same copy. The controller keeps which address each card had on the
original at that moment: the copy's cards have the same MAC addresses, so each gets the
one that its original had, and nobody else is given it. The request is an item of an
app's copy, `ninelives:network/copy@1` with `{"of": "prod", "copy": "shop-try"}`; no
person asks for one by itself. It can be deleted and not changed. The LAN can't be copied,
and neither can a copy's network.

It goes with its copy: when vm-placement writes that the copy is `over`, under `copy/<name>`,
the controller deletes the networks that the same request asked for. Requests come on one
stream and that word on another, so the word can be read first, of a copy that vm-placement
refused. A network of that copy is then refused as `over`, until a later request was decided.

### A NIC asks for a network

A NIC in the VM's entry names its network, and may ask for a fixed address
in its subnet:

```json
"nics": [{"mac": "52:54:00:12:34:56", "network": "prod", "address": "10.20.0.40"}]
```

The entry the VM driver reads carries `vlan` (net-bridge.md), which the
writer of the entry takes from the network; the driver never reads
networks.

### The controller

`ipam` is a felixd workload in the `system` namespace with three inputs:
admission's decisions (`wl.admission.out`), of which it takes the accepted requests about
networks; vm-ha's (`wl.vm-ha.out`), of which it takes `port/<vm>`, a VM's
port to move to the machine vm-ha restarts it on (vm-ha.md), and answers
`port/<vm>` `{"format": 1, "machine"}` before vm-ha writes the new start,
its leases unchanged, since they are the VM's and the responder of the
machine it is then listed on serves them; and what vm-placement writes for others (`wl.vm-placement.out`), of
which it takes `copy/<name>` ([above](#a-copys-network)) and `nics/<vm>`:

```json
{"format": 1, "nics": [{"nic": 0, "mac": "02:4e:00:00:00:01", "network": "prod",
                        "address": "10.20.0.40"}], "copy": "shop-try"}
```

`address` and `copy` are left out where there is none, and the record is empty once the VM is
deleted. The controller doesn't read the network entries: it wrote them, and one
read back late would undo a later request. For each NIC
of each VM it sees, in the order it reads them, unless I6 refuses it:

1. A NIC whose lease is still right (same VM, MAC, network and, if it asked, address)
   keeps it. If it has another index, because one before it was taken away, the lease goes
   to the new key with it, and nothing is released.
2. A fixed address is leased if it is in the network's subnet, is not the
   gateway's, the responder's, the subnet's or its broadcast, and no other
   lease and no quarantine holds it. On the LAN it has to be in the pool too, or the
   refusal is `not_in_pool`: a machine there knows a guest by the range it is from
   ([guest-network.md](guest-network.md#on-the-machines-own-network)). Otherwise the
   NIC's lease is a refusal, with its reason.
3. On a copy's network, the address that the original of the card had.
4. Otherwise the lowest address of the pool that no lease and no quarantine
   holds. A full pool is a refusal.
5. A NIC that is gone, or whose VM was deleted and runs no more, has its lease released: the
   address is quarantined until twice the responder's lease time has passed
   in the log's time, so a pin a guest port may still hold lapses before
   the address is anyone else's. The quarantine is the VLAN's, so it holds
   when the network is deleted and another one takes the VLAN.

A refused NIC waits. It is tried again when its network changes or a
quarantine on it ends, and its refusal is written again only when the reason
changes. A hundred are tried in one step, in the order of their VMs' names, and the rest at
the next records. A step has a limit on what it may compute, and one that ran
into it would stop the controller for everybody.

Networks and leases are records of the output `out`, on `wl.ipam.out`. felixd keeps
the latest of each key as a view. How many networks a person has is
`used/<person>`, `{"format": 1, "networks": 2}`, for their
[quota](volumes-and-networks.md#quotas). A NIC's is `lease/<vm>/<nic>`:

```json
{"format": 1, "network": "prod", "mac": "02:4e:00:00:00:01", "address": "10.20.0.40",
 "cause": {"stream": "wl.vm-placement.out", "offset": 8812}}
```

or, in place of `mac` and `address`,
`"refused": {"word": "taken", "reason": "card 0 of db-1 has the address"}`. An empty
record says that there is no lease and nobody asks for one. `cause` is the input
record the decision came from, which is what `fx why` follows. A lease doesn't repeat what its
network's record says. Otherwise a change of a network's DNS server would write all of its
leases again, which is too much for one step in a large network.

Every accepted request about a network is answered on the output `answers`, under the
offset of admission's decision:

```json
{"format": 1, "request": 41, "network": "prod", "outcome": "refused",
 "word": "in_use", "reason": "card 0 of db is on it"}
```

`outcome` is `written`, `deleted` or `refused`. `request` is the request's own offset on
`sys.intake`.

The workload has two settings, which init's firewall has as well:

- `lease-seconds`, the responders' lease time.
- `lan-guests`, the ranges set aside for guests on the machines' own network, as
  `192.168.1.192/26`, with commas between them. It has to say what `lan.guests` in the images does. Left out,
  a LAN is refused `no_lan`. A LAN whose pool, with the responder's address, isn't in one
  of them is refused `lan_range`. A LAN that is there when its range goes stays, and can
  be deleted or given a pool in another range.

Because the controller reads its inputs in log order and picks by a fixed
rule, a replay gives the same leases, and `fx what-if` can show what a
changed pool would have handed out.

### The responder's read

The responder on a machine reads the leases of the VMs on that machine's
host entry, and their networks, from the view the controller keeps (`lease/<vm>/<nic>` and
`network/<name>`, #274), and keeps one set per VLAN
(`Service::set_leases`). A refusal or a release takes the NIC out of the
set. The responder's own address on a VLAN is the network's `responder`.
It reads again whenever the host's entry changes, and every 15 seconds,
or every 2 while a lease or a network it needs is still being decided, so
a new VM's lease is served within a few seconds of ipam writing it. Each
entry is checked against the controller's output record it names, as the
drivers check theirs, since any node of `system` can write cache `views`.
Reading `system` takes, for the responder's own principal: cache.read on
`views` keys `vm-placement/desired/vm-qemu.*` and `ipam/out/*`, and
stream.read on `wl.vm-placement.out` and `wl.ipam.out`.

### cloud-init

A VM whose entry has a cloud-init seed gets each NIC's lease as a static
address in its network config (`Addressing::Static`), written by the same
writer that fills `vlan`, so a cloud image has its address before its
first DHCP request. A NIC with no lease yet gets DHCP in the seed.

## Invariants

- **I1.** On one network, an address is leased to one NIC at most, and a
  released one to nobody on that VLAN until its quarantine has passed.
- **I2.** A leased address is inside its network's subnet and is none of
  the gateway's, the responder's, the subnet's and its broadcast; one the
  NIC did not ask for is inside the pool.
- **I3.** Replaying the controller's inputs gives the same records.
- **I4.** Every lease names the record it came from.
- **I5.** A lease names the MAC of the VM's entry that it was made for; a
  changed MAC is a new lease.
- **I6.** A NIC of a copy's VM has a lease only on that copy's networks, and no other
  VM's NIC has one there.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| The controller is down | New VMs have no lease yet; running guests keep theirs | The responder renews from the cache it has; a lease is only taken away by a record |
| A pool is full | The NIC's lease is a refusal naming the pool; the VM starts with no address | Mission control and `fx why` show the reason; the operator widens the pool |
| A VM moves to another machine | Its lease does not change; the new machine's responder announces it | The lease is the VM's, not the machine's (guest-network.md) |
| A fixed address is already leased | The NIC's lease is a refusal naming the holder | Two guests with one address is the failure this prevents |

## Test plan

| Check | Where |
|---|---|
| Allocation, fixed addresses, refusals, release and quarantine, as a function of the inputs | Unit, the controller's step |
| I3: a replay of a recorded run gives the same output | The controller's replay test |
| A VM's address traced by `fx why` to the lease and the request that made the VM | Integration, with a broker (#331's done line) |
| A guest gets its lease by DHCP, and a guest with no client is pinned by the announcement | The test image, with QEMU in the pool |

## Open questions

- **To settle before the workload is built:** when a quarantine starts. The
  step counts it from the time of the record that caused the release. The
  responder learns of the release only once the controller has written it, so
  a controller that was down for longer than the quarantine would release an
  address and lease it again at once, while the old guest's pin still holds.
  Counting has to start at the release on `wl.ipam.out`, such as by reading
  that stream back.
- What wakes the controller when a quarantine ends and no other record comes.
  The step tries a waiting NIC again at the next record. felixd's alarm
  ([felixd#456](https://github.com/GetFelix/felixd/issues/456)) would do.
- Whether a network's responder address should be per machine, so two
  machines answering one VLAN do not share one: the uplink rules keep each
  machine's responder to its own guests, so one shared address works, and
  ARP for it is answered on each machine's own bridge only.
- Whether releases should wait for the VM's guest to be gone on every
  machine rather than for a fixed time: a time is simpler and bounds the
  wait, at the cost of holding addresses a little longer.
