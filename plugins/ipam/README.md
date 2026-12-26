# ipam

NineLives' IPAM controller ([guest-leases.md](../../docs/components/guest-leases.md), [#331](https://github.com/GetFelix/ninelives/issues/331)): guest address leases decided as a pure step over the networks and the VMs' entries, read in log order, so a replay gives the same leases.

| Call | Does |
|---|---|
| `Range::read(text)`, `holds(address)` | The ranges set aside for guests on the machines' own network, as `192.168.1.192/26` |
| `Network::check()` | A VLAN of 1 to 4094 or a number of the tunnel; a copy's network has always the latter, and no gateway; a subnet with a prefix of 8 to 30 and no host bits; the gateway, if any, and the responder hosts of the subnet and not one address; a pool of hosts, in order, holding neither; at most 3 DNS servers |
| `alloc::Ipam::new(quarantine_ms)`, `step(record)` | One input record (a request about a network, a VM's NICs or deletion), with the log's time and its place, in; the lease, refusal and release records it causes out, each naming that place. A NIC whose network, MAC and fixed address are unchanged keeps its lease; a changed or removed one releases it. A fixed address is leased if it is a host of the subnet, not the gateway's or the responder's, and no lease or quarantine holds it; otherwise the lowest free pool address. One MAC per network. A released address is held on its VLAN for `quarantine_ms` of the log's time. A refused NIC waits, and is tried again when its network's entry changes or a quarantine on it ends, in NIC order; its refusal is written again only when the reason changes. At most 100 that waited are tried in one step, the rest at the next records |
| `body::create(body)`, `body::change(body)` | The body of a request about a network, read strictly and checked by itself, for [admission](../../system/admission/) and for the controller |
| `alloc::undo::undo(then, now, name)` | The controller at two moments in, the request that puts a network back out ([copies-and-undo.md](../../docs/components/copies-and-undo.md), "Putting back"), with what it changes and whether it would be refused now. It names a VLAN only if the network had one and hasn't it now. It sends nothing |

A request to make, change or delete a network (`Input::Request`, volumes-and-networks.md's `network/*` bodies) is decided in the same step, since the controller holds the leases it depends on: the name is checked; a create is refused when the network is there, and a change when it isn't, since each has a grant of its own; a change keeps the network's kind; a LAN's number is `0`, it takes no VLAN, a cluster has one, and its pool and responder are in one of the ranges of `set_lan`, a fixed address on it in its pool; a private network gets the VLAN it names, the number it had, or the lowest free one of the tunnel (`TUNNELS`, 4096 and up), which nobody can name; the responder takes the pool's last address; the entry is checked; a VLAN is one network's and no two ranges overlap; and a network a NIC holds a lease on can't be deleted or have its VLAN, subnet or responder changed, nor a pool or gateway that would leave a lease outside I2. An accepted request is the `network/<name>` entry the step writes; the leases on it don't say what its DNS servers or gateway are, so a change of those writes nothing else.

`NetworkRequest::Copy { of, copy }` makes a network for a copy of an app ([copies-and-undo.md](../../docs/components/copies-and-undo.md), "Cut off"): `of`'s range, pool and DNS servers, no gateway, and always a number of the tunnel. Only VMs of that copy get a lease on it, and they get none anywhere else.

`controller::Controller` is all this over records: admission's decisions and vm-placement's `nics/<vm>` in, `network/<name>`, `lease/<vm>/<nic>` and an answer to each request out. It knows whose each network is, refuses one that would take a person over their [quota](../quota/), and writes `used/<person>`. [`system/controllers/`](../../system/controllers/) makes a felixd workload of it.

**Not yet:** what becomes of such a network when a copy is kept; a request that makes one; something that wakes the controller when a quarantine ends and no other record comes.

```
cargo test
```
