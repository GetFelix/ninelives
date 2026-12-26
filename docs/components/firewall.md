# The packet filter

S7 (only listed ports are open) and S18 (each service reaches only what its
role needs) are one nftables ruleset, built from `init.toml` and loaded by
the firewall service in phase 0 ([init.md](init.md#programs-it-starts)).
This page is the ruleset's design and the program that loads it
([#62](https://github.com/GetFelix/ninelives/issues/62)). The kernel side,
what is built and who can reach netfilter's netlink family, is in
[kernel.md](kernel.md#the-packet-filter-and-nothing-that-rewrites-packets-after-it-t18-t70-s7-s18).

## Decisions

Each of these was open in init.md, kernel.md or #62 and is decided here.

| Question | Decided | Why |
|---|---|---|
| Which program loads the ruleset | The init binary: the firewall service runs `/usr/lib/ninelives/init firewall load /usr/lib/ninelives/filters <scope>`, which loads the batch the image build compiled for that scope | Debian's `nft` would bring `libnftables`, `libxtables`, `libjansson`, `libgmp` and `libedit` into the image, and a parser for a whole language, to load about twenty rules. The init already parses `init.toml`, has no C dependencies beyond libc, and its encoder is about 300 lines of Rust with no `unsafe`. |
| Where the ruleset comes from | `init.toml`: each service's `connect` and `listen`, and `machine.metadata`, compiled at image build into one batch per scope ([init.md](init.md#filters-compiled-at-build-time)) | The ports a service uses are part of what the service is, next to its uid, Landlock rules and seccomp profile. One file, under dm-verity, checked by `init check` in CI. A separate ruleset file could drift from the services it is for. |
| Egress by port or by address | By port, per uid | join.md decided this: the cluster's addresses are learned at join time and change, and reading them from `$DATA` would make the filter depend on writable state. A service reaches its listed ports on any address. |
| The scope on first boot | Every service in the config | The ruleset is loaded in phase 0, before the join has said which role this is, and nothing can load another until the next boot. See [First boot](#first-boot). |
| Reject or drop | Drop, in every chain | A locally sent packet that the output chain drops fails at once with `EPERM`, so a service sees a refusal without a reject rule. Incoming packets get nothing back, which tells a scanner less. `NFT_REJECT` stays built ([kernel.md](kernel.md)) for a later rule that needs it. |

## The config

```toml
[machine]
metadata = ["169.254.169.254", "fd00:ec2::254"]   # cloud targets only; none on qemu

[[service]]
name = "join"
connect = ["tcp/443"]               # transport/port, any address
metadata = true                     # the join, and only the join

[[service]]
name = "felix-broker"
listen = ["tcp/7000"]               # accepted from other machines
connect = ["tcp/7000"]

[[service]]
name = "form"
connect_local = ["tcp/9095"]        # this machine only: out on loopback
```

A machine that runs VMs also has a `[guest]` table: the networks guests get
addresses in, the machines' own, and the guests' lease time
([guest-network.md](guest-network.md#the-rules)). In a cluster whose VMs may be on the
machines' own network, every image has a `[lan]` table with the range set aside for
them ([guest-network.md](guest-network.md#on-the-machines-own-network)).

The ports here are illustrative; the image's Felix ports come with the
Felix release it ships ([#6](https://github.com/GetFelix/ninelives/issues/6)).

`init check` refuses:

- a port that is not `tcp/N` or `udp/N` with N from 1 to 65535 written
  plainly (no sign, space or leading zero), or one listed twice;
- `connect`, `connect_local`, `listen`, `listen_local` or `metadata` on a
  phase 0 service, which runs before any interface is configured;
- a UDP port in `connect_local`, and one port in both of a service's
  `connect` and `connect_local`;
- `listen` or `listen_local` on a `once` service, two services listening
  on one port, unless one is the other's role variant, which never runs on
  the same machine ([init.md](init.md#role-variants)), and one port in both
  of a service's lists;
- `metadata = true` on anything but the `first_boot` service, or with no
  `machine.metadata`;
- a `machine.metadata` address that is not a unicast address on the network:
  unspecified, loopback, multicast, or an IPv4-mapped IPv6 address, which no
  packet carries as its destination.

## The ruleset

One table, `inet ninelives`, so one ruleset covers IPv4 and IPv6, with three
base chains whose policy is drop. With `[lan]` its input chain begins with the
rules that drop what comes from guests' MACs and range. With `[guest]` its input chain begins with
the rules that drop what comes from guests, and a second table, `bridge
nl-guests`, says what guests may send to each other
([guest-network.md](guest-network.md#the-rules)). `init firewall print` shows it as `nft list
ruleset` would; this is the first-boot ruleset of the unit tests' config:

```
table inet ninelives {
	chain input {
		type filter hook input priority filter; policy drop;
		ct state invalid drop
		ct state established,related accept
		iif "lo" accept
		icmpv6 type nd-neighbor-solicit accept
		icmpv6 type nd-neighbor-advert accept
		tcp dport 7000 accept
		tcp dport 8443 accept
		udp dport 7000 accept
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
	}

	chain output {
		type filter hook output priority filter; policy drop;
		ct state invalid drop
		ct state established,related accept
		meta skuid 1003 ip daddr 169.254.169.254 tcp dport 80 accept
		ip daddr 169.254.169.254 drop
		meta skuid 1003 ip6 daddr fd00:ec2::254 tcp dport 80 accept
		ip6 daddr fd00:ec2::254 drop
		icmpv6 type nd-neighbor-solicit accept
		icmpv6 type nd-neighbor-advert accept
		icmpv6 type mld2-listener-report accept
		meta skuid 1002 udp dport 123 accept
		meta skuid 1003 tcp dport 443 accept
		meta skuid 1102 tcp dport 8443 accept
		meta skuid 1105 tcp dport 8443 accept
		meta skuid 1105 udp dport 7000 accept
		meta skuid 1105 oif "lo" tcp dport 9095 accept
	}
}
```

Why each rule is there:

- **Conntrack first.** Invalid packets are dropped before anything else
  looks at them; replies to a connection the ruleset allowed are accepted,
  so only the first packet of a flow is matched against the lists.
- **Loopback is open on input and filtered on output.** Every packet on
  `lo` was sent by a local process, so the output chain has already matched
  it by its sender's uid. This is how the loopback metrics ports reach only
  the scraper (S7): the scraper's service lists `connect = ["tcp/9100"]` and
  nothing else does.
- **IPv6 neighbour discovery** both ways, and the multicast listener
  reports the kernel sends for the groups ND joins. Without them IPv6 does
  not work on any link. Router discovery is not here: how IPv6 is configured
  is the network design's call.
- **`listen` ports** are accepted on every interface. S7 also asks for
  "each on the interfaces the role needs", which waits for the network
  design to name the interfaces.
- **Metadata before every port rule.** For each `machine.metadata` address,
  the `first_boot` service's uid may reach its HTTP port, then nothing
  else from anyone. Because these come first, no `connect` rule can reach
  the metadata service, whatever port it lists. On a role's ruleset the join
  is not there, so only the drop rules are.
- **`connect` ports** per uid. A renewal helper shares its service's uid, so
  they share rules; one rule is written for each (uid, port) pair.
- **`connect_local` ports** per uid, last, with the output interface
  `lo`: the uid reaches the port on this machine and on no other. Every
  local address is routed through `lo`, so this covers the machine's own
  addresses too, never another machine's. `nl-form` reaches the control
  plane's bootstrap listener this way ([formation](formation.md#the-cluster-tenant)).

Nothing else is accepted. A port a service listens on that is not in
`listen` gets no packets; a connection to anything not in `connect` fails
with `EPERM` in the sender. `listen_local` ports get no rule: they are for
loopback, which the input chain accepts.

Behind the filter, each service's Landlock rules allow a TCP `bind` only
on a port in its `listen` or `listen_local` and a TCP `connect` only to a
port in its `connect` or `connect_local` (and the metadata port for the join), and an
unlisted connection fails with `EACCES` before any packet
([init.md](init.md#service-profiles), #272). The bind right does not cover
a `listen` on a socket that was never bound, which takes a free port of
the kernel's choosing, so the image build also keeps `listen` out of the
seccomp profile of every service that lists no TCP port in `listen` or
`listen_local`. With both, a service cannot open an unlisted TCP listener,
loopback included. Landlock sees ports, not addresses, and has no UDP
rights; the filter is the only check for both. MPTCP and SMC sockets go
round the TCP rights, so `kernel/policy.toml` keeps both out of the kernel.

## First boot

PID 1 passes the firewall service the scope as its last argument:
`first-boot` while `$DATA/join/role` does not exist, otherwise the role it
read and checked from that file (`core`, `storage` or `worker`). The
service's own `exec` list ends with the filters' directory,
`/usr/lib/ninelives/filters`.

On a role's ruleset only that role's services are in, and the join is not:
its uid never runs again once the role exists (T71).

On first boot the ruleset has to be loaded before the join runs, and
nothing can load another one afterwards: the firewall service has exited
and PID 1 has dropped `CAP_NET_ADMIN`. So it covers every service in the
config, on every role. What that leaves open until the first reboot:

- The listen ports of roles this machine did not get. Nothing listens on
  them, so a connection is refused by the kernel rather than dropped.
- The connect rules of those roles' uids. No process runs at those uids on
  this machine.
- The join's metadata rule. The join has exited, and its uid never runs
  again.

The alternative was to reboot after the join exits 0 on first boot, so every
role-gated service starts under its role's ruleset. It costs a boot, and
the three items above give nothing to a process that can run on this
machine, so first boot keeps one ruleset.

## The loader

The image build compiles the ruleset for every scope the config can boot
into with `init filters`, each as the nfnetlink batch the kernel takes, at
`/usr/lib/ninelives/filters/firewall-<scope>.batch`
([init.md](init.md#filters-compiled-at-build-time)). `init firewall load
<dir> <scope>` reads that scope's batch from `<dir>`, checks it (whole
messages in sequence, nf_tables messages of family `inet` for table
`ninelives`, then none but those of family `bridge` for table `nl-guests`,
each asking for an acknowledgement, between the batch's begin and end), and
sends it. A file that fails the check is refused with
exit 1 before a socket is opened. The batch:

1. `NEWTABLE inet ninelives` (create if absent), `DELTABLE`, `NEWTABLE`,
   then the three chains and every rule. With `[guest]`, the same for `bridge
   nl-guests`, with its set before its chains.
2. The kernel applies a batch whole or not at all, so no packet ever sees
   half a ruleset, and a failed load leaves whatever was loaded before.
3. Every message but the batch markers asks for an acknowledgement. The
   batch runs inside `sendto`, so the loader then reads every reply without
   blocking: an error reply, a reply it did not ask for, or a missing
   acknowledgement fails the load, and the service exits 1, which makes the
   machine `emergency` ([init.md](init.md#boot-as-root), step 10).

`init firewall print <init.toml> <scope>` prints the same ruleset as text
from the config, for review, with the compiler `init filters` uses. Both
are in [`init/src/firewall.rs`](../../init/src/firewall.rs); on a machine
only the reader and the sender run.

The firewall service runs as its own uid with only `CAP_NET_ADMIN` in its
ambient set, once, before PID 1's drop ([init.md](init.md#what-each-service-keeps)).
Once it exits no process holds `CAP_NET_ADMIN` with access to
`NETLINK_NETFILTER` ([kernel.md](kernel.md)).

## Tests

- Unit tests (`init/src/firewall/tests.rs`): which services each scope
  covers, the whole first-boot ruleset, the order of metadata and port
  rules, the netlink framing (lengths, padding, sequence numbers, which
  messages are acknowledged), the reply reader's failures, and the batch
  file's check: it reads back as `encode` wrote it, and one cut short, out
  of sequence, for another table, family or subsystem, or without its
  acknowledgements is refused.
- `init/tests/firewall.rs`, in CI's `init` job, as root in a network
  namespace of its own: compiles the batches with `init filters`, loads
  each scope twice, checks that `nft list
  ruleset` shows exactly what `init firewall print` does (where `nft` is
  installed; it is not in the image), and connects as several uids over
  loopback to check that only the listed ones get through, a
  `connect_local` port among them. It also holds
  the encoder against `nft` itself
  ([#271](https://github.com/GetFelix/ninelives/issues/271)): for each
  scope, the expressions the kernel holds after the init's batch (`nft
  --debug=netlink list table`) must equal, rule by rule, the expressions
  `nft -c --debug=netlink` builds from the printed rules. Both go through
  libnftnl's one printer, so a payload offset, a byte order or a register
  the init gets wrong shows even where `nft list` would print the same
  text. That comparison requires `nft` when the root tests run. The guests'
  table is held to both, and tried with real frames.
- Still to come with the services ([#48](https://github.com/GetFelix/ninelives/issues/48)):
  the qemu tests S7 and S18 name, a scan from outside the machine and a
  connection to an unlisted address from each service's uid.

## Open

| Question | Owner |
|---|---|
| The interfaces each `listen` port is open on (S7) | Network design |
| Felix's ports, for the image's `init.toml` | [#6](https://github.com/GetFelix/ninelives/issues/6) |
| Router discovery and DHCPv6, if IPv6 is configured from the network | Network design |
