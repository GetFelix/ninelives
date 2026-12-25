# network

NineLives' network service, `nl-network` ([network.md](../docs/components/network.md), Accepted): a DHCPv4 client in two services. `nl-network parse` reads every frame from the network with no capability; `nl-network apply` holds `CAP_NET_ADMIN`, keeps its packet sockets, sends only frames it builds from typed fields, and applies only leases within fixed bounds.

| Module | Does |
|---|---|
| `wire` | A server's OFFER, ACK or NAK read out of a whole Ethernet frame (refused: a VLAN tag, a fragment, a bad checksum, lengths that disagree, an option past its frame, options with no end, a mask that is not contiguous, classless routes that do not parse or number more than 16); the client's DISCOVER and REQUEST built |
| `lease` | The bounds: an address a host may hold, a prefix of 1 to 32, routes through gateways on the link only, at most 16 of them, an MTU from 576 to 9001 or none, three DNS servers at most, a lease of at least 60 s and scheduled as at most 7 days, T1 at least 30 s, T1 and T2 in order |
| `ipc` | The messages on the parser's socket: a frame, a reply at a fixed length, or a reason; one encoding per answer |
| `parser` | One frame in, one answer out |
| `client` | One NIC's RFC 2131 state machine on a clock the caller passes in: backoff from 4 to 64 s, no two DISCOVERs within 4 s, 10 s after a NAK, renewing to the server, rebinding by broadcast, the lease removed at its end |
| `rtnl`, `apply` | The routing netlink requests (the address with the lease as its lifetime, routes marked DHCP's at the NIC's metric, the MTU) and the `Apply` trait, with `Netlink` doing it over a socket |
| `nics` | `--nic any` (NICs on a device, nothing made in software), `name:` or `mac:` |
| `filter` | The packet sockets' classic BPF program (UDP to port 68 for this NIC, never a tagged frame), attached and locked before the bind (`sys`), which also reads each frame with the kernel's word on whether its UDP checksum is filled in yet |
| `resolv` | `/run/resolv/resolv.conf`, written whole by a rename |
| `service` | The applier's loop, which keeps each NIC at the lease its client holds and tries again what netlink refused, and the parser's server |

Every image runs both: `images/init.toml` has the `network` and `network-parse` services, `images/seccomp/network.toml` and `network-parse.toml` their profiles.

```
cargo test                       # as a user: the namespace test is skipped
sudo NL_NETNS_REQUIRED=1 <test binary>   # as CI's network job runs it
```
