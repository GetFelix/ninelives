# guest-dhcp

NineLives' guest DHCP responder, `nl-guest-dhcp` ([guest-network.md](../../docs/components/guest-network.md), [#331](https://github.com/GetFelix/ninelives/issues/331)): it answers a guest's DHCP and ARP on its tap from the leases the log holds for this machine's VMs, and nothing else. What is here is the part that decides, frames in and frames out, with no I/O.

| Call | Does |
|---|---|
| `frame::parse(bytes)` | A DHCP message from a client, or an ARP request, out of a whole Ethernet frame. Refused: a VLAN tag, IPv4 options, a fragment, a bad IPv4 or UDP checksum, a length that disagrees, an option past its frame, no message type, an ARP sender that is not the frame's source |
| `frame::reply(...)`, `frame::arp_reply(...)` | A BOOTREPLY or an ARP reply as a whole frame, checksums set; option 53 is always the first option, right after the magic cookie (`OPTIONS_AT`) |
| `Responder::new(ip, mac, lease_secs)`, `set_leases(leases)` | The responder on one VLAN: its own address and MAC there, the profile's lease time, and the VLAN's leases, checked whole (a unicast MAC, a prefix of 8 to 30, an address that is neither the subnet's nor its broadcast nor the responder's, a gateway inside the subnet, at most 3 DNS servers, no MAC or address twice); a set that fails leaves the old one |
| `answer(frame)` | DISCOVER: an OFFER of the MAC's lease. REQUEST: an ACK for the lease's address, a NAK for any other, nothing for another server's offer. Only for a chaddr that is the frame's own source and that a lease names; a MAC with no lease gets no answer. Every reply goes to the client's MAC, never to the Ethernet broadcast; the broadcast flag only makes the IP destination 255.255.255.255. ARP is answered for the responder's own address only |
| `announce(mac, xid)` | The unsolicited ACK a guest with no DHCP client is pinned by, sent when its port has carrier and every third of the lease time (`announce_every_secs`) |

| `service::responder_tap(socket, vlan)` | The responder's tap on a VLAN, from net-bridge's taps socket |
| `service::Service`: `add_vlan`, `set_leases`, `carrier`, `turn` | One poll over every VLAN's tap: each frame read and answered on its own VLAN, a frame that does not parse dropped; every lease announced when the VLAN is added, again every third of the lease time, a new lease or one with another address at once, and every lease on a VLAN when one of its guest ports comes up and again a second later (`AGAIN_AFTER_CARRIER`: rtnetlink says a port is up before the bridge forwards on it). At most `FRAMES_PER_TURN` (64) frames are read from one VLAN's tap a turn, so one guest's flood can't starve the other VLANs, whose pins would lapse. The responder's MAC on each VLAN is its own (`02:6e:6c:<vlan>:01`) |

| `links::LinkWatch`, `Service::watch_links` | Guest ports getting carrier, from rtnetlink's link changes (no capability): a VLAN whose guest port comes up, as QEMU opens its tap, is announced to at once. A full read at the start, so a port already up is not taken for a new one, and again if the kernel drops changes, with every VLAN announced to |

| `leases::host_vms`, `nics`, `lease`, `network`, `assemble` | The records, read: a host's VMs and a VM's NICs in vm-placement's view, a NIC's lease and a network in ipam's; each lease put on its network's VLAN with the network's prefix, gateway, DNS servers and responder address. A record that doesn't parse is left out and named; a lease whose network has no record yet waits; one VLAN serves one network, and a MAC once |
| `source::Reader` | One read of all of it from the two views in `system`, each entry checked against its controller's output record (felixd-driver's `desired::Felix`), and whether something is still being decided |
| `nl-guest-dhcp` (`src/main.rs`) | The service: `--lease-seconds N [--taps PATH]`, the machine's name and Felix's settings from the environment (`nl_driver_host::felix`). Reads again when the host's entry changes and every 15 seconds (2 while a lease is being decided), and puts each new set into the poll loop between turns: a responder tap from net-bridge for a VLAN new to it, then its leases. A VLAN no longer wanted keeps its tap and serves no lease |

**Not yet:** the service in the image, its token, and a test against a broker.

```
cargo test
```
