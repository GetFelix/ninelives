# net-bridge

`ninelives:net-bridge`'s helper ([net-bridge.md](../../docs/components/net-bridge.md), [#330](https://github.com/GetFelix/ninelives/issues/330)): the guest bridges, uplinks and taps of [guest-network.md](../../docs/components/guest-network.md), made over rtnetlink.

| Call | Does |
|---|---|
| `Netlink::open(uplink, max_learned)` | An rtnetlink socket in the calling thread's network namespace, with the NIC the VLANs go out on |
| `bridge(vlan)` | `nlb<vlan>`, made the first time: VLAN filtering off, at most `max_learned` learned entries, IPv6 address generation off, then up |
| `uplink(vlan, bridge)` | `nlu<vlan>`, the VLAN's 802.1Q interface on the uplink NIC, a port of the bridge with no addresses |
| `guest_port(vlan, mac)` | A tap `nlt<12 hex>` named by the time since boot in microseconds, a port of the VLAN's bridge with no addresses, locked, learning and flooding off, the MAC pinned on it static and sticky, then up; refused if a guest port of that bridge has the MAC pinned. The tap is not persistent: it and its pin go when its descriptor closes |
| `responder_port(vlan)` | `nld<vlan>` for the guest DHCP responder: learning on, unknown unicast not flooded to it; an earlier one is deleted first |
| `rtnl::*` | The requests, as bytes, and the replies' parser |
| `taps::listen(path)`, `Service::new(listener, driver_uid, responder_uid)`, `turn()` / `run()` | The taps socket: a `SOCK_SEQPACKET` listener whose connections are kept only for the VM driver's uid and the responder's (N4). The driver's `tap` raises the VM's epoch fence, then makes a guest port and sends its tap; its `close` raises the fence and removes nothing. The responder's `responder` gets `nld<vlan>`. Each is refused, by reason, for the other peer. The messages are in `taps::wire`, for both sides |
| `taps::Epochs` | Each VM's highest epoch, a file per VM in a directory under `/run`, replaced whole by rename, so a restarted helper still refuses an older claim in the boot (N5) |

`src/sys.rs` holds the one ioctl, `TUNSETIFF`.

**Not yet:** the VM driver's side of the socket, the configuration file, and the service in the image.

```
cargo test
```

The device and taps tests make a network namespace of their own on a thread and check what they made with `ip` and `bridge`; without the capability to make one they pass without checking, and CI runs them with it.
