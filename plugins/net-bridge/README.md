# net-bridge

`ninelives:net-bridge`'s helper ([net-bridge.md](../../docs/components/net-bridge.md), [#330](https://github.com/GetFelix/ninelives/issues/330)): the guest bridges, uplinks and taps of [guest-network.md](../../docs/components/guest-network.md), made over rtnetlink.

| Call | Does |
|---|---|
| `Netlink::open(uplink, max_learned)` | An rtnetlink socket in the calling thread's network namespace, with the NIC the VLANs go out on |
| `bridge(vlan)` | `nlb<vlan>`, made the first time: VLAN filtering off, at most `max_learned` learned entries, IPv6 address generation off, then up |
| `uplink(vlan, bridge)` | `nlu<vlan>`, the VLAN's 802.1Q interface on the uplink NIC, a port of the bridge with no addresses |
| `guest_port(vlan, mac)` | A tap `nlt<12 hex>` named by the time since boot in microseconds, a port of the VLAN's bridge (on number 0 `nla<12 hex>` on `nll0`, for a MAC that begins with `02:4e`) with no addresses, locked, learning and flooding off, the MAC pinned on it static and sticky, then up; refused if a guest port of that bridge has the MAC pinned. The tap is not persistent: it and its pin go when its descriptor closes |
| `responder_port(vlan)` | `nld<vlan>` for the guest DHCP responder: learning on, unknown unicast not flooded to it; an earlier one is deleted first |
| `network(network)` | The bridge and its way to the other machines: for number 0 `nll0`, which has to be there, `uplink`, or for a number from 4096 up `nlx<number>`, its VXLAN through the tunnel |
| `tunnel_key()` | This machine's public key, with `nlw0`, WireGuard's interface, made the first time |
| `machines(others)` | The other machines the tunnel goes to, all of them: one that isn't in the list is cut off |
| `rtnl::*`, `wg::*` | The requests to rtnetlink and to WireGuard, as bytes, and the replies' parsers |
| `taps::listen(path)`, `Service::new(listener, driver_uid, responder_uid)`, `turn()` / `run()` | The taps socket: a `SOCK_SEQPACKET` listener whose connections are kept only for the VM driver's uid and the responder's (N4). The driver's `tap` raises the VM's epoch fence, then makes a guest port and sends its tap; its `close` raises the fence and removes nothing. The responder's `responder` gets `nld<vlan>`. With `with_tunnel(uid)`, that uid may ask for the tunnel's `key` and set its `machines`. Each is refused, by reason, for the other peer. The messages are in `taps::wire`, for both sides |
| `taps::Epochs` | Each VM's highest epoch, a file per VM in a directory under `/run`, replaced whole by rename, so a restarted helper still refuses an older claim in the boot (N5) |

`src/sys.rs` holds the one ioctl, `TUNSETIFF`.

| `cli::Args`, `cli::uplink_name` | `nl-net-bridge`'s flags, and the uplink NIC by name or by the MAC of the one device NIC that has it |
| `nl-net-bridge` (`src/main.rs`) | The service: `--taps PATH --epochs DIR --driver UID --responder UID [--tunnel UID] [--uplink name:NAME\|mac:MAC] [--max-learned N]`. It makes its epochs' directory, binds the socket mode 0666 (its directory's group lets the peers in), and serves until the socket fails. Without `--uplink` every VLAN is refused `no uplink` |

**Not yet:** the VM driver's side of the socket, and the service in the image.

```
cargo test
```

The device and taps tests make a network namespace of their own on a thread and check what they made with `ip` and `bridge`; without the capability to make one they pass without checking, and CI runs them with it.
