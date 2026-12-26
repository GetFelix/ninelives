# A private network over a tunnel between machines

What the tunnel in [volumes-and-networks](../../components/volumes-and-networks.md)
rests on. `probe.py` makes two machines on two subnets with a router between them, a
laptop on the first subnet, and one guest on each machine. A VXLAN device on each
machine's guest bridge carries the guests' frames to the other. Each machine takes
VXLAN packets only from the other's address.

```
unshare --mount --net sh -c 'mount -t tmpfs none /run && python3 probe.py'
```

It needs Python with `pyroute2`, `nft`, and root in namespaces of its own.

| Try | Result |
|---|---|
| A guest sends 3 MB to the guest on the other machine, across the router | arrives |
| The laptop writes a frame into the network under its own address | dropped |
| The laptop writes one under the other machine's address | **the guest gets it** |

So VXLAN needs nothing from the switches and works across a router, where a VLAN
doesn't. And a filter on addresses doesn't protect it: anyone on the machines' network
can write into every guest network. That is why the design puts it inside WireGuard.

**Not tried here:** WireGuard itself, since this kernel had none, guests that are VMs, and
speed. WireGuard is tried in net-bridge's own tests since, which found that VXLAN over
ordinary addresses sends some frames around it
([net-bridge.md](../../components/net-bridge.md#the-tunnel)).
