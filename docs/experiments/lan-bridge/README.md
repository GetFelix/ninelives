# Guests on the machines' own network

What the LAN network of [volumes-and-networks](../../components/volumes-and-networks.md)
rests on: a machine with one network port can put its guests on the network it is
on itself, and take nothing from them directly, with rules that are loaded once.

`probe.py` makes two machines, a laptop and a switch out of network namespaces.
Each machine has one port, which is in a bridge that holds the machine's address,
and one guest on the same bridge. The rules are three:

1. What comes in on a guest's port and would go up to the host is dropped.
2. A guest's port sends only from a `02:4e:…` MAC, and only IPv4 and ARP.
3. Each machine drops what comes in from such a MAC.

It needs Python with `pyroute2`, `nft`, and root in namespaces of its own:

```
unshare --mount --net sh -c 'mount -t tmpfs none /run && python3 probe.py'
```

Result, Dec 25, 2026, on a Linux host with nftables' bridge family:

| From | To | Reaches |
|---|---|---|
| Laptop | a machine | yes |
| A machine | the other machine | yes |
| A guest | the laptop | yes |
| Laptop | a guest | yes |
| A guest on one machine | a guest on the other | yes |
| A guest | its own machine | no |
| A guest | the other machine | no |

**By way of a router it does reach the other machine.** Tried by hand on the same
setup, with the laptop forwarding packets and a route to it in the guest: the guest
connects to the other machine, because what the laptop passes on has the laptop's
MAC and rule 3 doesn't match. It didn't reach its own machine, whose ARP request
for the guest's address gets no answer through rule 1.

**What it doesn't show.** The guests are namespaces and not VMs. There is no
`nl-network`, no lease and no pin. The switch is a Linux bridge. VLANs were left
out, because the host's kernel had none. All of that is for the test in the
compute image.
