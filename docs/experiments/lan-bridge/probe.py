"""One NIC and a plain switch: guests on the LAN their machine is on. Every namespace is made here and goes with the process."""
import os, socket, subprocess, sys, threading, time, ctypes
from pyroute2 import NetNS, netns
libc = ctypes.CDLL(None, use_errno=True)
NS = ["sw", "a", "b", "laptop", "ga", "gb"]
os.makedirs("/run/netns", exist_ok=True)
for n in NS:
    try: netns.remove(n)
    except Exception: pass
    netns.create(n)
N = {n: NetNS(n) for n in NS}
def idx(n, name): return N[n].link_lookup(ifname=name)[0]
def up(n, name, **k): N[n].link("set", index=idx(n, name), state="up", **k)
def veth(n1, i1, n2, i2, mac=None):
    a = dict(ifname=i1, kind="veth", peer={"ifname": i2, "net_ns_fd": n2, **({"address": mac} if mac else {})})
    N[n1].link("add", **a)
def addr(n, i, a, p=24): N[n].addr("add", index=idx(n, i), address=a, prefixlen=p)
N["sw"].link("add", ifname="br", kind="bridge"); up("sw", "br")
for m in ("a", "b", "laptop"):
    veth("sw", "p" + m, m, "enp1s0")
    N["sw"].link("set", index=idx("sw", "p" + m), master=idx("sw", "br")); up("sw", "p" + m)
addr("laptop", "enp1s0", "192.168.1.50"); up("laptop", "enp1s0")
RULES = """
table bridge nl-guests {
  chain forward { type filter hook forward priority 0; policy accept;
    iifname "nlt*" ether saddr & ff:ff:00:00:00:00 != 02:4e:00:00:00:00 drop
    iifname "nlt*" ether type != { ip, arp } drop
    oifname "nlt*" ether type != { ip, arp } drop; }
  chain input { type filter hook input priority 0; policy accept;
    iifname "nlt*" drop; }
}
table inet ninelives {
  chain input { type filter hook input priority 0; policy accept;
    ether saddr & ff:ff:00:00:00:00 == 02:4e:00:00:00:00 drop; }
}
"""
for m, ip, g, gip, gvip, last in (("a", "192.168.1.10", "ga", "192.168.1.201", "10.96.0.11", 1), ("b", "192.168.1.11", "gb", "192.168.1.202", "10.96.0.12", 2)):
    n = N[m]
    # The NIC is a port of the LAN bridge, which has the machine's address.
    n.link("add", ifname="nll0", kind="bridge", address=n.link("get", index=idx(m, "enp1s0"))[0].get_attr("IFLA_ADDRESS"))
    n.link("set", index=idx(m, "enp1s0"), master=idx(m, "nll0")); up(m, "enp1s0")
    addr(m, "nll0", ip); up(m, "nll0")
    veth(m, "nlt0", g, "eth0", "02:4e:00:00:00:0%d" % last)
    n.link("set", index=idx(m, "nlt0"), master=idx(m, "nll0")); up(m, "nlt0")
    addr(g, "eth0", gip); up(g, "eth0")
    subprocess.run(["nsenter", "--net=/run/netns/" + m, "nft", "-f", "-"], input=RULES.encode(), check=True)
for n in NS: up(n, "lo")
CHILD = """
import socket,sys,time
s=socket.socket(); s.setsockopt(1,2,1); s.bind(("0.0.0.0",7000)); s.listen(9); print("up",flush=True)
while 1:
    c,_=s.accept(); c.close()
"""
servers = [subprocess.Popen(["nsenter", "--net=/run/netns/" + n, sys.executable, "-c", CHILD], stdout=subprocess.PIPE) for n in NS[1:]]
for s in servers: s.stdout.readline()
time.sleep(1)
def reach(n, ip):
    r = subprocess.run(["nsenter", "--net=/run/netns/" + n, sys.executable, "-c",
        f"import socket;s=socket.socket();s.settimeout(2);s.connect(('{ip}',7000))"], capture_output=True)
    return r.returncode == 0
bad = 0
for what, n, ip, want in [
    ("laptop to machine a", "laptop", "192.168.1.10", True),
    ("machine a to machine b", "a", "192.168.1.11", True),
    ("guest on a to the laptop", "ga", "192.168.1.50", True),
    ("laptop to the guest on a", "laptop", "192.168.1.201", True),
    ("guest on a to the guest on b, LAN", "ga", "192.168.1.202", True),
    ("guest on a to its own machine", "ga", "192.168.1.10", False),
    ("guest on a to machine b", "ga", "192.168.1.11", False),
]:
    got = reach(n, ip); bad += got != want
    print(f"{'ok ' if got == want else 'BAD'} {what}: {'reaches' if got else 'does not reach'}")
for s in servers: s.kill()
sys.exit(bad)
