"""A private network carried in VXLAN between two machines on different subnets, with a router between them. Every namespace is made here and goes with the process."""
import ctypes, os, socket, struct, subprocess, sys, time
from pyroute2 import NetNS, netns
NS = ["r", "a", "b", "laptop", "ga", "gb"]
os.makedirs("/run/netns", exist_ok=True)
for n in NS: netns.create(n)
N = {n: NetNS(n) for n in NS}
idx = lambda n, i: N[n].link_lookup(ifname=i)[0]
def up(n, i, **k): N[n].link("set", index=idx(n, i), state="up", **k)
def veth(n1, i1, n2, i2, mac=None):
    N[n1].link("add", ifname=i1, kind="veth", peer={"ifname": i2, "net_ns_fd": n2, **({"address": mac} if mac else {})})
def addr(n, i, a): N[n].addr("add", index=idx(n, i), address=a, prefixlen=24)
def sh(n, *c, **k): return subprocess.run(["nsenter", "--net=/run/netns/" + n, *c], capture_output=True, **k)
# The router: a's network has the laptop on it too, b is behind another port.
N["r"].link("add", ifname="br", kind="bridge"); up("r", "br"); addr("r", "br", "192.168.1.1")
for m in ("a", "laptop"):
    veth("r", "p" + m, m, "enp1s0"); N["r"].link("set", index=idx("r", "p" + m), master=idx("r", "br")); up("r", "p" + m)
veth("r", "pb", "b", "enp1s0"); addr("r", "pb", "192.168.2.1"); up("r", "pb")
sh("r", "sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward")
IP = {"a": "192.168.1.10", "b": "192.168.2.10", "laptop": "192.168.1.50"}
for m, ip in IP.items():
    addr(m, "enp1s0", ip); up(m, "enp1s0"); N[m].route("add", gateway="192.168.2.1" if m == "b" else "192.168.1.1")
def rules(peer): return f"""
table inet ninelives {{ chain input {{ type filter hook input priority 0; policy accept;
  udp dport 4789 ip saddr != {peer} drop;
}}
}}
table bridge nl-guests {{ chain input {{ type filter hook input priority 0; policy drop;
}}
}}
"""
for m, peer, g, gip, k in (("a", "b", "ga", "10.96.0.11", 1), ("b", "a", "gb", "10.96.0.12", 2)):
    n = N[m]
    n.link("add", ifname="nlb3000", kind="bridge"); up(m, "nlb3000")
    n.link("add", ifname="nlx3000", kind="vxlan", vxlan_id=3000, vxlan_port=4789, vxlan_local=IP[m], vxlan_learning=1, vxlan_ttl=64)
    n.fdb("append", ifindex=idx(m, "nlx3000"), lladdr="00:00:00:00:00:00", dst=IP[peer])
    n.link("set", index=idx(m, "nlx3000"), master=idx(m, "nlb3000"), mtu=1450); up(m, "nlx3000")
    veth(m, "nlt0", g, "eth0", "02:4e:00:00:00:0%d" % k); n.link("set", index=idx(m, "nlt0"), master=idx(m, "nlb3000")); up(m, "nlt0")
    addr(g, "eth0", gip); up(g, "eth0", mtu=1450)
    r = sh(m, "nft", "-f", "-", input=rules(IP[peer]).encode()); assert r.returncode == 0, r.stderr
for n in NS: up(n, "lo")
SRV = "import socket\ns=socket.socket();s.setsockopt(1,2,1);s.bind(('0.0.0.0',7000));s.listen(9);print('up',flush=True)\nwhile 1:\n c,_=s.accept();n=0\n while 1:\n  d=c.recv(65536)\n  if not d: break\n  n+=len(d)\n  if n>=3000000: c.send(b'k');break\n c.close()\n"
srv = [subprocess.Popen(["nsenter", "--net=/run/netns/" + n, sys.executable, "-c", SRV], stdout=subprocess.PIPE) for n in ("ga", "gb", "a")]
for s in srv: s.stdout.readline()
time.sleep(1)
def reach(n, ip): return sh(n, sys.executable, "-c", f"import socket;s=socket.socket();s.settimeout(4);s.connect(('{ip}',7000));s.sendall(b'x'*3000000);assert s.recv(1)==b'k'").returncode == 0
print("guest on a sends 3 MB to the guest on b, two subnets apart:", reach("ga", "10.96.0.12"))
print("guest on a reaches machine a:", reach("ga", IP["a"]))
# The laptop writes a frame for the guest into a tunnel packet, first as itself, then under b's address.
def csum(b):
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b)); s = (s >> 16) + (s & 0xffff); return ~(s + (s >> 16)) & 0xffff
def ipv4(src, dst, proto, body):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + body
def inject(outer, mark):
    def go():
        inner = bytes.fromhex("024e00000001" "024e00000002" "0800") + ipv4("10.96.0.12", "10.96.0.11", 17, struct.pack("!HHHH", 5, 9999, 8 + len(mark), 0) + mark)
        vx = struct.pack("!II", 0x08000000, 3000 << 8) + inner
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(("enp1s0", 0))
        amac = bytes.fromhex(N["a"].link("get", index=idx("a", "enp1s0"))[0].get_attr("IFLA_ADDRESS").replace(":", ""))
        s.send(amac + s.getsockname()[4] + b"\x08\x00" + ipv4(outer, IP["a"], 17, struct.pack("!HHHH", 40000, 4789, 8 + len(vx), 0) + vx))
    rx = subprocess.Popen(["nsenter", "--net=/run/netns/ga", sys.executable, "-c", "import socket;s=socket.socket(2,2);s.bind(('0.0.0.0',9999));s.settimeout(2);print('up',flush=True)\ntry: print(s.recv(99).decode())\nexcept Exception: print('nothing')"], stdout=subprocess.PIPE)
    rx.stdout.readline(); netns.pushns("laptop"); go(); netns.popns(); return rx.communicate()[0].decode().strip()
print("laptop writes into the network as itself; the guest gets:", inject(IP["laptop"], b"forged"))
print("laptop writes into it under b's address; the guest gets:", inject(IP["b"], b"forged"))
for s in srv: s.kill()
