"""A pretend machine on the switch: leases its address, answers ARP and ping, echoes UDP and measures nothing else."""
import socket, struct, sys, os, pathlib, time
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "scripts"))
import dev_switch as sw, dhcp_server as dhcp
mac = bytes.fromhex("52540 04e4c0a".replace(" ", "")); ip = socket.inet_aton("10.77.0.10")
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
def send(f): s.sendall(struct.pack("!I", len(f)) + f)
disc = dhcp.BOOTP.pack(1, 1, 6, 0, 7, 0, 0x8000, b"\0"*4, b"\0"*4, b"\0"*4, b"\0"*4, mac + b"\0"*10, b"\0"*64, b"\0"*128) + dhcp.MAGIC + b"\x35\x01\x01\xff"
u = struct.pack("!HHHH", 68, 67, 8 + len(disc), 0) + disc
h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 0, 0, 64, 17, 0, b"\0"*4, b"\xff"*4)
send(b"\xff"*6 + mac + b"\x08\x00" + h[:10] + struct.pack("!H", sw.checksum(h)) + h[12:] + u)
p = sw.Port("guest"); seen = {}
while True:
    d = s.recv(1 << 18)
    if not d: break
    for f in p.frames(d):
        dst, src, kind = sw.ETHERNET.unpack_from(f); k = (src.hex(":"), hex(kind), f[23] if kind == 0x800 else 0)
        if k not in seen: seen[k] = 1; print("saw", k, len(f), flush=True)
        udp = sw.udp_ports(f)
        if udp and udp[1] == 68: print("dhcp answer", socket.inet_ntoa(udp[2][16:20]), flush=True)
        if kind == 0x806 and f[20:22] == b"\0\x01" and f[38:42] == ip:
            send(src + mac + b"\x08\x06" + f[14:20] + b"\0\x02" + mac + ip + f[22:32])
        elif kind == 0x800 and f[23] == 1 and f[34] == 8 and f[30:34] == ip:
            c = b"\0\0\0\0" + f[38:14 + struct.unpack("!H", f[16:18])[0]]
            send(src + mac + f[12:26] + ip + f[26:30] + c[:2] + struct.pack("!H", sw.checksum(c)) + c[4:])
        elif udp and udp[1] == 5000 and f[30:34] == ip:
            send(src + mac + f[12:26] + ip + f[26:30] + f[36:38] + f[34:36] + struct.pack("!HH", 8 + len(udp[2]), 0) + udp[2])
