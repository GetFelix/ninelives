#!/usr/bin/env python3
"""The development cluster's network: an Ethernet switch over a unix socket.

  dev_switch.py --socket PATH --server ADDR --prefix N [--tap NAME] MAC=ADDR [MAC=ADDR ...]

dev_cluster.py runs one beside the machines it starts on this computer. Each
machine's qemu connects to the socket (`-netdev stream`) and sends and reads
whole frames, each behind its length in four bytes. The switch learns which
MAC is behind which connection, as a hardware one does, and floods what it
doesn't know.

It answers DHCP itself, with one fixed address per MAC (dhcp_server.py), and
never forwards a DHCP packet: macOS runs a DHCP server of its own on the
network that joins this computer to the switch, and a machine must get the
address its token names. A MAC with no lease is this computer's, and only ARP
and IPv4 pass from there.

The switch opens no port. The socket's directory is its owner's alone, so
only their programs can put a machine on this network. This is a development
tool: it runs on a developer's computer and in CI's tests, never in an image.

Standard library only, and Python 3.9, which is what macOS has.
"""
from __future__ import annotations

import argparse
import collections
import fcntl
import ipaddress
import os
import pathlib
import selectors
import signal
import socket
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import dhcp_server as dhcp  # noqa: E402

HEAD = struct.Struct("!I")
ETHERNET = struct.Struct("!6s6sH")
IPV4, ARP, VLAN = 0x0800, 0x0806, 0x8100
UDP = 17
# The longest frame a NIC with qemu's default MTU sends, with room for a tag.
FRAME_MAX = 65536
# What a connection may have waiting to be read before the switch drops
# frames for it, as a hardware switch's port does.
QUEUE_MAX = 4 << 20
BROADCAST = b"\xff" * 6
# The switch's own MAC, which only its DHCP answers carry: locally
# administered, and none of the machines' (52:54:00:4e:4c:xx).
SWITCH_MAC = bytes.fromhex("02004e4c0001")
TUNSETIFF, IFF_TAP, IFF_NO_PI = 0x400454CA, 0x0002, 0x1000


def checksum(data: bytes) -> int:
    """The Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def udp_ports(frame: bytes) -> tuple[int, int, bytes] | None:
    """The source port, the destination port and the payload of a whole
    IPv4 UDP frame; None for anything else."""
    if len(frame) < 42 or ETHERNET.unpack_from(frame)[2] != IPV4 or frame[14] >> 4 != 4 or frame[23] != UDP:
        return None
    if struct.unpack_from("!H", frame, 20)[0] & 0x3FFF:
        return None  # a fragment
    at = 14 + (frame[14] & 0x0F) * 4
    if len(frame) < at + 8:
        return None
    source, dest, length = struct.unpack_from("!HHH", frame, at)
    return source, dest, frame[at + 8:at + max(length, 8)]


def udp_frame(payload: bytes, server: str, to: str, mac: bytes) -> bytes:
    """A DHCP answer's frame, from the server's address to the client."""
    src, dst = (ipaddress.IPv4Address(a).packed for a in (server, to))
    length = 8 + len(payload)
    head = struct.pack("!HHHH", dhcp.SERVER_PORT, dhcp.CLIENT_PORT, length, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, UDP, length)
    udp = head[:6] + struct.pack("!H", checksum(pseudo + head + payload) or 0xFFFF) + payload
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + length, 0, 0, 64, UDP, 0) + src + dst
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return ETHERNET.pack(BROADCAST if to == "255.255.255.255" else mac, SWITCH_MAC, IPV4) + ip + udp


class Port:
    """One connection: a machine's, or this computer's own."""

    def __init__(self, name: str):
        self.name = name
        self.incoming = bytearray()
        self.outgoing: collections.deque[bytes] = collections.deque()
        self.waiting = 0
        self.dropped = 0

    def frames(self, data: bytes) -> list[bytes]:
        """The whole frames that `data` completes. A length no NIC sends
        means the other end isn't a NIC: ValueError."""
        self.incoming += data
        out, at = [], 0
        while len(self.incoming) - at >= HEAD.size:
            length = HEAD.unpack_from(self.incoming, at)[0]
            if not ETHERNET.size <= length <= FRAME_MAX:
                raise ValueError(f"a frame of {length} bytes")
            if len(self.incoming) - at < HEAD.size + length:
                break
            out.append(bytes(self.incoming[at + HEAD.size:at + HEAD.size + length]))
            at += HEAD.size + length
        del self.incoming[:at]
        return out

    def queue(self, frame: bytes) -> bool:
        """Adds a frame to send; False when the port is too far behind."""
        if self.waiting + HEAD.size + len(frame) > QUEUE_MAX:
            self.dropped += 1
            return False
        self.outgoing.append(HEAD.pack(len(frame)) + frame)
        self.waiting += HEAD.size + len(frame)
        return True


class Fabric:
    """The switch without its sockets: which port each frame goes to."""

    def __init__(self, leases: dict[bytes, str], server: str, prefix: int):
        self.leases, self.server, self.prefix = leases, server, prefix
        self.ports: list[Port] = []
        self.behind: dict[bytes, Port] = {}

    def remove(self, port: Port) -> None:
        self.ports.remove(port)
        self.behind = {mac: p for mac, p in self.behind.items() if p is not port}

    def forward(self, port: Port, frame: bytes) -> list[tuple[Port, bytes]]:
        """What to send, and where, for one frame from `port`."""
        dest, source, kind = ETHERNET.unpack_from(frame)
        if source[0] & 1:
            return []  # no frame comes from a group
        machine = source in self.leases
        inner = struct.unpack_from("!H", frame, 16)[0] if kind == VLAN and len(frame) >= 18 else kind
        if not machine and inner not in (IPV4, ARP):
            return []
        held = self.behind.get(source)
        if machine and held is not None and held is not port:
            return []  # one machine, one connection: nobody else takes its MAC
        self.behind[source] = port
        udp = udp_ports(frame)
        if udp is not None and udp[1] == dhcp.CLIENT_PORT:
            return []  # only the switch answers DHCP
        if udp is not None and udp[1] == dhcp.SERVER_PORT:
            # A client's chaddr has to be the MAC it sends from.
            asked = dhcp.request(udp[2])
            if asked is None or asked["mac"] != source:
                return []
            answer = dhcp.reply(udp[2], self.leases, self.server, self.prefix)
            return [] if answer is None else [(port, udp_frame(answer[0], self.server, answer[1], source))]
        to = self.behind.get(dest)
        if to is not None:
            return [] if to is port else [(to, frame)]
        return [(p, frame) for p in self.ports if p is not port]


class Switch:
    """The fabric over a unix socket and, on Linux, a tap."""

    def __init__(self, path: pathlib.Path, fabric: Fabric, tap: str | None = None):
        self.fabric, self.path = fabric, path
        self.selector = selectors.DefaultSelector()
        self.port_of: dict[object, Port] = {}
        self.end_of: dict[Port, object] = {}
        self.tap: int | None = None
        path.unlink(missing_ok=True)
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(path))
        os.chmod(path, 0o600)
        self.listener.listen(64)
        self.listener.setblocking(False)
        self.selector.register(self.listener, selectors.EVENT_READ)
        self.count = 0
        self.stopping = False
        if tap:
            self.tap = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
            fcntl.ioctl(self.tap, TUNSETIFF, struct.pack("16sH22x", tap.encode(), IFF_TAP | IFF_NO_PI))
            self.add(self.tap, Port(tap))

    def add(self, end, port: Port) -> None:
        self.port_of[end], self.end_of[port] = port, end
        self.fabric.ports.append(port)
        self.selector.register(end, selectors.EVENT_READ)

    def drop(self, end) -> None:
        port = self.port_of.pop(end)
        del self.end_of[port]
        self.fabric.remove(port)
        self.selector.unregister(end)
        end.close()
        print(f"{port.name}: gone" + (f", {port.dropped} frames dropped" if port.dropped else ""), flush=True)

    def send(self, port: Port, frame: bytes) -> None:
        end = self.end_of.get(port)
        if end is None:
            return
        if end is self.tap:
            try:
                os.write(end, frame)
            except OSError:
                port.dropped += 1
            return
        idle = not port.outgoing
        if port.queue(frame) and idle:
            self.flush(end, port)

    def flush(self, end, port: Port) -> None:
        try:
            while port.outgoing:
                sent = end.send(port.outgoing[0])
                port.waiting -= sent
                if sent < len(port.outgoing[0]):
                    port.outgoing[0] = port.outgoing[0][sent:]
                    break
                port.outgoing.popleft()
        except BlockingIOError:
            pass
        except OSError:
            self.drop(end)
            return
        want = selectors.EVENT_READ | (selectors.EVENT_WRITE if port.outgoing else 0)
        if self.selector.get_key(end).events != want:
            self.selector.modify(end, want)

    def read(self, end, port: Port) -> None:
        if end is self.tap:
            frames = []
            try:
                while len(frames) < 64:
                    frames.append(os.read(end, FRAME_MAX))
            except OSError:
                pass
            frames = [f for f in frames if len(f) >= ETHERNET.size]
        else:
            try:
                data = end.recv(1 << 18)
                frames = port.frames(data)
            except BlockingIOError:
                return
            except (OSError, ValueError) as e:
                print(f"{port.name}: {e}", flush=True)
                data, frames = b"", []
            if not data:
                self.drop(end)
                return
        for frame in frames:
            for to, out in self.fabric.forward(port, frame):
                self.send(to, out)

    def run(self) -> None:
        while not self.stopping:
            for key, events in self.selector.select(timeout=1):
                if key.fileobj is self.listener:
                    conn, _ = self.listener.accept()
                    conn.setblocking(False)
                    self.count += 1
                    self.add(conn, Port(f"connection {self.count}"))
                    print(f"connection {self.count}: here", flush=True)
                    continue
                port = self.port_of.get(key.fileobj)
                if port is not None and events & selectors.EVENT_WRITE:
                    self.flush(key.fileobj, port)
                port = self.port_of.get(key.fileobj)
                if port is not None and events & selectors.EVENT_READ:
                    self.read(key.fileobj, port)

    def stop(self, *_) -> None:
        self.stopping = True

    def close(self) -> None:
        self.path.unlink(missing_ok=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--socket", type=pathlib.Path, required=True)
    ap.add_argument("--server", required=True, help="the address DHCP answers come from")
    ap.add_argument("--prefix", type=int, default=24)
    ap.add_argument("--tap", help="Linux: a tap to join, which is this computer's own end")
    ap.add_argument("leases", nargs="+", metavar="MAC=ADDR")
    args = ap.parse_args()
    leases = {dhcp.mac_bytes(mac): addr for mac, addr in (lease.split("=", 1) for lease in args.leases)}
    switch = Switch(args.socket, Fabric(leases, args.server, args.prefix), args.tap)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, switch.stop)
    print("ready", flush=True)
    try:
        switch.run()
    finally:
        switch.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
