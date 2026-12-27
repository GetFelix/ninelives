#!/usr/bin/env python3
"""A DHCPv4 server with one fixed lease per MAC, for a test host's bridge.

  dhcp_server.py --bridge BR --server ADDR --prefix N MAC=ADDR [MAC=ADDR ...]

smoke_cluster.py runs it on the test network's bridge, so each machine's
network service (docs/components/network.md) leases the address the test
expects for that machine, as a cloud's DHCP server would give a machine the
same address on every boot. It answers a DISCOVER with an OFFER and a
REQUEST for a machine's own address with an ACK, and NAKs a REQUEST for any
other address that names it as the server. A MAC it was not given gets no
answer. The lease carries the server's id, the subnet mask and the lease
time, and nothing else: no router, no DNS, no MTU, as the test network has
none to give.

Standard library only, like every script the test host runs. `reply` is the
whole protocol, without a socket, so the tests can run it.
"""
from __future__ import annotations

import argparse
import ipaddress
import socket
import struct
import sys
import threading

CLIENT_PORT, SERVER_PORT = 68, 67
MAGIC = b"\x63\x82\x53\x63"
# op, htype, hlen, hops, xid, secs, flags, ciaddr, yiaddr, siaddr, giaddr,
# chaddr (16), sname (64), file (128): RFC 2131 figure 1.
BOOTP = struct.Struct("!BBBBIHH4s4s4s4s16s64s128s")
BOOTREQUEST, BOOTREPLY, HTYPE_ETHER = 1, 2, 1
DISCOVER, OFFER, REQUEST, ACK, NAK = 1, 2, 3, 5, 6
OPT_PAD, OPT_END, OPT_MASK, OPT_REQUESTED, OPT_LEASE, OPT_TYPE, OPT_SERVER = 0, 255, 1, 50, 51, 53, 54
BROADCAST_FLAG = 0x8000
LEASE_SECS = 3600
# SO_BINDTODEVICE, linux/socket.h (Python's socket module has no name for it everywhere).
SO_BINDTODEVICE = 25


def mac_bytes(mac: str) -> bytes:
    raw = bytes(int(b, 16) for b in mac.split(":"))
    if len(raw) != 6:
        raise ValueError(f"{mac!r} is not a MAC")
    return raw


def options(data: bytes) -> dict[int, bytes] | None:
    """The options after the magic cookie, each code once (a repeat is
    joined to the first, RFC 3396); None if they run past the message."""
    out: dict[int, bytes] = {}
    at = 0
    while at < len(data):
        code = data[at]
        if code == OPT_PAD:
            at += 1
            continue
        if code == OPT_END:
            return out
        if at + 2 > len(data) or at + 2 + data[at + 1] > len(data):
            return None
        out[code] = out.get(code, b"") + data[at + 2:at + 2 + data[at + 1]]
        at += 2 + data[at + 1]
    return out


def request(payload: bytes) -> dict | None:
    """A client's DISCOVER or REQUEST: its type, xid, flags, ciaddr, MAC,
    requested address and server id; None for anything else."""
    if len(payload) < BOOTP.size + len(MAGIC) or payload[BOOTP.size:BOOTP.size + 4] != MAGIC:
        return None
    op, htype, hlen, _, xid, _, flags, ciaddr, _, _, _, chaddr, _, _ = BOOTP.unpack_from(payload)
    if op != BOOTREQUEST or htype != HTYPE_ETHER or hlen != 6:
        return None
    opts = options(payload[BOOTP.size + 4:])
    if opts is None or len(opts.get(OPT_TYPE, b"")) != 1:
        return None
    kind = opts[OPT_TYPE][0]
    if kind not in (DISCOVER, REQUEST):
        return None
    four = lambda code: str(ipaddress.IPv4Address(opts[code])) if len(opts.get(code, b"")) == 4 else None  # noqa: E731
    return {"type": kind, "xid": xid, "flags": flags, "ciaddr": str(ipaddress.IPv4Address(ciaddr)),
            "mac": chaddr[:6], "requested": four(OPT_REQUESTED), "server": four(OPT_SERVER)}


def message(kind: int, req: dict, yiaddr: str, server: str, prefix: int) -> bytes:
    """An OFFER, ACK or NAK answering `req`."""
    chaddr = req["mac"] + b"\0" * 10
    yi = ipaddress.IPv4Address(yiaddr if kind != NAK else "0.0.0.0").packed
    head = BOOTP.pack(BOOTREPLY, HTYPE_ETHER, 6, 0, req["xid"], 0, req["flags"] & BROADCAST_FLAG,
                      b"\0" * 4, yi, b"\0" * 4, b"\0" * 4, chaddr, b"\0" * 64, b"\0" * 128)
    opts = [(OPT_TYPE, bytes([kind])), (OPT_SERVER, ipaddress.IPv4Address(server).packed)]
    if kind != NAK:
        mask = ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask.packed
        opts += [(OPT_LEASE, struct.pack("!I", LEASE_SECS)), (OPT_MASK, mask)]
    body = b"".join(bytes([code, len(value)]) + value for code, value in opts)
    return head + MAGIC + body + bytes([OPT_END])


def reply(payload: bytes, leases: dict[bytes, str], server: str, prefix: int) -> tuple[bytes, str] | None:
    """The answer to one datagram from a client and where it goes, or None
    for one that gets none. A renewal (ciaddr set) is answered at ciaddr;
    everything else is broadcast, since the client has no address yet."""
    req = request(payload)
    if req is None or req["mac"] not in leases:
        return None
    ours = leases[req["mac"]]
    to = req["ciaddr"] if req["ciaddr"] != "0.0.0.0" else "255.255.255.255"
    if req["type"] == DISCOVER:
        return message(OFFER, req, ours, server, prefix), "255.255.255.255"
    if req["server"] not in (None, server):
        return None  # it chose another server's offer
    wanted = req["requested"] or req["ciaddr"]
    if wanted == ours:
        return message(ACK, req, ours, server, prefix), to
    return message(NAK, req, ours, server, prefix), "255.255.255.255"


class Server:
    """`reply` on UDP port 67 of one bridge, in a thread, until `stop`."""

    def __init__(self, bridge: str, server: str, prefix: int, leases: dict[bytes, str], log=None):
        self.server, self.prefix, self.leases, self.log = server, prefix, leases, log or (lambda _: None)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, bridge.encode() + b"\0")
        self.sock.bind(("", SERVER_PORT))
        self.sock.settimeout(0.5)
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def start(self) -> "Server":
        self.thread.start()
        return self

    def run(self) -> None:
        while not self.done.is_set():
            try:
                payload, _ = self.sock.recvfrom(4096)
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                return
            answer = reply(payload, self.leases, self.server, self.prefix)
            if answer is None:
                continue
            data, to = answer
            kind = {OFFER: "offer", ACK: "ack", NAK: "nak"}[data[BOOTP.size + len(MAGIC) + 2]]
            self.log(f"dhcp: {kind} {self.leases.get(data[28:34], '?')} to {data[28:34].hex(':')} at {to}")
            try:
                self.sock.sendto(data, (to, CLIENT_PORT))
            except OSError as e:
                self.log(f"dhcp: send to {to}: {e}")

    def stop(self) -> None:
        self.done.set()
        self.sock.close()
        self.thread.join(timeout=2)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bridge", required=True)
    ap.add_argument("--server", required=True, help="this host's address on the bridge")
    ap.add_argument("--prefix", type=int, required=True)
    ap.add_argument("lease", nargs="+", help="MAC=ADDR")
    args = ap.parse_args()
    leases = {}
    for item in args.lease:
        mac, _, addr = item.partition("=")
        leases[mac_bytes(mac)] = str(ipaddress.IPv4Address(addr))
    server = Server(args.bridge, args.server, args.prefix, leases, log=lambda line: print(line, flush=True)).start()
    try:
        server.thread.join()
    except KeyboardInterrupt:
        server.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
