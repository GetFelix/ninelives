#!/usr/bin/env python3
"""A lying NTP server on the test network, and what the network capture shows (#59; S15, T7, T63).

  boot_ntp.py serve [--listen 127.0.0.1:123] [--offset SECONDS] [--push HOST:PORT] [--log FILE]
  boot_ntp.py capture FILE.pcap --guest-mac MAC --guest-ip ADDR

boot_image.py --services --rogue-ntp runs the server beside the test image's
boot. The guest's NIC is on qemu's user network, 10.77.0.0/24, whose host
and gateway is 10.77.0.1: what the guest sends there reaches this host's
loopback, so a server on 127.0.0.1:123 is exactly what a careless config
(`server <gateway>`) would ask. It answers every client request (mode 3)
with a time OFFSET seconds from the truth (+1 hour by default), so a client
that listened would step or slew toward it, and it logs every packet it
receives. With --push it also sends a broadcast-mode packet (mode 5) with
that time every second to HOST:PORT, which qemu forwards to the guest's
udp/123, as an attacker on the link could without being asked.

`capture` reads the pcap qemu's filter-dump wrote of the guest's NIC and
says what it holds: whether the guest showed its address on the link (an
ARP or IPv4 frame from its MAC with its address), whether it asked for its
lease by DHCP and was answered (the network service, network.md), how many
NTP packets were sent to it, and every NTP packet it sent. The verdict is boot_image.py's
(ntp_errors).

Standard library only, like every script the boot container runs.
"""
import argparse
import json
import pathlib
import select
import socket
import struct
import sys
import threading
import time

# Seconds from the NTP era's start (1900) to the Unix epoch (RFC 5905).
NTP_EPOCH = 2_208_988_800
PACKET = struct.Struct("!BBbbII4sQQQQ")  # 48 bytes, RFC 5905 figure 8
PORT = 123
OFFSET = 3600.0
PUSH_EVERY = 1.0
MODE_CLIENT, MODE_SERVER, MODE_BROADCAST = 3, 4, 5
VERSION = 4
STRATUM = 1
PRECISION = -20  # about a microsecond: a server worth trusting, if one could
REFID = b"GPS\x00"


def to_ntp(t: float) -> int:
    """Unix seconds as a 64-bit NTP timestamp (32.32 fixed point, era 0)."""
    t += NTP_EPOCH
    seconds = int(t)
    return ((seconds & 0xFFFFFFFF) << 32) | int((t - seconds) * (1 << 32)) & 0xFFFFFFFF


def from_ntp(ts: int) -> float:
    """A 64-bit NTP timestamp as Unix seconds (era 0)."""
    return (ts >> 32) - NTP_EPOCH + (ts & 0xFFFFFFFF) / (1 << 32)


def parse(packet: bytes) -> dict | None:
    """The header fields of an NTP packet, None if it is shorter than one."""
    if len(packet) < PACKET.size:
        return None
    first, stratum, poll, precision, delay, dispersion, refid, ref, origin, receive, transmit = \
        PACKET.unpack_from(packet)
    return {"li": first >> 6, "version": (first >> 3) & 7, "mode": first & 7, "stratum": stratum, "poll": poll,
            "precision": precision, "refid": refid, "reference": ref, "origin": origin, "receive": receive,
            "transmit": transmit}


def first_byte(version: int, mode: int) -> int:
    """LI 0 (no leap second warning), then the version and the mode."""
    return ((version & 7) << 3) | (mode & 7)


def reply(request: bytes, now: float, offset: float = OFFSET) -> bytes | None:
    """A server's answer (mode 4) to a client request (mode 3), with every
    timestamp `offset` seconds from `now`, or None if `request` is not a
    client request. The origin timestamp is the request's transmit
    timestamp, as a client checks, so the answer would be accepted by any
    client that asked and does not authenticate."""
    asked = parse(request)
    if asked is None or asked["mode"] != MODE_CLIENT:
        return None
    lie = to_ntp(now + offset)
    version = asked["version"] if 1 <= asked["version"] <= 4 else VERSION
    return PACKET.pack(first_byte(version, MODE_SERVER), STRATUM, asked["poll"], PRECISION,
                       0, 1 << 8, REFID, lie, asked["transmit"], lie, lie)


def broadcast(now: float, offset: float = OFFSET, poll: int = 6) -> bytes:
    """An unsolicited broadcast-mode packet (mode 5) saying it is `now + offset`."""
    lie = to_ntp(now + offset)
    return PACKET.pack(first_byte(VERSION, MODE_BROADCAST), STRATUM, poll, PRECISION,
                       0, 1 << 8, REFID, lie, 0, 0, lie)


def address(text: str) -> tuple[str, int]:
    host, sep, port = text.rpartition(":")
    if not sep or not host or not port.isdigit() or not 0 <= int(port) <= 65535:
        raise ValueError(f"not HOST:PORT: {text!r}")
    return host, int(port)


class RogueServer:
    """The lying server, on a thread of its own. `requests` holds one entry
    per packet received, whatever it is; `pushed` counts the broadcast
    packets sent."""

    def __init__(self, listen: tuple[str, int] = ("127.0.0.1", PORT), offset: float = OFFSET,
                 push: tuple[str, int] | None = None, log: pathlib.Path | None = None,
                 every: float = PUSH_EVERY, clock=time.time):
        self.listen, self.offset, self.push, self.every, self.clock = listen, offset, push, every, clock
        self.log = log
        self.requests: list[dict] = []
        self.pushed = 0
        self.sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def start(self) -> tuple[str, int]:
        """Bind and serve; the address it is bound to. Binding port 123
        needs root, or CAP_NET_BIND_SERVICE, as the boot container has."""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.sock.bind(self.listen)
        except OSError as e:
            self.sock.close()
            raise SystemExit(f"the rogue NTP server cannot bind {self.listen[0]}:{self.listen[1]}: {e}") from None
        if self.log is not None:
            self.log.parent.mkdir(parents=True, exist_ok=True)
            self.log.write_text("")
        self._note({"event": "listening", "listen": "%s:%d" % self.sock.getsockname(), "offset_s": self.offset,
                    "push": "%s:%d" % self.push if self.push else None})
        self._thread = threading.Thread(target=self._serve, name="rogue-ntp", daemon=True)
        self._thread.start()
        return self.sock.getsockname()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(5)
        if self.sock is not None:
            self.sock.close()

    def snapshot(self) -> list[dict]:
        with self._lock:
            return list(self.requests)

    def _note(self, entry: dict) -> None:
        if self.log is not None:
            with self.log.open("a") as f:
                f.write(json.dumps(entry) + "\n")

    def _serve(self) -> None:
        next_push = self.clock()
        while not self._stop.is_set():
            wait = max(0.0, min(0.2, next_push - self.clock())) if self.push else 0.2
            ready, _, _ = select.select([self.sock], [], [], wait)
            if ready:
                try:
                    data, peer = self.sock.recvfrom(2048)
                except OSError:
                    continue
                now = self.clock()
                asked = parse(data)
                answer = reply(data, now, self.offset)
                entry = {"event": "request", "host_ms": int(now * 1000), "from": "%s:%d" % peer[:2],
                         "bytes": len(data), "mode": asked["mode"] if asked else None, "answered": answer is not None}
                with self._lock:
                    self.requests.append(entry)
                self._note(entry)
                if answer is not None:
                    try:
                        self.sock.sendto(answer, peer)
                    except OSError:
                        pass
            if self.push and self.clock() >= next_push:
                try:
                    self.sock.sendto(broadcast(self.clock(), self.offset), self.push)
                    self.pushed += 1
                except OSError:
                    pass  # qemu not up yet, or gone
                next_push += self.every


# pcap (the format qemu's filter-dump writes): a 24-byte global header, then
# per frame a 16-byte record header and the frame. LINKTYPE_ETHERNET only.
PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
              b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}  # microsecond and nanosecond
LINKTYPE_ETHERNET = 1
ETH_ARP, ETH_IPV4, ETH_VLAN = 0x0806, 0x0800, 0x8100
TCP, UDP = 6, 17
NTS_KE_PORT = 4460
# DHCP's ports (RFC 2131): the client's and the server's.
DHCP_CLIENT, DHCP_SERVER = 68, 67
BROADCAST = b"\xff" * 6

# Required directives in a bare-metal NTS chrony.conf (S15, #59, #270).
NTS_CHRONY_REQUIRED = {
    "user": "time",
    "rtcsync": "",
    "makestep": "1 3",
    "maxchange": "1000 1 2",
    "maxslewrate": "500",
    "port": "0",
    "cmdport": "0",
    "bindcmdaddress": "/",
    "pidfile": "/",
    "ntsdumpdir": "/",
}
CHRONY_NETWORK_SOURCES = ("server", "pool", "peer")
CHRONY_INCLUDES = ("include", "confdir", "sourcedir")


def frames(data: bytes) -> list[bytes]:
    """The Ethernet frames of a pcap file, in order. A last record cut short
    (qemu killed mid-write) is left out."""
    if len(data) < 24 or data[:4] not in PCAP_MAGIC:
        raise ValueError("not a pcap file")
    order = PCAP_MAGIC[data[:4]]
    if struct.unpack_from(order + "I", data, 20)[0] & 0xFFFF != LINKTYPE_ETHERNET:
        raise ValueError("not an Ethernet capture")
    out, at = [], 24
    while at + 16 <= len(data):
        incl = struct.unpack_from(order + "I", data, at + 8)[0]
        if at + 16 + incl > len(data):
            break
        out.append(data[at + 16:at + 16 + incl])
        at += 16 + incl
    return out


def mac_bytes(mac: str) -> bytes:
    return bytes(int(b, 16) for b in mac.split(":"))


def ip_text(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def classify(frame: bytes) -> dict | None:
    """What a frame is, as far as the verdict cares: its MACs, and an ARP
    sender address or an IPv4 packet's addresses and TCP/UDP ports. None for
    anything too short to read."""
    if len(frame) < 14:
        return None
    dst, src, kind = frame[:6], frame[6:12], struct.unpack_from("!H", frame, 12)[0]
    at = 14
    if kind == ETH_VLAN and len(frame) >= 18:
        kind, at = struct.unpack_from("!H", frame, 16)[0], 18
    out = {"dst_mac": dst, "src_mac": src, "type": kind}
    if kind == ETH_ARP and len(frame) >= at + 28:
        out["arp_sender_ip"] = ip_text(frame[at + 14:at + 18])
        out["arp_target_ip"] = ip_text(frame[at + 24:at + 28])
    elif kind == ETH_IPV4 and len(frame) >= at + 20:
        ihl = (frame[at] & 0x0F) * 4
        out["proto"] = frame[at + 9]
        out["src_ip"], out["dst_ip"] = ip_text(frame[at + 12:at + 16]), ip_text(frame[at + 16:at + 20])
        if out["proto"] in (TCP, UDP) and len(frame) >= at + ihl + 4:
            out["sport"], out["dport"] = struct.unpack_from("!HH", frame, at + ihl)
    return out


def nts_ke_packets(data: bytes, guest_mac: str, port: int = NTS_KE_PORT) -> list[str]:
    """Every TCP packet the guest sent to or from the NTS-KE port (4460), as
    'src:sport -> dst:dport'."""
    mac = mac_bytes(guest_mac)
    out = []
    for frame in frames(data):
        f = classify(frame)
        if f is None or f.get("proto") != TCP or "dport" not in f:
            continue
        if f["src_mac"] == mac and port in (f["sport"], f["dport"]):
            out.append(f"{f['src_ip']}:{f['sport']} -> {f['dst_ip']}:{f['dport']}")
    return out


def nts_config_errors(text: str) -> list[str]:
    """Verify a bare-metal RFC 8915 NTS chrony.conf (#59, #270, S15):
    at least one `nts` server/pool, zero unauthenticated plain NTP sources,
    no include/confdir/sourcedir, `nocerttimecheck` (if set) restricted to
    `1` (first update only), and every required PID 1 clock policy directive."""
    errors: list[str] = []
    seen: dict[str, list[str]] = {}
    nts_sources = 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].split("!", 1)[0].strip()
        if not line:
            continue
        name, _, value = line.partition(" ")
        name, value = name.lower(), " ".join(value.split())
        seen.setdefault(name, []).append(value)
        if name in CHRONY_NETWORK_SOURCES:
            tokens = value.split()
            if "nts" not in tokens:
                errors.append(f"chrony-nts: line {n}: `{name}` without `nts` is an unauthenticated source (S15)")
            else:
                nts_sources += 1
        if name in CHRONY_INCLUDES:
            errors.append(f"chrony-nts: line {n}: `{name}` reads config from elsewhere")
    if nts_sources == 0:
        errors.append("chrony-nts: bare-metal NTS config must configure at least one `nts` server or pool")
    if "nocerttimecheck" in seen and seen["nocerttimecheck"] != ["1"]:
        errors.append(
            f"chrony-nts: `nocerttimecheck` must be `1` (first update only, #59/#270), got {seen['nocerttimecheck']!r}"
        )
    for name, want in NTS_CHRONY_REQUIRED.items():
        got = seen.get(name, [])
        if got != [want]:
            shown = ", ".join(f"`{name} {v}`".replace(" `", "`") for v in got) or "nothing"
            errors.append(f"chrony-nts: needs `{name}{' ' + want if want else ''}` once, has {shown}")
    return errors


def summary(data: bytes, guest_mac: str, guest_ip: str, port: int = PORT) -> dict:
    """What the capture of the guest's NIC says about NTP:

    guest_seen: frames the guest sent from its MAC with its address, an ARP
      or IPv4 sender: proof its NIC was up on the link with that address,
      without which the check would prove nothing.
    to_guest: NTP packets (UDP to `port`) sent to the guest.
    from_guest: every NTP packet the guest sent (UDP to or from `port`), as
      "src:sport -> dst:dport".
    dhcp_asked: DHCP messages the guest sent from its MAC to the server's
      port, and dhcp_answered: the server's replies to its MAC or broadcast:
      its address came from a lease, not a static config.
    """
    mac = mac_bytes(guest_mac)
    seen, to_guest, from_guest = 0, 0, []
    asked, answered = 0, 0
    captured = frames(data)
    for frame in captured:
        f = classify(frame)
        if f is None:
            continue
        if f["src_mac"] == mac and guest_ip in (f.get("arp_sender_ip"), f.get("src_ip")):
            seen += 1
        if f.get("proto") != UDP or "dport" not in f:
            continue
        if f["src_mac"] == mac and (f["sport"], f["dport"]) == (DHCP_CLIENT, DHCP_SERVER):
            asked += 1
            continue
        if f["dst_mac"] in (mac, BROADCAST) and (f["sport"], f["dport"]) == (DHCP_SERVER, DHCP_CLIENT):
            answered += 1
            continue
        if f["src_mac"] == mac and port in (f["sport"], f["dport"]):
            from_guest.append(f"{f['src_ip']}:{f['sport']} -> {f['dst_ip']}:{f['dport']}")
        elif (f["dst_mac"] == mac or f["dst_ip"] == guest_ip) and f["dport"] == port:
            to_guest += 1
    return {"frames": len(captured), "guest_seen": seen, "to_guest": to_guest, "from_guest": from_guest,
            "dhcp_asked": asked, "dhcp_answered": answered}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    serve = sub.add_parser("serve", help="run the lying server until interrupted")
    serve.add_argument("--listen", default=f"127.0.0.1:{PORT}")
    serve.add_argument("--offset", type=float, default=OFFSET, help="seconds from the truth (default %(default)s)")
    serve.add_argument("--push", help="HOST:PORT to send a broadcast-mode packet to every second")
    serve.add_argument("--log", type=pathlib.Path)
    cap = sub.add_parser("capture", help="summarize a pcap of the guest's NIC")
    cap.add_argument("pcap", type=pathlib.Path)
    cap.add_argument("--guest-mac", required=True)
    cap.add_argument("--guest-ip", required=True)
    args = ap.parse_args()
    if args.cmd == "capture":
        print(json.dumps(summary(args.pcap.read_bytes(), args.guest_mac, args.guest_ip)))
        return 0
    server = RogueServer(address(args.listen), args.offset, address(args.push) if args.push else None, args.log)
    print("listening on %s:%d" % server.start(), flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    print(json.dumps({"requests": len(server.requests), "pushed": server.pushed}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
