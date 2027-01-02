#!/usr/bin/env python3
"""Localhost TCP port-forwarder into a NineLives dev-cluster guest VM.

  dev_forward.py --switch PATH --target-ip IP --local-ip GW [--vlan VID]
                 [--target-mac MAC] [--bind 127.0.0.1] PORT[:LOCAL_PORT] ...

Connects directly to dev_switch.py's Unix socket as a normal Ethernet port,
speaks 802.1Q VLAN (or untagged LAN) ARP + IPv4 + ICMP + TCP in userspace, and
forwards local TCP listeners on 127.0.0.1 to ports inside a guest VM (such as
OpenBao :8200, Forgejo :3000, PostgreSQL :5432, or Caddy :80).

Requires no root privileges, no kernel drivers, no image rebuilds, and no
cluster restart. Standard library only (Python 3.9+).
"""
from __future__ import annotations

import argparse
import collections
import dataclasses
import ipaddress
import json
import pathlib
import random
import selectors
import signal
import socket
import struct
import sys
import time
from typing import Iterable

HEAD = struct.Struct("!I")
ETHERNET = struct.Struct("!6s6sH")
VLAN_TAG = struct.Struct("!HH")
ARP_FMT = struct.Struct("!HHBBH6s4s6s4s")
IPV4_FMT = struct.Struct("!BBHHHBBH4s4s")
TCP_FMT = struct.Struct("!HHIIBBHHH")
ICMP_FMT = struct.Struct("!BBHHH")

ETH_IPV4, ETH_ARP, ETH_VLAN = 0x0800, 0x0806, 0x8100
PROTO_ICMP, PROTO_TCP = 1, 6
ARP_REQUEST, ARP_REPLY = 1, 2
BROADCAST_MAC = b"\xff" * 6
# Locally administered MAC distinct from dev_switch (02:00:4e:4c:00:01) and
# cluster machines (52:54:00:4e:4c:xx).
PROXY_MAC = bytes.fromhex("02004e4cff01")

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
MSS = 1440
RECV_WINDOW = 65535
INFLIGHT_MAX = 32768
FRAME_MAX = 65536
BASE_RTO = 0.4
MAX_RTO = 4.0
SYN_TIMEOUT = 8.0
FIN_TIMEOUT = 5.0
ARP_INTERVAL = 0.5

KNOWN_APP_PORTS: tuple[tuple[str, tuple[tuple[int, int, str], ...]], ...] = (
    ("openbao", ((8200, 8200, "http://127.0.0.1:8200/ui/"),)),
    ("vault", ((8200, 8200, "http://127.0.0.1:8200/ui/"),)),
    ("forgejo", ((3000, 3000, "http://127.0.0.1:3000/"),)),
    ("postgres", ((5432, 5432, "postgresql://postgres@127.0.0.1:5432/"),)),
    ("caddy", ((80, 8080, "http://127.0.0.1:8080/"), (2019, 2019, "http://127.0.0.1:2019/config/"))),
    ("debian", ((22, 2222, "ssh debian@127.0.0.1 -p 2222"),)),
    ("ubuntu", ((22, 2222, "ssh ubuntu@127.0.0.1 -p 2222"),)),
    ("fedora", ((22, 2222, "ssh fedora@127.0.0.1 -p 2222"),)),
)


def u32(n: int) -> int:
    return n & 0xFFFFFFFF


def seq_lt(a: int, b: int) -> bool:
    return ((a - b) & 0xFFFFFFFF) > 0x7FFFFFFF


def seq_le(a: int, b: int) -> bool:
    return a == b or seq_lt(a, b)


def seq_diff(a: int, b: int) -> int:
    d = (a - b) & 0xFFFFFFFF
    return d - 0x100000000 if d >= 0x80000000 else d


def checksum(data: bytes) -> int:
    """Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def parse_mac(text: str) -> bytes:
    parts = text.strip().split(":")
    if len(parts) != 6:
        raise ValueError(f"invalid MAC address: {text!r}")
    return bytes(int(p, 16) for p in parts)


def format_mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def parse_port_spec(spec: str) -> tuple[int, int]:
    """Parse REMOTE or REMOTE:LOCAL port spec -> (remote_port, local_port)."""
    if ":" in spec:
        a, b = spec.split(":", 1)
        remote, local = int(a), int(b)
    else:
        remote = local = int(spec)
    if not (1 <= remote <= 65535 and 1 <= local <= 65535):
        raise ValueError(f"port out of range: {spec!r}")
    return remote, local


def guess_app_ports(vm_name: str) -> list[tuple[int, int, str]]:
    """Default (remote_port, local_port, url_hint) list for known Library app VMs."""
    low = vm_name.lower()
    for needle, entries in KNOWN_APP_PORTS:
        if needle in low:
            return list(entries)
    return []


@dataclasses.dataclass(frozen=True)
class VmEndpoint:
    vm: str
    network: str
    kind: str
    vlan: int
    ip: str
    mac: str
    gateway: str
    subnet: str

    @property
    def wire_vlan(self) -> int | None:
        """802.1Q VLAN ID on dev_switch, or None for untagged LAN."""
        if self.kind == "lan" or self.vlan == 0:
            return None
        if 1 <= self.vlan <= 4094:
            return self.vlan
        return None

    @property
    def is_tunnel(self) -> bool:
        return self.kind == "private" and self.vlan >= 4096


def pick_local_ip(subnet_str: str, target_ip: str, gateway: str | None) -> str:
    """Choose a source IP on the guest's subnet for the synthetic proxy endpoint."""
    if gateway and gateway != target_ip:
        return gateway
    net = ipaddress.IPv4Network(subnet_str, strict=False)
    target = ipaddress.IPv4Address(target_ip)
    for host in net.hosts():
        if host != target:
            return str(host)
    raise ValueError(f"no free host address in {subnet_str} besides {target_ip}")


def _decode_bytes_field(val: object) -> str:
    """Decode a plain string or an `fx cat --json` bytes object (`{text, hex, len}`)."""
    if isinstance(val, str):
        return val
    if isinstance(val, dict):
        hex_str = val.get("hex")
        if isinstance(hex_str, str):
            try:
                return bytes.fromhex(hex_str).decode("utf-8", "replace")
            except ValueError:
                pass
        text = val.get("text")
        if isinstance(text, str):
            return text
    return ""


def parse_ipam_records(records: Iterable[dict], vm_name: str) -> VmEndpoint:
    """Fold `fx cat /proc/ipam --json` records to resolve VM IP, MAC, and network."""
    networks: dict[str, dict] = {}
    leases: dict[tuple[str, str], dict] = {}
    for rec in records:
        if not isinstance(rec, dict):
            continue
        key = _decode_bytes_field(rec.get("key"))
        if not key:
            continue
        text = _decode_bytes_field(rec.get("payload"))
        if not text:
            if key.startswith("network/"):
                networks.pop(key[len("network/"):], None)
            elif key.startswith("lease/"):
                parts = key.split("/", 2)
                if len(parts) == 3:
                    leases.pop((parts[1], parts[2]), None)
            continue
        try:
            body = json.loads(text)
        except json.JSONDecodeError:
            continue
        if not isinstance(body, dict):
            continue
        if key.startswith("network/"):
            networks[key[len("network/"):]] = body
        elif key.startswith("lease/"):
            parts = key.split("/", 2)
            if len(parts) == 3:
                leases[(parts[1], parts[2])] = body

    vm_leases = [
        (card, lease)
        for (v, card), lease in sorted(leases.items())
        if v == vm_name and lease.get("address") and not lease.get("refused")
    ]
    if not vm_leases:
        raise ValueError(
            f"VM {vm_name!r} has no IPAM lease yet (attach a VLAN network in Mission Control or `fx vm create --network ...`)"
        )
    # Prefer a VLAN or LAN network over a private tunnel if the VM has multiple NICs.
    chosen: VmEndpoint | None = None
    for _card, lease in vm_leases:
        net_name = str(lease.get("network", ""))
        net = networks.get(net_name)
        if not net:
            continue
        vlan = int(net.get("vlan", 0))
        kind = str(net.get("kind", "private"))
        subnet = str(net.get("subnet", ""))
        gw = pick_local_ip(subnet, str(lease["address"]), net.get("gateway"))
        ep = VmEndpoint(
            vm=vm_name,
            network=net_name,
            kind=kind,
            vlan=vlan,
            ip=str(lease["address"]),
            mac=str(lease.get("mac", "")),
            gateway=gw,
            subnet=subnet,
        )
        if chosen is None or (chosen.is_tunnel and not ep.is_tunnel):
            chosen = ep
    if chosen is None:
        raise ValueError(f"network record for VM {vm_name!r} not found in ipam output")
    return chosen


def wrap_eth(dst: bytes, src: bytes, ethertype: int, payload: bytes, vlan: int | None) -> bytes:
    if vlan is not None:
        frame = ETHERNET.pack(dst, src, ETH_VLAN) + VLAN_TAG.pack(vlan & 0x0FFF, ethertype) + payload
    else:
        frame = ETHERNET.pack(dst, src, ethertype) + payload
    if len(frame) < 60:
        frame += b"\0" * (60 - len(frame))
    return frame


def unwrap_eth(frame: bytes, expected_vlan: int | None) -> tuple[bytes, bytes, int, bytes] | None:
    if len(frame) < ETHERNET.size:
        return None
    dst, src, etype = ETHERNET.unpack_from(frame, 0)
    off = ETHERNET.size
    if etype == ETH_VLAN:
        if len(frame) < off + VLAN_TAG.size:
            return None
        tci, etype = VLAN_TAG.unpack_from(frame, off)
        vid = tci & 0x0FFF
        if expected_vlan is None or vid != expected_vlan:
            return None
        off += VLAN_TAG.size
    elif expected_vlan is not None:
        return None
    return dst, src, etype, frame[off:]


def build_arp(op: int, sha: bytes, spa: bytes, tha: bytes, tpa: bytes) -> bytes:
    return ARP_FMT.pack(1, ETH_IPV4, 6, 4, op, sha, spa, tha, tpa)


def build_ipv4(proto: int, src: bytes, dst: bytes, payload: bytes, ident: int = 0) -> bytes:
    total = 20 + len(payload)
    hdr = IPV4_FMT.pack(0x45, 0, total, ident & 0xFFFF, 0x4000, 64, proto, 0, src, dst)
    csum = checksum(hdr)
    return hdr[:10] + struct.pack("!H", csum) + hdr[12:] + payload


def build_tcp(
    src_ip: bytes,
    dst_ip: bytes,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    window: int,
    payload: bytes = b"",
    options: bytes = b"",
) -> bytes:
    if len(options) % 4:
        options += b"\0" * (4 - (len(options) % 4))
    data_offset = (20 + len(options)) // 4
    hdr = TCP_FMT.pack(
        sport,
        dport,
        u32(seq),
        u32(ack),
        data_offset << 4,
        flags,
        max(0, min(65535, window)),
        0,
        0,
    )
    seg = hdr + options + payload
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, PROTO_TCP, len(seg))
    csum = checksum(pseudo + seg)
    return seg[:16] + struct.pack("!H", csum) + seg[18:]


@dataclasses.dataclass
class SentSeg:
    seq: int
    flags: int
    payload: bytes
    sent_at: float
    rto: float
    retries: int = 0

    @property
    def seq_len(self) -> int:
        return len(self.payload) + (1 if self.flags & SYN else 0) + (1 if self.flags & FIN else 0)


class TcpConn:
    """One forwarded TCP connection between a local socket and (target_ip, remote_port)."""

    def __init__(self, local_sock: socket.socket, sport: int, dport: int, now: float):
        self.sock = local_sock
        self.sport = sport
        self.dport = dport
        self.state = "SYN_SENT"
        self.iss = random.randint(100_000, 0x7FFFFFFF)
        self.snd_una = self.iss
        self.snd_nxt = self.iss
        self.peer_wnd = 16384
        self.peer_mss = MSS
        self.rcv_nxt = 0
        self.local_eof = False
        self.peer_fin = False
        self.to_local = bytearray()
        self.from_local = bytearray()
        self.ooo: dict[int, bytes] = {}
        self.unacked: collections.deque[SentSeg] = collections.deque()
        self.created_at = now
        self.closing_at: float | None = None
        self.closed = False

    def recv_window(self) -> int:
        return max(0, RECV_WINDOW - len(self.to_local))

    def inflight(self) -> int:
        return max(0, seq_diff(self.snd_nxt, self.snd_una))


class SwitchForwarder:
    """Userspace ARP/IPv4/ICMP/TCP forwarder attached to dev_switch.sock."""

    def __init__(
        self,
        switch_path: pathlib.Path,
        target_ip: str,
        local_ip: str,
        ports: list[tuple[int, int]],
        *,
        vlan: int | None = None,
        target_mac: bytes | None = None,
        bind: str = "127.0.0.1",
        proxy_mac: bytes = PROXY_MAC,
    ):
        self.switch_path = switch_path
        self.target_ip_str = target_ip
        self.target_ip = ipaddress.IPv4Address(target_ip).packed
        self.local_ip_str = local_ip
        self.local_ip = ipaddress.IPv4Address(local_ip).packed
        self.vlan = vlan
        self.target_mac = target_mac
        self.proxy_mac = proxy_mac
        self.bind = bind
        self.ports = ports

        self.selector = selectors.DefaultSelector()
        self.switch_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.switch_sock.connect(str(switch_path))
        self.switch_sock.setblocking(False)
        self.switch_in = bytearray()
        self.switch_out: collections.deque[bytes] = collections.deque()
        self.selector.register(self.switch_sock, selectors.EVENT_READ, data=("switch", None))

        self.listeners: list[tuple[socket.socket, int, int]] = []
        for remote_port, local_port in ports:
            ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.bind((bind, local_port))
            ls.listen(64)
            ls.setblocking(False)
            bound_port = ls.getsockname()[1]
            self.listeners.append((ls, remote_port, bound_port))
            self.selector.register(ls, selectors.EVENT_READ, data=("listen", remote_port))

        self.conns_by_port: dict[int, TcpConn] = {}
        self.conns_by_sock: dict[socket.socket, TcpConn] = {}
        self.next_sport = random.randint(40000, 55000)
        self.ip_id = random.randint(1, 60000)
        self.pending_frames: collections.deque[tuple[int, bytes]] = collections.deque()
        self.last_arp = 0.0
        self.stopping = False
        self.verbose = False
        self.rx_total_frames = 0
        self.rx_vlan_frames = 0
        self.arp_resolved = False
        # Proactively send an ARP request on startup so dev_switch learns our MAC
        # and we can verify L2/VLAN reachability to the guest immediately.
        self._send_arp_request(time.monotonic())

    def bound_ports(self) -> list[tuple[int, int]]:
        """List of (remote_port, actual_local_port) for bound listeners."""
        return [(r, l) for _, r, l in self.listeners]

    def stop(self, *_) -> None:
        self.stopping = True

    def close(self) -> None:
        for conn in list(self.conns_by_port.values()):
            self._drop_conn(conn, send_rst=False)
        for ls, _, _ in self.listeners:
            try:
                self.selector.unregister(ls)
            except Exception:
                pass
            ls.close()
        try:
            self.selector.unregister(self.switch_sock)
        except Exception:
            pass
        self.switch_sock.close()
        self.selector.close()

    def _alloc_sport(self) -> int:
        for _ in range(20000):
            p = self.next_sport
            self.next_sport = 40000 if self.next_sport >= 60000 else self.next_sport + 1
            if p not in self.conns_by_port:
                return p
        raise RuntimeError("no free ephemeral ports")

    def _queue_frame(self, frame: bytes) -> None:
        self.switch_out.append(HEAD.pack(len(frame)) + frame)
        self._update_switch_events()

    def _update_switch_events(self) -> None:
        want = selectors.EVENT_READ | (selectors.EVENT_WRITE if self.switch_out else 0)
        try:
            key = self.selector.get_key(self.switch_sock)
            if key.events != want:
                self.selector.modify(self.switch_sock, want, data=key.data)
        except KeyError:
            pass

    def _update_conn_events(self, conn: TcpConn) -> None:
        if conn.closed:
            return
        want = 0
        if not conn.local_eof and conn.state == "ESTABLISHED" and len(conn.from_local) < INFLIGHT_MAX:
            want |= selectors.EVENT_READ
        if conn.to_local:
            want |= selectors.EVENT_WRITE
        try:
            key = self.selector.get_key(conn.sock)
        except KeyError:
            key = None
        if want == 0:
            if key is not None:
                self.selector.unregister(conn.sock)
        elif key is None:
            self.selector.register(conn.sock, want, data=("conn", conn))
        elif key.events != want:
            self.selector.modify(conn.sock, want, data=key.data)

    def _send_arp_request(self, now: float) -> None:
        if now - self.last_arp < ARP_INTERVAL:
            return
        self.last_arp = now
        arp = build_arp(ARP_REQUEST, self.proxy_mac, self.local_ip, b"\0" * 6, self.target_ip)
        self._queue_frame(wrap_eth(BROADCAST_MAC, self.proxy_mac, ETH_ARP, arp, self.vlan))

    def _send_ip(self, proto: int, payload: bytes, now: float) -> None:
        self.ip_id = (self.ip_id + 1) & 0xFFFF
        pkt = build_ipv4(proto, self.local_ip, self.target_ip, payload, self.ip_id)
        if self.target_mac is None:
            if len(self.pending_frames) < 128:
                self.pending_frames.append((ETH_IPV4, pkt))
            self._send_arp_request(now)
            return
        self._queue_frame(wrap_eth(self.target_mac, self.proxy_mac, ETH_IPV4, pkt, self.vlan))

    def _flush_pending_arp(self) -> None:
        if self.target_mac is None:
            return
        while self.pending_frames:
            etype, payload = self.pending_frames.popleft()
            self._queue_frame(wrap_eth(self.target_mac, self.proxy_mac, etype, payload, self.vlan))

    def _send_tcp_raw(
        self,
        sport: int,
        dport: int,
        seq: int,
        ack: int,
        flags: int,
        window: int,
        payload: bytes,
        now: float,
        options: bytes = b"",
    ) -> None:
        seg = build_tcp(
            self.local_ip,
            self.target_ip,
            sport,
            dport,
            seq,
            ack,
            flags,
            window,
            payload,
            options,
        )
        self._send_ip(PROTO_TCP, seg, now)

    def _send_segment(
        self,
        conn: TcpConn,
        flags: int,
        payload: bytes,
        now: float,
        options: bytes = b"",
        track: bool = True,
    ) -> None:
        seq = conn.snd_nxt
        self._send_tcp_raw(
            conn.sport,
            conn.dport,
            seq,
            conn.rcv_nxt if (flags & ACK) else 0,
            flags,
            conn.recv_window(),
            payload,
            now,
            options=options,
        )
        seg = SentSeg(seq=seq, flags=flags, payload=payload, sent_at=now, rto=BASE_RTO)
        if seg.seq_len > 0:
            conn.snd_nxt = u32(conn.snd_nxt + seg.seq_len)
            if track:
                conn.unacked.append(seg)

    def _accept_local(self, ls: socket.socket, remote_port: int, now: float) -> None:
        while True:
            try:
                client, _ = ls.accept()
            except BlockingIOError:
                return
            client.setblocking(False)
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sport = self._alloc_sport()
            conn = TcpConn(client, sport, remote_port, now)
            self.conns_by_port[sport] = conn
            self.conns_by_sock[client] = conn
            mss_opt = struct.pack("!BBH", 2, 4, MSS)
            self._send_segment(conn, SYN, b"", now, options=mss_opt, track=True)

    def _drop_conn(self, conn: TcpConn, *, send_rst: bool = False, now: float = 0.0) -> None:
        if conn.closed:
            return
        conn.closed = True
        if send_rst and conn.state != "SYN_SENT":
            self._send_tcp_raw(
                conn.sport,
                conn.dport,
                conn.snd_nxt,
                conn.rcv_nxt,
                RST | ACK,
                0,
                b"",
                now or time.monotonic(),
            )
        self.conns_by_port.pop(conn.sport, None)
        self.conns_by_sock.pop(conn.sock, None)
        try:
            self.selector.unregister(conn.sock)
        except Exception:
            pass
        try:
            conn.sock.close()
        except OSError:
            pass

    def _pump_tx(self, conn: TcpConn, now: float) -> None:
        if conn.closed or conn.state != "ESTABLISHED":
            return
        limit = min(conn.peer_wnd, INFLIGHT_MAX)
        while conn.from_local:
            room = limit - conn.inflight()
            if room <= 0:
                break
            chunk_len = min(len(conn.from_local), conn.peer_mss, room)
            chunk = bytes(conn.from_local[:chunk_len])
            del conn.from_local[:chunk_len]
            self._send_segment(conn, PSH | ACK, chunk, now, track=True)
        if conn.local_eof and not conn.from_local and conn.state == "ESTABLISHED":
            conn.state = "FIN_WAIT_1"
            conn.closing_at = now
            self._send_segment(conn, FIN | ACK, b"", now, track=True)
        self._update_conn_events(conn)

    def _read_local(self, conn: TcpConn, now: float) -> None:
        try:
            data = conn.sock.recv(16384)
        except BlockingIOError:
            return
        except OSError:
            self._drop_conn(conn, send_rst=True, now=now)
            return
        if not data:
            conn.local_eof = True
        else:
            conn.from_local += data
        self._pump_tx(conn, now)

    def _write_local(self, conn: TcpConn, now: float) -> None:
        if not conn.to_local:
            self._update_conn_events(conn)
            return
        old_wnd = conn.recv_window()
        try:
            sent = conn.sock.send(conn.to_local)
        except BlockingIOError:
            return
        except OSError:
            self._drop_conn(conn, send_rst=True, now=now)
            return
        del conn.to_local[:sent]
        if not conn.to_local and conn.peer_fin:
            try:
                conn.sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            if conn.state in ("CLOSING", "LAST_ACK", "TIME_WAIT"):
                self._drop_conn(conn, send_rst=False)
                return
        if old_wnd < MSS and conn.recv_window() >= MSS and conn.state in ("ESTABLISHED", "FIN_WAIT_1", "FIN_WAIT_2"):
            self._send_segment(conn, ACK, b"", now, track=False)
        self._update_conn_events(conn)

    def _flush_switch(self) -> None:
        while self.switch_out:
            try:
                sent = self.switch_sock.send(self.switch_out[0])
            except BlockingIOError:
                break
            except OSError:
                self.stopping = True
                return
            if sent < len(self.switch_out[0]):
                self.switch_out[0] = self.switch_out[0][sent:]
                break
            self.switch_out.popleft()
        self._update_switch_events()

    def _read_switch(self, now: float) -> None:
        try:
            data = self.switch_sock.recv(1 << 18)
        except BlockingIOError:
            return
        except OSError:
            self.stopping = True
            return
        if not data:
            self.stopping = True
            return
        self.switch_in += data
        off = 0
        while len(self.switch_in) - off >= HEAD.size:
            length = HEAD.unpack_from(self.switch_in, off)[0]
            if not ETHERNET.size <= length <= FRAME_MAX:
                self.stopping = True
                return
            if len(self.switch_in) - off < HEAD.size + length:
                break
            frame = bytes(self.switch_in[off + HEAD.size : off + HEAD.size + length])
            off += HEAD.size + length
            self._handle_frame(frame, now)
        del self.switch_in[:off]

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(f"[forward] {msg}", file=sys.stderr, flush=True)

    def _handle_frame(self, frame: bytes, now: float) -> None:
        self.rx_total_frames += 1
        parsed = unwrap_eth(frame, self.vlan)
        if parsed is None:
            return
        self.rx_vlan_frames += 1
        dst, src, etype, payload = parsed
        if src == self.proxy_mac:
            return
        if dst not in (self.proxy_mac, BROADCAST_MAC):
            return
        if etype == ETH_ARP:
            self._handle_arp(payload)
        elif etype == ETH_IPV4:
            self._handle_ipv4(src, payload, now)

    def _handle_arp(self, payload: bytes) -> None:
        if len(payload) < ARP_FMT.size:
            return
        htype, ptype, hlen, plen, op, sha, spa, _tha, tpa = ARP_FMT.unpack_from(payload, 0)
        if htype != 1 or ptype != ETH_IPV4 or hlen != 6 or plen != 4:
            return
        if spa == self.target_ip:
            if not self.arp_resolved or self.target_mac != sha:
                self.arp_resolved = True
                mac_s = ":".join(f"{b:02x}" for b in sha)
                self._log(f"ARP resolved {self.target_ip_str} -> {mac_s}")
            self.target_mac = sha
            self._flush_pending_arp()
        if op == ARP_REQUEST and tpa == self.local_ip:
            reply = build_arp(ARP_REPLY, self.proxy_mac, self.local_ip, sha, spa)
            self._queue_frame(wrap_eth(sha, self.proxy_mac, ETH_ARP, reply, self.vlan))

    def _handle_ipv4(self, src_mac: bytes, payload: bytes, now: float) -> None:
        if len(payload) < 20:
            return
        ver_ihl, _tos, total_len, _ident, frag, _ttl, proto, _csum, src_ip, dst_ip = IPV4_FMT.unpack_from(payload, 0)
        if ver_ihl >> 4 != 4:
            return
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20 or total_len < ihl or len(payload) < total_len:
            return
        if frag & 0x3FFF:
            return  # ignore fragmented packets
        if dst_ip != self.local_ip or src_ip != self.target_ip:
            return
        if self.target_mac is None:
            self.target_mac = src_mac
            self._flush_pending_arp()
        body = payload[ihl:total_len]
        if proto == PROTO_ICMP:
            self._handle_icmp(body, now)
        elif proto == PROTO_TCP:
            self._handle_tcp(body, now)

    def _handle_icmp(self, body: bytes, now: float) -> None:
        if len(body) < ICMP_FMT.size:
            return
        itype, code, _csum, ident, seq = ICMP_FMT.unpack_from(body, 0)
        if itype == 8 and code == 0:
            reply = ICMP_FMT.pack(0, 0, 0, ident, seq) + body[ICMP_FMT.size :]
            csum = checksum(reply)
            reply = reply[:2] + struct.pack("!H", csum) + reply[4:]
            self._send_ip(PROTO_ICMP, reply, now)

    def _handle_tcp(self, seg: bytes, now: float) -> None:
        if len(seg) < 20:
            return
        sport, dport, seq, ack, off_res, flags, window, _csum, _urg = TCP_FMT.unpack_from(seg, 0)
        hdr_len = (off_res >> 4) * 4
        if hdr_len < 20 or len(seg) < hdr_len:
            return
        opts = seg[20:hdr_len]
        data = seg[hdr_len:]
        conn = self.conns_by_port.get(dport)
        if conn is None or conn.dport != sport:
            if not (flags & RST):
                self._send_tcp_raw(dport, sport, ack if (flags & ACK) else 0, u32(seq + len(data) + (1 if flags & (SYN | FIN) else 0)), RST | (0 if flags & ACK else ACK), 0, b"", now)
            return

        if flags & RST:
            if conn.state == "SYN_SENT":
                self._log(
                    f"TCP RST from {self.target_ip_str}:{conn.dport} "
                    f"(guest is reachable, but nothing is listening on port {conn.dport})"
                )
            self._drop_conn(conn, send_rst=False)
            return

        if conn.state == "SYN_SENT":
            if (flags & (SYN | ACK)) == (SYN | ACK) and ack == conn.snd_nxt:
                conn.snd_una = ack
                conn.unacked.clear()
                conn.rcv_nxt = u32(seq + 1)
                conn.peer_wnd = max(window, MSS)
                conn.peer_mss = _parse_mss(opts, MSS)
                conn.state = "ESTABLISHED"
                self._log(f"TCP ESTABLISHED {self.target_ip_str}:{conn.dport}")
                self._send_segment(conn, ACK, b"", now, track=False)
                self._update_conn_events(conn)
            return

        if flags & ACK:
            if seq_lt(conn.snd_una, ack) and seq_le(ack, conn.snd_nxt):
                conn.snd_una = ack
                while conn.unacked:
                    head = conn.unacked[0]
                    if seq_le(u32(head.seq + head.seq_len), ack):
                        conn.unacked.popleft()
                    else:
                        break
            conn.peer_wnd = window
            if conn.state == "FIN_WAIT_1" and conn.snd_una == conn.snd_nxt:
                conn.state = "FIN_WAIT_2"
            elif conn.state in ("CLOSING", "LAST_ACK") and conn.snd_una == conn.snd_nxt:
                if not conn.to_local:
                    self._drop_conn(conn, send_rst=False)
                    return

        need_ack = False
        if data:
            need_ack = True
            diff = seq_diff(seq, conn.rcv_nxt)
            if diff <= 0:
                overlap = -diff
                if overlap < len(data):
                    conn.to_local += data[overlap:]
                    conn.rcv_nxt = u32(conn.rcv_nxt + len(data) - overlap)
                    self._drain_ooo(conn)
            elif len(conn.ooo) < 64:
                conn.ooo[seq] = data

        if (flags & FIN) and seq_diff(u32(seq + len(data)), conn.rcv_nxt) == 0:
            conn.rcv_nxt = u32(conn.rcv_nxt + 1)
            conn.peer_fin = True
            need_ack = True
            if not conn.to_local:
                try:
                    conn.sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            if conn.state == "ESTABLISHED":
                conn.state = "CLOSE_WAIT"
                if not conn.local_eof:
                    conn.local_eof = True
                if not conn.from_local:
                    conn.state = "LAST_ACK"
                    conn.closing_at = now
                    self._send_segment(conn, FIN | ACK, b"", now, track=True)
                    need_ack = False
            elif conn.state == "FIN_WAIT_1":
                conn.state = "CLOSING"
                conn.closing_at = now
            elif conn.state == "FIN_WAIT_2":
                conn.state = "TIME_WAIT"
                conn.closing_at = now

        if need_ack and not conn.closed:
            self._send_segment(conn, ACK, b"", now, track=False)
        if not conn.closed:
            self._pump_tx(conn, now)
            self._update_conn_events(conn)

    def _drain_ooo(self, conn: TcpConn) -> None:
        while True:
            progressed = False
            for s in sorted(list(conn.ooo)):
                chunk = conn.ooo[s]
                diff = seq_diff(s, conn.rcv_nxt)
                if diff <= 0:
                    del conn.ooo[s]
                    overlap = -diff
                    if overlap < len(chunk):
                        conn.to_local += chunk[overlap:]
                        conn.rcv_nxt = u32(conn.rcv_nxt + len(chunk) - overlap)
                        progressed = True
            if not progressed:
                break

    def _tick(self, now: float) -> None:
        if self.pending_frames and self.target_mac is None:
            self._send_arp_request(now)
        for conn in list(self.conns_by_port.values()):
            if conn.closed:
                continue
            if conn.state == "SYN_SENT" and now - conn.created_at > SYN_TIMEOUT:
                self._log(
                    f"TCP SYN timeout to {self.target_ip_str}:{conn.dport} "
                    f"(arp_resolved={self.arp_resolved}, rx_total_frames={self.rx_total_frames}, "
                    f"rx_vlan_frames={self.rx_vlan_frames})"
                )
                self._drop_conn(conn, send_rst=False)
                continue
            if conn.closing_at is not None and now - conn.closing_at > FIN_TIMEOUT:
                self._drop_conn(conn, send_rst=False)
                continue
            if conn.unacked:
                head = conn.unacked[0]
                if now - head.sent_at >= head.rto:
                    if head.retries >= 6:
                        self._drop_conn(conn, send_rst=True, now=now)
                        continue
                    head.retries += 1
                    head.sent_at = now
                    head.rto = min(MAX_RTO, head.rto * 2)
                    opts = struct.pack("!BBH", 2, 4, MSS) if (head.flags & SYN) else b""
                    self._send_tcp_raw(
                        conn.sport,
                        conn.dport,
                        head.seq,
                        conn.rcv_nxt if (head.flags & ACK) else 0,
                        head.flags,
                        conn.recv_window(),
                        head.payload,
                        now,
                        options=opts,
                    )

    def step(self, timeout: float = 0.1) -> None:
        now = time.monotonic()
        for key, events in self.selector.select(timeout=timeout):
            kind, arg = key.data
            now = time.monotonic()
            if kind == "switch":
                if events & selectors.EVENT_WRITE:
                    self._flush_switch()
                if events & selectors.EVENT_READ and not self.stopping:
                    self._read_switch(now)
            elif kind == "listen":
                self._accept_local(key.fileobj, arg, now)
            elif kind == "conn":
                conn: TcpConn = arg
                if events & selectors.EVENT_WRITE and not conn.closed:
                    self._write_local(conn, now)
                if events & selectors.EVENT_READ and not conn.closed:
                    self._read_local(conn, now)
        self._tick(time.monotonic())

    def run(self) -> None:
        while not self.stopping:
            self.step(timeout=0.1)


def _parse_mss(opts: bytes, default: int) -> int:
    i = 0
    while i < len(opts):
        kind = opts[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if i + 1 >= len(opts):
            break
        length = opts[i + 1]
        if length < 2 or i + length > len(opts):
            break
        if kind == 2 and length == 4:
            return max(536, min(MSS, struct.unpack_from("!H", opts, i + 2)[0]))
        i += length
    return default


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--switch", type=pathlib.Path, required=True, help="path to dev_switch.sock")
    ap.add_argument("--target-ip", required=True, help="guest VM IPv4 address")
    ap.add_argument("--local-ip", required=True, help="source IPv4 address on the guest subnet (usually gateway)")
    ap.add_argument("--vlan", type=int, default=None, help="802.1Q VLAN ID (omit for untagged LAN)")
    ap.add_argument("--target-mac", default=None, help="guest VM MAC address (resolved via ARP if omitted)")
    ap.add_argument("--bind", default="127.0.0.1", help="local bind address (default: 127.0.0.1)")
    ap.add_argument("ports", nargs="+", metavar="REMOTE[:LOCAL]", help="guest TCP port(s) to forward")
    args = ap.parse_args(argv)

    port_pairs = [parse_port_spec(p) for p in args.ports]
    mac = parse_mac(args.target_mac) if args.target_mac else None
    fwd = SwitchForwarder(
        args.switch,
        args.target_ip,
        args.local_ip,
        port_pairs,
        vlan=args.vlan,
        target_mac=mac,
        bind=args.bind,
    )
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, fwd.stop)
    try:
        fwd.run()
    finally:
        fwd.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
