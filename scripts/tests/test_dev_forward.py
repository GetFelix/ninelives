"""Unit and end-to-end tests for scripts/dev_forward.py."""
from __future__ import annotations

import ipaddress
import json
import pathlib
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import dev_forward as fwd  # noqa: E402
import dev_switch as sw  # noqa: E402


class MockGuestTcp:
    """Minimal guest TCP responder attached to dev_switch.sock on a VLAN."""

    def __init__(self, switch_path: pathlib.Path, ip: str, mac: bytes, vlan: int | None, responder):
        self.ip = ipaddress.IPv4Address(ip).packed
        self.mac = mac
        self.vlan = vlan
        self.responder = responder
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(str(switch_path))
        self.sock.settimeout(0.05)
        self.buf = bytearray()
        self.conns: dict[tuple[bytes, int, int], dict] = {}
        self.stopping = False
        self.arp_queries_seen = 0
        self.icmp_replies_seen = 0
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _send(self, frame: bytes) -> None:
        self.sock.sendall(fwd.HEAD.pack(len(frame)) + frame)

    def send_icmp_echo(self, dst_ip: str, dst_mac: bytes) -> None:
        pkt = fwd.ICMP_FMT.pack(8, 0, 0, 42, 1) + b"ping"
        csum = fwd.checksum(pkt)
        pkt = pkt[:2] + struct.pack("!H", csum) + pkt[4:]
        ip = fwd.build_ipv4(fwd.PROTO_ICMP, self.ip, ipaddress.IPv4Address(dst_ip).packed, pkt, 1)
        self._send(fwd.wrap_eth(dst_mac, self.mac, fwd.ETH_IPV4, ip, self.vlan))

    def _run(self) -> None:
        while not self.stopping:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                return
            if not chunk:
                return
            self.buf += chunk
            off = 0
            while len(self.buf) - off >= fwd.HEAD.size:
                length = fwd.HEAD.unpack_from(self.buf, off)[0]
                if len(self.buf) - off < fwd.HEAD.size + length:
                    break
                frame = bytes(self.buf[off + fwd.HEAD.size : off + fwd.HEAD.size + length])
                off += fwd.HEAD.size + length
                self._on_frame(frame)
            del self.buf[:off]

    def _on_frame(self, frame: bytes) -> None:
        parsed = fwd.unwrap_eth(frame, self.vlan)
        if parsed is None:
            return
        dst, src, etype, payload = parsed
        if src == self.mac or dst not in (self.mac, fwd.BROADCAST_MAC):
            return
        if etype == fwd.ETH_ARP:
            _, _, _, _, op, sha, spa, _, tpa = fwd.ARP_FMT.unpack_from(payload, 0)
            if op == fwd.ARP_REQUEST and tpa == self.ip:
                self.arp_queries_seen += 1
                reply = fwd.build_arp(fwd.ARP_REPLY, self.mac, self.ip, sha, spa)
                self._send(fwd.wrap_eth(sha, self.mac, fwd.ETH_ARP, reply, self.vlan))
            return
        if etype != fwd.ETH_IPV4:
            return
        ver_ihl, _, total_len, _, _, _, proto, _, src_ip, dst_ip = fwd.IPV4_FMT.unpack_from(payload, 0)
        if dst_ip != self.ip:
            return
        ihl = (ver_ihl & 0x0F) * 4
        body = payload[ihl:total_len]
        if proto == fwd.PROTO_ICMP:
            if body[0] == 0:
                self.icmp_replies_seen += 1
            return
        if proto != fwd.PROTO_TCP:
            return
        sport, dport, seq, ack, off_res, flags, _wnd, _, _ = fwd.TCP_FMT.unpack_from(body, 0)
        hdr_len = (off_res >> 4) * 4
        data = body[hdr_len:]
        key = (src_ip, sport, dport)
        if flags & fwd.SYN:
            c = {"seq": 5000, "ack": fwd.u32(seq + 1), "src_mac": src, "rx": bytearray()}
            self.conns[key] = c
            seg = fwd.build_tcp(self.ip, src_ip, dport, sport, c["seq"], c["ack"], fwd.SYN | fwd.ACK, 65535)
            c["seq"] = fwd.u32(c["seq"] + 1)
            self._send(fwd.wrap_eth(src, self.mac, fwd.ETH_IPV4, fwd.build_ipv4(fwd.PROTO_TCP, self.ip, src_ip, seg, 1), self.vlan))
            return
        c = self.conns.get(key)
        if c is None:
            return
        if data:
            c["ack"] = fwd.u32(seq + len(data))
            c["rx"] += data
            resp = self.responder(dport, bytes(c["rx"]))
            if resp is not None:
                c["rx"].clear()
                # Segment response into 1400-byte chunks to exercise multi-segment reassembly.
                for i in range(0, len(resp), 1400):
                    part = resp[i : i + 1400]
                    seg = fwd.build_tcp(self.ip, src_ip, dport, sport, c["seq"], c["ack"], fwd.PSH | fwd.ACK, 65535, part)
                    c["seq"] = fwd.u32(c["seq"] + len(part))
                    self._send(fwd.wrap_eth(src, self.mac, fwd.ETH_IPV4, fwd.build_ipv4(fwd.PROTO_TCP, self.ip, src_ip, seg, 2), self.vlan))
                seg = fwd.build_tcp(self.ip, src_ip, dport, sport, c["seq"], c["ack"], fwd.FIN | fwd.ACK, 65535)
                c["seq"] = fwd.u32(c["seq"] + 1)
                self._send(fwd.wrap_eth(src, self.mac, fwd.ETH_IPV4, fwd.build_ipv4(fwd.PROTO_TCP, self.ip, src_ip, seg, 3), self.vlan))
        elif flags & fwd.FIN:
            c["ack"] = fwd.u32(seq + 1)
            seg = fwd.build_tcp(self.ip, src_ip, dport, sport, c["seq"], c["ack"], fwd.ACK, 65535)
            self._send(fwd.wrap_eth(src, self.mac, fwd.ETH_IPV4, fwd.build_ipv4(fwd.PROTO_TCP, self.ip, src_ip, seg, 4), self.vlan))

    def close(self) -> None:
        self.stopping = True
        self.sock.close()
        self.thread.join(timeout=2)


class TestDevForward(unittest.TestCase):
    def test_parse_port_spec_and_app_guess(self):
        self.assertEqual(fwd.parse_port_spec("8200"), (8200, 8200))
        self.assertEqual(fwd.parse_port_spec("80:8080"), (80, 8080))
        with self.assertRaises(ValueError):
            fwd.parse_port_spec("70000")
        self.assertEqual(fwd.guess_app_ports("openbao-vault")[0][:2], (8200, 8200))
        self.assertEqual(fwd.guess_app_ports("repo-forgejo")[0][:2], (3000, 3000))
        self.assertEqual(fwd.guess_app_ports("db-postgres")[0][:2], (5432, 5432))
        self.assertEqual(fwd.guess_app_ports("debian-vm")[0][:2], (22, 2222))
        self.assertEqual(fwd.guess_app_ports("ubuntu-vm")[0][:2], (22, 2222))
        self.assertEqual(fwd.guess_app_ports("fedora-vm")[0][:2], (22, 2222))
        self.assertEqual(fwd.guess_app_ports("custom-box"), [])

    def test_parse_ipam_records_vlan_lan_and_tunnel(self):
        records = [
            {"key": "network/priv", "payload": {"text": json.dumps({
                "format": 1, "kind": "private", "vlan": 4096, "subnet": "10.30.0.0/24",
                "gateway": "10.30.0.1", "pool": ["10.30.0.10", "10.30.0.50"],
            })}},
            {"key": "network/app-net", "payload": {"text": json.dumps({
                "format": 1, "kind": "private", "vlan": 120, "subnet": "10.20.0.0/24",
                "gateway": "10.20.0.1", "pool": ["10.20.0.10", "10.20.0.50"],
            })}},
            {"key": "lease/openbao-vault/0", "payload": {"text": json.dumps({
                "format": 1, "network": "priv", "address": "10.30.0.10", "mac": "02:4e:00:00:00:01",
            })}},
            {"key": "lease/openbao-vault/1", "payload": {"text": json.dumps({
                "format": 1, "network": "app-net", "address": "10.20.0.10", "mac": "02:4e:00:00:00:00",
            })}},
            {"key": "lease/tunnel-only/0", "payload": {"text": json.dumps({
                "format": 1, "network": "priv", "address": "10.30.0.11", "mac": "02:4e:00:00:00:02",
            })}},
        ]
        # Prefers the VLAN NIC over the private tunnel NIC.
        ep = fwd.parse_ipam_records(records, "openbao-vault")
        self.assertEqual(ep.network, "app-net")
        self.assertEqual(ep.ip, "10.20.0.10")
        self.assertEqual(ep.wire_vlan, 120)
        self.assertEqual(ep.gateway, "10.20.0.1")
        self.assertFalse(ep.is_tunnel)

        # Flags tunnel-only VMs cleanly.
        tun = fwd.parse_ipam_records(records, "tunnel-only")
        self.assertTrue(tun.is_tunnel)

        # Real `fx cat /proc/ipam --json` encodes both `key` and `payload` as {text, hex, len}.
        def bjson(s: str) -> dict:
            raw = s.encode("utf-8")
            return {"text": s, "hex": raw.hex(), "len": len(raw)}

        fx_records = [
            {
                "kind": "output",
                "name": "out",
                "key": bjson("network/app-net"),
                "payload": bjson(json.dumps({
                    "format": 1, "kind": "private", "vlan": 120, "subnet": "10.20.0.0/24",
                    "gateway": "10.20.0.1", "pool": ["10.20.0.10", "10.20.0.50"],
                })),
            },
            {
                "kind": "output",
                "name": "out",
                "key": bjson("lease/openbao-vault/0"),
                "payload": bjson(json.dumps({
                    "format": 1, "network": "app-net", "address": "10.20.0.10", "mac": "02:4e:00:00:00:00",
                })),
            },
        ]
        ep2 = fwd.parse_ipam_records(fx_records, "openbao-vault")
        self.assertEqual(ep2.ip, "10.20.0.10")
        self.assertEqual(ep2.wire_vlan, 120)
        self.assertEqual(ep2.gateway, "10.20.0.1")

    def test_end_to_end_vlan_arp_icmp_and_large_tcp_over_dev_switch(self):
        with tempfile.TemporaryDirectory() as tmp:
            sock_path = pathlib.Path(tmp) / "switch.sock"
            fabric = sw.Fabric({}, "10.77.0.1", 24)
            switch = sw.Switch(sock_path, fabric)
            sw_thread = threading.Thread(target=switch.run, daemon=True)
            sw_thread.start()

            big_body = b"OPENBAO-SEAL-STATUS-" * 4000  # 80 KiB across ~58 segments
            http_resp = (
                b"HTTP/1.1 200 OK\r\n"
                + f"Content-Length: {len(big_body)}\r\n\r\n".encode()
                + big_body
            )

            def respond(port: int, req: bytes) -> bytes | None:
                if b"\r\n\r\n" in req:
                    return http_resp if port == 8200 else b"HTTP/1.1 404 Not Found\r\n\r\n"
                return None

            guest_mac = bytes.fromhex("024e00000000")
            guest = MockGuestTcp(sock_path, "10.20.0.10", guest_mac, vlan=120, responder=respond)
            forwarder = fwd.SwitchForwarder(
                sock_path,
                "10.20.0.10",
                "10.20.0.1",
                [(8200, 0)],
                vlan=120,
                target_mac=None,  # Force ARP discovery!
            )
            fwd_thread = threading.Thread(target=forwarder.run, daemon=True)
            fwd_thread.start()
            local_port = forwarder.bound_ports()[0][1]

            try:
                # Two concurrent HTTP requests over the VLAN forwarder.
                results: list[bytes] = []
                errors: list[Exception] = []

                def fetch():
                    try:
                        with socket.create_connection(("127.0.0.1", local_port), timeout=5) as c:
                            c.sendall(b"GET /v1/sys/seal-status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                            got = bytearray()
                            while True:
                                chunk = c.recv(8192)
                                if not chunk:
                                    break
                                got += chunk
                            results.append(bytes(got))
                    except Exception as e:
                        errors.append(e)

                t1 = threading.Thread(target=fetch)
                t2 = threading.Thread(target=fetch)
                t1.start()
                t2.start()
                t1.join(timeout=8)
                t2.join(timeout=8)

                self.assertEqual(errors, [])
                self.assertEqual(len(results), 2)
                for r in results:
                    self.assertEqual(r, http_resp)
                self.assertGreaterEqual(guest.arp_queries_seen, 1)

                # Verify ICMP echo reply on the VLAN too.
                guest.send_icmp_echo("10.20.0.1", fwd.PROXY_MAC)
                deadline = time.monotonic() + 2.0
                while guest.icmp_replies_seen == 0 and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertEqual(guest.icmp_replies_seen, 1)
            finally:
                forwarder.stop()
                fwd_thread.join(timeout=2)
                forwarder.close()
                guest.close()
                switch.stop()
                sw_thread.join(timeout=2)
                switch.close()


if __name__ == "__main__":
    unittest.main()
