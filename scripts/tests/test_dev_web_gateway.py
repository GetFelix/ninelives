"""Unit and VLAN end-to-end tests for scripts/dev_web_gateway.py."""
from __future__ import annotations

import ipaddress
import json
import os
import pathlib
import socket
import sys
import tempfile
import threading
import time
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
REPO = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))
import dev_forward as fwd  # noqa: E402
import dev_switch as sw  # noqa: E402
import dev_web_gateway as dwg  # noqa: E402


class MockVlanHttpGuest:
    """Minimal guest HTTP-over-TCP responder attached to dev_switch.sock on a VLAN."""

    def __init__(
        self,
        switch_path: pathlib.Path,
        ip: str,
        mac: bytes,
        vlan: int | None,
        handler,
    ):
        self.ip = ipaddress.IPv4Address(ip).packed
        self.mac = mac
        self.vlan = vlan
        self.handler = handler
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(str(switch_path))
        self.sock.settimeout(0.05)
        self.buf = bytearray()
        self.conns: dict[tuple[bytes, int, int], dict] = {}
        self.seen_requests: list[tuple[int, bytes]] = []
        self.stopping = False
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _send(self, frame: bytes) -> None:
        self.sock.sendall(fwd.HEAD.pack(len(frame)) + frame)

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
                reply = fwd.build_arp(fwd.ARP_REPLY, self.mac, self.ip, sha, spa)
                self._send(fwd.wrap_eth(sha, self.mac, fwd.ETH_ARP, reply, self.vlan))
            return
        if etype != fwd.ETH_IPV4:
            return
        ver_ihl, _, total_len, _, _, _, proto, _, src_ip, dst_ip = fwd.IPV4_FMT.unpack_from(payload, 0)
        if dst_ip != self.ip or proto != fwd.PROTO_TCP:
            return
        ihl = (ver_ihl & 0x0F) * 4
        body = payload[ihl:total_len]
        sport, dport, seq, _ack, off_res, flags, _wnd, _, _ = fwd.TCP_FMT.unpack_from(body, 0)
        hdr_len = (off_res >> 4) * 4
        data = body[hdr_len:]
        key = (src_ip, sport, dport)

        if flags & fwd.SYN:
            # If handler returns None on connect probe (or raises), reply RST to simulate closed port!
            if self.handler is None:
                seg = fwd.build_tcp(self.ip, src_ip, dport, sport, 0, fwd.u32(seq + 1), fwd.RST | fwd.ACK, 0)
                self._send(fwd.wrap_eth(src, self.mac, fwd.ETH_IPV4, fwd.build_ipv4(fwd.PROTO_TCP, self.ip, src_ip, seg, 1), self.vlan))
                return
            c = {"seq": 7000, "ack": fwd.u32(seq + 1), "rx": bytearray()}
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
            if b"\r\n\r\n" in c["rx"]:
                req_raw = bytes(c["rx"])
                c["rx"].clear()
                self.seen_requests.append((dport, req_raw))
                resp = self.handler(dport, req_raw)
                if resp is not None:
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


def _http_call(port: int, raw_req: bytes) -> tuple[int, dict[str, str], bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(raw_req)
        out = bytearray()
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            out += chunk
    head, _, body = bytes(out).partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, body


class TestDevWebGatewayUnit(unittest.TestCase):
    def test_normalize_host_and_dns_validation(self):
        self.assertEqual(dwg.normalize_host("openbao.localhost:8080"), "openbao.localhost")
        self.assertEqual(dwg.normalize_host("FORGEJO.LOCALHOST:8080"), "forgejo.localhost")
        self.assertEqual(dwg.normalize_host("myapp.localhost."), "myapp.localhost")
        self.assertEqual(dwg.normalize_host("localhost:8080"), "localhost")
        self.assertEqual(dwg.normalize_host("127.0.0.1:8080"), "127.0.0.1")
        self.assertIsNone(dwg.normalize_host(None))
        self.assertIsNone(dwg.normalize_host("bad:port"))
        self.assertIsNone(dwg.normalize_host("evil host.localhost"))
        self.assertTrue(dwg.valid_dns_host("openbao.localhost"))
        self.assertFalse(dwg.valid_dns_host("localhost"))
        self.assertFalse(dwg.valid_dns_host("10.20.0.10"))

    def test_tunnel_pool_allocates_unique_disjoint_macs(self):
        pool = dwg.TunnelPool(pathlib.Path("/nonexistent"))
        macs = [pool._alloc_mac() for _ in range(520)]
        self.assertEqual(len(set(macs)), 520)
        for mac in macs:
            self.assertEqual(len(mac), 6)
            # Locally administered (bit 1 = 1) and unicast (bit 0 = 0).
            self.assertEqual(mac[0] & 0x03, 0x02)
            self.assertNotEqual(mac, sw.SWITCH_MAC)
            self.assertNotEqual(mac, fwd.PROXY_MAC)

    def test_parse_all_ipam_endpoints_and_build_routes(self):
        def bjson(s: str) -> dict:
            raw = s.encode("utf-8")
            return {"text": s, "hex": raw.hex(), "len": len(raw)}

        records = [
            {"key": bjson("network/app-net"), "payload": bjson(json.dumps({
                "format": 1, "kind": "private", "vlan": 120,
                "subnet": "10.20.0.0/24", "gateway": "10.20.0.1",
            }))},
            {"key": bjson("network/priv-tun"), "payload": bjson(json.dumps({
                "format": 1, "kind": "private", "vlan": 4096,
                "subnet": "10.30.0.0/24", "gateway": "10.30.0.1",
            }))},
            {"key": bjson("lease/openbao-vault/0"), "payload": bjson(json.dumps({
                "network": "app-net", "address": "10.20.0.10", "mac": "02:4e:00:00:00:10",
            }))},
            {"key": bjson("lease/repo-forgejo/0"), "payload": bjson(json.dumps({
                "network": "app-net", "address": "10.20.0.11", "mac": "02:4e:00:00:00:11",
            }))},
            {"key": bjson("lease/db-postgres/0"), "payload": bjson(json.dumps({
                "network": "app-net", "address": "10.20.0.12", "mac": "02:4e:00:00:00:12",
            }))},
            {"key": bjson("lease/myapp-web/0"), "payload": bjson(json.dumps({
                "network": "app-net", "address": "10.20.0.13", "mac": "02:4e:00:00:00:13",
            }))},
            # Tombstoned lease must be ignored.
            {"key": bjson("lease/deleted-caddy/0"), "payload": bjson(json.dumps({
                "network": "app-net", "address": "10.20.0.99", "mac": "02:4e:00:00:00:99",
            }))},
            {"key": bjson("lease/deleted-caddy/0"), "payload": bjson("")},
        ]
        eps = dwg.parse_all_ipam_endpoints(records)
        self.assertIn("openbao-vault", eps)
        self.assertIn("repo-forgejo", eps)
        self.assertNotIn("deleted-caddy", eps)

        web_ls = json.dumps({
            "command": "web ls",
            "namespace": "system",
            "addresses": {
                "myapp.localhost": {
                    "path": "/web/myapp.localhost",
                    "spec": {
                        "app": "myapp",
                        "pages": {"to": "web", "port": 8080},
                        "who": "anyone",
                        "recorded": False,
                    },
                },
                "booting.localhost": {
                    "path": "/web/booting.localhost",
                    "spec": {
                        "app": "booting",
                        "pages": {"to": "app", "port": 9000},
                        "who": "anyone",
                        "recorded": False,
                    },
                },
            },
        })
        specs = dwg.parse_web_ls_json(web_ls)
        routes = dwg.build_routes(eps, specs)

        self.assertEqual(routes["openbao.localhost"].vm, "openbao-vault")
        self.assertEqual(routes["openbao.localhost"].port, 8200)
        self.assertEqual(routes["openbao.localhost"].default_path, "/ui/")
        self.assertEqual(routes["openbao-vault.localhost"].vm, "openbao-vault")
        self.assertFalse(routes["openbao-vault.localhost"].primary)

        self.assertEqual(routes["forgejo.localhost"].vm, "repo-forgejo")
        self.assertEqual(routes["forgejo.localhost"].port, 3000)

        # Postgres is non-HTTP and must NOT be auto-registered as a web route.
        self.assertNotIn("postgres.localhost", routes)
        self.assertNotIn("db-postgres.localhost", routes)

        # Explicit /web/<host> routes resolve both leased and still-booting VMs.
        self.assertEqual(routes["myapp.localhost"].vm, "myapp-web")
        self.assertEqual(routes["myapp.localhost"].port, 8080)
        self.assertEqual(routes["myapp.localhost"].endpoint.ip, "10.20.0.13")
        self.assertEqual(routes["booting.localhost"].vm, "booting-app")
        self.assertIsNone(routes["booting.localhost"].endpoint)

        # Structured nl-web routes.json includes all hosts and leases.
        doc = dwg.render_nl_web_routes_doc(
            routes,
            {
                ("openbao-vault", 8200): "127.0.0.1:41001",
                ("repo-forgejo", 3000): "127.0.0.1:41002",
                ("myapp-web", 8080): "127.0.0.1:41003",
            },
        )
        self.assertIn("openbao.localhost", doc["routes"])
        self.assertIn("myapp.localhost", doc["routes"])
        self.assertEqual(doc["vm_leases"]["openbao-vault:8200"], "127.0.0.1:41001")
        self.assertEqual(doc["vm_leases"]["myapp-web:8080"], "127.0.0.1:41003")


class TestDevWebGatewayVlanE2E(unittest.TestCase):
    def test_vlan_backed_host_routing_404_and_booting_503(self):
        with tempfile.TemporaryDirectory() as tmp:
            switch_path = pathlib.Path(tmp) / "switch.sock"
            fabric = sw.Fabric({}, "10.77.0.1", 24)
            switch = sw.Switch(switch_path, fabric)
            sw_thread = threading.Thread(target=switch.run, daemon=True)
            sw_thread.start()

            openbao_mac = bytes.fromhex("024e00000010")
            forgejo_mac = bytes.fromhex("024e00000011")
            custom_mac = bytes.fromhex("024e00000013")
            starting_mac = bytes.fromhex("024e00000014")

            def openbao_handler(dport: int, req: bytes) -> bytes:
                self.assertEqual(dport, 8200)
                return (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/html\r\n"
                    b"Content-Length: 16\r\n"
                    b"Connection: close\r\n\r\n"
                    b"<h1>OpenBao</h1>"
                )

            def forgejo_handler(dport: int, req: bytes) -> bytes:
                self.assertEqual(dport, 3000)
                return (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Content-Length: 12\r\n"
                    b"Connection: close\r\n\r\n"
                    b"forgejo-live"
                )

            def custom_handler(dport: int, req: bytes) -> bytes:
                self.assertEqual(dport, 8081)
                return (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Content-Length: 11\r\n"
                    b"Connection: close\r\n\r\n"
                    b"custom-spec"
                )

            g_openbao = MockVlanHttpGuest(switch_path, "10.20.0.10", openbao_mac, 120, openbao_handler)
            g_forgejo = MockVlanHttpGuest(switch_path, "10.20.0.11", forgejo_mac, 120, forgejo_handler)
            g_custom = MockVlanHttpGuest(switch_path, "10.20.0.13", custom_mac, 120, custom_handler)
            # handler=None -> guest responds with TCP RST (VM up, app container still starting!).
            g_starting = MockVlanHttpGuest(switch_path, "10.20.0.14", starting_mac, 120, None)

            endpoints = {
                "openbao-vault": fwd.VmEndpoint(
                    vm="openbao-vault", network="app-net", kind="private", vlan=120,
                    ip="10.20.0.10", mac="02:4e:00:00:00:10", gateway="10.20.0.1", subnet="10.20.0.0/24",
                ),
                "repo-forgejo": fwd.VmEndpoint(
                    vm="repo-forgejo", network="app-net", kind="private", vlan=120,
                    ip="10.20.0.11", mac="02:4e:00:00:00:11", gateway="10.20.0.1", subnet="10.20.0.0/24",
                ),
                "myapp-web": fwd.VmEndpoint(
                    vm="myapp-web", network="app-net", kind="private", vlan=120,
                    ip="10.20.0.13", mac="02:4e:00:00:00:13", gateway="10.20.0.1", subnet="10.20.0.0/24",
                ),
                "web-caddy": fwd.VmEndpoint(
                    vm="web-caddy", network="app-net", kind="private", vlan=120,
                    ip="10.20.0.14", mac="02:4e:00:00:00:14", gateway="10.20.0.1", subnet="10.20.0.0/24",
                ),
                "tun-caddy": fwd.VmEndpoint(
                    vm="tun-caddy", network="priv-tun", kind="private", vlan=4096,
                    ip="10.30.0.15", mac="02:4e:00:00:00:15", gateway="10.30.0.1", subnet="10.30.0.0/24",
                ),
            }
            web_specs = {
                "myapp.localhost": {
                    "app": "myapp",
                    "pages": {"to": "web", "port": 8081},
                    "who": "anyone",
                    "recorded": False,
                },
                "booting.localhost": {
                    "app": "booting",
                    "pages": {"to": "app", "port": 9000},
                    "who": "anyone",
                    "recorded": False,
                },
            }

            discovery = dwg.RouteDiscovery(lambda: (endpoints, web_specs), min_refresh_gap=0.0)
            gw = dwg.DevWebGateway(switch_path, discovery, bind="127.0.0.1", port=0, refresh_secs=60.0)
            gw.start()
            port = gw.listen_port

            try:
                # 1. openbao.localhost:<port> routes over VLAN 120 to openbao-vault:8200.
                st, hdrs, body = _http_call(
                    port,
                    f"GET /ui/ HTTP/1.1\r\nHost: openbao.localhost:{port}\r\n\r\n".encode(),
                )
                self.assertEqual(st, 200)
                self.assertEqual(body, b"<h1>OpenBao</h1>")
                self.assertEqual(hdrs.get("x-ninelives-recorded"), "false")
                self.assertEqual(len(g_openbao.seen_requests), 1)
                seen_bao = g_openbao.seen_requests[0][1].decode("latin-1")
                self.assertIn(f"Host: openbao.localhost:{port}\r\n", seen_bao)
                self.assertIn("X-Forwarded-Proto: http\r\n", seen_bao)

                # 2. Case-insensitive FORGEJO.LOCALHOST:<port> routes over VLAN 120 to repo-forgejo:3000.
                st, hdrs, body = _http_call(
                    port,
                    f"GET / HTTP/1.1\r\nHost: FORGEJO.LOCALHOST:{port}\r\n\r\n".encode(),
                )
                self.assertEqual(st, 200)
                self.assertEqual(body, b"forgejo-live")
                self.assertEqual(hdrs.get("x-ninelives-recorded"), "false")

                # 3. Explicit /web/myapp.localhost spec routes over VLAN 120 to myapp-web:8081.
                st, _, body = _http_call(
                    port,
                    f"GET /hello HTTP/1.1\r\nHost: myapp.localhost:{port}\r\n\r\n".encode(),
                )
                self.assertEqual(st, 200)
                self.assertEqual(body, b"custom-spec")

                # 4. Unknown host returns 404 listing active *.localhost URLs!
                st, _, body = _http_call(
                    port,
                    f"GET / HTTP/1.1\r\nHost: nope.localhost:{port}\r\n\r\n".encode(),
                )
                self.assertEqual(st, 404)
                text = body.decode("utf-8")
                self.assertIn(f"http://openbao.localhost:{port}/ui/", text)
                self.assertIn(f"http://forgejo.localhost:{port}/", text)
                self.assertIn(f"http://myapp.localhost:{port}/", text)

                # 5. Index on localhost:<port> returns 200 listing active *.localhost URLs.
                st, hdrs, body = _http_call(
                    port,
                    f"GET / HTTP/1.1\r\nHost: localhost:{port}\r\nAccept: text/html\r\n\r\n".encode(),
                )
                self.assertEqual(st, 200)
                self.assertIn("text/html", hdrs.get("content-type", ""))
                self.assertIn(f"http://openbao.localhost:{port}/ui/", body.decode("utf-8"))

                # 6. Booting VM with no IPAM lease yet returns friendly 503 + Retry-After.
                st, hdrs, body = _http_call(
                    port,
                    f"GET / HTTP/1.1\r\nHost: booting.localhost:{port}\r\n\r\n".encode(),
                )
                self.assertEqual(st, 503)
                self.assertEqual(hdrs.get("retry-after"), "2")
                self.assertIn("still starting", body.decode("utf-8"))

                # 7. Booting VM whose guest port sends TCP RST returns friendly 503 + Retry-After.
                st, hdrs, body = _http_call(
                    port,
                    f"GET / HTTP/1.1\r\nHost: caddy.localhost:{port}\r\n\r\n".encode(),
                )
                self.assertEqual(st, 503)
                self.assertEqual(hdrs.get("retry-after"), "2")
                self.assertIn("still starting", body.decode("utf-8"))

                # 8. Isolated private-tunnel VM returns friendly 503 explaining VLAN requirement.
                st, _, body = _http_call(
                    port,
                    f"GET / HTTP/1.1\r\nHost: tun-caddy.localhost:{port}\r\n\r\n".encode(),
                )
                self.assertEqual(st, 503)
                self.assertIn("private tunnel", body.decode("utf-8"))
            finally:
                gw.close()
                for g in (g_openbao, g_forgejo, g_custom, g_starting):
                    g.close()
                switch.stopping = True
                sw_thread.join(timeout=2)

    def test_nl_web_supervisor_end_to_end_over_vlan_if_binary_built(self):
        nl_web_bin = REPO / "system" / "web-gateway" / "target" / "debug" / "nl-web"
        if not (nl_web_bin.is_file() and os.access(nl_web_bin, os.X_OK)):
            self.skipTest("nl-web debug binary not built")

        with tempfile.TemporaryDirectory() as tmp:
            switch_path = pathlib.Path(tmp) / "switch.sock"
            routes_path = pathlib.Path(tmp) / "web-routes.json"
            fabric = sw.Fabric({}, "10.77.0.1", 24)
            switch = sw.Switch(switch_path, fabric)
            sw_thread = threading.Thread(target=switch.run, daemon=True)
            sw_thread.start()

            openbao_mac = bytes.fromhex("024e00000020")
            guest = MockVlanHttpGuest(
                switch_path,
                "10.20.0.20",
                openbao_mac,
                120,
                lambda _p, _r: (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Content-Length: 14\r\n"
                    b"Connection: close\r\n\r\n"
                    b"nl-web-via-vln"
                ),
            )
            endpoints = {
                "openbao-vault": fwd.VmEndpoint(
                    vm="openbao-vault", network="app-net", kind="private", vlan=120,
                    ip="10.20.0.20", mac="02:4e:00:00:00:20", gateway="10.20.0.1", subnet="10.20.0.0/24",
                ),
            }
            discovery = dwg.RouteDiscovery(lambda: (endpoints, {}), min_refresh_gap=0.0)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                free_port = s.getsockname()[1]

            sup = dwg.NlWebSupervisor(
                nl_web_bin,
                switch_path,
                discovery,
                routes_path,
                bind="127.0.0.1",
                port=free_port,
                refresh_secs=0.5,
            )
            thr = threading.Thread(target=sup.run, daemon=True)
            thr.start()
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        with socket.create_connection(("127.0.0.1", free_port), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.05)

                st, hdrs, body = _http_call(
                    free_port,
                    f"GET /ui/ HTTP/1.1\r\nHost: openbao.localhost:{free_port}\r\n\r\n".encode(),
                )
                self.assertEqual(st, 200)
                self.assertEqual(body, b"nl-web-via-vln")
                self.assertEqual(hdrs.get("x-ninelives-recorded"), "false")
            finally:
                sup.stop()
                thr.join(timeout=3)
                guest.close()
                switch.stopping = True
                sw_thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
