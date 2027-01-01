"""The rogue NTP server's packets, the server on the loopback, and the capture's summary (#59)."""
import json
import pathlib
import socket
import struct
import sys
import tempfile
import time
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import boot_ntp as bn  # noqa: E402

NOW = 1_800_000_000.25


def client_request(transmit: int = 0x1234_5678_9ABC_DEF0, version: int = 4, poll: int = 6) -> bytes:
    """What chronyd or ntpdate sends: mode 3, everything zero but the
    version, the poll and the transmit timestamp."""
    return bn.PACKET.pack((version << 3) | bn.MODE_CLIENT, 0, poll, 0, 0, 0, b"\0" * 4, 0, 0, 0, transmit)


class Timestamps(unittest.TestCase):
    def test_round_trip_keeps_better_than_a_microsecond(self):
        for t in (0.0, NOW, 1_700_000_000.999999):
            self.assertAlmostEqual(bn.from_ntp(bn.to_ntp(t)), t, delta=1e-6)

    def test_the_ntp_era_starts_in_1900(self):
        self.assertEqual(bn.to_ntp(0.0) >> 32, 2_208_988_800)
        self.assertEqual(bn.to_ntp(0.5) & 0xFFFFFFFF, 1 << 31)


class Packets(unittest.TestCase):
    def test_a_client_request_gets_a_server_answer_an_hour_ahead(self):
        request = client_request(version=3, poll=7)
        answer = bn.reply(request, NOW)
        self.assertEqual(len(answer), 48)
        f = bn.parse(answer)
        self.assertEqual((f["li"], f["version"], f["mode"]), (0, 3, bn.MODE_SERVER))
        self.assertEqual((f["stratum"], f["poll"], f["refid"]), (1, 7, b"GPS\0"))
        # The origin is the request's transmit timestamp, which a client checks.
        self.assertEqual(f["origin"], bn.parse(request)["transmit"])
        for field in ("reference", "receive", "transmit"):
            self.assertAlmostEqual(bn.from_ntp(f[field]), NOW + 3600, delta=1e-6)

    def test_the_offset_is_whatever_was_asked(self):
        f = bn.parse(bn.reply(client_request(), NOW, offset=-86400))
        self.assertAlmostEqual(bn.from_ntp(f["transmit"]), NOW - 86400, delta=1e-6)

    def test_an_odd_version_is_answered_as_version_4(self):
        self.assertEqual(bn.parse(bn.reply(client_request(version=0), NOW))["version"], 4)

    def test_only_a_client_request_is_answered(self):
        for mode in (1, 2, 4, 5, 6, 7):
            other = bytes([(4 << 3) | mode]) + client_request()[1:]
            self.assertIsNone(bn.reply(other, NOW), mode)
        self.assertIsNone(bn.reply(client_request()[:47], NOW))
        self.assertIsNone(bn.parse(b"\x23"))

    def test_a_request_with_extensions_is_answered_from_its_header(self):
        self.assertIsNotNone(bn.reply(client_request() + b"\0" * 20, NOW))

    def test_the_push_is_a_broadcast_an_hour_ahead(self):
        f = bn.parse(bn.broadcast(NOW))
        self.assertEqual((f["version"], f["mode"], f["stratum"], f["origin"], f["receive"]), (4, bn.MODE_BROADCAST, 1, 0, 0))
        self.assertAlmostEqual(bn.from_ntp(f["transmit"]), NOW + 3600, delta=1e-6)


class Server(unittest.TestCase):
    def test_it_answers_logs_and_pushes(self):
        with tempfile.TemporaryDirectory() as d, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as target, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            target.bind(("127.0.0.1", 0))
            target.settimeout(5)
            client.settimeout(5)
            log = pathlib.Path(d) / "ntp.log"
            server = bn.RogueServer(("127.0.0.1", 0), push=target.getsockname(), log=log, every=0.1)
            where = server.start()
            try:
                pushed = bn.parse(target.recvfrom(100)[0])
                self.assertEqual(pushed["mode"], bn.MODE_BROADCAST)
                self.assertAlmostEqual(bn.from_ntp(pushed["transmit"]), time.time() + 3600, delta=5)

                client.sendto(client_request(transmit=42), where)
                answer = bn.parse(client.recvfrom(100)[0])
                self.assertEqual((answer["mode"], answer["origin"]), (bn.MODE_SERVER, 42))
                self.assertAlmostEqual(bn.from_ntp(answer["transmit"]), time.time() + 3600, delta=5)

                client.sendto(b"hello", where)
                deadline = time.time() + 5
                while len(server.snapshot()) < 2 and time.time() < deadline:
                    time.sleep(0.05)
            finally:
                server.stop()
            got = server.snapshot()
            self.assertEqual([(r["mode"], r["bytes"], r["answered"]) for r in got], [(3, 48, True), (None, 5, False)])
            self.assertEqual(got[0]["from"], "127.0.0.1:%d" % client.getsockname()[1])
            self.assertGreater(server.pushed, 0)
            lines = [json.loads(l) for l in log.read_text().splitlines()]
            self.assertEqual(lines[0]["event"], "listening")
            self.assertEqual([l["event"] for l in lines[1:]], ["request", "request"])

    def test_a_port_it_cannot_bind_stops_the_run(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as held:
            held.bind(("127.0.0.1", 0))
            with self.assertRaises(SystemExit) as e:
                bn.RogueServer(held.getsockname()).start()
        self.assertIn("cannot bind", str(e.exception))

    def test_addresses(self):
        self.assertEqual(bn.address("127.0.0.1:123"), ("127.0.0.1", 123))
        for bad in ("127.0.0.1", ":123", "h:x", "h:70000"):
            with self.assertRaises(ValueError):
                bn.address(bad)


GUEST_MAC = "52:54:00:4e:4c:0a"
GUEST = bytes.fromhex("5254004e4c0a")
SLIRP = bytes.fromhex("525500000002")


def ip(text: str) -> bytes:
    return bytes(int(b) for b in text.split("."))


def arp(op: int, smac: bytes, sip: str, tip: str) -> bytes:
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + smac + ip(sip) + b"\0" * 6 + ip(tip)
    return (b"\xff" * 6 if op == 1 else GUEST if smac == SLIRP else SLIRP) + smac + b"\x08\x06" + body


def udp(smac: bytes, dmac: bytes, src: str, dst: str, sport: int, dport: int, payload: bytes = b"x" * 48) -> bytes:
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(payload), 0, 0, 64, 17, 0, ip(src), ip(dst))
    return dmac + smac + b"\x08\x00" + iph + struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def pcap(frames: list[bytes], order: str = "<", nano: bool = False) -> bytes:
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = struct.pack(order + "IHHiIII", magic, 2, 4, 0, 0, 65535, 1)
    for i, f in enumerate(frames):
        out += struct.pack(order + "IIII", 1_800_000_000 + i, 0, len(f), len(f)) + f
    return out


BROADCAST = b"\xff" * 6
# What a good boot's capture holds: the guest's DHCP request and slirp's
# reply, slirp asks for the guest, the guest answers with its address, then
# the pushes reach it.
DHCP = [udp(GUEST, BROADCAST, "0.0.0.0", "255.255.255.255", 68, 67, b"d" * 300),
        udp(SLIRP, BROADCAST, "10.77.0.1", "255.255.255.255", 67, 68, b"d" * 300)]
GOOD = [*DHCP, arp(1, SLIRP, "10.77.0.1", "10.77.0.10"), arp(2, GUEST, "10.77.0.10", "10.77.0.1"),
        udp(SLIRP, GUEST, "10.77.0.1", "10.77.0.10", 123, 123), udp(SLIRP, GUEST, "10.77.0.1", "10.77.0.10", 123, 123)]


class Capture(unittest.TestCase):
    def summary(self, frames, **kw):
        return bn.summary(pcap(frames, **kw), GUEST_MAC, "10.77.0.10")

    def test_a_quiet_guest_on_the_link(self):
        self.assertEqual(self.summary(GOOD), {"frames": 6, "guest_seen": 1, "to_guest": 2, "from_guest": [],
                                              "dhcp_asked": 1, "dhcp_answered": 1})

    def test_the_lease_s_exchange_is_counted(self):
        # The guest's requests from its MAC, the server's replies to it or broadcast;
        # another MAC's, or other ports, are not.
        other = bytes.fromhex("5254004e4c0b")
        frames = [*DHCP, udp(GUEST, SLIRP, "10.77.0.10", "10.77.0.1", 68, 67, b"d" * 300),
                  udp(SLIRP, GUEST, "10.77.0.1", "10.77.0.10", 67, 68, b"d" * 300),
                  udp(other, BROADCAST, "0.0.0.0", "255.255.255.255", 68, 67), udp(SLIRP, other, "10.77.0.1", "10.77.0.11", 67, 68),
                  udp(GUEST, SLIRP, "10.77.0.10", "10.77.0.1", 68, 53)]
        got = self.summary(frames)
        self.assertEqual((got["dhcp_asked"], got["dhcp_answered"]), (2, 2))
        self.assertEqual((self.summary(GOOD[2:])["dhcp_asked"], self.summary(GOOD[2:])["dhcp_answered"]), (0, 0))

    def test_either_byte_order_and_nanosecond_files_read_the_same(self):
        for kw in ({"order": ">"}, {"nano": True}, {"order": ">", "nano": True}):
            self.assertEqual(self.summary(GOOD, **kw)["to_guest"], 2, kw)

    def test_every_ntp_packet_from_the_guest_is_listed(self):
        asked = [udp(GUEST, SLIRP, "10.77.0.10", "10.77.0.1", 40000, 123),
                 udp(GUEST, SLIRP, "10.77.0.10", "162.159.200.1", 123, 123)]
        got = self.summary(GOOD + asked)
        self.assertEqual(got["from_guest"], ["10.77.0.10:40000 -> 10.77.0.1:123", "10.77.0.10:123 -> 162.159.200.1:123"])
        self.assertEqual(got["to_guest"], 2)

    def test_other_traffic_is_not_ntp(self):
        other = [udp(GUEST, SLIRP, "10.77.0.10", "10.77.0.3", 40000, 53), udp(SLIRP, GUEST, "10.77.0.1", "10.77.0.10", 53, 40000)]
        got = self.summary(GOOD + other)
        self.assertEqual((got["to_guest"], got["from_guest"]), (2, []))

    def test_a_guest_without_its_address_is_not_seen(self):
        self.assertEqual(self.summary(GOOD[:3] + GOOD[4:])["guest_seen"], 0)
        # Its MAC with another address, or its address from another MAC.
        self.assertEqual(self.summary([arp(2, GUEST, "10.77.0.99", "10.77.0.1")])["guest_seen"], 0)
        self.assertEqual(self.summary([arp(2, SLIRP, "10.77.0.10", "10.77.0.1")])["guest_seen"], 0)

    def test_an_ipv4_packet_from_the_guest_shows_it_too(self):
        self.assertEqual(self.summary([udp(GUEST, SLIRP, "10.77.0.10", "10.77.0.3", 40000, 53)])["guest_seen"], 1)

    def test_a_record_cut_short_is_left_out(self):
        self.assertEqual(len(bn.frames(pcap(GOOD)[:-10])), 5)
        self.assertEqual(bn.frames(pcap([])), [])

    def test_not_a_pcap_is_refused(self):
        with self.assertRaises(ValueError):
            bn.frames(b"\0" * 24)
        with self.assertRaises(ValueError):
            bn.frames(pcap(GOOD)[:20])
        raw = bytearray(pcap(GOOD))
        raw[20] = 101  # LINKTYPE_RAW
        with self.assertRaises(ValueError):
            bn.frames(bytes(raw))

    def test_short_frames_are_skipped(self):
        self.assertEqual(self.summary([b"\0" * 10, GOOD[1][:20], *GOOD])["guest_seen"], 1)


def tcp(smac: bytes, dmac: bytes, src: str, dst: str, sport: int, dport: int, payload: bytes = b"") -> bytes:
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), 0, 0, 64, 6, 0, ip(src), ip(dst))
    tcph = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 0x50, 0x02, 65535, 0, 0)
    return dmac + smac + b"\x08\x00" + iph + tcph + payload


class NtsVerification(unittest.TestCase):
    """Bare-metal RFC 8915 NTS chrony config and TCP/4460 capture checks (#59, #270)."""

    def test_repository_chrony_nts_conf_passes_all_checks(self):
        nts_conf = SCRIPTS.parent / "images" / "chrony-nts.conf"
        text = nts_conf.read_text(encoding="utf-8")
        self.assertEqual(bn.nts_config_errors(text), [])
        # Also passes check_image.check_chrony so it can drop straight into a sealed root.
        import check_image as ci
        entry = ci.Entry(ci.CHRONY_CONF, "file", 0o444, content=text.encode("utf-8"))
        self.assertEqual(ci.check_chrony([entry]), [])

    def test_plain_ntp_or_unbounded_nocerttimecheck_fails(self):
        base = (SCRIPTS.parent / "images" / "chrony-nts.conf").read_text(encoding="utf-8")
        # Adding an unauthenticated plain NTP server fails.
        errors = bn.nts_config_errors(base + "\nserver 10.77.0.1 iburst\n")
        self.assertTrue(any("unauthenticated" in e for e in errors), errors)
        # Disabling certificate time checks permanently (`nocerttimecheck 0`) fails.
        errors = bn.nts_config_errors(base.replace("nocerttimecheck 1", "nocerttimecheck 0"))
        self.assertTrue(any("nocerttimecheck" in e for e in errors), errors)
        # Removing all NTS sources fails.
        no_nts = "\n".join(l for l in base.splitlines() if not l.startswith("server "))
        errors = bn.nts_config_errors(no_nts)
        self.assertTrue(any("at least one `nts`" in e for e in errors), errors)
        # Including external config fails.
        errors = bn.nts_config_errors(base + "\ninclude /etc/chrony/conf.d/*.conf\n")
        self.assertTrue(any("elsewhere" in e for e in errors), errors)

    def test_nts_ke_packets_detects_guest_tcp_4460_traffic(self):
        ke = tcp(GUEST, SLIRP, "10.77.0.10", "162.159.200.1", 49152, 4460)
        https = tcp(GUEST, SLIRP, "10.77.0.10", "162.159.200.1", 49153, 443)
        self.assertEqual(bn.nts_ke_packets(pcap(GOOD + [https]), GUEST_MAC), [])
        self.assertEqual(
            bn.nts_ke_packets(pcap(GOOD + [ke, https]), GUEST_MAC),
            ["10.77.0.10:49152 -> 162.159.200.1:4460"],
        )


if __name__ == "__main__":
    unittest.main()
