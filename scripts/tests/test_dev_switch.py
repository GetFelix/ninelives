"""The development cluster's switch (scripts/dev_switch.py): what it sends
where, its DHCP answers, and frames over its socket."""
import pathlib
import socket
import struct
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import dev_switch as sw  # noqa: E402
import dhcp_server as dhcp  # noqa: E402

A, B = (dhcp.mac_bytes(f"52:54:00:4e:4c:{n}") for n in ("0b", "15"))
HOST = dhcp.mac_bytes("aa:95:e8:96:5b:64")
LEASES = {A: "10.77.0.11", B: "10.77.0.21"}


def frame(dest: bytes, source: bytes, kind: int = sw.IPV4, body: bytes = b"\x45" + bytes(45)) -> bytes:
    return sw.ETHERNET.pack(dest, source, kind) + body


def discover(mac: bytes, source: bytes | None = None) -> bytes:
    head = dhcp.BOOTP.pack(dhcp.BOOTREQUEST, dhcp.HTYPE_ETHER, 6, 0, 7, 0, 0, bytes(4), bytes(4), bytes(4), bytes(4),
                           mac + bytes(10), bytes(64), bytes(128))
    asked = head + dhcp.MAGIC + bytes([dhcp.OPT_TYPE, 1, dhcp.DISCOVER, dhcp.OPT_END])
    udp = struct.pack("!HHHH", 68, 67, 8 + len(asked), 0) + asked
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, bytes(4), b"\xff" * 4)
    return sw.ETHERNET.pack(sw.BROADCAST, source or mac, sw.IPV4) + ip + udp


class Forwarding(unittest.TestCase):
    def setUp(self):
        self.fabric = sw.Fabric(LEASES, "10.77.0.1", 24)
        self.a, self.b, self.host = (sw.Port(n) for n in ("a", "b", "host"))
        self.fabric.ports += [self.a, self.b, self.host]

    def test_it_floods_until_it_learned_and_never_sends_back(self):
        sent = self.fabric.forward(self.a, frame(B, A))
        self.assertEqual([p for p, _ in sent], [self.b, self.host])
        self.assertEqual([p for p, _ in self.fabric.forward(self.b, frame(A, B))], [self.a])
        self.assertEqual([p for p, _ in self.fabric.forward(self.a, frame(B, A))], [self.b])
        self.assertEqual(self.fabric.forward(self.a, frame(A, A)), [])

    def test_a_machine_s_mac_belongs_to_its_connection(self):
        self.fabric.forward(self.a, frame(B, A))
        self.assertEqual(self.fabric.forward(self.host, frame(B, A)), [])
        self.fabric.remove(self.a)
        self.assertTrue(self.fabric.forward(self.host, frame(B, A)))

    def test_only_arp_and_ipv4_come_from_outside(self):
        self.assertTrue(self.fabric.forward(self.host, frame(A, HOST, sw.ARP)))
        self.assertTrue(self.fabric.forward(self.host, frame(A, HOST)))
        self.assertEqual(self.fabric.forward(self.host, frame(A, HOST, 0x86DD)), [])
        self.assertEqual(self.fabric.forward(self.host, frame(A, b"\x01" + HOST[1:])), [])

    def test_vlan_tagged_arp_and_ipv4_from_guests_pass(self):
        guest = dhcp.mac_bytes("02:aa:bb:cc:dd:ee")
        def vlan_frame(inner_kind: int) -> bytes:
            tag = struct.pack("!HH", 120, inner_kind)
            return sw.ETHERNET.pack(A, guest, sw.VLAN) + tag + bytes(46)
        self.assertTrue(self.fabric.forward(self.a, vlan_frame(sw.ARP)))
        self.assertTrue(self.fabric.forward(self.a, vlan_frame(sw.IPV4)))
        self.assertEqual(self.fabric.forward(self.a, vlan_frame(0x86DD)), [])

    def test_dhcp_is_answered_here_and_goes_nowhere_else(self):
        (port, answer), = self.fabric.forward(self.a, discover(A))
        self.assertIs(port, self.a)
        source, dest, payload = sw.udp_ports(answer)
        self.assertEqual((source, dest), (67, 68))
        self.assertEqual(socket.inet_ntoa(payload[16:20]), "10.77.0.11")
        # The headers' checksums hold: the sum over each with it is all ones.
        self.assertEqual(sw.checksum(answer[14:34]), 0)
        self.assertEqual(sw.checksum(answer[26:34] + struct.pack("!BBH", 0, 17, len(answer) - 34) + answer[34:]), 0)
        # Another server's answer, as macOS's own, never reaches a machine.
        self.assertEqual(self.fabric.forward(self.host, sw.udp_frame(bytes(240), "10.77.0.1", "255.255.255.255", A)[:6]
                                             + HOST + sw.udp_frame(bytes(240), "10.77.0.1", "255.255.255.255", A)[12:]), [])

    def test_a_request_for_another_s_address_gets_no_answer(self):
        self.assertEqual(self.fabric.forward(self.b, discover(A, source=B)), [])
        self.assertEqual(self.fabric.forward(self.host, discover(HOST)), [])


class Ports(unittest.TestCase):
    def test_frames_come_whole_whatever_the_reads(self):
        port, one, two = sw.Port("p"), frame(A, B), frame(B, A, body=bytes(1486))
        stream = b"".join(sw.HEAD.pack(len(f)) + f for f in (one, two))
        got = []
        for at in range(0, len(stream), 7):
            got += port.frames(stream[at:at + 7])
        self.assertEqual(got, [one, two])

    def test_a_length_no_nic_sends_ends_the_connection(self):
        for length in (0, 13, sw.FRAME_MAX + 1):
            with self.assertRaises(ValueError):
                sw.Port("p").frames(sw.HEAD.pack(length))

    def test_a_port_that_reads_nothing_loses_frames_and_not_memory(self):
        port, big = sw.Port("p"), bytes(60000)
        taken = sum(port.queue(big) for _ in range(200))
        self.assertLessEqual(port.waiting, sw.QUEUE_MAX)
        self.assertEqual(port.dropped, 200 - taken)


class OverItsSocket(unittest.TestCase):
    def test_two_machines_talk_and_one_that_talks_nonsense_is_cut_off(self):
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "s"
            switch = sw.Switch(path, sw.Fabric(LEASES, "10.77.0.1", 24))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            thread = threading.Thread(target=switch.run)
            thread.start()
            ends = [socket.socket(socket.AF_UNIX) for _ in range(3)]
            try:
                for end in ends:
                    end.settimeout(10)
                    end.connect(str(path))
                a, b, bad = ends
                bad.sendall(sw.HEAD.pack(3))
                self.assertEqual(bad.recv(10), b"")
                a.sendall(b"".join(sw.HEAD.pack(len(f)) + f for f in [frame(B, A, body=bytes([n]) * 1486) for n in range(100)]))
                port, got = sw.Port("b"), []
                while len(got) < 100:
                    got += port.frames(b.recv(1 << 16))
                self.assertEqual([f[14] for f in got], list(range(100)))
            finally:
                switch.stop()
                thread.join()
                for end in ends:
                    end.close()
                for end in list(switch.port_of):
                    switch.drop(end)
                switch.listener.close()
                switch.close()
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
