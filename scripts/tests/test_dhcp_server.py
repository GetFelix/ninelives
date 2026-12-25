"""The smoke test's DHCP server (scripts/dhcp_server.py): what it answers,
built and read back byte for byte, without a socket."""
import pathlib
import struct
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import dhcp_server as ds  # noqa: E402

MAC = bytes.fromhex("5254004e4c0b")
OTHER = bytes.fromhex("5254004e4c0c")
LEASES = {MAC: "10.77.0.11", OTHER: "10.77.0.12"}
SERVER = "10.77.0.1"


def ip(text: str) -> bytes:
    return bytes(int(b) for b in text.split("."))


def client(kind: int, mac: bytes = MAC, ciaddr: str = "0.0.0.0", requested: str | None = None,
           server: str | None = None, xid: int = 0x1234_5678, flags: int = 0) -> bytes:
    """A client's message as RFC 2131 lays it out."""
    head = ds.BOOTP.pack(1, 1, 6, 0, xid, 0, flags, ip(ciaddr), b"\0" * 4, b"\0" * 4, b"\0" * 4,
                         mac + b"\0" * 10, b"\0" * 64, b"\0" * 128)
    opts = bytes([53, 1, kind])
    if requested:
        opts += bytes([50, 4]) + ip(requested)
    if server:
        opts += bytes([54, 4]) + ip(server)
    return head + ds.MAGIC + opts + b"\xff"


def read(data: bytes) -> dict:
    op, _, _, _, xid, _, flags, _, yiaddr, _, _, chaddr, _, _ = ds.BOOTP.unpack_from(data)
    self = ds.options(data[ds.BOOTP.size + 4:])
    return {"op": op, "xid": xid, "flags": flags, "yiaddr": ".".join(map(str, yiaddr)), "mac": chaddr[:6],
            "type": self[53][0], "server": ".".join(map(str, self[54])),
            "lease": struct.unpack("!I", self[51])[0] if 51 in self else None,
            "mask": ".".join(map(str, self[1])) if 1 in self else None, "codes": sorted(self)}


class Reply(unittest.TestCase):
    def reply(self, payload: bytes):
        return ds.reply(payload, LEASES, SERVER, 24)

    def test_a_discover_gets_its_mac_s_address_broadcast(self):
        data, to = self.reply(client(ds.DISCOVER))
        got = read(data)
        self.assertEqual(to, "255.255.255.255")
        self.assertEqual((got["op"], got["xid"], got["mac"], got["type"]), (2, 0x1234_5678, MAC, ds.OFFER))
        self.assertEqual((got["yiaddr"], got["server"], got["mask"], got["lease"]),
                         ("10.77.0.11", SERVER, "255.255.255.0", ds.LEASE_SECS))
        # Nothing the test network has none of: no router, DNS or MTU.
        self.assertEqual(got["codes"], [1, 51, 53, 54])

    def test_a_request_for_its_own_address_is_acked(self):
        data, to = self.reply(client(ds.REQUEST, requested="10.77.0.11", server=SERVER))
        self.assertEqual((read(data)["type"], read(data)["yiaddr"], to), (ds.ACK, "10.77.0.11", "255.255.255.255"))

    def test_a_renewal_is_acked_at_the_client_s_address(self):
        data, to = self.reply(client(ds.REQUEST, ciaddr="10.77.0.11"))
        self.assertEqual((read(data)["type"], to), (ds.ACK, "10.77.0.11"))

    def test_another_address_is_naked(self):
        for req in (client(ds.REQUEST, requested="10.77.0.12", server=SERVER), client(ds.REQUEST, ciaddr="10.77.0.99")):
            data, to = self.reply(req)
            got = read(data)
            self.assertEqual((got["type"], got["yiaddr"], got["lease"], to), (ds.NAK, "0.0.0.0", None, "255.255.255.255"))

    def test_another_server_s_offer_taken_is_left_alone(self):
        self.assertIsNone(self.reply(client(ds.REQUEST, requested="10.77.0.11", server="10.77.0.2")))

    def test_an_unknown_mac_gets_nothing(self):
        self.assertIsNone(self.reply(client(ds.DISCOVER, mac=bytes(6))))

    def test_what_is_not_a_client_s_discover_or_request_gets_nothing(self):
        good = client(ds.DISCOVER)
        reply_op = bytes([2]) + good[1:]
        no_magic = good[:ds.BOOTP.size] + b"\0\0\0\0" + good[ds.BOOTP.size + 4:]
        release = client(7)
        cut = good[:ds.BOOTP.size + 6]
        long_option = good[:ds.BOOTP.size + 4] + bytes([53, 9, 1])
        for bad in (reply_op, no_magic, release, cut, long_option, b"", b"\0" * 300):
            self.assertIsNone(self.reply(bad), bad[:8])

    def test_the_broadcast_flag_is_kept(self):
        data, _ = self.reply(client(ds.DISCOVER, flags=0x8000))
        self.assertEqual(read(data)["flags"], 0x8000)

    def test_a_split_option_is_joined(self):
        self.assertEqual(ds.options(bytes([50, 2, 10, 77, 50, 2, 0, 11, 255])), {50: ip("10.77.0.11")})
        self.assertIsNone(ds.options(bytes([50, 4, 10])))

    def test_macs_read(self):
        self.assertEqual(ds.mac_bytes("52:54:00:4e:4c:0b"), MAC)
        with self.assertRaises(ValueError):
            ds.mac_bytes("52:54:00:4e:4c")


if __name__ == "__main__":
    unittest.main()
