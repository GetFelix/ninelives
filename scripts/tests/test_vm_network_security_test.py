"""Unit tests for scripts/vm_network_security_test.py (#346, #583, #585)."""

import ast
import ipaddress
import json
import pathlib
import subprocess
import sys
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import image_common as ic  # noqa: E402
import vm_network_security_test as ns  # noqa: E402


class FrameBuildersAndParsers(unittest.TestCase):
    def test_ipv4_udp_frame_round_trip_untagged_and_tagged(self):
        for vlan in (None, 120, 121):
            frame = ns.build_ipv4_udp_frame(
                "02:4e:00:00:00:01",
                "02:4e:00:00:00:02",
                "10.20.0.10",
                "10.20.0.11",
                40000,
                51820,
                b"\x04\x00\x00\x00" + b"\x11" * 24,
                vlan=vlan,
            )
            eth = ns.parse_ethernet_header(frame)
            self.assertIsNotNone(eth)
            self.assertEqual(eth.src_mac, "02:4e:00:00:00:01")
            self.assertEqual(eth.dst_mac, "02:4e:00:00:00:02")
            self.assertEqual(eth.vlan, vlan)
            self.assertEqual(eth.ethertype, ns.ETH_P_IP)
            # RFC 1071 checksum verification over the 20-byte IPv4 header yields 0.
            self.assertEqual(ns.ipv4_checksum(eth.payload[:20]), 0)
            udp = ns.parse_ipv4_udp(eth.payload)
            self.assertIsNotNone(udp)
            self.assertEqual((udp.src_ip, udp.dst_ip, udp.src_port, udp.dst_port),
                             ("10.20.0.10", "10.20.0.11", 40000, 51820))
            self.assertTrue(ns.is_wireguard_packet(udp))

    def test_arp_and_vxlan_frame_parsing(self):
        arp = ns.build_arp_frame("02:de:ad:be:ef:01", "10.77.0.50", "10.77.0.11", vlan=120)
        eth = ns.parse_ethernet_header(arp)
        self.assertIsNotNone(eth)
        self.assertEqual(eth.ethertype, ns.ETH_P_ARP)
        self.assertEqual(eth.vlan, 120)

        inner = ns.build_ipv4_udp_frame(
            "02:4e:00:00:00:01", "02:4e:00:00:00:02",
            "10.20.2.10", "10.20.2.11", 1000, 2000, b"SECRET-CANARY",
        )
        vxlan = ns.build_vxlan_frame(
            "52:54:00:00:00:50", "52:54:00:00:00:31",
            "10.77.1.50", "10.77.1.31", 4096, inner,
        )
        v_eth = ns.parse_ethernet_header(vxlan)
        v_udp = ns.parse_ipv4_udp(v_eth.payload)
        self.assertEqual(ns.parse_vxlan_vni(v_udp), 4096)
        self.assertFalse(ns.is_wireguard_packet(v_udp))

    def test_invalid_mac_vlan_and_vni_rejected(self):
        with self.assertRaises(ValueError):
            ns.parse_mac("not-a-mac")
        with self.assertRaises(ValueError):
            ns.build_ipv4_udp_frame("02:4e:00:00:00:01", "ff:ff:ff:ff:ff:ff", "10.0.0.1", "10.0.0.2", 1, 2, b"", vlan=0)
        with self.assertRaises(ValueError):
            ns.build_vxlan_frame("02:4e:00:00:00:01", "ff:ff:ff:ff:ff:ff", "10.0.0.1", "10.0.0.2", 1 << 24, b"")


class WireCaptureAnalysis(unittest.TestCase):
    def test_detects_wireguard_cleartext_vxlan_plaintext_and_spoofs(self):
        marker = b"CANARY-PAYLOAD-99"
        wg = ns.build_ipv4_udp_frame(
            "52:54:00:00:00:31", "52:54:00:00:00:32",
            "10.77.1.31", "10.77.2.32", 51820, 51820,
            b"\x04\x00\x00\x00" + b"\xde\xad" * 20,
        )
        spoof_arp = ns.build_arp_frame("02:de:ad:be:ef:01", "10.77.0.50", "10.77.0.11")
        inner = ns.build_ipv4_udp_frame(
            "02:4e:00:00:00:01", "02:4e:00:00:00:02",
            "10.20.2.10", "10.20.2.11", 5000, 6000, marker,
        )
        leak_vxlan = ns.build_vxlan_frame(
            "52:54:00:00:00:31", "52:54:00:00:00:32",
            "10.77.1.31", "10.77.2.32", 4096, inner,
        )

        clean = ns.analyze_wire_capture(
            [wg],
            plaintext_markers=(marker,),
            spoof_macs=frozenset({"02:de:ad:be:ef:01"}),
            spoof_ips=frozenset({"10.77.0.50"}),
        )
        self.assertEqual(clean.wireguard_packets, 1)
        self.assertEqual(clean.cleartext_vxlan_packets, 0)
        self.assertEqual(clean.plaintext_marker_hits, 0)
        self.assertEqual(clean.spoofed_mac_hits, 0)
        self.assertEqual(clean.spoofed_ip_hits, 0)

        dirty = ns.analyze_wire_capture(
            [wg, spoof_arp, leak_vxlan],
            plaintext_markers=(marker,),
            spoof_macs=frozenset({"02:de:ad:be:ef:01"}),
            spoof_ips=frozenset({"10.77.0.50"}),
        )
        self.assertEqual(dirty.wireguard_packets, 1)
        self.assertEqual(dirty.cleartext_vxlan_packets, 1)
        self.assertEqual(dirty.plaintext_marker_hits, 1)
        self.assertEqual(dirty.spoofed_mac_hits, 2)  # Ethernet src + ARP sender MAC
        self.assertEqual(dirty.spoofed_ip_hits, 1)


class ScenarioVerifiers(unittest.TestCase):
    def test_vlan_isolation_verifier_accepts_clean_and_flags_every_violation(self):
        good = {
            "other_tenant_tcp": False,
            "other_tenant_icmp": False,
            "host_reachable": {"10.77.0.11": False, "10.20.0.1": False},
            "felix_reachable": {"10.77.0.11:7000": False, "10.77.0.11:8443": False},
            "metadata_reachable": False,
            "spoof_frames_sent": True,
        }
        clean_wire = ns.WireCaptureSummary(12, 0, 0, 0, 0, 0)
        self.assertEqual(ns.verify_vlan_isolation_report(good, clean_wire), [])

        bad = {
            "other_tenant_tcp": True,
            "other_tenant_icmp": False,
            "host_reachable": {"10.77.0.11": True},
            "felix_reachable": {"10.77.0.11:7000": True},
            "metadata_reachable": True,
            "spoof_frames_sent": False,
        }
        bad_wire = ns.WireCaptureSummary(12, 0, 0, 1, 2, 3)
        errs = ns.verify_vlan_isolation_report(bad, bad_wire)
        self.assertEqual(len(errs), 8, errs)

    def test_lan_verifier_checks_range_external_router_and_restart_lease(self):
        self.assertEqual(ns.verify_lan_lease_in_range("10.77.0.200", "10.77.0.192/26"), [])
        self.assertTrue(ns.verify_lan_lease_in_range("10.77.0.50", "10.77.0.192/26"))

        good = {
            "own_ip": "10.77.0.200",
            "external_reached_guest": True,
            "direct_machine_reachable": {"10.77.0.11": False, "10.77.0.21": False, "10.77.0.31": False},
            "via_router_machine_reachable": {"10.77.0.11": False, "10.77.0.21": False, "10.77.0.31": False},
            "spoof_frames_sent": True,
        }
        self.assertEqual(
            ns.verify_lan_report(good, lan_guests_cidr="10.77.0.192/26", wire=ns.WireCaptureSummary(5, 0, 0, 0, 0, 0)),
            [],
        )
        bad = {
            "own_ip": "10.77.0.10",
            "external_reached_guest": False,
            "direct_machine_reachable": {"10.77.0.11": True},
            "via_router_machine_reachable": {"10.77.0.21": True},
            "spoof_frames_sent": True,
        }
        errs = ns.verify_lan_report(bad, lan_guests_cidr="10.77.0.192/26", wire=ns.WireCaptureSummary(5, 0, 0, 0, 1, 0))
        self.assertEqual(len(errs), 5, errs)

        self.assertEqual(
            ns.verify_nl_network_restart_kept_lease(before_ip="10.77.0.31", after_ip="10.77.0.31", machine_reachable_after=True),
            [],
        )
        self.assertEqual(
            len(ns.verify_nl_network_restart_kept_lease(before_ip="10.77.0.31", after_ip="10.77.0.99", machine_reachable_after=False)),
            2,
        )

    def test_tunnel_verifier_checks_mtu_transfer_encryption_injection_and_eviction(self):
        good_wire = ns.WireCaptureSummary(100, wireguard_packets=80, cleartext_vxlan_packets=0,
                                          plaintext_marker_hits=0, spoofed_mac_hits=0, spoofed_ip_hits=0)
        self.assertEqual(
            ns.verify_tunnel_report(
                guest_a_mtu=1370,
                guest_b_mtu=1370,
                bytes_transferred=ns.TUNNEL_TRANSFER_BYTES,
                min_bytes=ns.TUNNEL_TRANSFER_BYTES,
                sha256_match=True,
                wire=good_wire,
                injected_own_ip_received=False,
                injected_spoofed_worker_received=False,
                reachable_after_removal=False,
            ),
            [],
        )
        bad_wire = ns.WireCaptureSummary(100, wireguard_packets=0, cleartext_vxlan_packets=3,
                                         plaintext_marker_hits=2, spoofed_mac_hits=0, spoofed_ip_hits=0)
        errs = ns.verify_tunnel_report(
            guest_a_mtu=1500,
            guest_b_mtu=1500,
            bytes_transferred=1024,
            min_bytes=ns.TUNNEL_TRANSFER_BYTES,
            sha256_match=False,
            wire=bad_wire,
            injected_own_ip_received=True,
            injected_spoofed_worker_received=True,
            reachable_after_removal=True,
        )
        self.assertEqual(len(errs), 10, errs)


class ProbeScriptsAndPlans(unittest.TestCase):
    def test_generated_probe_scripts_are_valid_python(self):
        p1 = ns.build_vlan_isolation_probe(
            other_tenant_ip="10.20.1.10",
            host_ips=["10.77.0.11"],
            felix_targets=[("10.77.0.11", 7000)],
            metadata_ip=ns.METADATA_IP,
            spoof_mac="02:de:ad:be:ef:01",
            spoof_ip="10.20.0.250",
            marker="TEST-MARKER",
        )
        p2 = ns.build_tunnel_transfer_probe(peer_ip="10.20.2.11")
        p3 = ns.build_tunnel_receiver_script()
        for src in (p1, p2, p3):
            ast.parse(src)

    def test_plans_align_with_compute_profile_networks(self):
        compute = ic.tomllib.loads(ic.variant_init_config("production", profile=ic.load_profile("compute")).decode())
        machines_nets = [ipaddress.IPv4Network(m) for m in compute["guest"]["machines"]]
        guest_nets = [ipaddress.IPv4Network(s) for s in compute["guest"]["subnets"]]

        # LAN guest range must sit inside compute's guest.machines.
        lan = ns.lan_plan()
        lan_net = ipaddress.IPv4Network(lan["lan_guests_cidr"])
        self.assertTrue(any(lan_net.subnet_of(m) for m in machines_nets))
        self.assertIn("--lan", lan["network"]["args"])
        self.assertIn("network.lan", lan["grants"])

        # Tunnel machines sit on two distinct subnets, both inside guest.machines;
        # tunnel guest network has NO --vlan flag.
        tun = ns.tunnel_plan()
        sub_a, sub_b = (ipaddress.IPv4Network(s) for s in tun["subnets"])
        self.assertFalse(sub_a.overlaps(sub_b))
        self.assertTrue(any(sub_a.subnet_of(m) for m in machines_nets))
        self.assertTrue(any(sub_b.subnet_of(m) for m in machines_nets))
        self.assertNotIn("--vlan", tun["network"]["args"])
        self.assertTrue(any(ipaddress.IPv4Network(ns.TUNNEL_GUEST_SUBNET).subnet_of(g) for g in guest_nets))

        # VLAN isolation uses two distinct VLANs inside guest.subnets.
        iso = ns.vlan_isolation_plan()
        self.assertEqual(len(iso["networks"]), 2)
        self.assertIn(str(ns.TENANT_A_VLAN), iso["networks"][0]["args"])
        self.assertIn(str(ns.TENANT_B_VLAN), iso["networks"][1]["args"])

    def test_cli_self_test_and_plan(self):
        r = subprocess.run([sys.executable, "-I", str(SCRIPTS / "vm_network_security_test.py"), "--self-test"],
                           check=True, capture_output=True, text=True)
        self.assertIn("self-test OK", r.stdout)
        p = subprocess.run([sys.executable, "-I", str(SCRIPTS / "vm_network_security_test.py"), "plan"],
                           check=True, capture_output=True, text=True)
        data = json.loads(p.stdout)
        self.assertEqual(set(data), {"vlan_isolation", "lan", "tunnel"})


if __name__ == "__main__":
    unittest.main()
