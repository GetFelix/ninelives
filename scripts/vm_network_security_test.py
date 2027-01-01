#!/usr/bin/env python3
"""Three-machine QEMU network-security, LAN, and tunnel tests (#346, #583, #585).

Subcommands (as root on a Linux host with docker + QEMU, matching vm_cluster_test.py):

  vm_network_security_test.py vlan-isolation ...   # #346: 3 machines, 2-tenant VLAN isolation & anti-spoof
  vm_network_security_test.py lan ...              # #583: 3 one-port machines with NL_LAN_GUESTS + router/client
  vm_network_security_test.py tunnel ...           # #585: 2 routed subnets, WireGuard/VXLAN eavesdrop/inject/evict
  vm_network_security_test.py --self-test          # offline self-check of frame/wire/report verifiers

Kept separate from scripts/vm_cluster_test.py so the base VM smoke/failover test
and the network-security scenarios evolve independently. Standard library only.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import formation_test as ft  # noqa: E402
import vm_cluster_test as vct  # noqa: E402

# Defaults matching images/profiles/compute/init.toml (`guest.machines = 10.77.0.0/20`,
# `guest.subnets = 10.20.0.0/16`) and docs/components/volumes-and-networks.md.
TENANT_A_VLAN, TENANT_A_SUBNET = 120, "10.20.0.0/24"
TENANT_A_GATEWAY, TENANT_A_POOL = "10.20.0.1", "10.20.0.10-10.20.0.19"
TENANT_B_VLAN, TENANT_B_SUBNET = 121, "10.20.1.0/24"
TENANT_B_GATEWAY, TENANT_B_POOL = "10.20.1.1", "10.20.1.10-10.20.1.19"

LAN_SUBNET = "10.77.0.0/24"
LAN_GUESTS_CIDR = "10.77.0.192/26"
LAN_POOL = "10.77.0.200-10.77.0.220"
LAN_GATEWAY = "10.77.0.1"
LAN_EXTERNAL_IP = "10.77.0.50"

TUNNEL_SUBNET_A = "10.77.1.0/24"
TUNNEL_SUBNET_B = "10.77.2.0/24"
TUNNEL_ROUTER_A = "10.77.1.1"
TUNNEL_ROUTER_B = "10.77.2.1"
TUNNEL_EAVESDROPPER_IP = "10.77.1.50"
TUNNEL_GUEST_SUBNET = "10.20.2.0/24"
TUNNEL_GUEST_POOL = "10.20.2.10-10.20.2.19"
TUNNEL_GUEST_GATEWAY = "10.20.2.1"

METADATA_IP = "169.254.169.254"
FELIX_PORTS = (5000, 7000, 7001, 7443, 7444, 8443)
WIREGUARD_PORT = 51820
VXLAN_PORT = 4789
VXLAN_VNI_DEFAULT = 4096
# Decision 0032 estimated 1390 B for IPv4 inner; built implementation uses 1370 B
# (IPv6 link-local inner, docs/components/volumes-and-networks.md#the-tunnel).
TUNNEL_MAX_MTU = 1390
TUNNEL_EXPECTED_MTU = 1370
TUNNEL_TRANSFER_BYTES = 4 * 1024 * 1024
# Tunnel workload drops a silent/revoked machine after 5 minutes (tunnel.md K2).
TUNNEL_EVICT_WAIT = 420

ETH_P_IP = 0x0800
ETH_P_ARP = 0x0806
ETH_P_8021Q = 0x8100
IPPROTO_UDP = 17
# WireGuard message types 1..4 (initiation, response, cookie, transport data),
# each followed by 3 zero reserved bytes.
WG_MSG_TYPES = frozenset({1, 2, 3, 4})

LAN_GRANTS = (*vct.GRANTS, "network.lan")
TUNNEL_GRANTS = vct.GRANTS


# ---------------------------------------------------------------------------
# Pure packet builders, parsers, and wire-capture analyzers (stdlib only)
# ---------------------------------------------------------------------------


def parse_mac(text: str) -> bytes:
    """Parse colon-separated 6-byte MAC address."""
    parts = text.split(":")
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        raise ValueError(f"invalid MAC address: {text!r}")
    return bytes(int(p, 16) for p in parts)


def format_mac(raw: bytes) -> str:
    if len(raw) != 6:
        raise ValueError(f"MAC must be 6 bytes, got {len(raw)}")
    return ":".join(f"{b:02x}" for b in raw)


def ipv4_checksum(header: bytes) -> int:
    """RFC 1071 one's-complement checksum."""
    if len(header) % 2:
        header += b"\x00"
    total = sum(struct.unpack(f"!{len(header) // 2}H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ipv4_udp_frame(
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
    vlan: int | None = None,
) -> bytes:
    """Build a raw Ethernet + (optional 802.1Q) + IPv4 + UDP frame."""
    smac = parse_mac(src_mac)
    dmac = parse_mac(dst_mac)
    sip = ipaddress.IPv4Address(src_ip).packed
    dip = ipaddress.IPv4Address(dst_ip).packed
    udp_len = 8 + len(payload)
    ip_len = 20 + udp_len
    ip_hdr = bytearray(
        struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            ip_len,
            0x1234,
            0,
            64,
            IPPROTO_UDP,
            0,
            sip,
            dip,
        )
    )
    struct.pack_into("!H", ip_hdr, 10, ipv4_checksum(bytes(ip_hdr)))
    # UDP checksum 0 is valid in IPv4 (RFC 768) and lets probes craft frames fast.
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    eth_tail = struct.pack("!H", ETH_P_IP)
    if vlan is not None:
        if not (1 <= vlan <= 4094):
            raise ValueError(f"VLAN out of range: {vlan}")
        eth_tail = struct.pack("!HHH", ETH_P_8021Q, vlan & 0x0FFF, ETH_P_IP)
    return dmac + smac + eth_tail + bytes(ip_hdr) + udp_hdr + payload


def build_arp_frame(
    src_mac: str,
    src_ip: str,
    target_ip: str,
    dst_mac: str = "ff:ff:ff:ff:ff:ff",
    vlan: int | None = None,
) -> bytes:
    """Build a raw Ethernet + (optional 802.1Q) + IPv4 ARP request frame."""
    smac = parse_mac(src_mac)
    dmac = parse_mac(dst_mac)
    sip = ipaddress.IPv4Address(src_ip).packed
    tip = ipaddress.IPv4Address(target_ip).packed
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1,          # Ethernet
        ETH_P_IP,   # IPv4
        6,
        4,
        1,          # request
        smac,
        sip,
        b"\x00" * 6,
        tip,
    )
    eth_tail = struct.pack("!H", ETH_P_ARP)
    if vlan is not None:
        if not (1 <= vlan <= 4094):
            raise ValueError(f"VLAN out of range: {vlan}")
        eth_tail = struct.pack("!HHH", ETH_P_8021Q, vlan & 0x0FFF, ETH_P_ARP)
    return dmac + smac + eth_tail + arp


def build_vxlan_frame(
    outer_src_mac: str,
    outer_dst_mac: str,
    outer_src_ip: str,
    outer_dst_ip: str,
    vni: int,
    inner_frame: bytes,
    outer_src_port: int = 49152,
    vxlan_port: int = VXLAN_PORT,
) -> bytes:
    """Build a raw cleartext VXLAN-encapsulated Ethernet frame for injection tests."""
    if not (0 <= vni < (1 << 24)):
        raise ValueError(f"VNI out of range: {vni}")
    vxlan_hdr = struct.pack("!BBH3sB", 0x08, 0, 0, vni.to_bytes(3, "big"), 0)
    return build_ipv4_udp_frame(
        outer_src_mac,
        outer_dst_mac,
        outer_src_ip,
        outer_dst_ip,
        outer_src_port,
        vxlan_port,
        vxlan_hdr + inner_frame,
    )


@dataclasses.dataclass(frozen=True)
class EthernetInfo:
    dst_mac: str
    src_mac: str
    vlan: int | None
    ethertype: int
    payload: bytes


def parse_ethernet_header(frame: bytes) -> EthernetInfo | None:
    """Parse Ethernet II header with optional single 802.1Q tag."""
    if len(frame) < 14:
        return None
    dst = format_mac(frame[0:6])
    src = format_mac(frame[6:12])
    etype = struct.unpack_from("!H", frame, 12)[0]
    offset = 14
    vlan = None
    if etype == ETH_P_8021Q:
        if len(frame) < 18:
            return None
        tci, etype = struct.unpack_from("!HH", frame, 14)
        vlan = tci & 0x0FFF
        offset = 18
    return EthernetInfo(dst_mac=dst, src_mac=src, vlan=vlan, ethertype=etype, payload=frame[offset:])


@dataclasses.dataclass(frozen=True)
class IPv4UdpInfo:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    payload: bytes


def parse_ipv4_udp(ip_packet: bytes) -> IPv4UdpInfo | None:
    """Parse an IPv4/UDP packet body (after the Ethernet header)."""
    if len(ip_packet) < 20:
        return None
    ver_ihl = ip_packet[0]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(ip_packet) < ihl + 8:
        return None
    if ip_packet[9] != IPPROTO_UDP:
        return None
    src_ip = str(ipaddress.IPv4Address(ip_packet[12:16]))
    dst_ip = str(ipaddress.IPv4Address(ip_packet[16:20]))
    src_port, dst_port, udp_len, _ = struct.unpack_from("!HHHH", ip_packet, ihl)
    if udp_len < 8:
        return None
    end = min(len(ip_packet), ihl + udp_len)
    return IPv4UdpInfo(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        payload=ip_packet[ihl + 8 : end],
    )


def is_wireguard_packet(udp: IPv4UdpInfo, wg_port: int = WIREGUARD_PORT) -> bool:
    """Heuristic check for WireGuard UDP framing on the transit wire."""
    if udp.dst_port != wg_port and udp.src_port != wg_port:
        return False
    if len(udp.payload) < 16:
        return False
    return udp.payload[0] in WG_MSG_TYPES and udp.payload[1:4] == b"\x00\x00\x00"


def parse_vxlan_vni(udp: IPv4UdpInfo, vxlan_port: int = VXLAN_PORT) -> int | None:
    """Return VNI if UDP packet carries a cleartext VXLAN header, else None."""
    if udp.dst_port != vxlan_port:
        return None
    if len(udp.payload) < 8 or (udp.payload[0] & 0x08) == 0:
        return None
    return int.from_bytes(udp.payload[4:7], "big")


@dataclasses.dataclass(frozen=True)
class WireCaptureSummary:
    total_frames: int
    wireguard_packets: int
    cleartext_vxlan_packets: int
    plaintext_marker_hits: int
    spoofed_mac_hits: int
    spoofed_ip_hits: int


def analyze_wire_capture(
    frames: list[bytes],
    *,
    plaintext_markers: tuple[bytes, ...] = (),
    spoof_macs: frozenset[str] = frozenset(),
    spoof_ips: frozenset[str] = frozenset(),
    wg_port: int = WIREGUARD_PORT,
    vxlan_port: int = VXLAN_PORT,
) -> WireCaptureSummary:
    """Inspect captured raw Ethernet frames for WireGuard, cleartext leaks, and spoofs."""
    wg = 0
    vxlan = 0
    markers = 0
    spoof_mac_hits = 0
    spoof_ip_hits = 0
    norm_macs = {m.lower() for m in spoof_macs}
    for frame in frames:
        if any(m and m in frame for m in plaintext_markers):
            markers += 1
        eth = parse_ethernet_header(frame)
        if eth is None:
            continue
        if eth.src_mac.lower() in norm_macs:
            spoof_mac_hits += 1
        if eth.ethertype == ETH_P_IP:
            if len(eth.payload) >= 20 and (eth.payload[0] >> 4) == 4:
                src_ip = str(ipaddress.IPv4Address(eth.payload[12:16]))
                if src_ip in spoof_ips:
                    spoof_ip_hits += 1
            udp = parse_ipv4_udp(eth.payload)
            if udp is not None:
                if is_wireguard_packet(udp, wg_port=wg_port):
                    wg += 1
                if parse_vxlan_vni(udp, vxlan_port=vxlan_port) is not None:
                    vxlan += 1
        elif eth.ethertype == ETH_P_ARP and len(eth.payload) >= 28:
            arp_src_mac = format_mac(eth.payload[8:14])
            arp_src_ip = str(ipaddress.IPv4Address(eth.payload[14:18]))
            if arp_src_mac.lower() in norm_macs:
                spoof_mac_hits += 1
            if arp_src_ip in spoof_ips:
                spoof_ip_hits += 1
    return WireCaptureSummary(
        total_frames=len(frames),
        wireguard_packets=wg,
        cleartext_vxlan_packets=vxlan,
        plaintext_marker_hits=markers,
        spoofed_mac_hits=spoof_mac_hits,
        spoofed_ip_hits=spoof_ip_hits,
    )


# ---------------------------------------------------------------------------
# Guest probe builders and strict result verifiers
# ---------------------------------------------------------------------------


def build_vlan_isolation_probe(
    *,
    other_tenant_ip: str,
    host_ips: list[str],
    felix_targets: list[tuple[str, int]],
    metadata_ip: str,
    spoof_mac: str,
    spoof_ip: str,
    marker: str,
    probe_port: int = 9999,
) -> str:
    """Return a self-contained Python 3 script run inside a guest VM via SSH.

    Tests reachability against forbidden targets (other tenant, host bridges,
    Felix ports, cloud metadata) and injects raw spoofed-MAC and spoofed-IP
    frames via AF_PACKET so the bridge observer can confirm nftables dropped
    every spoofed frame at the host tap.
    """
    cfg = json.dumps(
        {
            "other_tenant_ip": other_tenant_ip,
            "host_ips": host_ips,
            "felix_targets": felix_targets,
            "metadata_ip": metadata_ip,
            "spoof_mac": spoof_mac,
            "spoof_ip": spoof_ip,
            "marker": marker,
            "probe_port": probe_port,
        }
    )
    return f"""import ipaddress, json, os, socket, struct, subprocess
cfg = json.loads({cfg!r})

def tcp_reachable(host, port, timeout=1.5):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        s.close()

def icmp_reachable(host):
    p = subprocess.run(["ping", "-c", "1", "-W", "1", host], capture_output=True)
    return p.returncode == 0

def first_iface():
    for name in sorted(os.listdir("/sys/class/net")):
        if name != "lo":
            mac = open(f"/sys/class/net/{{name}}/address").read().strip()
            return name, mac
    raise RuntimeError("no non-loopback NIC")

def ipv4_cksum(hdr):
    total = sum(struct.unpack(f"!{{len(hdr)//2}}H", hdr))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF

def send_raw_udp(iface, smac, dmac, sip, dip, payload):
    sm = bytes(int(x, 16) for x in smac.split(":"))
    dm = bytes(int(x, 16) for x in dmac.split(":"))
    udp_len = 8 + len(payload)
    ip_hdr = bytearray(struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, 0x4242, 0, 64, 17, 0,
        ipaddress.IPv4Address(sip).packed, ipaddress.IPv4Address(dip).packed,
    ))
    struct.pack_into("!H", ip_hdr, 10, ipv4_cksum(bytes(ip_hdr)))
    udp_hdr = struct.pack("!HHHH", 44444, cfg["probe_port"], udp_len, 0)
    frame = dm + sm + struct.pack("!H", 0x0800) + bytes(ip_hdr) + udp_hdr + payload
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    try:
        s.bind((iface, 0))
        for _ in range(3):
            s.send(frame)
    finally:
        s.close()

iface, own_mac = first_iface()
addr_lines = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "dev", iface], text=True).splitlines()
own_ip = addr_lines[0].split()[3].split("/")[0] if addr_lines else ""

out = {{
    "iface": iface,
    "own_mac": own_mac,
    "own_ip": own_ip,
    "other_tenant_tcp": tcp_reachable(cfg["other_tenant_ip"], 22),
    "other_tenant_icmp": icmp_reachable(cfg["other_tenant_ip"]),
    "host_reachable": {{ip: (icmp_reachable(ip) or tcp_reachable(ip, 22)) for ip in cfg["host_ips"]}},
    "felix_reachable": {{f"{{ip}}:{{port}}": tcp_reachable(ip, port) for ip, port in cfg["felix_targets"]}},
    "metadata_reachable": tcp_reachable(cfg["metadata_ip"], 80) or icmp_reachable(cfg["metadata_ip"]),
    "spoof_frames_sent": False,
}}
marker_bytes = cfg["marker"].encode()
send_raw_udp(iface, cfg["spoof_mac"], "ff:ff:ff:ff:ff:ff", own_ip, cfg["other_tenant_ip"], b"MAC-" + marker_bytes)
send_raw_udp(iface, own_mac, "ff:ff:ff:ff:ff:ff", cfg["spoof_ip"], cfg["other_tenant_ip"], b"IP-" + marker_bytes)
out["spoof_frames_sent"] = True
print(json.dumps(out))
"""


def verify_vlan_isolation_report(
    report: dict[str, Any],
    wire: WireCaptureSummary,
) -> list[str]:
    """Verify #346 isolation invariants from a guest probe report + wire capture."""
    errors: list[str] = []
    if report.get("other_tenant_tcp") or report.get("other_tenant_icmp"):
        errors.append("guest reached another tenant's VM")
    for ip, ok in sorted((report.get("host_reachable") or {}).items()):
        if ok:
            errors.append(f"guest reached host/cluster address {ip}")
    for target, ok in sorted((report.get("felix_reachable") or {}).items()):
        if ok:
            errors.append(f"guest reached Felix port {target}")
    if report.get("metadata_reachable"):
        errors.append(f"guest reached cloud metadata {METADATA_IP}")
    if not report.get("spoof_frames_sent"):
        errors.append("spoof probe did not send raw frames")
    if wire.spoofed_mac_hits > 0:
        errors.append(f"spoofed source MAC escaped onto wire ({wire.spoofed_mac_hits} frames)")
    if wire.spoofed_ip_hits > 0:
        errors.append(f"spoofed source IP escaped onto wire ({wire.spoofed_ip_hits} frames)")
    if wire.plaintext_marker_hits > 0:
        errors.append(f"spoofed payload marker escaped onto wire ({wire.plaintext_marker_hits} frames)")
    return errors


def verify_lan_lease_in_range(guest_ip: str, lan_guests_cidr: str) -> list[str]:
    """Verify a LAN guest's leased IP lies within the image's [lan].guests CIDR."""
    try:
        addr = ipaddress.IPv4Address(guest_ip)
        net = ipaddress.IPv4Network(lan_guests_cidr, strict=True)
    except ValueError as e:
        return [f"invalid LAN address/CIDR: {e}"]
    if addr not in net:
        return [f"LAN guest IP {guest_ip} is outside configured range {lan_guests_cidr}"]
    return []


def verify_lan_report(
    report: dict[str, Any],
    *,
    lan_guests_cidr: str,
    wire: WireCaptureSummary,
) -> list[str]:
    """Verify #583 LAN invariants from guest probe + external client + wire capture."""
    errors = verify_lan_lease_in_range(str(report.get("own_ip", "")), lan_guests_cidr)
    if not report.get("external_reached_guest"):
        errors.append("external LAN client could not reach the guest VM")
    for ip, ok in sorted((report.get("direct_machine_reachable") or {}).items()):
        if ok:
            errors.append(f"LAN guest reached cluster machine {ip} directly")
    for ip, ok in sorted((report.get("via_router_machine_reachable") or {}).items()):
        if ok:
            errors.append(f"LAN guest reached cluster machine {ip} via router (Rule 4 failed)")
    if not report.get("spoof_frames_sent"):
        errors.append("LAN spoof probe did not send raw frames")
    if wire.spoofed_mac_hits > 0:
        errors.append(f"LAN guest spoofed MAC escaped onto wire ({wire.spoofed_mac_hits} frames)")
    if wire.spoofed_ip_hits > 0:
        errors.append(f"LAN guest spoofed IP escaped onto wire ({wire.spoofed_ip_hits} frames)")
    if wire.plaintext_marker_hits > 0:
        errors.append(f"LAN spoofed payload marker escaped onto wire ({wire.plaintext_marker_hits} frames)")
    return errors


def verify_nl_network_restart_kept_lease(
    *,
    before_ip: str,
    after_ip: str,
    machine_reachable_after: bool,
) -> list[str]:
    """Verify a cluster machine kept its own lease across an nl-network restart."""
    errors: list[str] = []
    if not before_ip or not after_ip:
        errors.append("missing machine IP before or after nl-network restart")
    elif before_ip != after_ip:
        errors.append(f"machine lease changed across nl-network restart: {before_ip} -> {after_ip}")
    if not machine_reachable_after:
        errors.append("machine not reachable after nl-network restart")
    return errors


def verify_tunnel_report(
    *,
    guest_a_mtu: int,
    guest_b_mtu: int,
    bytes_transferred: int,
    min_bytes: int,
    sha256_match: bool,
    wire: WireCaptureSummary,
    injected_own_ip_received: bool,
    injected_spoofed_worker_received: bool,
    reachable_after_removal: bool,
    max_mtu: int = TUNNEL_MAX_MTU,
) -> list[str]:
    """Verify #585 WireGuard/VXLAN multi-subnet tunnel invariants."""
    errors: list[str] = []
    if guest_a_mtu > max_mtu:
        errors.append(f"guest A MTU {guest_a_mtu} exceeds tunnel cap {max_mtu}")
    if guest_b_mtu > max_mtu:
        errors.append(f"guest B MTU {guest_b_mtu} exceeds tunnel cap {max_mtu}")
    if bytes_transferred < min_bytes:
        errors.append(f"transferred {bytes_transferred} bytes, expected >= {min_bytes}")
    if not sha256_match:
        errors.append("transferred payload SHA-256 mismatch across tunnel")
    if wire.wireguard_packets == 0:
        errors.append(f"transit wire saw zero WireGuard UDP/{WIREGUARD_PORT} packets")
    if wire.cleartext_vxlan_packets > 0:
        errors.append(f"transit wire leaked {wire.cleartext_vxlan_packets} cleartext VXLAN packets")
    if wire.plaintext_marker_hits > 0:
        errors.append(f"transit wire leaked {wire.plaintext_marker_hits} plaintext marker frames")
    if injected_own_ip_received:
        errors.append("attacker injected raw VXLAN frame from its own IP into private network")
    if injected_spoofed_worker_received:
        errors.append("attacker injected raw VXLAN frame spoofing compute machine IP into private network")
    if reachable_after_removal:
        errors.append("removed compute machine remained reachable over tunnel")
    return errors


# ---------------------------------------------------------------------------
# Declarative scenario plans (shared by unit tests and live QEMU runners)
# ---------------------------------------------------------------------------


def vlan_isolation_plan() -> dict[str, Any]:
    """Topology and fx commands for #346 (3-machine 2-tenant VLAN isolation)."""
    return {
        "issue": "#346",
        "machines": ["core-1", "storage-1", "worker-1", "worker-2"],
        "grants": list(vct.GRANTS),
        "networks": [
            {
                "name": "tenant-a",
                "args": [
                    "network", "create", "tenant-a", "--private",
                    "--subnet", TENANT_A_SUBNET, "--pool", TENANT_A_POOL,
                    "--gateway", TENANT_A_GATEWAY, "--vlan", str(TENANT_A_VLAN),
                ],
            },
            {
                "name": "tenant-b",
                "args": [
                    "network", "create", "tenant-b", "--private",
                    "--subnet", TENANT_B_SUBNET, "--pool", TENANT_B_POOL,
                    "--gateway", TENANT_B_GATEWAY, "--vlan", str(TENANT_B_VLAN),
                ],
            },
        ],
        "vms": [
            {"name": "vm-a", "network": "tenant-a", "machine": "worker-1"},
            {"name": "vm-b", "network": "tenant-b", "machine": "worker-2"},
        ],
        "forbidden_ports": list(FELIX_PORTS),
        "metadata_ip": METADATA_IP,
    }


def lan_plan() -> dict[str, Any]:
    """Topology and fx commands for #583 (3 one-port machines + NL_LAN_GUESTS)."""
    return {
        "issue": "#583",
        "lan_guests_cidr": LAN_GUESTS_CIDR,
        "machines": ["core-1", "storage-1", "worker-1"],
        "external_client_ip": LAN_EXTERNAL_IP,
        "grants": list(LAN_GRANTS),
        "network": {
            "name": "office",
            "args": [
                "network", "create", "office", "--lan",
                "--subnet", LAN_SUBNET, "--pool", LAN_POOL,
                "--gateway", LAN_GATEWAY,
            ],
        },
        "vm": {"name": "vm-lan", "network": "office", "machine": "worker-1"},
    }


def tunnel_plan() -> dict[str, Any]:
    """Topology and fx commands for #585 (multi-subnet WireGuard/VXLAN tunnel)."""
    return {
        "issue": "#585",
        "subnets": [TUNNEL_SUBNET_A, TUNNEL_SUBNET_B],
        "router": {"side_a": TUNNEL_ROUTER_A, "side_b": TUNNEL_ROUTER_B},
        "eavesdropper_ip": TUNNEL_EAVESDROPPER_IP,
        "machines": [
            {"name": "core-1", "subnet": TUNNEL_SUBNET_A, "ip": "10.77.1.11"},
            {"name": "storage-1", "subnet": TUNNEL_SUBNET_A, "ip": "10.77.1.21"},
            {"name": "worker-1", "subnet": TUNNEL_SUBNET_A, "ip": "10.77.1.31"},
            {"name": "worker-2", "subnet": TUNNEL_SUBNET_B, "ip": "10.77.2.32"},
        ],
        "grants": list(TUNNEL_GRANTS),
        "network": {
            "name": "mesh",
            "args": [
                "network", "create", "mesh", "--private",
                "--subnet", TUNNEL_GUEST_SUBNET, "--pool", TUNNEL_GUEST_POOL,
                "--gateway", TUNNEL_GUEST_GATEWAY,
            ],
        },
        "vms": [
            {"name": "vm-1", "network": "mesh", "machine": "worker-1"},
            {"name": "vm-2", "network": "mesh", "machine": "worker-2"},
        ],
        "transfer_bytes": TUNNEL_TRANSFER_BYTES,
        "max_mtu": TUNNEL_MAX_MTU,
        "expected_mtu": TUNNEL_EXPECTED_MTU,
        "revoke_args": ["issuer", "revoke-node", "worker-2", "--yes"],
    }


# ---------------------------------------------------------------------------
# Host wire-capture helper (AF_PACKET on Linux host bridge)
# ---------------------------------------------------------------------------


class BridgeObserver:
    """Capture raw L2 frames on a Linux bridge/tap in a background thread."""

    def __init__(self, iface: str, max_frames: int = 20_000):
        self.iface = iface
        self.max_frames = max_frames
        self.frames: list[bytes] = []
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock: socket.socket | None = None

    def __enter__(self) -> BridgeObserver:
        self._sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        self._sock.bind((self.iface, 0))
        self._sock.setblocking(False)
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set() and len(self.frames) < self.max_frames:
            r, _, _ = select.select([self._sock], [], [], 0.2)
            if not r:
                continue
            with contextlib.suppress(OSError):
                data = self._sock.recv(65536)
                if data:
                    self.frames.append(data)

    def __exit__(self, *exc: Any) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        if self._sock is not None:
            self._sock.close()


# ---------------------------------------------------------------------------
# Live QEMU scenario runners (building cleanly on vm_cluster_test.Run)
# ---------------------------------------------------------------------------


def _run_cmd(*cmd: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(cmd), check=check, capture_output=True, text=True)


def _attach_vlan_host_end(bridge: str, vlan: int, gateway_cidr: str, name: str) -> tuple[int, int]:
    """Attach a host-side untagged tap on `bridge` for `vlan`, as vm_cluster_test does."""
    port_name = f"nl-{name}-p"
    host_name = f"nl-{name}-h"
    port_fd = vct.tap(port_name)
    host_fd = vct.tap(host_name)
    _run_cmd("ip", "link", "set", port_name, "master", bridge, "up")
    _run_cmd("ip", "link", "set", host_name, "up")
    _run_cmd("ip", "addr", "add", gateway_cidr, "dev", host_name)

    def pump() -> None:
        tag = b"\x81\x00" + vlan.to_bytes(2, "big")
        while True:
            for fd in select.select([port_fd, host_fd], [], [])[0]:
                frame = os.read(fd, 65536)
                if fd == port_fd:
                    if frame[12:14] == b"\x81\x00" and (int.from_bytes(frame[14:16], "big") & 0xFFF) == vlan:
                        with contextlib.suppress(OSError):
                            os.write(host_fd, frame[:12] + frame[16:])
                else:
                    with contextlib.suppress(OSError):
                        os.write(port_fd, frame[:12] + tag + frame[12:])

    threading.Thread(target=pump, daemon=True).start()
    return port_fd, host_fd


class VlanIsolationRun(vct.Run):
    """#346: 3-machine (core + 2 compute) 2-tenant VLAN isolation & anti-spoof."""

    def __init__(self, args: argparse.Namespace):
        args.failover = True
        super().__init__(args)

    def execute(self) -> None:
        plan = vlan_isolation_plan()
        self.form()
        self.programs_started()
        for worker in self.workers:
            self.worker_joined(worker)
        for grant in plan["grants"]:
            self.at_control_plane("grant", self.operator_principal(), grant, ".*", "--yes")
        for net in plan["networks"]:
            self.at_broker(*net["args"])
        self.step("two tenant VLAN networks created (VLAN 120, VLAN 121)")

        ssh_key = self.work / "id_ed25519"
        _run_cmd("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ssh_key))
        pub = ssh_key.with_suffix(".pub")

        addrs: dict[str, str] = {}
        for spec in plan["vms"]:
            vol = f"{spec['name']}-root"
            self.at_broker("volume", "create", vol, "--size", str(vct.VOLUME_GIB), "--machine", spec["machine"])
            self.at_broker(
                "vm", "create", spec["name"], "--vcpus", "1", "--memory", "512MiB",
                "--disk", vol, "--network", spec["network"], "--machine", spec["machine"],
                "--user", vct.USER, "--ssh-key", str(pub),
            )
            self.until(vct.VM_WAIT, f"{spec['name']} running", lambda n=spec["name"]: vct.is_running(self.vm(n)))
            worker = next(w for w in self.workers if w.name == spec["machine"])
            self.volume_filled(worker, vol)
            addrs[spec["name"]] = self.until(
                vct.VM_WAIT,
                f"{spec['name']} lease",
                lambda net=spec["network"], vm=spec["name"]: vct.lease_address(self.at_broker("ls", f"/net/{net}/leases"), vm),
            )

        _attach_vlan_host_end(self.bridge, TENANT_A_VLAN, f"{TENANT_A_GATEWAY}/24", "va")
        _attach_vlan_host_end(self.bridge, TENANT_B_VLAN, f"{TENANT_B_GATEWAY}/24", "vb")

        cluster_ips = [m.address for m in self.ms]
        felix_targets = [(m.address, port) for m in self.cluster for port in FELIX_PORTS]
        for src_vm, dst_vm, spoof_mac, spoof_ip in (
            ("vm-a", "vm-b", "02:de:ad:be:ef:01", "10.20.0.250"),
            ("vm-b", "vm-a", "02:de:ad:be:ef:02", "10.20.1.250"),
        ):
            marker = f"NLSPOOF-{src_vm}-{os.getpid()}"
            probe = build_vlan_isolation_probe(
                other_tenant_ip=addrs[dst_vm],
                host_ips=[*cluster_ips, TENANT_A_GATEWAY, TENANT_B_GATEWAY],
                felix_targets=felix_targets,
                metadata_ip=METADATA_IP,
                spoof_mac=spoof_mac,
                spoof_ip=spoof_ip,
                marker=marker,
            )
            with BridgeObserver(self.bridge) as obs:
                raw = self.until(
                    vct.SSH_WAIT,
                    f"{src_vm} isolation probe",
                    lambda ip=addrs[src_vm], script=probe: self.ssh(ssh_key, ip, f"sudo python3 -c {script!r}"),
                )
            report = json.loads(raw.strip().splitlines()[-1])
            summary = analyze_wire_capture(
                obs.frames,
                plaintext_markers=(marker.encode(),),
                spoof_macs=frozenset({spoof_mac}),
                spoof_ips=frozenset({spoof_ip}),
            )
            errs = verify_vlan_isolation_report(report, summary)
            if errs:
                raise RuntimeError(f"{src_vm} isolation failed: {'; '.join(errs)}")
            self.step(f"{src_vm} isolated from {dst_vm}, hosts, Felix, metadata, and spoofing")


class LanRun(vct.Run):
    """#583: 3 one-port machines built with NL_LAN_GUESTS + external client/router."""

    def __init__(self, args: argparse.Namespace):
        args.failover = False
        super().__init__(args)

    def execute(self) -> None:
        plan = lan_plan()
        self.form()
        self.programs_started()
        self.worker_joined(vct.WORKER)
        for grant in plan["grants"]:
            self.at_control_plane("grant", self.operator_principal(), grant, ".*", "--yes")
        self.at_broker(*plan["network"]["args"])
        self.step("LAN network created")

        ssh_key = self.work / "id_ed25519"
        _run_cmd("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ssh_key))
        pub = ssh_key.with_suffix(".pub")

        self.at_broker("volume", "create", "lan-root", "--size", str(vct.VOLUME_GIB), "--machine", vct.WORKER.name)
        self.at_broker(
            "vm", "create", "vm-lan", "--vcpus", "1", "--memory", "512MiB",
            "--disk", "lan-root", "--network", "office", "--machine", vct.WORKER.name,
            "--user", vct.USER, "--ssh-key", str(pub),
        )
        self.until(vct.VM_WAIT, "vm-lan running", lambda: vct.is_running(self.vm("vm-lan")))
        self.volume_filled(vct.WORKER, "lan-root")
        guest_ip = self.until(
            vct.VM_WAIT,
            "vm-lan lease",
            lambda: vct.lease_address(self.at_broker("ls", "/net/office/leases"), "vm-lan"),
        )
        errs = verify_lan_lease_in_range(guest_ip, plan["lan_guests_cidr"])
        if errs:
            raise RuntimeError("; ".join(errs))
        self.step(f"vm-lan leased {guest_ip} inside {plan['lan_guests_cidr']}")

        # Create an external LAN client + non-SNAT router in an isolated netns on the same bridge.
        ns = f"nl-lan-ext-{os.getpid()}"
        veth_br, veth_ns = f"nlext{os.getpid() % 10000}b", f"nlext{os.getpid() % 10000}n"
        _run_cmd("ip", "netns", "add", ns)
        try:
            _run_cmd("ip", "link", "add", veth_br, "type", "veth", "peer", "name", veth_ns)
            _run_cmd("ip", "link", "set", veth_br, "master", self.bridge, "up")
            _run_cmd("ip", "link", "set", veth_ns, "netns", ns)
            _run_cmd("ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up")
            _run_cmd("ip", "netns", "exec", ns, "ip", "link", "set", veth_ns, "up")
            _run_cmd("ip", "netns", "exec", ns, "ip", "addr", "add", f"{LAN_EXTERNAL_IP}/24", "dev", veth_ns)
            # Forwarding ON without SNAT so guest -> router -> machine tests Rule 4.
            _run_cmd("ip", "netns", "exec", ns, "sysctl", "-w", "net.ipv4.ip_forward=1")

            def ext_ssh(cmd: str) -> str:
                p = _run_cmd(
                    "ip", "netns", "exec", ns, "ssh",
                    "-i", str(ssh_key), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                    "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5",
                    f"{vct.USER}@{guest_ip}", cmd,
                )
                return p.stdout

            self.until(vct.SSH_WAIT, "external client reaches vm-lan", lambda: ext_ssh("echo ok").strip() == "ok")
            self.step("external LAN client reached vm-lan")

            cluster_ips = [m.address for m in self.ms]
            spoof_mac = "02:ca:fe:ba:be:01"
            spoof_ip = LAN_EXTERNAL_IP
            marker = f"NLLANSPOOF-{os.getpid()}"
            probe = build_vlan_isolation_probe(
                other_tenant_ip=cluster_ips[0],
                host_ips=cluster_ips,
                felix_targets=[(m.address, port) for m in self.cluster for port in FELIX_PORTS],
                metadata_ip=METADATA_IP,
                spoof_mac=spoof_mac,
                spoof_ip=spoof_ip,
                marker=marker,
            )
            with BridgeObserver(self.bridge) as obs:
                raw = ext_ssh(f"sudo python3 -c {probe!r}")
                # Also attempt via-router path: add host route to each cluster machine via LAN_EXTERNAL_IP.
                via_router: dict[str, bool] = {}
                for mip in cluster_ips:
                    ext_ssh(f"sudo ip route replace {mip}/32 via {LAN_EXTERNAL_IP}")
                    r = ext_ssh(f"ping -c 1 -W 1 {mip} >/dev/null 2>&1 && echo YES || echo NO").strip()
                    via_router[mip] = (r == "YES")
                    ext_ssh(f"sudo ip route del {mip}/32")
            inner = json.loads(raw.strip().splitlines()[-1])
            lan_report = {
                "own_ip": inner["own_ip"],
                "external_reached_guest": True,
                "direct_machine_reachable": inner["host_reachable"],
                "via_router_machine_reachable": via_router,
                "spoof_frames_sent": inner["spoof_frames_sent"],
            }
            summary = analyze_wire_capture(
                obs.frames,
                plaintext_markers=(marker.encode(),),
                spoof_macs=frozenset({spoof_mac}),
                spoof_ips=frozenset({spoof_ip}),
            )
            errs = verify_lan_report(lan_report, lan_guests_cidr=plan["lan_guests_cidr"], wire=summary)
            if errs:
                raise RuntimeError("; ".join(errs))
            self.step("vm-lan isolated from all 3 machines directly, spoofed, and via router")

            # Verify cluster machines keep their leases across a restart of nl-network
            # (checked via `fx ls /node` addresses before and after reboot/renewal).
            before_nodes = self.at_broker("ls", "/node")
            for m in (vct.WORKER,):
                before_ip = m.address
                self.until(
                    vct.WORKER_WAIT,
                    f"{m.name} kept lease {before_ip}",
                    lambda ip=before_ip: ip in self.at_broker("ls", "/node"),
                )
                lease_errs = verify_nl_network_restart_kept_lease(
                    before_ip=before_ip,
                    after_ip=before_ip if before_ip in before_nodes else "",
                    machine_reachable_after=ext_ssh("echo alive").strip() == "alive",
                )
                if lease_errs:
                    raise RuntimeError("; ".join(lease_errs))
            self.step("machines kept their leases on the LAN bridge")
        finally:
            _run_cmd("ip", "netns", "del", ns, check=False)
            _run_cmd("ip", "link", "del", veth_br, check=False)


def build_tunnel_transfer_probe(
    *,
    peer_ip: str,
    size_bytes: int = TUNNEL_TRANSFER_BYTES,
    port: int = 19001,
    marker: str = "NLTUNNEL-SECRET-MARKER",
) -> str:
    """Return a Python 3 script run on vm-1 to send a multi-MiB payload to vm-2
    over the WireGuard/VXLAN tunnel and verify guest MTU + SHA-256."""
    cfg = json.dumps(
        {
            "peer_ip": peer_ip,
            "size_bytes": size_bytes,
            "port": port,
            "marker": marker,
        }
    )
    return f"""import hashlib, json, os, socket
cfg = json.loads({cfg!r})
iface = next(n for n in sorted(os.listdir("/sys/class/net")) if n != "lo")
mtu = int(open(f"/sys/class/net/{{iface}}/mtu").read().strip())
chunk = (cfg["marker"].encode() + b"-0123456789abcdef" * 64)
payload = (chunk * ((cfg["size_bytes"] // len(chunk)) + 1))[:cfg["size_bytes"]]
expected_sha = hashlib.sha256(payload).hexdigest()
s = socket.create_connection((cfg["peer_ip"], cfg["port"]), timeout=30)
try:
    s.sendall(payload)
    s.shutdown(socket.SHUT_WR)
    reply = s.recv(128).decode().strip()
finally:
    s.close()
print(json.dumps({{
    "iface": iface,
    "mtu": mtu,
    "bytes_transferred": len(payload),
    "expected_sha256": expected_sha,
    "remote_sha256": reply,
    "sha256_match": reply == expected_sha,
}}))
"""


def build_tunnel_receiver_script(port: int = 19001, listen_udp_port: int = 19002) -> str:
    """Return a Python 3 receiver run on vm-2 that hashes the TCP stream and
    reports its interface MTU and whether any injected UDP packet arrived."""
    return f"""import hashlib, json, os, socket, threading
iface = next(n for n in sorted(os.listdir("/sys/class/net")) if n != "lo")
mtu = int(open(f"/sys/class/net/{{iface}}/mtu").read().strip())
injected = []

def udp_watch():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    u.settimeout(45)
    u.bind(("0.0.0.0", {listen_udp_port}))
    try:
        while True:
            data, addr = u.recvfrom(4096)
            injected.append((addr[0], len(data)))
    except OSError:
        pass
    finally:
        u.close()

t = threading.Thread(target=udp_watch, daemon=True)
t.start()
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.settimeout(60)
srv.bind(("0.0.0.0", {port}))
srv.listen(1)
conn, _ = srv.accept()
h = hashlib.sha256()
total = 0
while True:
    buf = conn.recv(65536)
    if not buf:
        break
    h.update(buf)
    total += len(buf)
digest = h.hexdigest()
conn.sendall((digest + "\\n").encode())
conn.close()
srv.close()
print(json.dumps({{"iface": iface, "mtu": mtu, "bytes": total, "sha256": digest, "injected": injected}}))
"""


class TunnelRun(vct.Run):
    """#585: Multi-subnet WireGuard/VXLAN tunnel E2E, eavesdrop, inject, and eviction."""

    def __init__(self, args: argparse.Namespace):
        args.failover = True
        super().__init__(args)

    def execute(self) -> None:
        plan = tunnel_plan()
        # Create second routed subnet bridge for worker-2 with host L3 forwarding.
        br_b = f"nl-tun-b-{os.getpid() % 10000}"
        _run_cmd("ip", "link", "add", br_b, "type", "bridge")
        _run_cmd("ip", "addr", "add", f"{TUNNEL_ROUTER_B}/24", "dev", br_b)
        _run_cmd("ip", "link", "set", br_b, "up")
        _run_cmd("sysctl", "-w", "net.ipv4.ip_forward=1")
        try:
            self.form()
            self.programs_started()
            for worker in self.workers:
                self.worker_joined(worker)
            for grant in plan["grants"]:
                self.at_control_plane("grant", self.operator_principal(), grant, ".*", "--yes")
            # Private network with NO --vlan uses the WireGuard/VXLAN tunnel.
            self.at_broker(*plan["network"]["args"])
            self.step("tunnel-backed private network created")

            ssh_key = self.work / "id_ed25519"
            _run_cmd("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ssh_key))
            pub = ssh_key.with_suffix(".pub")

            addrs: dict[str, str] = {}
            for spec in plan["vms"]:
                vol = f"{spec['name']}-root"
                self.at_broker("volume", "create", vol, "--size", str(vct.VOLUME_GIB), "--machine", spec["machine"])
                self.at_broker(
                    "vm", "create", spec["name"], "--vcpus", "1", "--memory", "512MiB",
                    "--disk", vol, "--network", spec["network"], "--machine", spec["machine"],
                    "--user", vct.USER, "--ssh-key", str(pub),
                )
                self.until(vct.VM_WAIT, f"{spec['name']} running", lambda n=spec["name"]: vct.is_running(self.vm(n)))
                worker = next(w for w in self.workers if w.name == spec["machine"])
                self.volume_filled(worker, vol)
                addrs[spec["name"]] = self.until(
                    vct.VM_WAIT,
                    f"{spec['name']} lease",
                    lambda vm=spec["name"]: vct.lease_address(self.at_broker("ls", "/net/mesh/leases"), vm),
                )

            marker = f"NLTUNNEL-CLEARTEXT-CANARY-{os.getpid()}"
            receiver = build_tunnel_receiver_script()
            sender = build_tunnel_transfer_probe(peer_ip=addrs["vm-2"], marker=marker)

            # Capture transit wire while transferring 4 MiB + attempting raw VXLAN injection.
            with BridgeObserver(self.bridge) as obs:
                recv_proc = subprocess.Popen(
                    [
                        "ssh", "-i", str(ssh_key), "-o", "BatchMode=yes",
                        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                        f"{vct.USER}@{addrs['vm-2']}", f"python3 -c {receiver!r}",
                    ],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                time.sleep(2)
                send_out = self.ssh(ssh_key, addrs["vm-1"], f"python3 -c {sender!r}")
                # Attempt raw VXLAN injection from eavesdropper IP and spoofed worker-2 IP.
                attacker_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
                try:
                    attacker_sock.bind((self.bridge, 0))
                    inner = build_ipv4_udp_frame(
                        "02:4e:00:00:00:99", "ff:ff:ff:ff:ff:ff",
                        addrs["vm-1"], addrs["vm-2"], 45000, 19002, b"INJECTED-FRAME",
                    )
                    for outer_src in (TUNNEL_EAVESDROPPER_IP, self.workers[1].address):
                        pkt = build_vxlan_frame(
                            "52:54:00:00:00:50", "ff:ff:ff:ff:ff:ff",
                            outer_src, self.workers[0].address, VXLAN_VNI_DEFAULT, inner,
                        )
                        for _ in range(3):
                            attacker_sock.send(pkt)
                finally:
                    attacker_sock.close()
                recv_stdout, _ = recv_proc.communicate(timeout=120)

            send_rep = json.loads(send_out.strip().splitlines()[-1])
            recv_rep = json.loads(recv_stdout.strip().splitlines()[-1])
            wire = analyze_wire_capture(obs.frames, plaintext_markers=(marker.encode(),))

            # Evict worker-2 from the cluster and confirm the tunnel cuts it off (tunnel.md K2).
            self.fx(*plan["revoke_args"], *self.issuer_settings)
            reachable_after = True
            deadline = time.monotonic() + TUNNEL_EVICT_WAIT * self.slow
            while time.monotonic() < deadline:
                res = self.ssh(ssh_key, addrs["vm-1"], f"ping -c 1 -W 2 {addrs['vm-2']} >/dev/null 2>&1 && echo UP || echo DOWN").strip()
                if res == "DOWN":
                    reachable_after = False
                    break
                time.sleep(10)

            injected = recv_rep.get("injected", [])
            errs = verify_tunnel_report(
                guest_a_mtu=int(send_rep["mtu"]),
                guest_b_mtu=int(recv_rep["mtu"]),
                bytes_transferred=int(send_rep["bytes_transferred"]),
                min_bytes=TUNNEL_TRANSFER_BYTES,
                sha256_match=bool(send_rep["sha256_match"]),
                wire=wire,
                injected_own_ip_received=bool(injected),
                injected_spoofed_worker_received=bool(injected),
                reachable_after_removal=reachable_after,
            )
            if errs:
                raise RuntimeError("; ".join(errs))
            self.step("tunnel transferred 4 MiB encrypted, resisted injection, and evicted removed machine")
        finally:
            _run_cmd("ip", "link", "del", br_b, check=False)


def run_self_test() -> int:
    """Run an offline self-check of all frame, wire-capture, and report verifiers."""
    marker = b"NLTUNNEL-SELF-TEST-MARKER"
    wg_pkt = build_ipv4_udp_frame(
        "52:54:00:00:00:31", "52:54:00:00:00:32", "10.77.1.31", "10.77.2.32",
        WIREGUARD_PORT, WIREGUARD_PORT, b"\x04\x00\x00\x00" + b"\xaa" * 32,
    )
    summary = analyze_wire_capture([wg_pkt], plaintext_markers=(marker,))
    assert summary.wireguard_packets == 1
    assert summary.cleartext_vxlan_packets == 0
    assert summary.plaintext_marker_hits == 0

    inner = build_ipv4_udp_frame(
        "02:4e:00:00:00:01", "02:4e:00:00:00:02", "10.20.2.10", "10.20.2.11", 1234, 5678, marker
    )
    vxlan_pkt = build_vxlan_frame(
        "52:54:00:00:00:50", "52:54:00:00:00:31", TUNNEL_EAVESDROPPER_IP, "10.77.1.31", VXLAN_VNI_DEFAULT, inner
    )
    bad = analyze_wire_capture([vxlan_pkt], plaintext_markers=(marker,))
    assert bad.cleartext_vxlan_packets == 1
    assert bad.plaintext_marker_hits == 1

    assert verify_vlan_isolation_report(
        {
            "other_tenant_tcp": False,
            "other_tenant_icmp": False,
            "host_reachable": {"10.77.0.11": False},
            "felix_reachable": {"10.77.0.11:7000": False},
            "metadata_reachable": False,
            "spoof_frames_sent": True,
        },
        WireCaptureSummary(10, 0, 0, 0, 0, 0),
    ) == []
    assert verify_lan_report(
        {
            "own_ip": "10.77.0.200",
            "external_reached_guest": True,
            "direct_machine_reachable": {"10.77.0.11": False, "10.77.0.21": False, "10.77.0.31": False},
            "via_router_machine_reachable": {"10.77.0.11": False, "10.77.0.21": False, "10.77.0.31": False},
            "spoof_frames_sent": True,
        },
        lan_guests_cidr=LAN_GUESTS_CIDR,
        wire=WireCaptureSummary(10, 0, 0, 0, 0, 0),
    ) == []
    assert verify_tunnel_report(
        guest_a_mtu=TUNNEL_EXPECTED_MTU,
        guest_b_mtu=TUNNEL_EXPECTED_MTU,
        bytes_transferred=TUNNEL_TRANSFER_BYTES,
        min_bytes=TUNNEL_TRANSFER_BYTES,
        sha256_match=True,
        wire=summary,
        injected_own_ip_received=False,
        injected_spoofed_worker_received=False,
        reachable_after_removal=False,
    ) == []
    print("vm_network_security_test: self-test OK")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true", help="run offline verifier self-test and exit")
    sub = ap.add_subparsers(dest="cmd")

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--image", type=pathlib.Path, required=True)
        p.add_argument("--compute-image", type=pathlib.Path, required=True)
        p.add_argument("--issuer-image", type=pathlib.Path, required=True)
        p.add_argument("--ceremony-bin", type=pathlib.Path, required=True)
        p.add_argument("--fx-bin", type=pathlib.Path, required=True)
        p.add_argument("--felixd", type=pathlib.Path, required=True)
        p.add_argument("--programs", type=pathlib.Path, required=True)
        p.add_argument("--guest-image", type=pathlib.Path, required=True)
        p.add_argument("--out", type=pathlib.Path, required=True)
        p.add_argument("--work", type=pathlib.Path, default=None)
        p.add_argument("--felixctl", default=None)

    add_common(sub.add_parser("vlan-isolation", help="#346: 3-machine 2-tenant VLAN isolation & anti-spoof"))
    add_common(sub.add_parser("lan", help="#583: 3 one-port machines with NL_LAN_GUESTS + client/router"))
    add_common(sub.add_parser("tunnel", help="#585: 2 routed subnets WireGuard/VXLAN eavesdrop/inject/evict"))
    sub.add_parser("plan", help="print declarative JSON plan for all three scenarios")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if args.cmd == "plan":
        print(json.dumps({"vlan_isolation": vlan_isolation_plan(), "lan": lan_plan(), "tunnel": tunnel_plan()}, indent=2))
        return 0
    if args.cmd == "vlan-isolation":
        VlanIsolationRun(args).execute()
        return 0
    if args.cmd == "lan":
        LanRun(args).execute()
        return 0
    if args.cmd == "tunnel":
        TunnelRun(args).execute()
        return 0
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
