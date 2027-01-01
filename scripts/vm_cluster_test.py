#!/usr/bin/env python3
"""A VM on a cluster of the machine images, made with fx (#331, #506).

  vm_cluster_test.py run --image PRODUCTION.raw --compute-image COMPUTE.raw
                         --issuer-image ISSUER.raw --ceremony-bin nl-test-ceremony
                         --fx-bin fx --felixd felixd --programs DIR
                         --guest-image DEBIAN.raw --out DIR
                         [--failover] [--felixctl IMAGE@sha256:...] [--work DIR]

`run`, as root on a Linux host with docker, brings up a cluster as
formation_test.py does (an issuer, a core and a storage machine, and `fx
cluster init` for felixd's own namespace), then does what an operator does
for a first VM:

  1. `fx cluster init --namespace system --programs DIR` starts the system's
     programs: admission, vm-placement and ipam, from the modules in DIR
     (admission.wasm, vm-placement.wasm, ipam.wasm).
  2. `fx issuer make-token worker` admits a machine of the compute image, on a
     disk larger than the image: its volumes grow to the disk at first boot
     (volumes-partition.md).
  3. `fx grant` gives the operator the rights, then `fx network create` makes a
     VLAN, `fx volume create` a volume and `fx vm create` a VM that boots from
     it.
  4. The machine is powered off, a cloud image is written into the volume's
     file, since no image store is here to fetch one from, and it boots again.
     Its VM comes back with the machine.
  5. The host, on the same VLAN, logs in over SSH at the address the cluster
     gave the VM and writes a file. The VM is stopped and started with fx and
     the file is still there.

With --failover also:

  6. A second machine of the compute image joins, `fx volume create --copies 2`
     makes a volume kept on both, and a second VM boots from it and writes a
     file.
  7. Once both copies are up to date the machine that VM is on loses its power,
     for good. The VM starts on the other machine by itself, at the same
     address, and the file is there. That takes about eight minutes, since a
     machine is taken for lost six minutes after its last word.

It passes when each of these held. The VM runs with KVM in a machine that is
itself a VM, so the host's KVM has to nest; without one the machines are
emulated, and so is the nesting, which takes about an hour.

Every key here is made for this run and is worth nothing outside it.
"""

import argparse
import contextlib
import fcntl
import json
import os
import pathlib
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import formation_test as ft  # noqa: E402
import join_test as jt  # noqa: E402

WORKER, SECOND = ft.Machine("worker-1", "worker", 31), ft.Machine("worker-2", "worker", 32)
# The worker's disk: the volume, the guest's image in it and room to spare.
DISK_GIB = 12
VOLUME_GIB = 4
WORKER_MIB = 4096
# With --failover each of the two workers has a volume more to hold, and less
# memory, so that all five machines fit a CI runner.
PAIR_DISK_GIB, PAIR_WORKER_MIB = 16, 3072
MODULES = ("admission.wasm", "names.wasm", "vm-placement.wasm", "ipam.wasm", "images.wasm", "tunnel.wasm",
           "volume-copies.wasm", "vm-ha.wasm", "vm-backup.wasm")
GRANTS = ("network.create", "network.vlan", "network.attach", "network.delete",
          "volume.create", "volume.attach", "volume.delete",
          "vm.create", "vm.import", "vm.reconfigure", "vm.start", "vm.stop", "vm.delete", "vm.backup")
# The VLAN: the host is its gateway, and the VM has the first of the pool.
VLAN, SUBNET, GATEWAY, ADDRESS, LAST = 120, "10.20.0.0/24", "10.20.0.1", "10.20.0.10", "10.20.0.19"
# Private networks for cross-worker reachability and isolation checks (#582).
PRIV_A_SUBNET, PRIV_A_POOL = "10.30.0.0/24", "10.30.0.10-10.30.0.19"
PRIV_B_SUBNET, PRIV_B_POOL = "10.31.0.0/24", "10.31.0.10-10.31.0.19"
# Not a name that Debian has a group of, such as operator: cloud-init couldn't make
# the user then, and nobody could log in.
USER = "ops"
HOSTS, HOSTS_MARK = pathlib.Path("/etc/hosts"), " # vm_cluster_test\n"
KEPT = "/var/lib/kept"
# Seconds with KVM; SLOW times as long without.
PROGRAMS_WAIT, WORKER_WAIT, ASK_WAIT, VM_WAIT, SSH_WAIT = 300, 300, 300, 180, 600
# Until a second copy is up to date, and until a lost machine's VM is reached on
# another.
COPY_WAIT, MOVE_WAIT = 600, 1200
# Until both compute machines exchange 30s VLAN reachability probes (#582).
PROBE_WAIT = 180
SLOW = 6


def vm_line(listing: str, name: str) -> str:
    """The line `fx ls /vm` gives a VM, without its name; empty if none."""
    for line in listing.splitlines():
        if line.startswith(f"{name}/ "):
            return line[len(name) + 1:].strip()
    return ""


def network_line(listing: str, name: str) -> str:
    """The line `fx ls /net` gives a network, without its name; empty if none."""
    return vm_line(listing, name)


def is_running(line: str) -> bool:
    return line.startswith("wants on; running")


def is_stopped(line: str) -> bool:
    return line.startswith("wants off; stopped")


def runs_on(line: str) -> str | None:
    """The machine that a running VM's line names."""
    m = re.match(r"wants on; running on (\S+)", line)
    return m.group(1) if m else None


def copies_ready(listing: str, volume: str) -> bool:
    """Whether `fx ls /vol` says that both copies of a volume are up to date."""
    line = vm_line(listing, volume)
    return line.count("up to date") == 2 and "behind" not in line


def lease_address(listing: str, vm: str, card: int = 0) -> str | None:
    """The address of the VM's card in `fx ls /net/<name>/leases`."""
    m = re.search(rf"^(\S+)\s+card {card} of VM {re.escape(vm)},", listing, re.M)
    return m.group(1) if m else None


def vlan_reachable(listing: str, name: str, machines: int = 2) -> bool:
    """Whether `fx ls /net` or `fx ls /net/<name>` reports healthy VLAN
    reachability across at least `machines` compute machines (#582)."""
    line = network_line(listing, name) or listing
    if "WARNING:" in line or "does not hear" in line:
        return False
    m = re.search(r"(?:reachable across|all) (\d+) machines", line)
    return m is not None and int(m.group(1)) >= machines


def vlan_unheard(listing: str) -> list[str]:
    """Any unheard-peer switch warnings in `fx ls /net` or `/net/<name>`."""
    return re.findall(r"[^\s;]+ does not hear .+ on VLAN \d+: allow it on their switch ports", listing)


def why_reaches_request(why_output: str, vm: str) -> bool:
    """Whether `fx why /net/<name>/leases/<addr>` (text or `--json`) walked
    all the way back to the intake request for `vm` (#582)."""
    text = why_output.lstrip()
    if text.startswith("{"):
        try:
            doc = json.loads(text)
        except ValueError:
            return False
        if doc.get("end", {}).get("reached") != "source":
            return False
        for hop in doc.get("hops", ()):
            if "sys.intake" not in str(hop.get("at", "")):
                continue
            payload = hop.get("is", {}).get("source", {}).get("payload", {}).get("text", "")
            try:
                req = json.loads(payload)
            except ValueError:
                req = None
            if isinstance(req, dict):
                if req.get("key") == vm and req.get("type") in (
                    "ninelives:vm/create@1",
                    "ninelives:vm/reconfigure@1",
                ):
                    return True
            if vm in payload and ("vm/create" in payload or "vm/reconfigure" in payload):
                return True
        return False
    return (
        "sys.intake" in why_output
        and vm in why_output
        and ("vm/create" in why_output or "vm/reconfigure" in why_output)
    )


def with_volume(body: dict, volume: str, attach: bool) -> dict:
    """Returns a copy of a VM description body (`fx vm describe --json`'s
    `body`) with standalone `volume` attached or detached."""
    updated = json.loads(json.dumps(body))
    disks = [d for d in updated.get("disks", []) if d.get("volume") != volume]
    if attach:
        disks.append({"volume": volume})
    updated["disks"] = disks
    return updated


def with_network(body: dict, network: str, attach: bool) -> dict:
    """Returns a copy of a VM description body with a card on `network`
    attached or detached."""
    updated = json.loads(json.dumps(body))
    nics = [n for n in updated.get("nics", []) if n.get("network") != network]
    if attach:
        nics.append({"network": network})
    updated["nics"] = nics
    return updated


def backup_schedule_active(listing: str, vm: str) -> bool:
    """Whether `fx backup list` shows an active retention schedule for `vm`."""
    prefix = f"{vm}  "
    for line in listing.splitlines():
        if line.startswith(prefix):
            rest = line[len(prefix):]
            return rest.startswith("every ") and ", keeps " in rest
    return False


def backup_ids(listing: str, vm: str) -> list[str]:
    """Backup IDs listed under `vm` in `fx backup list` output."""
    ids: list[str] = []
    in_vm = False
    for line in listing.splitlines():
        if not line.startswith("  "):
            in_vm = line.startswith(f"{vm}  ")
            continue
        if not in_vm:
            continue
        trimmed = line.strip()
        if trimmed.startswith(("under way:", "the last one,", "record unreadable:")):
            continue
        parts = trimmed.split("  ", 1)
        if len(parts) == 2 and parts[0]:
            ids.append(parts[0])
    return ids


def restore_preview_ok(output: str, source_vm: str, target_vm: str, backup_id: str) -> bool:
    """Whether `fx backup restore --dry-run` printed a complete restore preview."""
    header = f"backup restore preview: {source_vm} backup {backup_id} "
    return (header in output and f"-> {target_vm} " in output and "what changes:" in output
            and "ninelives:volume/create@1" in output and f"ninelives:vm/create@1 {target_vm}" in output
            and "dry run: nothing was sent" in output)


def untagged(frame: bytes) -> bytes | None:
    """A frame of the VLAN without its tag; None for any other."""
    if frame[12:14] != b"\x81\x00" or int.from_bytes(frame[14:16], "big") & 0xFFF != VLAN:
        return None
    return frame[:12] + frame[16:]


def with_tag(frame: bytes) -> bytes:
    return frame[:12] + b"\x81\x00" + VLAN.to_bytes(2, "big") + frame[12:]


def tap(name: str) -> int:
    """A tap that is gone with this process."""
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_CLOEXEC)
    # TUNSETIFF, with IFF_TAP | IFF_NO_PI.
    fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH22x", name.encode(), 0x0002 | 0x1000))
    return fd


def relay(port: int, host: int) -> None:
    """Frames between a bridge port, where they are tagged, and the host's
    end, where they aren't. A frame that an end doesn't take is lost, as on
    a wire."""
    while True:
        for fd in select.select([port, host], [], [])[0]:
            frame = os.read(fd, 65536)
            out = untagged(frame) if fd == port else with_tag(frame)
            if out is not None:
                with contextlib.suppress(OSError):
                    os.write(host if fd == port else port, out)


class Run(ft.Run):
    def __init__(self, args: argparse.Namespace):
        args.founders, args.storage, args.leaf_lifetime_s, args.bootstrap_listener = 1, 1, 0, "on"
        args.core_workloads = "deny"
        args.admission = args.programs / MODULES[0]
        super().__init__(args)
        self.cluster = list(self.ms)
        two_workers = args.failover or args.volumes_and_networks
        self.workers = [WORKER, SECOND] if two_workers else [WORKER]
        self.ms = [*self.cluster, *self.workers]
        self.steps: list[str] = []
        self.slow = 1 if os.path.exists("/dev/kvm") else SLOW

    def step(self, what: str) -> None:
        self.steps.append(what)
        ft.log(f"PASS {what}")

    def until(self, seconds: float, what: str, ask, every: float = 3):
        """What `ask` came to, once it isn't None or false; RuntimeError with
        its last word after `seconds`."""
        last: list = [None]

        def tried():
            try:
                return ask()
            except (RuntimeError, subprocess.SubprocessError, OSError) as e:
                said = str(e)[-400:]
                # Offsets count up; the same reason is said once.
                if re.sub(r"\d+", "", said) != re.sub(r"\d+", "", last[0] or ""):
                    ft.log(f"{what}, not yet: {said}")
                last[0] = said
                return None

        got = ft.within(seconds * self.slow, tried, every=every)
        if not got:
            raise RuntimeError(f"{what}: not in {seconds * self.slow:.0f} s ({last[0] or 'no error'})")
        return got

    # fx, with the operator's token for what it asks

    def fx(self, *argv: str, timeout: float = 300) -> str:
        """As the formation's, but with what fx printed too when it fails:
        admission's reason for a refusal is there."""
        p = subprocess.run([str(self.args.fx_bin), *argv], capture_output=True, text=True, timeout=timeout,
                           env={"PATH": "/usr/bin:/bin", "HOME": str(self.fx_dir)})
        if p.returncode != 0:
            said = ft.scrubbed(f"{p.stdout.strip()} {p.stderr.strip()}".strip())
            raise RuntimeError(f"fx {' '.join(argv[:2])}: exit {p.returncode}: {said[-600:]}")
        return p.stdout

    def fx_settings(self) -> None:
        """As for the formation, but the control plane by the name on its
        certificate, which fx insists on; /etc/hosts gives the address."""
        super().fx_settings()
        first = next(m for m in self.ms if m.role == "core")
        name = f"cp.{ft.ISSUER_NAME}"
        self.cp_settings[1] = f"{name}:{ft.API_PORT}"
        if name not in HOSTS.read_text():
            with HOSTS.open("a") as f:
                f.write(f"{first.address} {name}{HOSTS_MARK}")


    def at_broker(self, *argv: str, timeout: float = 120) -> str:
        """An fx command that reads or asks through the storage brokers."""
        token = self.operator_token("broker")
        env = ft.cluster_env(self.ms)
        storage = [m for m in self.cluster if m.role == "storage"]
        return self.fx(*argv, "--brokers", ",".join(f"{m.address}:{ft.CLIENT_PORT}" for m in storage),
                       "--server-name", env["FELIX_SERVER_NAME"], "--tenant", env["FELIX_AUTH_TENANT"],
                       "--namespace", ft.FELIXD_NAMESPACE, "--token-file", str(token),
                       "--ca-file", str(self.fx_dir / "cluster.pem"),
                       "--cert-file", str(self.fx_dir / "tokens" / ft.CLUSTER / "operator.pem"),
                       "--key-file", str(self.fx_dir / "operator-key.pem"), timeout=timeout * self.slow)

    def at_control_plane(self, *argv: str) -> str:
        token = self.operator_token("controlplane")
        return self.fx(*argv, *self.cp_settings, "--token-file", str(token),
                       "--cert-file", str(self.fx_dir / "tokens" / ft.CLUSTER / "operator.pem"),
                       "--key-file", str(self.fx_dir / "operator-key.pem"), timeout=120 * self.slow)

    def vm(self, name: str = "web") -> str:
        return vm_line(self.at_broker("ls", "/vm"), name)

    # the steps

    def programs_started(self) -> None:
        env = ft.cluster_env(self.ms)
        storage = [m for m in self.cluster if m.role == "storage"]

        def init():
            return self.fx("cluster", "init", "--namespace", "system", "--programs", str(self.args.programs),
                           "--felixd", str(self.args.felixd), "--admission", str(self.args.admission),
                           "--brokers", ",".join(f"{m.address}:{ft.CLIENT_PORT}" for m in storage),
                           "--server-name", env["FELIX_SERVER_NAME"], "--replication-factor", "1", "--yes",
                           "--token-dir", str(self.fx_dir / "tokens"), *self.issuer_settings, *self.cp_settings,
                           timeout=600 * self.slow)

        ft.log(ft.scrubbed(self.until(PROGRAMS_WAIT, "the system's programs", init, every=10).strip())[-1500:])
        self.step("fx started admission, vm-placement and ipam")

    def worker_joined(self, machine: ft.Machine = WORKER) -> None:
        token = self.operator_token("controlplane")
        said = self.fx("issuer", "make-token", "worker", machine.name, "--out", str(self.configs / machine.name),
                       "--yes", *self.issuer_settings, *self.cp_settings, "--token-file", str(token),
                       "--cert-file", str(self.fx_dir / "tokens" / ft.CLUSTER / "operator.pem"),
                       "--key-file", str(self.fx_dir / "operator-key.pem"))
        ft.log(ft.scrubbed(said.strip())[-600:])
        jt.write_config(self.disk(machine), (self.configs / machine.name).read_bytes())
        self.boot(machine)

        def joined():
            recs = self.console(machine)
            if ft.failed(recs, ft.JOIN) or self.exited(machine):
                raise SystemExit(f"{machine.name}'s join failed")
            return ft.exited_zero(recs, ft.JOIN)

        self.until(WORKER_WAIT, f"{machine.name}'s join", joined)
        self.step(f"a machine of the compute image joined as {machine.name}")

    def system_rbac_checked(self) -> None:
        ps, pbody = self.cp_get_body(f"/v1/tenants/{ft.CLUSTER}/rbac/policies")
        gs, gbody = self.cp_get_body(f"/v1/tenants/{ft.CLUSTER}/rbac/groupings")
        if ps != 200 or gs != 200:
            raise RuntimeError(f"system RBAC check could not read control plane (policies={ps}, groupings={gs})")
        errors = ft.system_rbac_errors(json.loads(pbody), json.loads(gbody), require_system_roles=True)
        if errors:
            raise RuntimeError("system namespace RBAC isolation: " + "; ".join(errors))
        self.step("system namespace RBAC isolates felixd.system roles to core machines")

    def vm_made(self) -> None:
        me = self.principal()
        for right in GRANTS:
            self.at_control_plane("grant", me, right, ".*", "--yes")
        # Admission takes a while to see a new right, and the machine to say
        # what it can run.
        self.until(ASK_WAIT, "the network", lambda: self.at_broker(
            "network", "create", "office", "--subnet", SUBNET, "--pool", f"{ADDRESS}-{LAST}",
            "--gateway", GATEWAY, "--vlan", str(VLAN)), every=10)
        self.until(ASK_WAIT, "the volume", lambda: self.at_broker(
            "volume", "create", "web-os", "--size", str(VOLUME_GIB)), every=10)
        self.until(ASK_WAIT, "the VM", lambda: self.at_broker(
            "vm", "create", "web", "--vcpus", "1", "--memory", "1GiB", "--disk", "web-os,boot",
            "--network", "office", "--user", USER, "--ssh-key", f"{self.key}.pub"), every=10)
        self.until(VM_WAIT, "the VM runs", lambda: is_running(self.vm()))
        self.step("fx made a network, a volume and a VM, and the VM runs")

    def guest_written(self) -> None:
        """The cloud image into the volume's file, with the machine off."""
        self.power_off(WORKER)
        self.write_guest(WORKER, "storage-local")
        self.step("the machine's volumes fill its disk, and hold the VM's volume")
        # The VM's last state is still `running` until its machine is back, so
        # the login is what shows that it came back.
        self.boot(WORKER)

    def write_guest(self, machine: ft.Machine, store: str) -> None:
        """The cloud image into the one volume that `store` has on `machine`,
        which is off."""
        part = ft.partition(self.disk(machine), "ninelives-volumes")
        if part["size"] < (self.disk_gib() - 3) << 30:
            raise RuntimeError(f"the volumes partition is {part['size']} bytes: it did not grow to the disk")
        loop = ft.sh("losetup", "--find", "--show", "--offset", str(part["offset"]), "--sizelimit",
                     str(part["size"]), str(self.disk(machine)), capture_output=True, text=True).stdout.strip()
        place = pathlib.Path(tempfile.mkdtemp(prefix="vm-cluster-volumes-"))
        try:
            ft.sh("mount", "-t", "xfs", loop, str(place))
            try:
                files = [f for f in (place / store / "volumes").glob("*.raw")
                         if f.stat().st_size == VOLUME_GIB << 30]
                if len(files) != 1:
                    raise RuntimeError(f"{len(files)} volume files of {VOLUME_GIB} GiB in {machine.name}'s {store}, not one")
                ft.sh("dd", f"if={self.args.guest_image}", f"of={files[0]}", "bs=4M", "conv=notrunc,sparse,fsync",
                      capture_output=True)
            finally:
                ft.sh("umount", str(place))
        finally:
            ft.sh("losetup", "-d", loop)
            place.rmdir()

    def disk_gib(self) -> int:
        return PAIR_DISK_GIB if (self.args.failover or self.args.volumes_and_networks) else DISK_GIB

    def ssh(self, command: str, address: str = ADDRESS) -> str:
        p = subprocess.run(["ssh", "-i", str(self.key), "-o", "StrictHostKeyChecking=no", "-o",
                            "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "BatchMode=yes",
                            "-o", f"ConnectTimeout={10 * self.slow}", f"{USER}@{address}", command],
                           capture_output=True, text=True, timeout=60 * self.slow)
        if p.returncode != 0:
            raise RuntimeError(f"ssh: exit {p.returncode}: {p.stderr.strip()[-300:]}")
        return p.stdout.strip()

    def guest_used(self) -> None:
        given = lease_address(self.at_broker("ls", "/net/office/leases"), "web")
        if given != ADDRESS:
            raise RuntimeError(f"the cluster gave the VM {given}, not {ADDRESS}")
        nonce = f"kept-{time.time_ns()}"
        name = self.until(SSH_WAIT, "a login over SSH", lambda: self.ssh(
            f"echo {nonce} | sudo tee {KEPT} >/dev/null && sync && hostname"), every=5)
        if name != "web":
            raise RuntimeError(f"the guest at {ADDRESS} says it is {name!r}")
        self.step(f"the guest has the cluster's address and answers there as {name}")
        self.at_broker("vm", "stop", "web")
        self.until(VM_WAIT, "the VM stops", lambda: is_stopped(self.vm()))
        self.at_broker("vm", "start", "web")
        got = self.until(SSH_WAIT, "a login after the start", lambda: self.ssh(f"cat {KEPT}"), every=5)
        if got != nonce:
            raise RuntimeError(f"the file reads {got!r} after a stop and a start, not {nonce!r}")
        self.step("a file on its disk is there after a stop and a start")

    def lease_traced(self) -> None:
        """`fx why /net/office/leases/<addr> --json` walks from the lease
        address back to the intake request behind the VM (#582). `--json`
        keeps the full source payload (`fx why` text previews only 64 bytes,
        which cuts off `"key"` and `"type"` after `"body"`)."""
        out = self.until(
            ASK_WAIT,
            "fx why from a lease address to its request",
            lambda: self.at_broker("why", f"/net/office/leases/{ADDRESS}", "--json"),
            every=5,
        )
        if not why_reaches_request(out, "web"):
            raise RuntimeError(f"fx why /net/office/leases/{ADDRESS} did not reach web's request: {out[-400:]}")
        dir_listing = self.at_broker("ls", "/net/office")
        if "reachability" not in dir_listing:
            raise RuntimeError(f"/net/office did not list reachability for VLAN {VLAN}: {dir_listing}")
        self.step(f"fx why traced /net/office/leases/{ADDRESS} back to web's request")

    def vlan_reachability_checked(self) -> None:
        """Once both compute machines hold taps on VLAN 120, `fx ls /net`
        reports that both machines hear each other (#582 Piece 7)."""
        self.until(
            PROBE_WAIT,
            f"VLAN {VLAN} reachability across both workers",
            lambda: vlan_reachable(self.at_broker("ls", "/net"), "office", machines=2),
            every=5,
        )
        reach = self.at_broker("ls", "/net/office/reachability")
        if vlan_unheard(reach):
            raise RuntimeError(f"unexpected unheard peers on VLAN {VLAN}: {reach}")
        self.step(f"VLAN {VLAN} reachability probe confirmed both compute machines hear each other")

    def reconfigure_vm(self, vm: str, mutate) -> None:
        """Stops `vm`, mutates its `fx vm describe --json` body with `mutate`,
        applies it with `fx vm reconfigure -f`, and starts `vm` again."""
        self.at_broker("vm", "stop", vm)
        self.until(VM_WAIT, f"{vm} stops for reconfigure", lambda: is_stopped(self.vm(vm)))
        described = json.loads(self.at_broker("vm", "describe", vm, "--json"))
        spec_file = self.work / f"{vm}-reconfigure.json"
        spec_file.write_text(json.dumps(mutate(described["body"])))
        self.until(
            ASK_WAIT,
            f"reconfigure {vm}",
            lambda: self.at_broker("vm", "reconfigure", vm, "-f", str(spec_file), "--if", str(described["if"])),
            every=5,
        )
        self.at_broker("vm", "start", vm)
        self.until(VM_WAIT, f"{vm} runs after reconfigure", lambda: is_running(self.vm(vm)))

    def standalone_volume_moved(self) -> None:
        """Standalone volume create -> attach to VM1 -> write -> detach ->
        attach to VM2 -> read back (#582)."""
        self.until(ASK_WAIT, "standalone volume shared-data",
                   lambda: self.at_broker("volume", "create", "shared-data", "--size", "1"), every=10)
        self.until(ASK_WAIT, "peer-os boot volume",
                   lambda: self.at_broker("volume", "create", "peer-os", "--size", str(VOLUME_GIB)), every=10)
        self.until(
            ASK_WAIT,
            "second VM peer on worker-1 for volume handoff",
            lambda: self.at_broker(
                "vm", "create", "peer", "--vcpus", "1", "--memory", "512MiB",
                "--disk", "peer-os,boot", "--network", "office",
                "--machine", WORKER.name, "--user", USER, "--ssh-key", f"{self.key}.pub",
            ),
            every=10,
        )
        self.until(VM_WAIT, "peer runs", lambda: is_running(self.vm("peer")))
        self.power_off(WORKER)
        self.write_guest_volume(WORKER, "storage-local", "peer-os")
        self.boot(WORKER)
        self.until(VM_WAIT, "web back after peer image write", lambda: is_running(self.vm("web")))
        peer_addr = self.until(
            ASK_WAIT,
            "peer's address on office",
            lambda: lease_address(self.at_broker("ls", "/net/office/leases"), "peer"),
        )
        self.until(SSH_WAIT, "SSH to peer", lambda: self.ssh("hostname", peer_addr), every=5)

        nonce = f"shared-{time.time_ns()}"
        self.reconfigure_vm("web", lambda body: with_volume(body, "shared-data", True))
        self.until(
            SSH_WAIT,
            "write nonce to standalone volume on web",
            lambda: self.ssh(
                f"sudo mkfs.ext4 -F /dev/vdb >/dev/null && sudo mkdir -p /mnt/shared && "
                f"sudo mount /dev/vdb /mnt/shared && echo {nonce} | sudo tee /mnt/shared/mark >/dev/null && "
                f"sync && sudo umount /mnt/shared",
                ADDRESS,
            ) or True,
            every=5,
        )
        self.reconfigure_vm("web", lambda body: with_volume(body, "shared-data", False))
        self.reconfigure_vm("peer", lambda body: with_volume(body, "shared-data", True))
        got = self.until(
            SSH_WAIT,
            "read nonce from standalone volume on peer",
            lambda: self.ssh(
                "sudo mkdir -p /mnt/shared && sudo mount /dev/vdb /mnt/shared && "
                "cat /mnt/shared/mark && sudo umount /mnt/shared",
                peer_addr,
            ),
            every=5,
        )
        if got != nonce:
            raise RuntimeError(f"standalone volume read {got!r} on peer, expected {nonce!r}")
        self.reconfigure_vm("peer", lambda body: with_volume(body, "shared-data", False))
        self.step("standalone volume written on web was detached, attached to peer, and read back intact")

    def private_network_isolated(self) -> None:
        """Two VMs on two compute machines reach each other on a private
        network while a third VM outside that network cannot (#582)."""
        self.until(
            ASK_WAIT,
            "private network priv-a",
            lambda: self.at_broker("network", "create", "priv-a", "--subnet", PRIV_A_SUBNET, "--pool", PRIV_A_POOL),
            every=10,
        )
        self.until(
            ASK_WAIT,
            "private network priv-b",
            lambda: self.at_broker("network", "create", "priv-b", "--subnet", PRIV_B_SUBNET, "--pool", PRIV_B_POOL),
            every=10,
        )
        self.until(
            ASK_WAIT,
            "remote-os volume",
            lambda: self.at_broker("volume", "create", "remote-os", "--size", str(VOLUME_GIB)),
            every=10,
        )
        self.until(
            ASK_WAIT,
            "outsider-os volume",
            lambda: self.at_broker("volume", "create", "outsider-os", "--size", str(VOLUME_GIB)),
            every=10,
        )
        self.until(
            ASK_WAIT,
            "remote VM on worker-2 in priv-a",
            lambda: self.at_broker(
                "vm", "create", "remote", "--vcpus", "1", "--memory", "512MiB",
                "--disk", "remote-os,boot", "--network", "office", "--network", "priv-a",
                "--machine", SECOND.name, "--user", USER, "--ssh-key", f"{self.key}.pub",
            ),
            every=10,
        )
        self.until(
            ASK_WAIT,
            "outsider VM on worker-2 in priv-b",
            lambda: self.at_broker(
                "vm", "create", "outsider", "--vcpus", "1", "--memory", "512MiB",
                "--disk", "outsider-os,boot", "--network", "office", "--network", "priv-b",
                "--machine", SECOND.name, "--user", USER, "--ssh-key", f"{self.key}.pub",
            ),
            every=10,
        )
        self.until(VM_WAIT, "remote runs", lambda: is_running(self.vm("remote")))
        self.until(VM_WAIT, "outsider runs", lambda: is_running(self.vm("outsider")))
        self.power_off(SECOND)
        self.write_guest_volume(SECOND, "storage-local", "remote-os")
        self.write_guest_volume(SECOND, "storage-local", "outsider-os")
        self.boot(SECOND)

        self.reconfigure_vm("web", lambda body: with_network(body, "priv-a", True))
        remote_office = self.until(
            ASK_WAIT, "remote office address",
            lambda: lease_address(self.at_broker("ls", "/net/office/leases"), "remote"),
        )
        outsider_office = self.until(
            ASK_WAIT, "outsider office address",
            lambda: lease_address(self.at_broker("ls", "/net/office/leases"), "outsider"),
        )
        remote_priv = self.until(
            ASK_WAIT, "remote priv-a address",
            lambda: lease_address(self.at_broker("ls", "/net/priv-a/leases"), "remote", card=1),
        )
        self.until(SSH_WAIT, "SSH to remote", lambda: self.ssh("hostname", remote_office), every=5)
        self.until(SSH_WAIT, "SSH to outsider", lambda: self.ssh("hostname", outsider_office), every=5)

        # web (worker-1) reaches remote (worker-2) over priv-a.
        self.until(
            SSH_WAIT,
            "web pings remote over priv-a across compute machines",
            lambda: self.ssh(f"ping -c 1 -W 3 {remote_priv}", ADDRESS),
            every=5,
        )
        # outsider (not on priv-a) cannot reach remote over priv-a.
        blocked = self.ssh(f"ping -c 1 -W 2 {remote_priv} >/dev/null 2>&1 && echo REACHED || echo BLOCKED",
                           outsider_office)
        if blocked != "BLOCKED":
            raise RuntimeError(f"outsider outside priv-a reached {remote_priv}: {blocked}")
        self.step("two VMs on two compute machines reached each other on priv-a while outsider could not")

    def write_guest_volume(self, machine: ft.Machine, store: str, volume_name: str) -> None:
        """Writes the cloud image into a specific volume on `machine` (while off)
        by looking up its volume id in `fx ls /vol`."""
        line = vm_line(self.at_broker("ls", "/vol"), volume_name)
        m = re.search(r"\bid (\S+)", line)
        if not m:
            raise RuntimeError(f"could not find volume id for {volume_name} in: {line!r}")
        vol_id = m.group(1)
        part = ft.partition(self.disk(machine), "ninelives-volumes")
        loop = ft.sh("losetup", "--find", "--show", "--offset", str(part["offset"]), "--sizelimit",
                     str(part["size"]), str(self.disk(machine)), capture_output=True, text=True).stdout.strip()
        place = pathlib.Path(tempfile.mkdtemp(prefix="vm-cluster-volumes-"))
        try:
            ft.sh("mount", "-t", "xfs", loop, str(place))
            try:
                target = place / store / "volumes" / f"{vol_id}.raw"
                if not target.is_file():
                    raise RuntimeError(f"volume file {target} not found on {machine.name}")
                ft.sh("dd", f"if={self.args.guest_image}", f"of={target}", "bs=4M", "conv=notrunc,sparse,fsync",
                      capture_output=True)
            finally:
                ft.sh("umount", str(place))
        finally:
            ft.sh("losetup", "-d", loop)
            place.rmdir()

    def second_joined(self) -> None:
        self.worker_joined(SECOND)

    def pair_made(self) -> None:
        """A VM on a volume of two copies. Both hold the image before either
        machine is up, so they are the same."""
        def made(what: str, *ask: str) -> None:
            self.until(ASK_WAIT, what, lambda: self.at_broker(*ask), every=10)

        made("the volume on two machines", "volume", "create", "pair-os", "--size", str(VOLUME_GIB), "--copies", "2")
        made("its VM", "vm", "create", "pair", "--vcpus", "1", "--memory", "512MiB", "--disk", "pair-os,boot",
             "--network", "office", "--user", USER, "--ssh-key", f"{self.key}.pub")
        self.until(VM_WAIT, "its VM runs", lambda: is_running(self.vm("pair")))
        for machine in self.workers:
            self.power_off(machine)
        for machine in self.workers:
            self.write_guest(machine, "storage-replicated")
        for machine in self.workers:
            self.boot(machine)
        self.step("fx made a volume on two machines and a VM that uses it")

    def machine_lost(self) -> None:
        given = self.until(ASK_WAIT, "the VM's address", lambda: lease_address(
            self.at_broker("ls", "/net/office/leases"), "pair"))
        nonce = f"moved-{time.time_ns()}"
        write = f"echo {nonce} | sudo tee {KEPT} >/dev/null && sync"
        self.until(SSH_WAIT, "a login to the VM on two machines", lambda: self.ssh(f"{write} && hostname", given), every=5)
        self.until(COPY_WAIT, "both copies up to date", lambda: copies_ready(self.at_broker("ls", "/vol"), "pair-os"),
                   every=5)
        # Written with both copies there: an answered write is on both.
        self.ssh(write, given)
        on = self.until(VM_WAIT, "the VM's machine", lambda: runs_on(self.vm("pair")))
        lost = next(m for m in self.workers if m.name == on)
        self.power_cut(lost)
        cut = time.monotonic()
        got = self.until(MOVE_WAIT, f"the VM of {on} on the other machine", lambda: self.ssh(f"cat {KEPT}", given), every=10)
        if got != nonce:
            raise RuntimeError(f"the file reads {got!r} on the other machine, not {nonce!r}")
        now = self.until(VM_WAIT, "where the VM is", lambda: runs_on(self.vm("pair")))
        if now == on:
            raise RuntimeError(f"fx says the VM is still on {on}, which has no power")
        self.step(f"{on} lost its power, and {time.monotonic() - cut:.0f} s later its VM was on {now} with its file")

    def backup_scheduled_and_restored(self) -> None:
        """Schedule backups with retention, preview restore, and restore to a new VM (#336)."""
        self.until(ASK_WAIT, "backup schedule", lambda: self.at_broker(
            "backup", "schedule", "web", "--every", "1h", "--keep-last", "2"), every=10)
        self.until(ASK_WAIT, "schedule visible", lambda: backup_schedule_active(
            self.at_broker("backup", "list", "web"), "web"), every=5)
        self.until(ASK_WAIT, "backup now", lambda: self.at_broker("backup", "now", "web"), every=10)
        ids = self.until(COPY_WAIT, "a completed backup", lambda: backup_ids(
            self.at_broker("backup", "list", "web"), "web") or None, every=5)
        backup_id = ids[-1]
        preview = self.at_broker("backup", "restore", "web", backup_id, "--as", "web-restored", "--dry-run")
        if not restore_preview_ok(preview, "web", "web-restored", backup_id):
            raise RuntimeError(f"restore preview did not describe expected changes:\n{preview}")
        self.at_broker("backup", "restore", "web", backup_id, "--as", "web-restored")
        self.until(VM_WAIT, "the restored VM runs", lambda: is_running(self.vm("web-restored")))
        given = self.until(ASK_WAIT, "the restored VM's address", lambda: lease_address(
            self.at_broker("ls", "/net/office/leases"), "web-restored"))
        got = self.until(SSH_WAIT, "a login to the restored VM", lambda: self.ssh(f"cat {KEPT}", given), every=5)
        if not got.startswith("kept-"):
            raise RuntimeError(f"restored VM's file reads {got!r}, expected kept-*")
        self.step(f"scheduled backup {backup_id} previewed and restored to new VM web-restored at {given}")

    def power_cut(self, machine: ft.Machine) -> None:
        """Ends the machine's QEMU at once, as when its plug is pulled."""
        disk = str(self.disk(machine).name)
        for pid in ft.sh("pgrep", "-f", re.escape(disk), check=False, capture_output=True, text=True).stdout.split():
            with contextlib.suppress(OSError):
                if b"qemu-system" in pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")[0]:
                    os.kill(int(pid), signal.SIGKILL)
        if not ft.within(30, lambda: self.exited(machine), every=0.5):
            raise RuntimeError(f"{machine.name} still runs after its power was cut")
        ft.log(f"{machine.name}: power cut")

    # the run

    def principal(self) -> str:
        """The operator's principal, which their People certificate names."""
        cert = self.fx_dir / "tokens" / ft.CLUSTER / "operator.pem"
        names = ft.sh("openssl", "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName",
                      capture_output=True, text=True).stdout
        return re.search(r"principal:([0-9a-f]{64})", names).group(1)

    def vlan_up(self) -> None:
        """The host on the VLAN, as its gateway: the kernel's own 802.1Q, or
        for a kernel without it two taps and a thread that tags."""
        link = f"nlv{VLAN}"
        tagged = ["ip", "link", "add", "link", ft.BRIDGE, "name", link, "type", "vlan", "id", str(VLAN)]
        if ft.sh(*tagged, check=False, capture_output=True).returncode != 0:
            port = f"{link}p"
            ends = [tap(name) for name in (port, link)]
            ft.sh("ip", "link", "set", port, "master", ft.BRIDGE)
            ft.sh("ip", "link", "set", port, "up")
            threading.Thread(target=relay, args=ends, daemon=True).start()
            ft.log("this kernel has no 802.1Q: the test tags the host's frames itself")
        ft.sh("ip", "addr", "add", f"{GATEWAY}/24", "dev", link)
        ft.sh("ip", "link", "set", link, "up")

    def main(self) -> int:
        start = time.monotonic()
        for d in (self.out, self.ctl, self.vms_out):
            d.mkdir(parents=True, exist_ok=True)
        self.key = self.work / "guest-key"
        ft.sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "vm-cluster-test", "-f", str(self.key))
        for m, image in ((ft.issuer_machine(), self.args.issuer_image), *((m, self.args.image) for m in self.cluster),
                         *((m, self.args.compute_image) for m in self.workers)):
            ft.sh("cp", "--sparse=always", str(image), str(self.disk(m)))
            # A disk is larger than its image; the machine grows into it.
            os.truncate(self.disk(m), self.disk_gib() << 30)
        self.net_up()
        vms, why = None, None
        try:
            self.vlan_up()
            vms = self.supervisor()
            ft.within(ft.PREPARE_TIMEOUT, lambda: (self.ctl / "ready").exists() or vms.poll() is not None)
            if not (self.ctl / "ready").exists():
                raise RuntimeError("the machines' container did not start; see vms.log")
            every, self.ms = self.ms, self.cluster
            self.issuer_provisioned()
            self.tokens_made()
            why = self.joined()
            if why is None:
                self.people_handshakes()
                self.operator_steps()
                errors = ft.operator_errors(self.cluster, self.operator)
                why = "; ".join(errors) or None
            self.ms = every
            if why is None:
                self.step("a cluster of a core and a storage machine")
                steps = [self.programs_started, self.worker_joined, self.system_rbac_checked,
                         self.vm_made, self.guest_written, self.guest_used, self.lease_traced]
                if self.args.backup_restore:
                    steps.append(self.backup_scheduled_and_restored)
                if self.args.failover or self.args.volumes_and_networks:
                    steps.append(self.second_joined)
                if self.args.volumes_and_networks:
                    steps += [self.standalone_volume_moved, self.private_network_isolated,
                              self.vlan_reachability_checked]
                if self.args.failover:
                    steps += [self.pair_made, self.vlan_reachability_checked, self.machine_lost]
                for step in steps:
                    step()
        except (RuntimeError, OSError, ValueError, SystemExit, subprocess.SubprocessError) as e:
            why = f"{type(e).__name__}: {e}"
        finally:
            if why is not None and self.args.keep:
                ft.log(f"stopped, and kept up: {why}")
                input("Enter ends it ")
            (self.ctl / "quit").write_text("")
            if vms is not None:
                try:
                    vms.wait((ft.STOP_WAIT + 60) * self.slow)
                except subprocess.TimeoutExpired:
                    ft.sh("docker", "kill", self.container, check=False, capture_output=True)
                    vms.wait()
            self.net_down()
            lines = HOSTS.read_text().splitlines(keepends=True)
            if any(line.endswith(HOSTS_MARK) for line in lines):
                HOSTS.write_text("".join(line for line in lines if not line.endswith(HOSTS_MARK)))
        for f in self.vms_out.glob("*"):
            if f.is_file():
                shutil.copyfile(f, self.out / f.name)
        for m in self.ms:
            with contextlib.suppress(subprocess.CalledProcessError, OSError, ValueError):
                self.gathered(m)
        os.system(f"chmod -R a+rX {self.out}")
        self.report(why is not None)
        result = {"ok": why is None, "seconds": round(time.monotonic() - start), "passed": self.steps,
                  **({"error": why} if why else {})}
        print("vm-cluster-result: " + json.dumps(result), flush=True)
        return 0 if why is None else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    paths = ("--image", "--compute-image", "--issuer-image", "--ceremony-bin", "--fx-bin", "--felixd", "--programs",
             "--guest-image", "--out")
    for flag in paths:
        r.add_argument(flag, type=pathlib.Path, required=True)
    r.add_argument("--felixctl", default=ft.felixctl_pin(), help="default: images/tools.toml's [smoke] felixctl")
    r.add_argument("--work", type=pathlib.Path)
    r.add_argument("--failover", action="store_true", help="also: a volume on two machines, and one of them is lost")
    r.add_argument("--volumes-and-networks", action="store_true",
                   help="also: standalone volume move, cross-worker private network isolation, and VLAN probe check (#582)")
    r.add_argument("--backup-restore", action="store_true",
                   help="also: schedule a backup, preview restore, and restore to a new VM (#336)")
    r.add_argument("--keep", action="store_true", help="after a failure leave the machines up until Enter")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("run needs root: the bridge, the taps, the DHCP server and the partitions' mounts")
    for flag in paths:
        name = flag[2:].replace("-", "_")
        setattr(args, name, getattr(args, name).resolve())
    missing = [m for m in MODULES if not (args.programs / m).is_file()]
    if missing:
        raise SystemExit(f"--programs {args.programs} lacks {', '.join(missing)}")
    if args.work is None:
        args.work = pathlib.Path(tempfile.mkdtemp(prefix="ninelives-vm-cluster-"))
    args.work.mkdir(parents=True, exist_ok=True)
    args.work = args.work.resolve()
    ft.MEMORY_MIB[WORKER.role] = PAIR_WORKER_MIB if (args.failover or args.volumes_and_networks) else WORKER_MIB
    # Every step here waits for what it needs, so the formation's quiet time
    # adds nothing.
    ft.SETTLE = 0
    if not os.path.exists("/dev/kvm"):
        for name in ("PREPARE_TIMEOUT", "ISSUER_TIMEOUT", "JOIN_TIMEOUT", "FORM_TIMEOUT", "STORAGE_TIMEOUT",
                     "FELIXD_TIMEOUT"):
            setattr(ft, name, getattr(ft, name) * 3)
    return Run(args).main()


if __name__ == "__main__":
    sys.exit(main())
