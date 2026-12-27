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
MODULES = ("admission.wasm", "vm-placement.wasm", "ipam.wasm", "images.wasm", "tunnel.wasm", "volume-copies.wasm",
           "vm-ha.wasm", "vm-backup.wasm")
GRANTS = ("network.create", "network.vlan", "network.attach", "volume.create", "volume.attach",
          "vm.create", "vm.start", "vm.stop")
# The VLAN: the host is its gateway, and the VM has the first of the pool.
VLAN, SUBNET, GATEWAY, ADDRESS, LAST = 120, "10.20.0.0/24", "10.20.0.1", "10.20.0.10", "10.20.0.19"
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
SLOW = 6


def vm_line(listing: str, name: str) -> str:
    """The line `fx ls /vm` gives a VM, without its name; empty if none."""
    for line in listing.splitlines():
        if line.startswith(f"{name}/ "):
            return line[len(name) + 1:].strip()
    return ""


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


def lease_address(listing: str, vm: str) -> str | None:
    """The address of the VM's card in `fx ls /net/<name>/leases`."""
    m = re.search(rf"^(\S+)\s+card 0 of VM {re.escape(vm)},", listing, re.M)
    return m.group(1) if m else None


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
        args.admission = args.programs / MODULES[0]
        super().__init__(args)
        self.cluster = list(self.ms)
        self.workers = [WORKER, SECOND] if args.failover else [WORKER]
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
        return PAIR_DISK_GIB if self.args.failover else DISK_GIB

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
                steps = [self.programs_started, self.worker_joined, self.vm_made, self.guest_written, self.guest_used]
                if self.args.failover:
                    steps += [self.second_joined, self.pair_made, self.machine_lost]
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
    ft.MEMORY_MIB[WORKER.role] = PAIR_WORKER_MIB if args.failover else WORKER_MIB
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
