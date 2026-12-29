#!/usr/bin/env python3
"""Boot a pinned Debian cloud image with a NineLives cloud-init seed (#329).

  guest_boot.py fetch --pins plugins/vm-qemu/guest-images.toml --out DIR
  guest_boot.py run --args DRIVER.args --image DISK.qcow2 --seed SEED.iso
                    --log serial.log --qemu BINARY --ovmf-vars F
                    [--accel auto|kvm|tcg] [--timeout SECONDS]

fetch downloads the image the pin file names and Debian's SHA512SUMS from
the same build directory, and checks the image against the pin's sha512 and
the pin against the line SHA512SUMS gives for that file. Either mismatch
fails. A pin with no url is not pinned yet: fetch then finds the newest
build in the pin's index, prints the url, the sums url and the sha512 that
build's SHA512SUMS lists, and fails, so a bump is that output pasted into
the pin file in a reviewed pull request (check_pins.py, I12).

run boots a copy of the image in qemu with the command line that the VM
driver would use, from cargo run --example guest_args (plugins/vm-qemu):
UEFI or BIOS, and the disk on virtio, SCSI or SATA. The files come in as the
descriptors it names, as the child pool passes them (command.rs, fd_order).
driver_args() is all that differs from it. The serial console goes to --log.
It passes when the console shows what the seed asked for (verdict()), and
fails on the timeout or on a cloud-init error.

The seed is cargo run --example guest_seed's (plugins/vm-qemu), so the
values below are that example's.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import hashlib
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.request

# What the seed sets (plugins/vm-qemu/examples/guest_seed.rs).
HOST_NAME = "nl-guest-boot"
USER = "nl"
NIC = "nic0"
MAC = "52:54:00:12:34:56"
ADDRESS = "10.0.2.15"
KEY_BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIATbLI7LRLJ+3eCDhfuJaoppE5DG6XiiJ/I8cP8kSAq+"

TIMEOUTS = {"kvm": 300.0, "tcg": 1500.0}
# Debian's dated build directories, as its index lists them.
BUILD = re.compile(r'href="(\d{8}-\d{4})/"')
SHA512 = re.compile(r"^[0-9a-f]{128}$")
# Largest download read: a generic cloud image is about 400 MiB.
MAX_IMAGE = 2 << 30
MAX_TEXT = 1 << 20


def fail(msg: str) -> None:
    raise SystemExit(f"guest_boot: {msg}")


def parse_sums(text: str) -> dict[str, str]:
    """SHA512SUMS: `<hex>  <name>` per line. A name listed twice, or a line
    that is not one of these, is refused."""
    sums: dict[str, str] = {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 2 or not SHA512.match(parts[0]):
            raise ValueError(f"SHA512SUMS line {n} is not '<sha512>  <file>'")
        digest, name = parts[0], parts[1].lstrip("*")
        if name in sums:
            raise ValueError(f"SHA512SUMS lists {name} twice")
        sums[name] = digest
    return sums


def pin_errors(pin: dict) -> list[str]:
    """What is wrong with a pinned [debian] entry: an https url and sums in
    one build directory under the index, and a sha512."""
    errors = []
    index = pin.get("index", "")
    if not index.startswith("https://") or index.endswith("/"):
        errors.append("index: an https url without a trailing slash")
    url, sums, digest = pin.get("url", ""), pin.get("sums", ""), pin.get("sha512", "")
    build = url[len(index) + 1:].split("/")[0] if url.startswith(index + "/") else ""
    if not re.fullmatch(r"\d{8}-\d{4}", build):
        errors.append("url: not a file in one of the index's dated build directories")
    elif url.rsplit("/", 1)[0] != f"{index}/{build}":
        errors.append("url: not directly in its build directory")
    elif not url.endswith(f"-{build}.qcow2"):
        errors.append("url: not that build's qcow2 file")
    if sums != f"{index}/{build}/SHA512SUMS":
        errors.append("sums: not SHA512SUMS in the url's build directory")
    if not SHA512.match(digest):
        errors.append("sha512: not 128 lowercase hex digits")
    return errors


def newest_build(index_html: str) -> str | None:
    builds = sorted(set(BUILD.findall(index_html)))
    return builds[-1] if builds else None


def get(url: str, limit: int) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as r:  # noqa: S310 (https only: pin_errors)
        body = r.read(limit + 1)
    if len(body) > limit:
        fail(f"{url}: over {limit} bytes")
    return body


def fetch(args: argparse.Namespace) -> int:
    pins = tomllib.loads(args.pins.read_text())
    pin = pins.get("debian")
    if not isinstance(pin, dict):
        fail(f"{args.pins}: no [debian] table")
    if "url" not in pin:
        index = pin.get("index", "")
        if not index.startswith("https://"):
            fail("[debian] index: an https url")
        build = newest_build(get(index + "/", MAX_TEXT).decode())
        if build is None:
            fail(f"{index}/ lists no dated build")
        sums_url = f"{index}/{build}/SHA512SUMS"
        sums = parse_sums(get(sums_url, MAX_TEXT).decode())
        name = f"{pin.get('name', '')}-{build}.qcow2"
        if name not in sums:
            fail(f"{sums_url} does not list {name}")
        print("Not pinned yet. The newest build, from Debian's own SHA512SUMS:")
        print(f'url = "{index}/{build}/{name}"')
        print(f'sums = "{sums_url}"')
        print(f'sha512 = "{sums[name]}"')
        return 1
    errors = pin_errors(pin)
    if errors:
        fail(f"{args.pins}: " + "; ".join(errors))
    args.out.mkdir(parents=True, exist_ok=True)
    name = pin["url"].rsplit("/", 1)[1]
    sums = parse_sums(get(pin["sums"], MAX_TEXT).decode())
    if sums.get(name) != pin["sha512"]:
        fail(f"{pin['sums']} lists {sums.get(name)} for {name}, the pin {pin['sha512']}")
    image = args.out / name
    h = hashlib.sha512()
    with urllib.request.urlopen(pin["url"], timeout=120) as r, open(image, "wb") as f:  # noqa: S310
        size = 0
        while chunk := r.read(1 << 20):
            size += len(chunk)
            if size > MAX_IMAGE:
                fail(f"{pin['url']}: over {MAX_IMAGE} bytes")
            h.update(chunk)
            f.write(chunk)
    if h.hexdigest() != pin["sha512"]:
        image.unlink()
        fail(f"{name} is {h.hexdigest()}, the pin {pin['sha512']}")
    print(f"{image}: sha512 {pin['sha512']}, as pinned and as {pin['sums']} lists it")
    return 0


def key_fingerprint(blob: str) -> str:
    """cloud-init's authorized-key fingerprint: SHA-256 of the key's bytes,
    hex pairs joined by colons (ssh_authkey_fingerprints)."""
    digest = hashlib.sha256(base64.b64decode(blob)).hexdigest()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def clean(log: str) -> list[str]:
    no_colour = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", log.replace("\r", ""))
    return no_colour.splitlines()


def verdict(log: str) -> tuple[list[str], list[str]]:
    """(missing, errors): what the console has not shown yet of what the
    seed asked for, and what shows it went wrong."""
    lines = clean(log)
    text = "\n".join(lines)
    missing = []
    finished = [l for l in lines if re.search(r"Cloud-init v\. \S+ finished at", l)]
    if not any("DataSourceNoCloud" in l for l in finished):
        missing.append("cloud-init finishing on the NoCloud seed")
    if not any(l.startswith(f"{HOST_NAME} login:") or f" {HOST_NAME} login:" in l for l in lines):
        missing.append(f"the login prompt as {HOST_NAME} (meta-data's host name)")
    if not any("ci-info:" in l and f" {NIC} " in l and f" {ADDRESS} " in l for l in lines):
        missing.append(f"{NIC} with {ADDRESS} (network-config: the NIC named by its MAC, the static address)")
    header = f"Authorized keys from /home/{USER}/.ssh/authorized_keys for user {USER}"
    if header not in text:
        missing.append(f"the key table for {USER} (user-data's user)")
    elif key_fingerprint(KEY_BLOB) not in text.replace(" ", ""):
        missing.append(f"the key's fingerprint in {USER}'s key table")
    errors = [l for l in lines if re.search(
        r"Traceback|Invalid cloud-config|schema (validation|errors?)|Failed to (apply|render) network|"
        r"\[(CRITICAL|ERROR)\]|cloud-init\[\d+\]: .*(ERROR|CRITICAL)|Kernel panic", l)]
    return missing, errors


def driver_args(lines: list[str], accel: str) -> tuple[list[str], bool]:
    """The driver's command line for this machine, and whether it is UEFI's.
    What changes: the network is qemu's own and not a tap, the disk is the
    cloud image's qcow2 and not a raw volume, and without KVM the processor
    is qemu's. A line that no longer has what is changed here is refused, so
    this can't fall behind the driver."""
    changes = [(r"tap,id=nic0,fd=\d+", "user,id=nic0"),
               (r"driver=raw,node-name=disk0,(.*)", r"driver=qcow2,node-name=disk0,\1")]
    if accel == "tcg":
        # The machine, whichever of the two (command.rs, Board).
        arm = any(line.startswith("virt,") for line in lines)
        changes += [(r"virt,accel=kvm,gic-version=host,(.*)", r"virt,accel=tcg,gic-version=3,\1") if arm
                    else (r"q35,accel=kvm,kernel-irqchip=split,(.*)", r"q35,accel=tcg,\1"), (r"host", "max")]
    out = list(lines)
    for pattern, to in changes:
        found = [i for i, line in enumerate(out) if re.fullmatch(pattern, line)]
        if len(found) != 1:
            raise ValueError(f"{len(found)} arguments match {pattern}, not 1")
        out[found[0]] = re.sub(pattern, to, out[found[0]])
    return out, any("pflash1=" in line for line in out)


def spawn(cmd: list[str], fds: list[int]) -> subprocess.Popen:
    """Starts cmd with fds as the pool passes them: the first is 0, the
    others 3 and up."""
    # Out of the way of the numbers they get.
    high = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 100) for fd in fds]
    numbers = [0, *range(3, 2 + len(fds))]

    def place() -> None:
        for fd, number in zip(high, numbers):
            os.dup2(fd, number)

    try:
        return subprocess.Popen(cmd, preexec_fn=place, pass_fds=numbers[1:])
    finally:
        for fd in high:
            os.close(fd)


def run(args: argparse.Namespace) -> int:
    kvm_ok = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = {"auto": "kvm" if kvm_ok else "tcg"}.get(args.accel, args.accel)
    if accel == "kvm" and not kvm_ok:
        fail("--accel kvm, but /dev/kvm is not usable")
    timeout = args.timeout or TIMEOUTS[accel]
    try:
        driver, uefi = driver_args(args.args.read_text().splitlines(), accel)
    except ValueError as e:
        fail(f"{args.args}: {e}")
    args.log.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.ExitStack() as stack, open(args.log, "wb") as log:
        d = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory(dir=args.work)))

        def listener(name: str) -> socket.socket:
            s = stack.enter_context(socket.socket(socket.AF_UNIX))
            s.bind(str(d / name))
            s.listen(1)
            return s

        def opened(path: pathlib.Path, flags: int) -> int:
            fd = os.open(path, flags)
            stack.callback(os.close, fd)
            return fd

        control, console = listener("control"), listener("console")
        fds = [control.fileno(), console.fileno()]
        if uefi:
            shutil.copyfile(args.ovmf_vars, d / "vars.fd")
            fds.append(opened(d / "vars.fd", os.O_RDWR))
        shutil.copyfile(args.image, d / "disk.qcow2")
        fds.append(opened(d / "disk.qcow2", os.O_RDWR | os.O_DIRECT))
        fds.append(opened(args.seed, os.O_RDONLY))
        # Waiting when qemu starts, so that no line is missed.
        reader = stack.enter_context(socket.socket(socket.AF_UNIX))
        reader.connect(str(d / "console"))
        reader.settimeout(2)
        cmd = [args.qemu, *driver]
        print(" ".join(cmd), flush=True)
        start = time.monotonic()
        proc = spawn(cmd, fds)
        missing, errors, seen = ["nothing read yet"], [], b""
        try:
            while time.monotonic() - start < timeout:
                try:
                    got = reader.recv(1 << 16)
                except TimeoutError:
                    got = None
                if got:
                    seen += got
                    log.write(got)
                    log.flush()
                missing, errors = verdict(seen.decode(errors="replace"))
                if errors or not missing or got == b"" or proc.poll() is not None:
                    break
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        secs = time.monotonic() - start
    print(f"guest-boot {args.args.stem} accel={accel} seconds={secs:.0f}")
    for e in errors:
        print(f"guest-boot error on the console: {e}")
    for m in missing:
        print(f"guest-boot missing: {m}")
    ok = not errors and not missing
    print(f"guest-boot-result {args.args.stem} {'pass' if ok else 'fail'}")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--pins", type=pathlib.Path, required=True)
    f.add_argument("--out", type=pathlib.Path, required=True)
    r = sub.add_parser("run")
    r.add_argument("--args", type=pathlib.Path, required=True, help="guest_args' output")
    r.add_argument("--image", type=pathlib.Path, required=True)
    r.add_argument("--seed", type=pathlib.Path, required=True)
    r.add_argument("--log", type=pathlib.Path, required=True)
    r.add_argument("--qemu", required=True)
    r.add_argument("--ovmf-vars", type=pathlib.Path, required=True)
    r.add_argument("--work", type=pathlib.Path, help="where the copy of the disk goes, not on a tmpfs")
    r.add_argument("--accel", choices=["auto", "kvm", "tcg"], default="auto")
    r.add_argument("--timeout", type=float)
    args = ap.parse_args()
    return fetch(args) if args.cmd == "fetch" else run(args)


if __name__ == "__main__":
    sys.exit(main())
