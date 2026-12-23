#!/usr/bin/env python3
"""Boot a pinned Debian cloud image with a NineLives cloud-init seed (#329).

  guest_boot.py fetch --pins plugins/vm-qemu/guest-images.toml --out DIR
  guest_boot.py run --image DISK.qcow2 --seed SEED.iso --log serial.log
                    --qemu BINARY --ovmf-code F --ovmf-vars F
                    [--accel auto|kvm|tcg] [--timeout SECONDS]

fetch downloads the image the pin file names and Debian's SHA512SUMS from
the same build directory, and checks the image against the pin's sha512 and
the pin against the line SHA512SUMS gives for that file. Either mismatch
fails. A pin with no url is not pinned yet: fetch then finds the newest
build in the pin's index, prints the url, the sums url and the sha512 that
build's SHA512SUMS lists, and fails, so a bump is that output pasted into
the pin file in a reviewed pull request (check_pins.py, I12).

run boots the image in qemu with UEFI (OVMF from the boot set, as
boot_image.py), the disk with snapshot=on so the download is never written,
the seed as a read-only virtio disk with serial cidata as the VM driver
attaches it (plugins/vm-qemu/src/command.rs), and one virtio NIC with the
seed's MAC on qemu's user network. The serial console goes to --log. It
passes when the console shows what the seed asked for (verdict()), and
fails on the timeout or on a cloud-init error.

The seed is cargo run --example guest_seed's (plugins/vm-qemu), so the
values below are that example's.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import os
import pathlib
import re
import shutil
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


def run(args: argparse.Namespace) -> int:
    kvm_ok = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = {"auto": "kvm" if kvm_ok else "tcg"}.get(args.accel, args.accel)
    if accel == "kvm" and not kvm_ok:
        fail("--accel kvm, but /dev/kvm is not usable")
    timeout = args.timeout or TIMEOUTS[accel]
    args.log.parent.mkdir(parents=True, exist_ok=True)
    args.log.write_bytes(b"")
    with tempfile.TemporaryDirectory() as d:
        vars_copy = pathlib.Path(d) / "vars.fd"
        shutil.copyfile(args.ovmf_vars, vars_copy)
        cmd = [
            args.qemu, "-machine", f"q35,accel={accel}", "-cpu", "host" if accel == "kvm" else "max",
            "-smp", "2", "-m", "1024", "-nodefaults", "-display", "none", "-monitor", "none",
            "-no-reboot", "-serial", f"file:{args.log}",
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={args.ovmf_code}",
            "-drive", f"if=pflash,format=raw,unit=1,file={vars_copy}",
            "-drive", f"file={args.image},if=none,id=root,format=qcow2,snapshot=on",
            "-device", "virtio-blk-pci,drive=root",
            # As the VM driver attaches the seed (command.rs).
            "-drive", f"file={args.seed},if=none,id=seed,format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=seed,serial=cidata",
            "-netdev", "user,id=n0",
            "-device", f"virtio-net-pci,netdev=n0,mac={MAC}",
            "-device", "virtio-rng-pci",
        ]
        print(" ".join(cmd), flush=True)
        start = time.monotonic()
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL)
        missing, errors = ["nothing read yet"], []
        try:
            while time.monotonic() - start < timeout:
                time.sleep(2)
                missing, errors = verdict(args.log.read_text(errors="replace"))
                if errors or not missing or proc.poll() is not None:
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
    print(f"guest-boot accel={accel} seconds={secs:.0f}")
    for e in errors:
        print(f"guest-boot error on the console: {e}")
    for m in missing:
        print(f"guest-boot missing: {m}")
    ok = not errors and not missing
    print(f"guest-boot-result {'pass' if ok else 'fail'}")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--pins", type=pathlib.Path, required=True)
    f.add_argument("--out", type=pathlib.Path, required=True)
    r = sub.add_parser("run")
    r.add_argument("--image", type=pathlib.Path, required=True)
    r.add_argument("--seed", type=pathlib.Path, required=True)
    r.add_argument("--log", type=pathlib.Path, required=True)
    r.add_argument("--qemu", required=True)
    r.add_argument("--ovmf-code", type=pathlib.Path, required=True)
    r.add_argument("--ovmf-vars", type=pathlib.Path, required=True)
    r.add_argument("--accel", choices=["auto", "kvm", "tcg"], default="auto")
    r.add_argument("--timeout", type=float)
    args = ap.parse_args()
    return fetch(args) if args.cmd == "fetch" else run(args)


if __name__ == "__main__":
    sys.exit(main())
