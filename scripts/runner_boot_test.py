#!/usr/bin/env python3
"""Boot an `nl-runner` disk image in QEMU and verify a real non-root container runs.

Builds a minimal EROFS container image (`busybox-static` + `/www/index.html`),
a canonical `serial=app` description disk, and a blank 16 MiB `serial=v-data`
ext4 volume disk, boots `nl-runner-<arch>.raw` under UEFI, and verifies:

1. `nl-runner` boots as PID 1 from initramfs and loads the app description.
2. `mke2fs` formats the blank volume and `nl-runner` mounts it and chowns it
   for the non-root container (`1000:1000`).
3. The container switches root out of initramfs (`MS_MOVE` + `chroot`), writes
   to both `/tmp` (`01777`) and `/data`, emits stderr diagnostics, and serves
   HTTP on `127.0.0.1:8080`.
4. `nl-runner`'s own loopback HTTP health check reports `well`.

Usage:
  runner_boot_test.py --image nl-runner-x86_64.raw --arch x86_64 [--timeout 90]
  runner_boot_test.py --self-test
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import select
import shutil
import subprocess
import sys
import tempfile
import time

MIB = 1 << 20
APP_DISK_BYTES = 64 * 1024

OVMF_CANDIDATES = {
    "x86_64": (
        "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/qemu/OVMF.fd",
    ),
    "aarch64": (
        "/usr/share/AAVMF/AAVMF_CODE.fd",
        "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd",
    ),
}


def find_firmware(arch: str) -> pathlib.Path:
    for candidate in OVMF_CANDIDATES.get(arch, ()):
        p = pathlib.Path(candidate)
        if p.is_file():
            return p
    raise RuntimeError(f"no UEFI firmware found for {arch}; checked {OVMF_CANDIDATES.get(arch)}")


def build_probe_description() -> bytes:
    """Canonical 64 KiB `serial=app` description disk for the non-root HTTP probe."""
    desc = {
        "format": 1,
        "containers": [
            {
                "name": "probe",
                "disk": "c0",
                "args": [
                    "/bin/sh",
                    "-c",
                    (
                        "set -e; "
                        "mkdir -p /tmp/probe-cfg; "
                        "printf ok > /tmp/probe-cfg/local.json; "
                        "printf ok > /data/ok; "
                        "echo probe-container-ready >&2; "
                        "exec /bin/busybox httpd -f -p 127.0.0.1:8080 -h /www"
                    ),
                ],
                "user": "1000:1000",
                "dir": "/data",
                "volumes": {"data": "/data"},
                "check": {"http": 8080, "path": "/", "every_s": 1},
            }
        ],
        "volumes": ["data"],
        "generate": [],
        "answers": [],
    }
    raw = json.dumps(desc, separators=(",", ":")).encode("utf-8")
    if len(raw) >= APP_DISK_BYTES:
        raise ValueError("probe description exceeds 64 KiB")
    return raw + b"\x00" * (APP_DISK_BYTES - len(raw))


def build_probe_erofs(busybox: pathlib.Path, out_path: pathlib.Path) -> None:
    """Create a tiny read-only EROFS container rootfs containing static busybox."""
    with tempfile.TemporaryDirectory(prefix="nl-runner-probe-fs-") as td:
        root = pathlib.Path(td)
        (root / "bin").mkdir(mode=0o755)
        (root / "etc").mkdir(mode=0o755)
        (root / "www").mkdir(mode=0o755)
        (root / "data").mkdir(mode=0o755)
        dst = root / "bin" / "busybox"
        shutil.copy2(busybox, dst)
        dst.chmod(0o755)
        for applet in ("sh", "mkdir", "printf", "echo"):
            (root / "bin" / applet).symlink_to("busybox")
        (root / "etc" / "passwd").write_text(
            "root:x:0:0:root:/root:/bin/sh\nprobe:x:1000:1000:probe:/data:/bin/sh\n",
            encoding="utf-8",
        )
        (root / "etc" / "group").write_text(
            "root:x:0:\nprobe:x:1000:\n",
            encoding="utf-8",
        )
        (root / "www" / "index.html").write_text("ok\n", encoding="utf-8")
        subprocess.run(
            ["mkfs.erofs", str(out_path), str(root)],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )


def build_qemu_cmd(
    arch: str,
    firmware: pathlib.Path,
    runner_raw: pathlib.Path,
    app_raw: pathlib.Path,
    c0_erofs: pathlib.Path,
    vol_raw: pathlib.Path,
    use_kvm: bool,
) -> list[str]:
    if arch == "x86_64":
        cmd = [
            "qemu-system-x86_64",
            "-machine",
            f"q35,accel={'kvm' if use_kvm else 'tcg'}",
            "-cpu",
            "host" if use_kvm else "max",
        ]
    elif arch == "aarch64":
        cmd = [
            "qemu-system-aarch64",
            "-machine",
            f"virt,accel={'kvm' if use_kvm else 'tcg'}",
            "-cpu",
            "host" if use_kvm else "max",
        ]
    else:
        raise ValueError(f"unsupported arch: {arch}")

    cmd += [
        "-m",
        "512M",
        "-smp",
        "2",
        "-nographic",
        "-no-reboot",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={firmware}",
        "-drive",
        f"id=runner,if=none,format=raw,readonly=on,file={runner_raw}",
        "-device",
        "virtio-blk-pci,drive=runner,serial=runner,bootindex=1",
        "-drive",
        f"id=app,if=none,format=raw,readonly=on,file={app_raw}",
        "-device",
        "virtio-blk-pci,drive=app,serial=app",
        "-drive",
        f"id=c0,if=none,format=raw,readonly=on,file={c0_erofs}",
        "-device",
        "virtio-blk-pci,drive=c0,serial=c0",
        "-drive",
        f"id=vdata,if=none,format=raw,file={vol_raw}",
        "-device",
        "virtio-blk-pci,drive=vdata,serial=v-data",
        "-netdev",
        "user,id=net0",
        "-device",
        "virtio-net-pci,netdev=net0,romfile=",
    ]
    return cmd


def run_boot_test(image: pathlib.Path, arch: str, timeout: int, busybox: pathlib.Path) -> None:
    firmware = find_firmware(arch)
    use_kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    with tempfile.TemporaryDirectory(prefix="nl-runner-boot-") as td:
        tmp = pathlib.Path(td)
        app_raw = tmp / "app.raw"
        app_raw.write_bytes(build_probe_description())
        c0_erofs = tmp / "c0.erofs"
        build_probe_erofs(busybox, c0_erofs)
        vol_raw = tmp / "v-data.raw"
        with open(vol_raw, "wb") as f:
            f.truncate(16 * MIB)

        cmd = build_qemu_cmd(arch, firmware, image, app_raw, c0_erofs, vol_raw, use_kvm)
        print("+", " ".join(cmd), file=sys.stderr)
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
        )
        assert proc.stdout is not None
        fd = proc.stdout.fileno()
        os.set_blocking(fd, False)
        deadline = time.monotonic() + timeout
        buf = bytearray()
        saw_ready = False
        saw_well = False
        fatal_markers = (
            "container setup failed",
            "mount/setup failed",
            "refused description",
            "Kernel panic",
        )
        try:
            while time.monotonic() < deadline:
                rem = max(0.05, min(0.5, deadline - time.monotonic()))
                r, _, _ = select.select([fd], [], [], rem)
                if r:
                    try:
                        chunk = os.read(fd, 4096)
                    except BlockingIOError:
                        chunk = b""
                    if not chunk:
                        break
                    buf.extend(chunk)
                    text = buf.decode("utf-8", errors="replace")
                    for marker in fatal_markers:
                        if marker in text:
                            raise RuntimeError(f"nl-runner boot failed ({marker}):\n{text}")
                    if "probe-container-ready" in text:
                        saw_ready = True
                    if "probe: health check http :8080/: well" in text:
                        saw_well = True
                    if saw_ready and saw_well:
                        print("runner-boot-test: OK (non-root container started and passed HTTP health check)")
                        return
                if proc.poll() is not None:
                    break
            text = buf.decode("utf-8", errors="replace")
            raise RuntimeError(
                f"timed out after {timeout}s waiting for nl-runner container health "
                f"(saw_ready={saw_ready}, saw_well={saw_well}):\n{text}"
            )
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def self_test() -> None:
    raw = build_probe_description()
    assert len(raw) == APP_DISK_BYTES
    parsed = json.loads(raw.rstrip(b"\x00").decode("utf-8"))
    assert parsed["format"] == 1
    assert parsed["containers"][0]["user"] == "1000:1000"
    assert parsed["containers"][0]["check"]["http"] == 8080
    cmd = build_qemu_cmd(
        "x86_64",
        pathlib.Path("/fw.fd"),
        pathlib.Path("/runner.raw"),
        pathlib.Path("/app.raw"),
        pathlib.Path("/c0.erofs"),
        pathlib.Path("/vdata.raw"),
        use_kvm=False,
    )
    assert "serial=app" in " ".join(cmd)
    assert "serial=v-data" in " ".join(cmd)
    print("runner_boot_test: self-test OK")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", type=pathlib.Path)
    ap.add_argument("--arch", choices=("x86_64", "aarch64"))
    ap.add_argument("--busybox", type=pathlib.Path, default=pathlib.Path("/bin/busybox"))
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return 0
    if not args.image or not args.arch:
        ap.error("--image and --arch are required unless --self-test is set")
    run_boot_test(args.image, args.arch, args.timeout, args.busybox)
    return 0


if __name__ == "__main__":
    sys.exit(main())
