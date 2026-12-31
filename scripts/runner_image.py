#!/usr/bin/env python3
"""Build the deterministic `nl-runner` boot disk image (`docs/components/app-runner.md`).

Produces a read-only, single-ESP GPT `.raw` disk holding a Unified Kernel Image
(UKI) with the guest kernel (`kernel/profiles/guest.toml`) and an uncompressed
deterministic `newc` cpio initramfs containing `/init` (`nl-runner`) and an
optional `/sbin/mke2fs` binary for formatting blank ext4 app volumes (R3).

Usage:
  runner_image.py --runner BIN --kernel VMLINUZ --arch x86_64|aarch64 \\
      --commit SHA --source-date-epoch N --out DIR [--mke2fs BIN]
  runner_image.py --self-test
"""

from __future__ import annotations

import argparse
import hashlib
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import uuid

MIB = 1 << 20
SBAT = (
    "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n"
    "ninelives-runner,1,NineLives App Runner,nl-runner,1,https://github.com/GetFelix/ninelives\n"
)

ARCH_CONFIG = {
    "x86_64": {
        "efi_name": "BOOTX64.EFI",
        "console": "ttyS0",
        "esp_mib": 48,
        "seed": "4a1e8f92-2b30-4f7e-9c12-6d54a0e1b789",
    },
    "aarch64": {
        "efi_name": "BOOTAA64.EFI",
        "console": "ttyAMA0",
        "esp_mib": 48,
        "seed": "7c9b3d41-8a15-42f6-b3e0-1f85c2d9a401",
    },
}


def cpio_newc_entry(
    path: str,
    mode: int,
    data: bytes,
    ino: int,
    nlink: int = 1,
) -> bytes:
    """Encode one deterministic SVR4 `newc` cpio entry (zero mtime/uid/gid)."""
    name_bytes = path.encode("utf-8") + b"\x00"
    header = (
        f"070701"
        f"{ino:08X}"
        f"{mode:08X}"
        f"{0:08X}"  # uid
        f"{0:08X}"  # gid
        f"{nlink:08X}"
        f"{0:08X}"  # mtime (fixed 0 for reproducibility)
        f"{len(data):08X}"
        f"{0:08X}"  # devmajor
        f"{0:08X}"  # devminor
        f"{0:08X}"  # rdevmajor
        f"{0:08X}"  # rdevminor
        f"{len(name_bytes):08X}"
        f"{0:08X}"  # check
    ).encode("ascii")
    out = bytearray(header)
    out.extend(name_bytes)
    while len(out) % 4 != 0:
        out.append(0)
    out.extend(data)
    while len(out) % 4 != 0:
        out.append(0)
    return bytes(out)


def collect_shared_libs(binary: pathlib.Path) -> list[tuple[str, int, bytes]]:
    """Collect any ELF shared libraries and dynamic linker needed by `binary` via `ldd`."""
    done = subprocess.run(["ldd", str(binary)], capture_output=True, text=True)
    if done.returncode != 0:
        return []
    files: dict[str, bytes] = {}
    for line in done.stdout.splitlines():
        line = line.strip()
        if "=>" in line:
            rhs = line.split("=>", 1)[1].strip().split()[0]
        else:
            rhs = line.split()[0] if line else ""
        if not rhs.startswith("/"):
            continue
        src = pathlib.Path(rhs)
        if not src.is_file():
            continue
        rel = rhs.lstrip("/")
        files[rel] = src.read_bytes()
    out: list[tuple[str, int, bytes]] = []
    dirs: set[str] = set()
    for rel, data in sorted(files.items()):
        parent = pathlib.PurePosixPath(rel).parent
        while str(parent) not in ("", "."):
            dirs.add(str(parent))
            parent = parent.parent
        out.append((rel, 0o100755, data))
    for d in sorted(dirs):
        out.append((d, 0o040755, b""))
    return out


def build_initramfs(
    runner_bin: bytes,
    mke2fs_bin: bytes | None = None,
    extra_entries: list[tuple[str, int, bytes]] | None = None,
) -> bytes:
    """Build a deterministic uncompressed `newc` cpio archive for `nl-runner`."""
    by_name: dict[str, tuple[int, bytes, int]] = {
        "dev": (0o040755, b"", 2),
        "etc": (0o040755, b"", 2),
        "init": (0o100755, runner_bin, 1),
        "proc": (0o040755, b"", 2),
        "run": (0o040755, b"", 2),
        "sbin": (0o040755, b"", 2),
        "sys": (0o040755, b"", 2),
    }
    if mke2fs_bin is not None:
        by_name["sbin/mke2fs"] = (0o100755, mke2fs_bin, 1)
    for name, mode, data in extra_entries or []:
        nlink = 2 if (mode & 0o170000) == 0o040000 else 1
        by_name.setdefault(name, (mode, data, nlink))

    entries = [(name, mode, data, nlink) for name, (mode, data, nlink) in sorted(by_name.items())]

    archive = bytearray()
    for idx, (name, mode, data, nlink) in enumerate(entries, start=1):
        archive.extend(cpio_newc_entry(name, mode, data, ino=idx, nlink=nlink))
    archive.extend(cpio_newc_entry("TRAILER!!!", 0, b"", ino=0, nlink=1))
    # Pad archive to 512-byte boundary as cpio tooling expects.
    while len(archive) % 512 != 0:
        archive.append(0)
    return bytes(archive)


def guest_cmdline(arch: str) -> str:
    """Kernel command line for the `nl-runner` guest UKI."""
    cfg = ARCH_CONFIG[arch]
    return (
        f"rdinit=/init console={cfg['console']} quiet "
        "panic=5 reboot=t init_on_alloc=1 init_on_free=1 slab_nomerge"
    )


def os_release(commit: str) -> str:
    return (
        'NAME="NineLives Runner"\n'
        "ID=ninelives-runner\n"
        'PRETTY_NAME="NineLives App Runner"\n'
        f"BUILD_ID={commit[:12]}\n"
    )


def run(cmd: list[str], env: dict[str, str] | None = None) -> None:
    print("+", " ".join(cmd), file=sys.stderr)
    subprocess.run(cmd, check=True, env=env)


def build_image(
    runner_path: pathlib.Path,
    kernel_path: pathlib.Path,
    arch: str,
    commit: str,
    source_date_epoch: int,
    out_dir: pathlib.Path,
    mke2fs_path: pathlib.Path | None = None,
) -> pathlib.Path:
    if arch not in ARCH_CONFIG:
        raise ValueError(f"unsupported arch {arch!r}; expected x86_64 or aarch64")
    cfg = ARCH_CONFIG[arch]
    out_dir.mkdir(parents=True, exist_ok=True)
    name = f"nl-runner-{arch}"
    raw_out = out_dir / f"{name}.raw"
    efi_out = out_dir / f"{name}.efi"

    runner_bytes = runner_path.read_bytes()
    mke2fs_bytes = mke2fs_path.read_bytes() if mke2fs_path else None
    extra = collect_shared_libs(mke2fs_path) if mke2fs_path else []
    initrd_bytes = build_initramfs(runner_bytes, mke2fs_bytes, extra_entries=extra)

    with tempfile.TemporaryDirectory(prefix="nl-runner-img-") as td:
        tmp = pathlib.Path(td)
        initrd = tmp / "initrd.cpio"
        initrd.write_bytes(initrd_bytes)
        osrel = tmp / "os-release"
        osrel.write_text(os_release(commit), encoding="utf-8")
        sbat = tmp / "sbat.csv"
        sbat.write_text(SBAT, encoding="utf-8")

        env = {**os.environ, "SOURCE_DATE_EPOCH": str(source_date_epoch)}
        run(
            [
                "ukify",
                "build",
                f"--linux={kernel_path}",
                f"--initrd={initrd}",
                f"--cmdline={guest_cmdline(arch)}",
                f"--os-release=@{osrel}",
                f"--sbat=@{sbat}",
                f"--output={efi_out}",
            ],
            env=env,
        )

        esp_dir = tmp / "esp"
        boot_dir = esp_dir / "EFI" / "BOOT"
        boot_dir.mkdir(parents=True)
        shutil.copy2(efi_out, boot_dir / cfg["efi_name"])

        defs = tmp / "repart.d"
        defs.mkdir()
        size_bytes = cfg["esp_mib"] * MIB
        (defs / "00-esp.conf").write_text(
            "[Partition]\n"
            "Type=esp\n"
            "Label=nl-runner\n"
            "Format=vfat\n"
            f"CopyFiles={esp_dir}:/\n"
            f"SizeMinBytes={size_bytes}\n"
            f"SizeMaxBytes={size_bytes}\n",
            encoding="utf-8",
        )
        disk_seed = str(uuid.uuid5(uuid.UUID(cfg["seed"]), f"nl-runner/{arch}/{commit}"))
        raw_out.unlink(missing_ok=True)
        run(
            [
                "systemd-repart",
                "--empty=create",
                "--size=auto",
                f"--seed={disk_seed}",
                f"--definitions={defs}",
                "--offline=yes",
                str(raw_out),
            ],
            env=env,
        )

    digest = hashlib.sha256(raw_out.read_bytes()).hexdigest()
    (out_dir / f"{name}.sha256").write_text(f"{digest}  {raw_out.name}\n", encoding="utf-8")
    return raw_out


def self_test() -> None:
    a = build_initramfs(b"\x7fELFdummy-runner", b"\x7fELFdummy-mke2fs")
    b = build_initramfs(b"\x7fELFdummy-runner", b"\x7fELFdummy-mke2fs")
    assert a == b, "initramfs cpio is not deterministic"
    assert len(a) % 512 == 0, "initramfs is not 512-byte aligned"
    assert b"070701" in a and b"TRAILER!!!" in a and b"sbin/mke2fs" in a
    assert "rdinit=/init" in guest_cmdline("x86_64")
    assert "console=ttyAMA0" in guest_cmdline("aarch64")
    print("runner_image.py self-test: ok")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--runner", type=pathlib.Path)
    ap.add_argument("--kernel", type=pathlib.Path)
    ap.add_argument("--mke2fs", type=pathlib.Path)
    ap.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64")
    ap.add_argument("--commit", default="000000000000")
    ap.add_argument("--source-date-epoch", type=int, default=1700000000)
    ap.add_argument("--out", type=pathlib.Path)
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return 0
    if not args.runner or not args.kernel or not args.out:
        ap.error("--runner, --kernel, and --out are required unless --self-test is set")
    out = build_image(
        runner_path=args.runner,
        kernel_path=args.kernel,
        arch=args.arch,
        commit=args.commit,
        source_date_epoch=args.source_date_epoch,
        out_dir=args.out,
        mke2fs_path=args.mke2fs,
    )
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
