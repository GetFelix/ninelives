#!/usr/bin/env python3
"""Seal a staged root into the image outputs (docs/components/image.md, "Building the root", step 6).

  root.erofs      mkfs.erofs: uncompressed, no extended attributes, fixed time and UUID
  root.verity     veritysetup: hash tree, salt derived from the commit
  roothash        the tree's root hash
  efi             the unified kernel image: kernel, command line, os-release, boot splash
  raw             systemd-repart: the GPT disk with the design's partition table,
                  its data partition an empty ext4 filesystem from mke2fs; a
                  profile with volumes adds ninelives-volumes, holding only the
                  marker, and the empty ninelives-volumes-sums after it

  image_assemble.py --root DIR --kernel FILE --kernel-version V --commit SHA \
      --source-date-epoch N [--target images/qemu-ARCH/target.toml] --out DIR --name NAME \
      [--variant production|test|development|issuer]

The target is the one of NL_ARCH (x86_64 if unset) unless --target names another,
and the profile NL_PROFILE's (base if unset; images/profiles/).
"""
import argparse
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import sys
import uuid

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_kernel_config as kc  # noqa: E402
import image_common as ic  # noqa: E402

BLOCK = 4096
MIB = 1 << 20
# No Discoverable Partitions Specification type exists for the config blob.
CONFIG_TYPE = "9b0f2a6e-5d3c-4c0e-8d6a-7a1e5f4c2b90"
# The issuer image's second provisioning partition, nl-people's (issuer.md,
# "`nl-people` beside the issuer"): raw like the config partition, with a
# type of its own so no tool takes one for the other. The init finds it by
# its name alone (init.md, "The config partition for provisioning").
PEOPLE_TYPE = "49541553-a9fd-42e2-9754-d54c38b9c6f0"
PEOPLE_LABEL = "ninelives-people"
DATA_LABEL = "ninelives-data"
VOLUMES_LABEL = "ninelives-volumes"
SUMS_LABEL = "ninelives-volumes-sums"
# The volumes partition's first sector until PID 1 writes the file system
# (docs/components/volumes-partition.md); init/src/volumes.rs has the same text.
VOLUMES_MARKER_TEXT = b"ninelives volumes partition, not formatted, v1\n"
VOLUMES_MARKER = VOLUMES_MARKER_TEXT.ljust(512, b"\0")
DATA_MKE2FS_CONFIG = pathlib.Path(__file__).resolve().parent.parent / "images" / "data-mke2fs.conf"
SBAT = (
    "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n"
    "ninelives,1,NineLives,ninelives,1,https://github.com/GetFelix/ninelives\n"
)


def derived_uuid(seed: str, *parts: str) -> str:
    return str(uuid.uuid5(uuid.UUID(seed), "/".join(parts)))


def verity_salt(commit: str) -> str:
    return hashlib.sha256(b"ninelives-verity-salt:" + commit.encode()).hexdigest()


def os_release(variant: str, commit: str, profile: dict) -> str:
    """The UKI's os-release. A profile other than base adds its name, so the
    base image stays as it was."""
    text = ('NAME="NineLives"\nID=ninelives\nPRETTY_NAME="NineLives"\n'
            f'VARIANT_ID={variant}\nBUILD_ID={commit[:12]}\n')
    if profile["profile"] != "base":
        text += f'NINELIVES_PROFILE={profile["profile"]}\n'
    return text


def cmdline(target: dict, policy: "kc.Policy", sectors: int, blocks: int, roothash: str, salt: str) -> str:
    """The one command line for the target; check_image.py rebuilds it and compares."""
    table = (f"root,,,ro,0 {sectors} verity 1 {target['root_device']} {target['verity_device']} "
             f"{BLOCK} {BLOCK} {blocks} 0 sha256 {roothash} {salt} 1 panic_on_corruption")
    words = [
        "init=/usr/lib/ninelives/init",
        f"console={target['console']}",
        "ro",
        "rootfstype=erofs",
        "root=/dev/dm-0",
        f"dm-mod.waitfor={target['root_device']},{target['verity_device']}",
        f'dm-mod.create="{table}"',
    ]
    words += [w for w in policy.required if w != "ro"]
    return " ".join(words)


def data_filesystem(path: pathlib.Path, target: dict, sde: int) -> None:
    """The data partition's empty ext4 filesystem (docs/components/data.md).

    Every option that decides the bytes is fixed here or in images/data-mke2fs.conf,
    so two builds of one commit write the same filesystem.
    """
    arch = target["architecture"]
    path.unlink(missing_ok=True)
    with path.open("wb") as f:
        f.truncate(target["sizes"]["data_mib"] * MIB)
    fs_uuid = derived_uuid(target["disk_seed"], arch, "data")
    hash_seed = derived_uuid(target["disk_seed"], arch, "data", "hash-seed")
    env = {**os.environ, "MKE2FS_CONFIG": str(DATA_MKE2FS_CONFIG), "SOURCE_DATE_EPOCH": str(sde), "E2FSPROGS_FAKE_TIME": str(sde)}
    run(["mke2fs", "-q", "-F", "-t", "ext4", "-T", "default", "-L", DATA_LABEL, "-U", fs_uuid,
         "-E", f"hash_seed={hash_seed},root_owner=0:0,nodiscard,quotatype=prjquota", str(path)], env=env)


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    print("+", " ".join(cmd), file=sys.stderr)
    return subprocess.run(cmd, check=True, text=True, **kw)


def round_up(n: int, to: int) -> int:
    return -(-n // to) * to


def provisioning_partitions(variant: str) -> list[tuple[str, str]]:
    """The raw provisioning partitions a variant lays out, name and type:
    the config partition on every image, and on the issuer's nl-people's
    too, one partition for each provisioning service."""
    out = [("ninelives-config", CONFIG_TYPE)]
    if variant == "issuer":
        out.append((PEOPLE_LABEL, PEOPLE_TYPE))
    return out


def repart_definitions(d: pathlib.Path, target: dict, root_size: int, verity_size: int, esp_dir: pathlib.Path,
                       erofs: pathlib.Path, verity: pathlib.Path, data: pathlib.Path,
                       marker: pathlib.Path | None = None, variant: str = "production") -> None:
    """The partition table. marker, for a profile with volumes, is the file
    of the volumes partition's first block: the marker and zeros. variant
    decides the provisioning partitions (provisioning_partitions)."""
    sizes = target["sizes"]
    root_size, verity_size = round_up(root_size, MIB), round_up(verity_size, MIB)

    def conf(name: str, **kv) -> None:
        text = "[Partition]\n" + "".join(f"{k}={v}\n" for k, v in kv.items())
        (d / name).write_text(text, encoding="utf-8")

    fixed = lambda n: {"SizeMinBytes": n, "SizeMaxBytes": n}  # noqa: E731
    conf("00-esp.conf", Type="esp", Label="esp", Format="vfat", CopyFiles=f"{esp_dir}:/",
         **fixed(sizes["esp_mib"] * MIB))
    conf("10-root-a.conf", Type=target["root_type"], Label="ninelives-root-a", CopyBlocks=erofs, ReadOnly="yes", **fixed(root_size))
    conf("20-verity-a.conf", Type=f"{target['root_type']}-verity", Label="ninelives-verity-a", CopyBlocks=verity, ReadOnly="yes", **fixed(verity_size))
    conf("30-root-b.conf", Type=target["root_type"], Label="ninelives-root-b", **fixed(root_size))
    conf("40-verity-b.conf", Type=f"{target['root_type']}-verity", Label="ninelives-verity-b", **fixed(verity_size))
    conf("50-config.conf", Type=CONFIG_TYPE, Label="ninelives-config", **fixed(sizes["config_mib"] * MIB))
    if variant == "issuer":
        conf("55-people.conf", Type=PEOPLE_TYPE, Label=PEOPLE_LABEL, **fixed(sizes["config_mib"] * MIB))
    conf("60-data.conf", Type="linux-generic", Label=DATA_LABEL, CopyBlocks=data, **fixed(sizes["data_mib"] * MIB))
    if marker is not None:
        volumes, sums = ic.volumes_sizes(target)
        conf("70-volumes.conf", Type="linux-generic", Label=VOLUMES_LABEL, CopyBlocks=marker, **fixed(volumes * MIB))
        conf("80-volumes-sums.conf", Type="linux-generic", Label=SUMS_LABEL, **fixed(sums * MIB))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=pathlib.Path, required=True)
    ap.add_argument("--kernel", type=pathlib.Path, required=True)
    ap.add_argument("--kernel-version", required=True)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--source-date-epoch", type=int, required=True)
    ap.add_argument("--target", type=pathlib.Path, default=None)
    ap.add_argument("--out", type=pathlib.Path, required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--variant", default="production", choices=ic.VARIANTS)
    args = ap.parse_args()

    target = ic.load_toml(args.target or ic.target_path())
    profile = ic.target_profile()
    arch = target["architecture"]
    out, name = args.out, args.name
    out.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "SOURCE_DATE_EPOCH": str(args.source_date_epoch)}

    erofs, verity = out / f"{name}.root.erofs", out / f"{name}.root.verity"
    run(["mkfs.erofs", f"-b{BLOCK}", "-x-1", f"-T{args.source_date_epoch}", "--all-root", "--hard-dereference", "--quiet",
         f"-U{derived_uuid(target['erofs_uuid_seed'], arch, 'root')}", str(erofs), str(args.root)], env=env)
    size = erofs.stat().st_size
    if size % BLOCK:
        raise SystemExit(f"{erofs.name}: {size} bytes is not a whole number of {BLOCK}-byte blocks")

    salt = verity_salt(args.commit)
    r = run(["veritysetup", "format", "--no-superblock", "--hash=sha256", f"--data-block-size={BLOCK}",
             f"--hash-block-size={BLOCK}", f"--salt={salt}", str(erofs), str(verity)], capture_output=True)
    m = re.search(r"Root hash:\s*([0-9a-f]{64})", r.stdout)
    if not m:
        raise SystemExit(f"veritysetup printed no root hash: {r.stdout!r}")
    roothash = m.group(1)
    (out / f"{name}.roothash").write_text(roothash + "\n", encoding="ascii")

    policy = kc.load_policy(kc.KERNEL / "policy.toml", arch, profile["kernel"])
    line = cmdline(target, policy, size // 512, size // BLOCK, roothash, salt)
    work = out / "work"
    shutil.rmtree(work, ignore_errors=True)
    (work / "esp" / "EFI" / "BOOT").mkdir(parents=True)
    (work / "cmdline").write_text(line, encoding="ascii")
    (work / "os-release").write_text(os_release(args.variant, args.commit, profile), encoding="utf-8")
    (work / "sbat").write_text(SBAT, encoding="ascii")
    splash, splash_bytes, splash_meta = ic.read_splash()
    problems = ic.splash_problems(splash_bytes, splash_meta)
    if problems:
        raise SystemExit("\n".join(problems))
    uki = out / f"{name}.efi"
    run(["ukify", "build", f"--linux={args.kernel}", f"--cmdline=@{work / 'cmdline'}", f"--os-release=@{work / 'os-release'}",
         f"--sbat=@{work / 'sbat'}", f"--splash={splash}", f"--uname={args.kernel_version}", f"--stub={target['uki_stub']}",
         f"--output={uki}"], env=env)
    esp_uki = work / "esp" / "EFI" / "BOOT" / target["efi_boot"]
    shutil.copyfile(uki, esp_uki)
    for p in (esp_uki, esp_uki.parent, esp_uki.parent.parent):
        os.utime(p, (args.source_date_epoch, args.source_date_epoch))

    defs = work / "repart.d"
    defs.mkdir()
    data = work / "data.ext4"
    data_filesystem(data, target, args.source_date_epoch)
    marker = None
    if profile["volumes"]:
        marker = work / "volumes-marker"
        marker.write_bytes(VOLUMES_MARKER.ljust(BLOCK, b"\0"))
    repart_definitions(defs, target, size, verity.stat().st_size, work / "esp", erofs, verity, data, marker, args.variant)
    raw = out / f"{name}.raw"
    raw.unlink(missing_ok=True)
    run(["systemd-repart", "--empty=create", "--size=auto", f"--definitions={defs}",
         f"--seed={derived_uuid(target['disk_seed'], arch, 'disk')}", "--sector-size=512", "--offline=yes", "--dry-run=no", "--pretty=no", str(raw)], env=env)
    shutil.rmtree(work)
    print(f"sealed {name}: root {size} bytes, root hash {roothash}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
