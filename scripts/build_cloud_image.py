#!/usr/bin/env python3
"""Package a NineLives raw disk image into deterministic cloud artifacts (#13).

Stdlib-only Python 3.12 tool (zero third-party dependencies) that packages a
NineLives `.raw` disk image for major cloud providers and generic KVM hosts
without adding cloud-init or weakening the S7/S18/IMDS-blocking security model:

  aws          Raw image + EC2 import-image / register-image descriptor JSON
               (ENA support, IMDSv2 required, UEFI boot, x86_64 & arm64)
  gcp          Deterministic GNU oldgnu `.tar.gz` containing 1 GiB-aligned
               `disk.raw` + GCE image import manifest (UEFI_COMPATIBLE,
               GVNIC, SEV_CAPABLE)
  azure        1 MiB-aligned fixed-size VHD with spec-compliant 512-byte
               `conectix` footer + Azure Compute Gallery descriptor JSON
  generic-raw  Deterministic `.raw.gz` + metadata JSON for Hetzner Cloud,
               DigitalOcean Custom Images, and generic KVM/UEFI hosts
  qcow2        Deterministic sparse QCOW2 v3 image + metadata JSON for
               Hetzner, DigitalOcean, Proxmox, and libvirt/KVM

Example:
  python3 scripts/build_cloud_image.py \\
      --input out/ninelives-production-x86_64.raw \\
      --provider gcp \\
      --arch x86_64 \\
      --name ninelives-v0-1-0-x86-64 \\
      --out out/cloud
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import pathlib
import re
import struct
import sys
import tarfile
import uuid

SCHEMA_VERSION = "1"
CHUNK_SIZE = 1 << 20  # 1 MiB streaming buffer
SECTOR_SIZE = 512
MIB = 1 << 20
GIB = 1 << 30

PROVIDERS = ("aws", "gcp", "azure", "generic-raw", "qcow2")
ARCH_MAP = {
    "x86_64": "x86_64",
    "arm64": "arm64",
    "aarch64": "arm64",
}
AWS_BOOT_MODES = ("uefi", "uefi-preferred")

# Alignment defaults mandated by cloud providers.
GCP_ALIGN_BYTES = GIB  # GCE requires disk.raw to be an exact multiple of 1 GiB.
AZURE_ALIGN_BYTES = MIB  # Azure requires fixed VHD virtual size to be a multiple of 1 MiB.

# NineLives config partition constants (must match scripts/image_assemble.py).
CONFIG_PARTITION_LABEL = "ninelives-config"
CONFIG_PARTITION_TYPE_GUID = "9b0f2a6e-5d3c-4c0e-8d6a-7a1e5f4c2b90"
CONFIG_PARTITION_SIZE_BYTES = MIB

# Microsoft VHD v1.0 specification constants.
VHD_COOKIE = b"conectix"
VHD_FEATURES_RESERVED = 0x00000002
VHD_FORMAT_VERSION = 0x00010000
VHD_FIXED_DATA_OFFSET = 0xFFFFFFFFFFFFFFFF
VHD_CREATOR_APP = b"nliv"
VHD_CREATOR_VERSION = 0x00010000
VHD_CREATOR_HOST_OS = b"Wi2k"
VHD_DISK_TYPE_FIXED = 2
VHD_FOOTER_SIZE = 512
VHD_EPOCH_UNIX = 946684800  # 2000-01-01T00:00:00Z
AZURE_VHD_UUID_NAMESPACE = uuid.UUID("c4b7f82a-7d31-4f4c-9f28-8e5c1b0a3d91")

# QCOW2 v3 specification constants.
QCOW2_MAGIC = b"QFI\xfb"
QCOW2_VERSION = 3
QCOW2_CLUSTER_BITS = 16
QCOW2_CLUSTER_SIZE = 1 << QCOW2_CLUSTER_BITS  # 64 KiB
QCOW2_REFCOUNT_ORDER = 4  # 16-bit refcount entries
QCOW2_HEADER_LENGTH = 104
QCOW2_OFLAG_COPIED = 1 << 63

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")


def validate_name(name: str) -> str:
    """Validate an image artifact base name and reject path traversal."""
    if not isinstance(name, str) or not name:
        raise ValueError("image name must be a non-empty string")
    if "/" in name or "\\" in name or ".." in name or "\x00" in name:
        raise ValueError(f"invalid image name {name!r}: path separators and '..' are not allowed")
    if not NAME_RE.fullmatch(name):
        raise ValueError(
            f"invalid image name {name!r}: must start with alphanumeric and contain only [A-Za-z0-9._-] (max 63 chars)"
        )
    return name


def normalize_arch(arch: str) -> str:
    """Validate and normalize architecture to 'x86_64' or 'arm64'."""
    if not isinstance(arch, str) or arch not in ARCH_MAP:
        allowed = ", ".join(sorted(ARCH_MAP))
        raise ValueError(f"unsupported architecture {arch!r}; expected one of: {allowed}")
    return ARCH_MAP[arch]


def validate_provider(provider: str) -> str:
    """Validate target cloud provider."""
    if not isinstance(provider, str) or provider not in PROVIDERS:
        allowed = ", ".join(PROVIDERS)
        raise ValueError(f"unknown provider {provider!r}; expected one of: {allowed}")
    return provider


def validate_boot_mode(boot_mode: str) -> str:
    """Validate AWS EC2 UEFI boot mode."""
    if boot_mode not in AWS_BOOT_MODES:
        allowed = ", ".join(AWS_BOOT_MODES)
        raise ValueError(f"unsupported AWS boot mode {boot_mode!r}; expected one of: {allowed}")
    return boot_mode


def validate_alignment(align_bytes: int, min_bytes: int = SECTOR_SIZE) -> int:
    """Validate disk size alignment boundary."""
    if not isinstance(align_bytes, int) or isinstance(align_bytes, bool):
        raise ValueError(f"alignment must be an integer, got {align_bytes!r}")
    if align_bytes < min_bytes or align_bytes % SECTOR_SIZE != 0:
        raise ValueError(
            f"alignment {align_bytes} must be >= {min_bytes} and a multiple of {SECTOR_SIZE} bytes"
        )
    return align_bytes


def validate_input_image(path: pathlib.Path) -> int:
    """Ensure the input disk image exists, is a regular file, and is non-empty."""
    if not path.exists():
        raise FileNotFoundError(f"input image not found: {path}")
    if not path.is_file():
        raise ValueError(f"input image is not a regular file: {path}")
    size = path.stat().st_size
    if size <= 0:
        raise ValueError(f"input image is empty: {path}")
    return size


def safe_output_path(out_dir: pathlib.Path, filename: str) -> pathlib.Path:
    """Resolve an output filename and verify it stays strictly within out_dir."""
    if not filename or "/" in filename or "\\" in filename or ".." in filename or "\x00" in filename:
        raise ValueError(f"unsafe output filename {filename!r}")
    root = out_dir.resolve()
    candidate = (root / filename).resolve()
    if not candidate.is_relative_to(root) or candidate == root:
        raise ValueError(f"output path escapes target directory: {filename!r}")
    return candidate


def aligned_size(size: int, align_bytes: int) -> int:
    """Round size up to the next multiple of align_bytes."""
    validate_alignment(align_bytes)
    if size <= 0:
        raise ValueError(f"size must be positive, got {size}")
    return ((size + align_bytes - 1) // align_bytes) * align_bytes


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            h.update(chunk)
    return h.hexdigest()


def write_json(path: pathlib.Path, payload: dict) -> str:
    """Write canonical, deterministic UTF-8 JSON and return its SHA-256."""
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    path.write_bytes(encoded)
    return hashlib.sha256(encoded).hexdigest()


def write_sha256sums(out_dir: pathlib.Path, entries: list[tuple[str, str]], filename: str) -> pathlib.Path:
    """Write standard `sha256sum -c` lines for generated artifacts."""
    dest = safe_output_path(out_dir, filename)
    lines = [f"{digest}  {name}\n" for digest, name in entries]
    dest.write_text("".join(lines), encoding="ascii")
    return dest


def serial_console_for_arch(arch: str) -> str:
    return "ttyS0,115200" if arch == "x86_64" else "ttyAMA0,115200"


def security_metadata(provider: str, arch: str) -> dict:
    """Common NineLives S7/S18/IMDS security boundary metadata for all clouds."""
    return {
        "cloud_init": False,
        "ssh_daemon": False,
        "root_shell": False,
        "guest_imds_blocked": True,
        "blocked_metadata_addresses": ["169.254.169.254", "fd00:ec2::254"],
        "serial_console": serial_console_for_arch(arch),
        "join_service": "nl-join",
        "join_config_partition": {
            "label": CONFIG_PARTITION_LABEL,
            "type_guid": CONFIG_PARTITION_TYPE_GUID,
            "size_bytes": CONFIG_PARTITION_SIZE_BYTES,
            "zeroed_after_join": True,
        },
        "provisioning_guidance": (
            f"NineLives ({provider}) ships without cloud-init. Inject a signed join "
            f"config into the 1 MiB GPT partition '{CONFIG_PARTITION_LABEL}' "
            f"(type {CONFIG_PARTITION_TYPE_GUID}) before first boot, or pass the "
            "signed join config through instance user-data read exclusively by "
            "nl-join's dedicated uid on first boot; workloads and all other services "
            "are blocked from cloud metadata endpoints by the S7/S18 nftables ruleset."
        ),
    }


# --- AWS --------------------------------------------------------------------

def build_aws(
    input_path: pathlib.Path,
    out_dir: pathlib.Path,
    name: str,
    arch: str,
    *,
    boot_mode: str = "uefi",
    description: str = "",
) -> dict:
    """Package a raw disk image and EC2 import-image / register-image descriptor."""
    validate_name(name)
    arch = normalize_arch(arch)
    boot_mode = validate_boot_mode(boot_mode)
    input_size = validate_input_image(input_path)
    out_dir.mkdir(parents=True, exist_ok=True)

    artifact_name = f"{name}.raw"
    artifact_path = safe_output_path(out_dir, artifact_name)
    hasher = hashlib.sha256()
    with input_path.open("rb") as src, artifact_path.open("wb") as dst:
        while chunk := src.read(CHUNK_SIZE):
            dst.write(chunk)
            hasher.update(chunk)
    artifact_sha256 = hasher.hexdigest()

    desc = description or f"NineLives {arch} cloud image ({name})"
    register_image: dict = {
        "Name": name,
        "Description": desc,
        "Architecture": arch,
        "VirtualizationType": "hvm",
        "RootDeviceName": "/dev/xvda",
        "EnaSupport": True,
        "ImdsSupport": "v2.0",
        "BootMode": boot_mode,
        "BlockDeviceMappings": [
            {
                "DeviceName": "/dev/xvda",
                "Ebs": {
                    "SnapshotId": "<SNAPSHOT_ID>",
                    "VolumeType": "gp3",
                    "DeleteOnTermination": True,
                },
            }
        ],
    }
    if arch == "x86_64":
        register_image["TpmSupport"] = "v2.0"

    descriptor = {
        "schema_version": SCHEMA_VERSION,
        "provider": "aws",
        "name": name,
        "architecture": arch,
        "artifact": {
            "filename": artifact_name,
            "format": "raw",
            "vmdk_compatible": True,
            "size_bytes": input_size,
            "sha256": artifact_sha256,
        },
        "source_image": {
            "size_bytes": input_size,
            "sha256": artifact_sha256,
        },
        "import_image": {
            "Description": desc,
            "Architecture": arch,
            "BootMode": boot_mode,
            "Platform": "Linux",
            "DiskContainers": [
                {
                    "Description": f"NineLives raw disk ({name})",
                    "Format": "raw",
                    "UserBucket": {
                        "S3Bucket": "<S3_BUCKET>",
                        "S3Key": artifact_name,
                    },
                }
            ],
        },
        "register_image": register_image,
        "security": security_metadata("aws", arch),
    }

    descriptor_name = f"{name}.aws.json"
    descriptor_path = safe_output_path(out_dir, descriptor_name)
    descriptor_sha256 = write_json(descriptor_path, descriptor)
    sums_path = write_sha256sums(
        out_dir,
        [(artifact_sha256, artifact_name), (descriptor_sha256, descriptor_name)],
        f"{name}.aws.sha256",
    )
    return {
        "provider": "aws",
        "artifact_path": artifact_path,
        "descriptor_path": descriptor_path,
        "sha256sums_path": sums_path,
        "descriptor": descriptor,
    }


# --- GCP --------------------------------------------------------------------

class _PaddedFileReader:
    """Stream an input file followed by zero padding up to total_size."""

    def __init__(self, src: io.BufferedReader, source_size: int, total_size: int) -> None:
        self._src = src
        self._source_remaining = source_size
        self._pad_remaining = total_size - source_size
        self.source_hasher = hashlib.sha256()
        self.padded_hasher = hashlib.sha256()

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = CHUNK_SIZE
        if size == 0 or (self._source_remaining == 0 and self._pad_remaining == 0):
            return b""
        parts: list[bytes] = []
        want = size
        if self._source_remaining > 0 and want > 0:
            to_read = min(want, self._source_remaining)
            data = self._src.read(to_read)
            if not data:
                raise IOError("unexpected EOF while reading source image")
            self._source_remaining -= len(data)
            self.source_hasher.update(data)
            self.padded_hasher.update(data)
            parts.append(data)
            want -= len(data)
        if self._source_remaining == 0 and self._pad_remaining > 0 and want > 0:
            to_zero = min(want, self._pad_remaining)
            zeros = b"\x00" * to_zero
            self._pad_remaining -= to_zero
            self.padded_hasher.update(zeros)
            parts.append(zeros)
        return b"".join(parts)


def _gcp_image_name(name: str) -> str:
    """Normalize name to GCE's lowercase RFC1035 image name rules."""
    cleaned = re.sub(r"[^a-z0-9-]", "-", name.lower()).strip("-")
    if not cleaned or not cleaned[0].isalpha():
        cleaned = f"nl-{cleaned}" if cleaned else "nl-image"
    return cleaned[:63].rstrip("-")


def build_gcp(
    input_path: pathlib.Path,
    out_dir: pathlib.Path,
    name: str,
    arch: str,
    *,
    source_date_epoch: int = 0,
    align_bytes: int = GCP_ALIGN_BYTES,
    description: str = "",
) -> dict:
    """Package a GCE-compliant deterministic GNU-oldgnu `.tar.gz` with `disk.raw`."""
    validate_name(name)
    arch = normalize_arch(arch)
    if source_date_epoch < 0:
        raise ValueError(f"source_date_epoch must be >= 0, got {source_date_epoch}")
    align_bytes = validate_alignment(align_bytes)
    input_size = validate_input_image(input_path)
    out_dir.mkdir(parents=True, exist_ok=True)

    disk_raw_bytes = aligned_size(input_size, align_bytes)
    artifact_name = f"{name}.tar.gz"
    artifact_path = safe_output_path(out_dir, artifact_name)

    with input_path.open("rb") as src, artifact_path.open("wb") as raw_out:
        reader = _PaddedFileReader(src, input_size, disk_raw_bytes)
        with gzip.GzipFile(
            filename="",
            mode="wb",
            fileobj=raw_out,
            mtime=source_date_epoch,
            compresslevel=6,
        ) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tf:
                info = tarfile.TarInfo(name="disk.raw")
                info.size = disk_raw_bytes
                info.mtime = source_date_epoch
                info.mode = 0o644
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                tf.addfile(info, reader)

    source_sha256 = reader.source_hasher.hexdigest()
    disk_raw_sha256 = reader.padded_hasher.hexdigest()
    artifact_sha256 = sha256_file(artifact_path)
    artifact_size = artifact_path.stat().st_size

    gce_arch = "X86_64" if arch == "x86_64" else "ARM64"
    guest_os_features = ["UEFI_COMPATIBLE", "GVNIC"]
    if arch == "x86_64":
        guest_os_features.append("SEV_CAPABLE")

    desc = description or f"NineLives {arch} cloud image ({name})"
    descriptor = {
        "schema_version": SCHEMA_VERSION,
        "provider": "gcp",
        "name": name,
        "architecture": arch,
        "gce_architecture": gce_arch,
        "artifact": {
            "filename": artifact_name,
            "format": "gce-tar-gz",
            "tar_format": "oldgnu",
            "member": "disk.raw",
            "size_bytes": artifact_size,
            "sha256": artifact_sha256,
            "disk_raw_bytes": disk_raw_bytes,
            "alignment_bytes": align_bytes,
            "disk_raw_sha256": disk_raw_sha256,
            "source_date_epoch": source_date_epoch,
        },
        "source_image": {
            "size_bytes": input_size,
            "sha256": source_sha256,
        },
        "gce_image": {
            "name": _gcp_image_name(name),
            "description": desc,
            "architecture": gce_arch,
            "rawDisk": {
                "source": f"gs://<GCS_BUCKET>/{artifact_name}",
            },
            "guestOsFeatures": [{"type": feat} for feat in guest_os_features],
        },
        "security": security_metadata("gcp", arch),
    }

    descriptor_name = f"{name}.gcp.json"
    descriptor_path = safe_output_path(out_dir, descriptor_name)
    descriptor_sha256 = write_json(descriptor_path, descriptor)
    sums_path = write_sha256sums(
        out_dir,
        [(artifact_sha256, artifact_name), (descriptor_sha256, descriptor_name)],
        f"{name}.gcp.sha256",
    )
    return {
        "provider": "gcp",
        "artifact_path": artifact_path,
        "descriptor_path": descriptor_path,
        "sha256sums_path": sums_path,
        "descriptor": descriptor,
    }


# --- Azure Fixed VHD --------------------------------------------------------

def vhd_chs(disk_bytes: int) -> tuple[int, int, int]:
    """Compute (cylinders, heads, sectors_per_track) per Microsoft VHD v1.0 spec."""
    if disk_bytes <= 0 or disk_bytes % SECTOR_SIZE != 0:
        raise ValueError(f"VHD disk_bytes must be a positive multiple of {SECTOR_SIZE}: {disk_bytes}")
    total_sectors = min(disk_bytes // SECTOR_SIZE, 65535 * 16 * 255)
    if total_sectors >= 65535 * 16 * 63:
        sectors_per_track = 255
        heads = 16
        cylinder_times_heads = total_sectors // sectors_per_track
    else:
        sectors_per_track = 17
        cylinder_times_heads = total_sectors // sectors_per_track
        heads = (cylinder_times_heads + 1023) // 1024
        if heads < 4:
            heads = 4
        if cylinder_times_heads >= heads * 1024 or heads > 16:
            sectors_per_track = 31
            heads = 16
            cylinder_times_heads = total_sectors // sectors_per_track
        if cylinder_times_heads >= heads * 1024:
            sectors_per_track = 63
            heads = 16
            cylinder_times_heads = total_sectors // sectors_per_track
    cylinders = cylinder_times_heads // heads
    return cylinders, heads, sectors_per_track


def vhd_footer_checksum(footer: bytes) -> int:
    """One's complement of the sum of all footer bytes excluding bytes 64..68."""
    if len(footer) != VHD_FOOTER_SIZE:
        raise ValueError(f"VHD footer must be {VHD_FOOTER_SIZE} bytes, got {len(footer)}")
    total = sum(footer[:64]) + sum(footer[68:])
    return (~total) & 0xFFFFFFFF


def build_vhd_footer(
    disk_bytes: int,
    unique_id: uuid.UUID,
    *,
    source_date_epoch: int = 0,
) -> bytes:
    """Construct a 512-byte big-endian Microsoft VHD v1.0 fixed-disk footer."""
    if disk_bytes <= 0 or disk_bytes % SECTOR_SIZE != 0:
        raise ValueError(f"VHD virtual size must be a positive multiple of {SECTOR_SIZE}: {disk_bytes}")
    cylinders, heads, sectors_per_track = vhd_chs(disk_bytes)
    vhd_timestamp = max(0, source_date_epoch - VHD_EPOCH_UNIX)
    if vhd_timestamp > 0xFFFFFFFF:
        raise ValueError(f"VHD timestamp overflows uint32: {vhd_timestamp}")

    # Pack with checksum=0 first, then compute and splice in the one's-complement checksum.
    head = struct.pack(
        ">8sIIQI4sI4sQQHBBII16sB",
        VHD_COOKIE,
        VHD_FEATURES_RESERVED,
        VHD_FORMAT_VERSION,
        VHD_FIXED_DATA_OFFSET,
        vhd_timestamp,
        VHD_CREATOR_APP,
        VHD_CREATOR_VERSION,
        VHD_CREATOR_HOST_OS,
        disk_bytes,
        disk_bytes,
        cylinders,
        heads,
        sectors_per_track,
        VHD_DISK_TYPE_FIXED,
        0,  # placeholder checksum
        unique_id.bytes,
        0,  # saved state = 0
    )
    assert len(head) == 85
    raw_footer = head + (b"\x00" * (VHD_FOOTER_SIZE - len(head)))
    checksum = vhd_footer_checksum(raw_footer)
    return raw_footer[:64] + struct.pack(">I", checksum) + raw_footer[68:]


def parse_vhd_footer(footer: bytes) -> dict:
    """Parse a 512-byte VHD footer into a dictionary for verification."""
    if len(footer) != VHD_FOOTER_SIZE:
        raise ValueError(f"VHD footer must be {VHD_FOOTER_SIZE} bytes, got {len(footer)}")
    fields = struct.unpack(">8sIIQI4sI4sQQHBBII16sB", footer[:85])
    stored_checksum = fields[14]
    expected_checksum = vhd_footer_checksum(footer)
    return {
        "cookie": fields[0],
        "features": fields[1],
        "file_format_version": fields[2],
        "data_offset": fields[3],
        "timestamp": fields[4],
        "creator_app": fields[5],
        "creator_version": fields[6],
        "creator_host_os": fields[7],
        "original_size": fields[8],
        "current_size": fields[9],
        "cylinders": fields[10],
        "heads": fields[11],
        "sectors_per_track": fields[12],
        "disk_type": fields[13],
        "checksum": stored_checksum,
        "checksum_valid": stored_checksum == expected_checksum,
        "unique_id": str(uuid.UUID(bytes=fields[15])),
        "saved_state": fields[16],
        "reserved_zero": footer[85:] == (b"\x00" * (VHD_FOOTER_SIZE - 85)),
    }


def build_azure(
    input_path: pathlib.Path,
    out_dir: pathlib.Path,
    name: str,
    arch: str,
    *,
    source_date_epoch: int = 0,
    align_bytes: int = AZURE_ALIGN_BYTES,
    description: str = "",
) -> dict:
    """Package a 1 MiB-aligned fixed-size Azure VHD and Compute Gallery descriptor."""
    validate_name(name)
    arch = normalize_arch(arch)
    if source_date_epoch < 0:
        raise ValueError(f"source_date_epoch must be >= 0, got {source_date_epoch}")
    align_bytes = validate_alignment(align_bytes, min_bytes=MIB)
    if align_bytes % MIB != 0:
        raise ValueError(f"Azure VHD alignment must be a multiple of 1 MiB, got {align_bytes}")
    input_size = validate_input_image(input_path)
    out_dir.mkdir(parents=True, exist_ok=True)

    virtual_disk_bytes = aligned_size(input_size, align_bytes)
    artifact_name = f"{name}.vhd"
    artifact_path = safe_output_path(out_dir, artifact_name)

    source_hasher = hashlib.sha256()
    disk_hasher = hashlib.sha256()
    file_hasher = hashlib.sha256()

    with input_path.open("rb") as src, artifact_path.open("wb") as dst:
        while chunk := src.read(CHUNK_SIZE):
            dst.write(chunk)
            source_hasher.update(chunk)
            disk_hasher.update(chunk)
            file_hasher.update(chunk)

        pad_remaining = virtual_disk_bytes - input_size
        while pad_remaining > 0:
            zeros = b"\x00" * min(pad_remaining, CHUNK_SIZE)
            dst.write(zeros)
            disk_hasher.update(zeros)
            file_hasher.update(zeros)
            pad_remaining -= len(zeros)

        disk_sha256 = disk_hasher.hexdigest()
        vhd_uuid = uuid.uuid5(AZURE_VHD_UUID_NAMESPACE, f"{name}:{arch}:{disk_sha256}")
        footer = build_vhd_footer(virtual_disk_bytes, vhd_uuid, source_date_epoch=source_date_epoch)
        dst.write(footer)
        file_hasher.update(footer)

    parsed_footer = parse_vhd_footer(footer)
    assert parsed_footer["checksum_valid"]
    artifact_sha256 = file_hasher.hexdigest()
    source_sha256 = source_hasher.hexdigest()
    total_size = virtual_disk_bytes + VHD_FOOTER_SIZE
    azure_arch = "x64" if arch == "x86_64" else "Arm64"

    desc = description or f"NineLives {arch} cloud image ({name})"
    descriptor = {
        "schema_version": SCHEMA_VERSION,
        "provider": "azure",
        "name": name,
        "architecture": arch,
        "azure_architecture": azure_arch,
        "hyper_v_generation": "V2",
        "artifact": {
            "filename": artifact_name,
            "format": "fixed-vhd",
            "virtual_disk_bytes": virtual_disk_bytes,
            "alignment_bytes": align_bytes,
            "footer_bytes": VHD_FOOTER_SIZE,
            "size_bytes": total_size,
            "sha256": artifact_sha256,
            "vhd_uuid": parsed_footer["unique_id"],
            "vhd_checksum": f"0x{parsed_footer['checksum']:08x}",
            "vhd_chs": {
                "cylinders": parsed_footer["cylinders"],
                "heads": parsed_footer["heads"],
                "sectors_per_track": parsed_footer["sectors_per_track"],
            },
        },
        "source_image": {
            "size_bytes": input_size,
            "sha256": source_sha256,
        },
        "gallery_image_definition": {
            "name": name,
            "description": desc,
            "osType": "Linux",
            "osState": "Generalized",
            "hyperVGeneration": "V2",
            "architecture": azure_arch,
            "features": [
                {"name": "SecurityType", "value": "TrustedLaunchSupported"},
                {"name": "IsAcceleratedNetworkSupported", "value": "true"},
            ],
        },
        "security": security_metadata("azure", arch),
    }

    descriptor_name = f"{name}.azure.json"
    descriptor_path = safe_output_path(out_dir, descriptor_name)
    descriptor_sha256 = write_json(descriptor_path, descriptor)
    sums_path = write_sha256sums(
        out_dir,
        [(artifact_sha256, artifact_name), (descriptor_sha256, descriptor_name)],
        f"{name}.azure.sha256",
    )
    return {
        "provider": "azure",
        "artifact_path": artifact_path,
        "descriptor_path": descriptor_path,
        "sha256sums_path": sums_path,
        "descriptor": descriptor,
    }


# --- Generic Raw (Hetzner / DigitalOcean / KVM) -----------------------------

def build_generic_raw(
    input_path: pathlib.Path,
    out_dir: pathlib.Path,
    name: str,
    arch: str,
    *,
    source_date_epoch: int = 0,
    description: str = "",
) -> dict:
    """Package a deterministic `.raw.gz` image for Hetzner, DigitalOcean, and KVM."""
    validate_name(name)
    arch = normalize_arch(arch)
    if source_date_epoch < 0:
        raise ValueError(f"source_date_epoch must be >= 0, got {source_date_epoch}")
    input_size = validate_input_image(input_path)
    out_dir.mkdir(parents=True, exist_ok=True)

    artifact_name = f"{name}.raw.gz"
    artifact_path = safe_output_path(out_dir, artifact_name)
    source_hasher = hashlib.sha256()

    with input_path.open("rb") as src, artifact_path.open("wb") as raw_out:
        with gzip.GzipFile(
            filename="",
            mode="wb",
            fileobj=raw_out,
            mtime=source_date_epoch,
            compresslevel=6,
        ) as gz:
            while chunk := src.read(CHUNK_SIZE):
                source_hasher.update(chunk)
                gz.write(chunk)

    source_sha256 = source_hasher.hexdigest()
    artifact_sha256 = sha256_file(artifact_path)
    artifact_size = artifact_path.stat().st_size

    descriptor = {
        "schema_version": SCHEMA_VERSION,
        "provider": "generic-raw",
        "name": name,
        "architecture": arch,
        "description": description or f"NineLives {arch} compressed raw disk image ({name})",
        "recommended_targets": ["hetzner", "digitalocean", "kvm-uefi"],
        "boot_mode": "uefi",
        "artifact": {
            "filename": artifact_name,
            "format": "raw.gz",
            "uncompressed_size_bytes": input_size,
            "size_bytes": artifact_size,
            "sha256": artifact_sha256,
            "source_date_epoch": source_date_epoch,
        },
        "source_image": {
            "size_bytes": input_size,
            "sha256": source_sha256,
        },
        "security": security_metadata("generic-raw", arch),
    }

    descriptor_name = f"{name}.generic-raw.json"
    descriptor_path = safe_output_path(out_dir, descriptor_name)
    descriptor_sha256 = write_json(descriptor_path, descriptor)
    sums_path = write_sha256sums(
        out_dir,
        [(artifact_sha256, artifact_name), (descriptor_sha256, descriptor_name)],
        f"{name}.generic-raw.sha256",
    )
    return {
        "provider": "generic-raw",
        "artifact_path": artifact_path,
        "descriptor_path": descriptor_path,
        "sha256sums_path": sums_path,
        "descriptor": descriptor,
    }


# --- QCOW2 v3 (Pure-Python deterministic sparse writer) ---------------------

def write_qcow2_v3(input_path: pathlib.Path, output_path: pathlib.Path) -> dict:
    """Convert a raw image into a deterministic sparse QCOW2 v3 image (stdlib-only)."""
    virtual_size = validate_input_image(input_path)
    cluster_size = QCOW2_CLUSTER_SIZE
    l2_entries = cluster_size // 8
    refcount_entries = cluster_size // 2  # 16-bit refcounts (order 4)

    num_virt_clusters = max(1, (virtual_size + cluster_size - 1) // cluster_size)
    l1_size = (num_virt_clusters + l2_entries - 1) // l2_entries
    l1_clusters = max(1, (l1_size * 8 + cluster_size - 1) // cluster_size)

    # Pass 1: hash source image and locate non-zero 64 KiB clusters for sparseness.
    source_hasher = hashlib.sha256()
    nonzero_clusters: list[int] = []
    active_l1_set: set[int] = set()
    zero_cluster = b"\x00" * cluster_size
    with input_path.open("rb") as src:
        for vc in range(num_virt_clusters):
            chunk = src.read(cluster_size)
            source_hasher.update(chunk)
            if chunk and (len(chunk) < cluster_size or chunk != zero_cluster):
                if any(chunk):
                    nonzero_clusters.append(vc)
                    active_l1_set.add(vc // l2_entries)

    active_l1 = sorted(active_l1_set)
    num_l2_clusters = len(active_l1)
    num_data_clusters = len(nonzero_clusters)

    # Solve exact refcount table & refcount block cluster counts.
    rt_clusters = 1
    rb_clusters = 1
    while True:
        total_clusters = 1 + rt_clusters + rb_clusters + l1_clusters + num_l2_clusters + num_data_clusters
        needed_rb = (total_clusters + refcount_entries - 1) // refcount_entries
        needed_rt = max(1, (needed_rb * 8 + cluster_size - 1) // cluster_size)
        if needed_rb == rb_clusters and needed_rt == rt_clusters:
            break
        rb_clusters = needed_rb
        rt_clusters = needed_rt

    # Cluster layout:
    #   [0]                                  QCOW2 v3 header
    #   [1 .. 1 + rt_clusters)               Refcount table
    #   [rb_start .. rb_start + rb_clusters) Refcount blocks
    #   [l1_start .. l1_start + l1_clusters) L1 table
    #   [l2_start .. l2_start + num_l2)      L2 tables
    #   [data_start .. total_clusters)       Data clusters
    rt_start = 1
    rb_start = rt_start + rt_clusters
    l1_start = rb_start + rb_clusters
    l2_start = l1_start + l1_clusters
    data_start = l2_start + num_l2_clusters

    l1_to_l2_cluster = {l1_idx: l2_start + i for i, l1_idx in enumerate(active_l1)}
    vc_to_data_cluster = {vc: data_start + i for i, vc in enumerate(nonzero_clusters)}

    header_bytes = struct.pack(
        ">4sIQIIQIIQQIIQQQQII",
        QCOW2_MAGIC,
        QCOW2_VERSION,
        0,  # backing_file_offset
        0,  # backing_file_size
        QCOW2_CLUSTER_BITS,
        virtual_size,
        0,  # crypt_method
        l1_size,
        l1_start * cluster_size,
        rt_start * cluster_size,
        rt_clusters,
        0,  # nb_snapshots
        0,  # snapshots_offset
        0,  # incompatible_features
        0,  # compatible_features
        0,  # autoclear_features
        QCOW2_REFCOUNT_ORDER,
        QCOW2_HEADER_LENGTH,
    )
    assert len(header_bytes) == QCOW2_HEADER_LENGTH

    out_hasher = hashlib.sha256()

    def write_cluster(dst: io.BufferedWriter, payload: bytes) -> None:
        if len(payload) > cluster_size:
            raise ValueError("cluster payload exceeds cluster_size")
        block = payload + (b"\x00" * (cluster_size - len(payload)))
        dst.write(block)
        out_hasher.update(block)

    with input_path.open("rb") as src, output_path.open("wb") as dst:
        # 1. Header cluster
        write_cluster(dst, header_bytes)

        # 2. Refcount table
        rt_buf = bytearray(rt_clusters * cluster_size)
        for i in range(rb_clusters):
            struct.pack_into(">Q", rt_buf, i * 8, (rb_start + i) * cluster_size)
        dst.write(rt_buf)
        out_hasher.update(rt_buf)

        # 3. Refcount blocks (every allocated cluster 0..total_clusters-1 has refcount 1)
        remaining_rc = total_clusters
        for _ in range(rb_clusters):
            count = min(remaining_rc, refcount_entries)
            rb_buf = (b"\x00\x01" * count) + (b"\x00\x00" * (refcount_entries - count))
            dst.write(rb_buf)
            out_hasher.update(rb_buf)
            remaining_rc -= count

        # 4. L1 table
        l1_buf = bytearray(l1_clusters * cluster_size)
        for l1_idx, l2_cluster in l1_to_l2_cluster.items():
            struct.pack_into(">Q", l1_buf, l1_idx * 8, QCOW2_OFLAG_COPIED | (l2_cluster * cluster_size))
        dst.write(l1_buf)
        out_hasher.update(l1_buf)

        # 5. L2 tables
        for l1_idx in active_l1:
            l2_buf = bytearray(cluster_size)
            base_vc = l1_idx * l2_entries
            for offset in range(l2_entries):
                vc = base_vc + offset
                data_cluster = vc_to_data_cluster.get(vc)
                if data_cluster is not None:
                    struct.pack_into(">Q", l2_buf, offset * 8, QCOW2_OFLAG_COPIED | (data_cluster * cluster_size))
            dst.write(l2_buf)
            out_hasher.update(l2_buf)

        # 6. Non-zero data clusters (Pass 2 streaming in order)
        for vc in nonzero_clusters:
            src.seek(vc * cluster_size)
            chunk = src.read(cluster_size)
            write_cluster(dst, chunk)

    return {
        "virtual_size_bytes": virtual_size,
        "file_size_bytes": total_clusters * cluster_size,
        "cluster_size_bytes": cluster_size,
        "allocated_data_clusters": num_data_clusters,
        "total_virtual_clusters": num_virt_clusters,
        "source_sha256": source_hasher.hexdigest(),
        "qcow2_sha256": out_hasher.hexdigest(),
    }


def build_qcow2(
    input_path: pathlib.Path,
    out_dir: pathlib.Path,
    name: str,
    arch: str,
    *,
    description: str = "",
) -> dict:
    """Package a deterministic sparse QCOW2 v3 image for Hetzner, DigitalOcean, and KVM."""
    validate_name(name)
    arch = normalize_arch(arch)
    validate_input_image(input_path)
    out_dir.mkdir(parents=True, exist_ok=True)

    artifact_name = f"{name}.qcow2"
    artifact_path = safe_output_path(out_dir, artifact_name)
    info = write_qcow2_v3(input_path, artifact_path)

    descriptor = {
        "schema_version": SCHEMA_VERSION,
        "provider": "qcow2",
        "name": name,
        "architecture": arch,
        "description": description or f"NineLives {arch} QCOW2 v3 cloud image ({name})",
        "recommended_targets": ["hetzner", "digitalocean", "proxmox", "kvm-uefi"],
        "boot_mode": "uefi",
        "artifact": {
            "filename": artifact_name,
            "format": "qcow2",
            "qcow2_version": QCOW2_VERSION,
            "cluster_size_bytes": info["cluster_size_bytes"],
            "virtual_size_bytes": info["virtual_size_bytes"],
            "allocated_data_clusters": info["allocated_data_clusters"],
            "total_virtual_clusters": info["total_virtual_clusters"],
            "size_bytes": info["file_size_bytes"],
            "sha256": info["qcow2_sha256"],
        },
        "source_image": {
            "size_bytes": info["virtual_size_bytes"],
            "sha256": info["source_sha256"],
        },
        "security": security_metadata("qcow2", arch),
    }

    descriptor_name = f"{name}.qcow2.json"
    descriptor_path = safe_output_path(out_dir, descriptor_name)
    descriptor_sha256 = write_json(descriptor_path, descriptor)
    sums_path = write_sha256sums(
        out_dir,
        [(info["qcow2_sha256"], artifact_name), (descriptor_sha256, descriptor_name)],
        f"{name}.qcow2.sha256",
    )
    return {
        "provider": "qcow2",
        "artifact_path": artifact_path,
        "descriptor_path": descriptor_path,
        "sha256sums_path": sums_path,
        "descriptor": descriptor,
    }


# --- Dispatcher & CLI -------------------------------------------------------

def build_cloud_image(
    *,
    input_path: pathlib.Path,
    provider: str,
    out_dir: pathlib.Path,
    name: str,
    arch: str = "x86_64",
    boot_mode: str = "uefi",
    source_date_epoch: int = 0,
    gcp_align_bytes: int = GCP_ALIGN_BYTES,
    azure_align_bytes: int = AZURE_ALIGN_BYTES,
    description: str = "",
) -> dict:
    """Validate arguments and build the requested cloud provider artifact."""
    provider = validate_provider(provider)
    arch = normalize_arch(arch)
    validate_name(name)
    validate_input_image(input_path)

    if provider == "aws":
        return build_aws(
            input_path, out_dir, name, arch, boot_mode=boot_mode, description=description
        )
    if provider == "gcp":
        return build_gcp(
            input_path,
            out_dir,
            name,
            arch,
            source_date_epoch=source_date_epoch,
            align_bytes=gcp_align_bytes,
            description=description,
        )
    if provider == "azure":
        return build_azure(
            input_path,
            out_dir,
            name,
            arch,
            source_date_epoch=source_date_epoch,
            align_bytes=azure_align_bytes,
            description=description,
        )
    if provider == "generic-raw":
        return build_generic_raw(
            input_path,
            out_dir,
            name,
            arch,
            source_date_epoch=source_date_epoch,
            description=description,
        )
    if provider == "qcow2":
        return build_qcow2(input_path, out_dir, name, arch, description=description)
    raise AssertionError(f"unhandled provider: {provider}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--input", type=pathlib.Path, required=True, help="Path to source NineLives .raw disk image")
    ap.add_argument("--provider", required=True, help=f"Target cloud provider ({', '.join(PROVIDERS)})")
    ap.add_argument("--out", type=pathlib.Path, required=True, help="Output directory for cloud artifacts")
    ap.add_argument("--name", required=True, help="Base name for output artifacts (no path separators)")
    ap.add_argument("--arch", default="x86_64", help="Target architecture (x86_64, arm64, aarch64)")
    ap.add_argument(
        "--boot-mode",
        default="uefi",
        help=f"AWS EC2 boot mode ({', '.join(AWS_BOOT_MODES)}; default: uefi)",
    )
    ap.add_argument(
        "--source-date-epoch",
        type=int,
        default=0,
        help="Fixed Unix timestamp for deterministic tar/gzip/VHD headers (default: 0)",
    )
    ap.add_argument(
        "--gcp-align-bytes",
        type=int,
        default=GCP_ALIGN_BYTES,
        help="GCE disk.raw alignment boundary in bytes (default: 1 GiB)",
    )
    ap.add_argument(
        "--azure-align-bytes",
        type=int,
        default=AZURE_ALIGN_BYTES,
        help="Azure fixed VHD alignment boundary in bytes (default: 1 MiB)",
    )
    ap.add_argument("--description", default="", help="Optional human-readable image description")
    args = ap.parse_args(argv)

    try:
        result = build_cloud_image(
            input_path=args.input,
            provider=args.provider,
            out_dir=args.out,
            name=args.name,
            arch=args.arch,
            boot_mode=args.boot_mode,
            source_date_epoch=args.source_date_epoch,
            gcp_align_bytes=args.gcp_align_bytes,
            azure_align_bytes=args.azure_align_bytes,
            description=args.description,
        )
    except (ValueError, FileNotFoundError, OSError) as exc:
        print(f"build_cloud_image: {exc}", file=sys.stderr)
        return 1

    desc = result["descriptor"]
    art = desc["artifact"]
    print(
        f"packaged {result['provider']} ({desc['architecture']}): "
        f"{result['artifact_path'].name} ({art['size_bytes']} bytes, sha256 {art['sha256']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
