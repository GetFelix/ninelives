#!/usr/bin/env python3
"""UEFI Secure Boot key hierarchy, UKI Authenticode signing, and enrollment tooling (#9, S13).

Implements NineLives' UEFI Secure Boot workflow with zero third-party Python
dependencies (Python standard library + system OpenSSL, with optional `sbsign`,
`sbverify`, `pesign`, and `virt-fw-vars` integration when installed):

  keygen         Generate 3-tier Secure Boot key hierarchy (PK, KEK, db, optional dbx)
  make-esl       Build UEFI EFI_SIGNATURE_LIST (.esl) and optional EFI_VARIABLE_AUTHENTICATION_2 (.auth)
  sign-uki       Sign a Unified Kernel Image (.efi) with PE/COFF Authenticode (sbsign/pesign/openssl)
  verify-uki     Verify UKI PE/COFF Authenticode signature, digest, dbx revocation, and optional cmdline
  check-cmdline  Verify Secure Boot & dm-verity kernel command-line hardening flags
  enroll-bundle  Emit a deterministic UEFI enrollment bundle (and enroll OVMF_VARS.fd via virt-fw-vars)
  dbx-revoke     Revoke UKI Authenticode SHA-256 digest(s) in dbx.esl, optional dbx.auth, and nl-update JSON

All UEFI binary structures follow the UEFI 2.10 specification:
- EFI_SIGNATURE_LIST / EFI_SIGNATURE_DATA (§32.4.1)
- EFI_VARIABLE_AUTHENTICATION_2 / EFI_TIME / WIN_CERTIFICATE_UEFI_GUID (§8.2.2)
- PE/COFF Authenticode SHA-256 digest (Microsoft PE Authenticode Specification)
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
import pathlib
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid

# ---------------------------------------------------------------------------
# UEFI 2.10 Secure Boot constants and GUIDs

EFI_GLOBAL_VARIABLE_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
EFI_IMAGE_SECURITY_DATABASE_GUID = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
EFI_CERT_X509_GUID = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072"
EFI_CERT_SHA256_GUID = "c1c41626-504c-4092-aca9-41f936934328"
EFI_CERT_TYPE_PKCS7_GUID = "4aafd29d-68df-49ee-8aa9-347d375665a7"

# Default deterministic NineLives SignatureOwner GUID (UUIDv5 over DNS namespace).
DEFAULT_OWNER_GUID = str(uuid.uuid5(uuid.NAMESPACE_DNS, "secure-boot.ninelives.getfelix.dev"))

# UEFI Variable Attributes (§8.2)
EFI_VARIABLE_NON_VOLATILE = 0x00000001
EFI_VARIABLE_BOOTSERVICE_ACCESS = 0x00000002
EFI_VARIABLE_RUNTIME_ACCESS = 0x00000004
EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS = 0x00000020
EFI_VARIABLE_APPEND_WRITE = 0x00000040

AUTH_VAR_ATTRS_REPLACE = (
    EFI_VARIABLE_NON_VOLATILE
    | EFI_VARIABLE_BOOTSERVICE_ACCESS
    | EFI_VARIABLE_RUNTIME_ACCESS
    | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS
)
AUTH_VAR_ATTRS_APPEND = AUTH_VAR_ATTRS_REPLACE | EFI_VARIABLE_APPEND_WRITE

# WIN_CERTIFICATE constants
WIN_CERT_REVISION_2_0 = 0x0200
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002
WIN_CERT_TYPE_EFI_GUID = 0x0EF1

# PE/COFF constants
PE32_MAGIC = 0x010B
PE32_PLUS_MAGIC = 0x020B
IMAGE_DIRECTORY_ENTRY_SECURITY = 4

# Authenticode OIDs
SPC_INDIRECT_DATA_OID = "1.3.6.1.4.1.311.2.1.4"
SPC_PE_IMAGE_DATA_OID_DER = bytes.fromhex("060a2b06010401823702010f")  # 1.3.6.1.4.1.311.2.1.15
SHA256_OID_DER = bytes.fromhex("0609608648016503040201")  # 2.16.840.1.101.3.4.2.1

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

VARIABLE_VENDOR_GUIDS = {
    "PK": EFI_GLOBAL_VARIABLE_GUID,
    "KEK": EFI_GLOBAL_VARIABLE_GUID,
    "db": EFI_IMAGE_SECURITY_DATABASE_GUID,
    "dbx": EFI_IMAGE_SECURITY_DATABASE_GUID,
}

# Security-weakening kernel command-line arguments unconditionally forbidden.
FORBIDDEN_CMDLINE_EXACT = frozenset({
    "rw",
    "nokaslr",
    "single",
    "debug",
    "enforcing=0",
    "selinux=0",
    "mitigations=off",
    "lockdown=none",
    "module.sig_enforce=0",
    "pti=off",
    "nopti",
    "nospectre_v1",
    "nospectre_v2",
    "nosmt=force",
})


class SecureBootError(ValueError):
    """Raised on any malformed Secure Boot structure, signature, or policy violation."""


# ---------------------------------------------------------------------------
# GUID, ASN.1 DER, and OpenSSL helpers


def guid_to_bytes_le(guid: str) -> bytes:
    """Encode a canonical UUID string into UEFI 16-byte mixed-endian EFI_GUID layout."""
    try:
        return uuid.UUID(guid).bytes_le
    except ValueError as exc:
        raise SecureBootError(f"invalid EFI GUID {guid!r}: {exc}") from exc


def bytes_le_to_guid(raw: bytes) -> str:
    """Decode UEFI 16-byte mixed-endian EFI_GUID bytes into canonical UUID string."""
    if len(raw) != 16:
        raise SecureBootError(f"EFI_GUID must be 16 bytes, got {len(raw)}")
    return str(uuid.UUID(bytes_le=raw))


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def _der_read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read one ASN.1 DER TLV at offset, returning (tag, value_bytes, next_offset)."""
    if offset >= len(data):
        raise SecureBootError("truncated ASN.1 DER element")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise SecureBootError("truncated ASN.1 DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        nbytes = first & 0x7F
        if nbytes == 0 or offset + nbytes > len(data):
            raise SecureBootError("invalid ASN.1 DER length encoding")
        length = int.from_bytes(data[offset : offset + nbytes], "big")
        offset += nbytes
    end = offset + length
    if end > len(data):
        raise SecureBootError("ASN.1 DER value exceeds input buffer")
    return tag, data[offset:end], end


def build_spc_indirect_data_sha256(authenticode_digest: bytes) -> bytes:
    """Build ASN.1 DER SpcIndirectDataContent binding a PE Authenticode SHA-256 digest."""
    if len(authenticode_digest) != 32:
        raise SecureBootError(f"SHA-256 digest must be 32 bytes, got {len(authenticode_digest)}")
    # SpcPeImageData ::= SEQUENCE { flags BIT STRING (0 bits), file [0] EXPLICIT { [2] "" } }
    flags = _der_tlv(0x03, b"\x00")
    spc_link_file = _der_tlv(0x82, b"")
    file_ctx = _der_tlv(0xA0, spc_link_file)
    spc_pe_image_data = _der_tlv(0x30, flags + file_ctx)
    attr_type_val = _der_tlv(0x30, SPC_PE_IMAGE_DATA_OID_DER + spc_pe_image_data)
    # DigestInfo ::= SEQUENCE { digestAlgorithm AlgorithmIdentifier, digest OCTET STRING }
    alg_id = _der_tlv(0x30, SHA256_OID_DER + _der_tlv(0x05, b""))
    digest_octets = _der_tlv(0x04, authenticode_digest)
    digest_info = _der_tlv(0x30, alg_id + digest_octets)
    return _der_tlv(0x30, attr_type_val + digest_info)


def parse_spc_indirect_data_sha256(der: bytes) -> bytes:
    """Parse ASN.1 DER SpcIndirectDataContent and return the 32-byte SHA-256 digest."""
    tag, seq, end = _der_read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise SecureBootError("SpcIndirectDataContent is not a single DER SEQUENCE")
    # Element 0: SpcAttributeTypeAndOptionalValue
    tag0, attr_seq, pos = _der_read_tlv(seq, 0)
    if tag0 != 0x30:
        raise SecureBootError("SpcIndirectDataContent.data is not a SEQUENCE")
    oid_tag, oid_val, _ = _der_read_tlv(attr_seq, 0)
    if oid_tag != 0x06 or _der_tlv(0x06, oid_val) != SPC_PE_IMAGE_DATA_OID_DER:
        raise SecureBootError("SpcIndirectDataContent.data OID is not SpcPeImageData")
    # Element 1: DigestInfo
    tag1, di_seq, pos2 = _der_read_tlv(seq, pos)
    if tag1 != 0x30 or pos2 != len(seq):
        raise SecureBootError("SpcIndirectDataContent.messageDigest is not a SEQUENCE")
    alg_tag, alg_seq, dpos = _der_read_tlv(di_seq, 0)
    if alg_tag != 0x30:
        raise SecureBootError("DigestInfo.digestAlgorithm is not a SEQUENCE")
    doid_tag, doid_val, _ = _der_read_tlv(alg_seq, 0)
    if doid_tag != 0x06 or _der_tlv(0x06, doid_val) != SHA256_OID_DER:
        raise SecureBootError("DigestInfo algorithm is not SHA-256")
    dig_tag, dig_val, dend = _der_read_tlv(di_seq, dpos)
    if dig_tag != 0x04 or dend != len(di_seq) or len(dig_val) != 32:
        raise SecureBootError("DigestInfo.digest is not a 32-byte OCTET STRING")
    return dig_val


def _run_openssl(args: list[str], stdin_bytes: bytes | None = None) -> bytes:
    proc = subprocess.run(
        ["openssl", *args],
        input=stdin_bytes,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip()
        raise SecureBootError(f"openssl {' '.join(args[:2])} failed: {detail}")
    return proc.stdout


def cert_pem_to_der(cert_path: pathlib.Path) -> bytes:
    """Convert a PEM (or DER) X.509 certificate file to DER bytes."""
    raw = cert_path.read_bytes()
    if b"-----BEGIN CERTIFICATE-----" in raw:
        return _run_openssl(["x509", "-inform", "PEM", "-outform", "DER"], stdin_bytes=raw)
    # Validate DER input through OpenSSL.
    return _run_openssl(["x509", "-inform", "DER", "-outform", "DER"], stdin_bytes=raw)


def cert_sha256_fingerprint(cert_path: pathlib.Path) -> str:
    """Return lowercase hex SHA-256 fingerprint of an X.509 certificate's DER encoding."""
    return hashlib.sha256(cert_pem_to_der(cert_path)).hexdigest()


def _write_private_key(path: pathlib.Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content)
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# Key hierarchy generation (PK / KEK / db / dbx)


def generate_tier_key(
    out_dir: pathlib.Path,
    tier: str,
    common_name: str,
    algorithm: str = "rsa4096",
    days: int = 3650,
    serial_hex: str | None = None,
) -> dict[str, str]:
    """Generate one Secure Boot tier keypair and X.509 v3 certificate (.key, .crt, .der)."""
    if tier not in ("PK", "KEK", "db"):
        raise SecureBootError(f"unsupported Secure Boot key tier: {tier!r}")
    if algorithm not in ("rsa4096", "ecdsa-p256"):
        raise SecureBootError(f"unsupported algorithm {algorithm!r} (expected rsa4096 or ecdsa-p256)")
    if days <= 0:
        raise SecureBootError("certificate validity --days must be positive")

    out_dir.mkdir(parents=True, exist_ok=True)
    key_path = out_dir / f"{tier}.key"
    crt_path = out_dir / f"{tier}.crt"
    der_path = out_dir / f"{tier}.der"

    if serial_hex is None:
        # Deterministic positive 128-bit serial derived from tier and CN.
        digest = bytearray(hashlib.sha256(f"ninelives-sb-serial:{tier}:{common_name}".encode()).digest()[:16])
        digest[0] = (digest[0] & 0x7F) | 0x01
        serial_hex = digest.hex()

    with tempfile.TemporaryDirectory() as td:
        tmp_key = pathlib.Path(td) / f"{tier}.key"
        tmp_crt = pathlib.Path(td) / f"{tier}.crt"
        key_args = (
            ["-newkey", "rsa:4096"]
            if algorithm == "rsa4096"
            else ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]
        )
        _run_openssl(
            [
                "req",
                "-x509",
                *key_args,
                "-nodes",
                "-sha256",
                "-days",
                str(days),
                "-set_serial",
                f"0x{serial_hex}",
                "-subj",
                f"/O=NineLives/CN={common_name}",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=critical,digitalSignature",
                "-addext",
                "extendedKeyUsage=codeSigning",
                "-keyout",
                str(tmp_key),
                "-out",
                str(tmp_crt),
            ]
        )
        _write_private_key(key_path, tmp_key.read_bytes())
        crt_bytes = tmp_crt.read_bytes()
        crt_path.write_bytes(crt_bytes)
        der_bytes = _run_openssl(["x509", "-inform", "PEM", "-outform", "DER"], stdin_bytes=crt_bytes)
        der_path.write_bytes(der_bytes)

    return {
        "tier": tier,
        "algorithm": algorithm,
        "common_name": common_name,
        "serial_hex": serial_hex,
        "validity_days": str(days),
        "key": str(key_path),
        "cert_pem": str(crt_path),
        "cert_der": str(der_path),
        "sha256_fingerprint": hashlib.sha256(der_bytes).hexdigest(),
    }


def generate_key_hierarchy(
    out_dir: pathlib.Path,
    *,
    algorithm: str = "rsa4096",
    owner_guid: str = DEFAULT_OWNER_GUID,
    org_prefix: str = "NineLives",
    pk_days: int = 3650,
    kek_days: int = 1825,
    db_days: int = 365,
    timestamp: datetime | None = None,
) -> dict:
    """Generate the full 3-tier Secure Boot hierarchy (PK, KEK, db) + ESL & AUTH files."""
    ts = timestamp or datetime.now(timezone.utc)
    guid_to_bytes_le(owner_guid)  # validate early
    out_dir.mkdir(parents=True, exist_ok=True)

    pk_info = generate_tier_key(out_dir, "PK", f"{org_prefix} Platform Key (PK)", algorithm=algorithm, days=pk_days)
    kek_info = generate_tier_key(out_dir, "KEK", f"{org_prefix} Key Exchange Key (KEK)", algorithm=algorithm, days=kek_days)
    db_info = generate_tier_key(out_dir, "db", f"{org_prefix} Image Signing Key (db)", algorithm=algorithm, days=db_days)

    # Build .esl and signed .auth for PK (self-signed), KEK (signed by PK), db (signed by KEK).
    for info, var_name, signer_tier in (
        (pk_info, "PK", "PK"),
        (kek_info, "KEK", "PK"),
        (db_info, "db", "KEK"),
    ):
        der = pathlib.Path(info["cert_der"]).read_bytes()
        esl = build_esl_x509(der, owner_guid)
        esl_path = out_dir / f"{var_name}.esl"
        esl_path.write_bytes(esl)
        auth = build_auth_var(
            var_name=var_name,
            payload=esl,
            signer_key=out_dir / f"{signer_tier}.key",
            signer_cert=out_dir / f"{signer_tier}.crt",
            timestamp=ts,
            append=False,
        )
        auth_path = out_dir / f"{var_name}.auth"
        auth_path.write_bytes(auth)
        info["esl"] = str(esl_path)
        info["auth"] = str(auth_path)
        info["esl_sha256"] = hashlib.sha256(esl).hexdigest()
        info["auth_sha256"] = hashlib.sha256(auth).hexdigest()

    # Empty initial dbx policy JSON (revoked digests can be appended via dbx-revoke).
    dbx_json_path = out_dir / "dbx.json"
    dbx_json_path.write_text(json.dumps({"owner_guid": owner_guid, "revoked_sha256": []}, indent=2) + "\n", encoding="utf-8")

    manifest = {
        "schema_version": 1,
        "owner_guid": owner_guid,
        "algorithm": algorithm,
        "created_at": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "microsoft_uefi_ca_enrolled": False,
        "tiers": {"PK": pk_info, "KEK": kek_info, "db": db_info},
        "dbx_json": str(dbx_json_path),
    }
    (out_dir / "hierarchy.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


# ---------------------------------------------------------------------------
# UEFI EFI_SIGNATURE_LIST (.esl) & EFI_VARIABLE_AUTHENTICATION_2 (.auth)


@dataclass(frozen=True)
class EfiSignatureEntry:
    owner_guid: str
    data: bytes


@dataclass(frozen=True)
class EfiSignatureList:
    signature_type: str
    entries: tuple[EfiSignatureEntry, ...]


def build_esl_x509(der_cert: bytes, owner_guid: str = DEFAULT_OWNER_GUID) -> bytes:
    """Build an EFI_SIGNATURE_LIST carrying a single DER-encoded X.509 certificate."""
    if not der_cert:
        raise SecureBootError("X.509 DER certificate must not be empty")
    owner = guid_to_bytes_le(owner_guid)
    sig_size = 16 + len(der_cert)
    list_size = 28 + sig_size
    header = struct.pack("<16sIII", guid_to_bytes_le(EFI_CERT_X509_GUID), list_size, 0, sig_size)
    return header + owner + der_cert


def build_esl_sha256(digests: list[bytes], owner_guid: str = DEFAULT_OWNER_GUID) -> bytes:
    """Build an EFI_SIGNATURE_LIST carrying one or more 32-byte SHA-256 hashes (for db/dbx)."""
    if not digests:
        raise SecureBootError("SHA-256 signature list requires at least one digest")
    owner = guid_to_bytes_le(owner_guid)
    sig_size = 16 + 32  # SignatureOwner (16) + SHA-256 (32) = 48 bytes
    body = bytearray()
    for d in digests:
        if len(d) != 32:
            raise SecureBootError(f"SHA-256 digest must be 32 bytes, got {len(d)}")
        body.extend(owner)
        body.extend(d)
    list_size = 28 + len(body)
    header = struct.pack("<16sIII", guid_to_bytes_le(EFI_CERT_SHA256_GUID), list_size, 0, sig_size)
    return header + bytes(body)


def parse_esl(data: bytes) -> list[EfiSignatureList]:
    """Strictly parse one or more concatenated UEFI EFI_SIGNATURE_LIST records."""
    if not data:
        return []
    out: list[EfiSignatureList] = []
    pos = 0
    total = len(data)
    while pos < total:
        if pos + 28 > total:
            raise SecureBootError(f"truncated EFI_SIGNATURE_LIST header at offset {pos}")
        type_raw, list_size, header_size, sig_size = struct.unpack_from("<16sIII", data, pos)
        if list_size < 28 or pos + list_size > total:
            raise SecureBootError(f"invalid EFI_SIGNATURE_LIST size {list_size} at offset {pos}")
        if header_size > list_size - 28:
            raise SecureBootError(f"EFI_SIGNATURE_LIST header_size {header_size} out of bounds")
        entries_off = pos + 28 + header_size
        entries_len = list_size - 28 - header_size
        if sig_size <= 16 or entries_len == 0 or entries_len % sig_size != 0:
            raise SecureBootError(
                f"invalid EFI_SIGNATURE_LIST signature_size {sig_size} for entries length {entries_len}"
            )
        sig_type = bytes_le_to_guid(type_raw)
        entries: list[EfiSignatureEntry] = []
        cursor = entries_off
        end = pos + list_size
        while cursor < end:
            entry_owner = bytes_le_to_guid(data[cursor : cursor + 16])
            entry_data = data[cursor + 16 : cursor + sig_size]
            if sig_type == EFI_CERT_SHA256_GUID and len(entry_data) != 32:
                raise SecureBootError(f"EFI_CERT_SHA256 entry must be 32 bytes, got {len(entry_data)}")
            entries.append(EfiSignatureEntry(owner_guid=entry_owner, data=entry_data))
            cursor += sig_size
        out.append(EfiSignatureList(signature_type=sig_type, entries=tuple(entries)))
        pos = end
    return out


def encode_efi_time(ts: datetime) -> bytes:
    """Encode a UTC datetime into UEFI 16-byte EFI_TIME structure."""
    utc = ts.astimezone(timezone.utc)
    # Year (u16), Month (u8), Day (u8), Hour (u8), Minute (u8), Second (u8),
    # Pad1 (u8), Nanosecond (u32=0), TimeZone (i16=0), Daylight (u8=0), Pad2 (u8=0)
    return struct.pack(
        "<HBBBBBBIhBB",
        utc.year,
        utc.month,
        utc.day,
        utc.hour,
        utc.minute,
        utc.second,
        0,
        0,
        0,
        0,
        0,
    )


def decode_efi_time(raw: bytes) -> datetime:
    """Decode UEFI 16-byte EFI_TIME structure into a UTC datetime."""
    if len(raw) != 16:
        raise SecureBootError(f"EFI_TIME must be 16 bytes, got {len(raw)}")
    year, month, day, hour, minute, second, _pad1, _ns, _tz, _dl, _pad2 = struct.unpack("<HBBBBBBIhBB", raw)
    try:
        return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError as exc:
        raise SecureBootError(f"invalid EFI_TIME fields: {exc}") from exc


def auth_var_signing_buffer(
    var_name: str,
    vendor_guid: str,
    attributes: int,
    efi_time: bytes,
    payload: bytes,
) -> bytes:
    """Build the UEFI §8.2.2 serialized buffer signed by EFI_VARIABLE_AUTHENTICATION_2."""
    # VariableName as CHAR16 (UTF-16LE) WITHOUT trailing NUL terminator.
    name_utf16 = var_name.encode("utf-16-le")
    return name_utf16 + guid_to_bytes_le(vendor_guid) + struct.pack("<I", attributes) + efi_time + payload


def build_auth_var(
    var_name: str,
    payload: bytes,
    signer_key: pathlib.Path,
    signer_cert: pathlib.Path,
    *,
    vendor_guid: str | None = None,
    timestamp: datetime | None = None,
    append: bool = False,
) -> bytes:
    """Build a UEFI EFI_VARIABLE_AUTHENTICATION_2 (.auth) payload signed with PKCS#7/CMS."""
    vguid = vendor_guid or VARIABLE_VENDOR_GUIDS.get(var_name)
    if not vguid:
        raise SecureBootError(f"unknown Secure Boot variable {var_name!r}; specify vendor_guid")
    attrs = AUTH_VAR_ATTRS_APPEND if append else AUTH_VAR_ATTRS_REPLACE
    efi_time = encode_efi_time(timestamp or datetime.now(timezone.utc))
    signing_buf = auth_var_signing_buffer(var_name, vguid, attrs, efi_time, payload)

    with tempfile.TemporaryDirectory() as td:
        msg_path = pathlib.Path(td) / "msg.bin"
        sig_path = pathlib.Path(td) / "sig.p7"
        msg_path.write_bytes(signing_buf)
        _run_openssl(
            [
                "cms",
                "-sign",
                "-binary",
                "-in",
                str(msg_path),
                "-signer",
                str(signer_cert),
                "-inkey",
                str(signer_key),
                "-outform",
                "DER",
                "-out",
                str(sig_path),
                "-md",
                "sha256",
                "-noattr",
            ]
        )
        pkcs7_der = sig_path.read_bytes()

    # WIN_CERTIFICATE_UEFI_GUID: dwLength(4) + wRevision(2) + wCertType(2) + CertType(16) + CertData
    dw_length = 24 + len(pkcs7_der)
    win_cert = (
        struct.pack(
            "<IHH16s",
            dw_length,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_EFI_GUID,
            guid_to_bytes_le(EFI_CERT_TYPE_PKCS7_GUID),
        )
        + pkcs7_der
    )
    return efi_time + win_cert + payload


@dataclass(frozen=True)
class ParsedAuthVar:
    timestamp: datetime
    efi_time_raw: bytes
    pkcs7_der: bytes
    payload: bytes


def parse_auth_var(data: bytes) -> ParsedAuthVar:
    """Strictly parse a UEFI EFI_VARIABLE_AUTHENTICATION_2 (.auth) structure."""
    if len(data) < 40:  # 16 (EFI_TIME) + 24 (WIN_CERTIFICATE_UEFI_GUID header)
        raise SecureBootError("truncated EFI_VARIABLE_AUTHENTICATION_2 header")
    efi_time_raw = data[:16]
    ts = decode_efi_time(efi_time_raw)
    dw_length, w_rev, w_type, cert_type_raw = struct.unpack_from("<IHH16s", data, 16)
    if w_rev != WIN_CERT_REVISION_2_0:
        raise SecureBootError(f"unsupported WIN_CERTIFICATE revision {w_rev:#06x}")
    if w_type != WIN_CERT_TYPE_EFI_GUID:
        raise SecureBootError(f"unexpected WIN_CERTIFICATE type {w_type:#06x}, expected EFI_GUID")
    cert_type = bytes_le_to_guid(cert_type_raw)
    if cert_type != EFI_CERT_TYPE_PKCS7_GUID:
        raise SecureBootError(f"unexpected CertType GUID {cert_type}, expected PKCS7")
    if dw_length <= 24 or 16 + dw_length > len(data):
        raise SecureBootError(f"invalid WIN_CERTIFICATE dwLength {dw_length} for buffer {len(data)}")
    pkcs7_der = data[40 : 16 + dw_length]
    payload = data[16 + dw_length :]
    return ParsedAuthVar(timestamp=ts, efi_time_raw=efi_time_raw, pkcs7_der=pkcs7_der, payload=payload)


def verify_auth_var(
    data: bytes,
    var_name: str,
    signer_cert: pathlib.Path,
    *,
    vendor_guid: str | None = None,
    append: bool = False,
) -> ParsedAuthVar:
    """Cryptographically verify an EFI_VARIABLE_AUTHENTICATION_2 (.auth) payload against signer_cert."""
    parsed = parse_auth_var(data)
    vguid = vendor_guid or VARIABLE_VENDOR_GUIDS.get(var_name)
    if not vguid:
        raise SecureBootError(f"unknown Secure Boot variable {var_name!r}")
    attrs = AUTH_VAR_ATTRS_APPEND if append else AUTH_VAR_ATTRS_REPLACE
    signing_buf = auth_var_signing_buffer(var_name, vguid, attrs, parsed.efi_time_raw, parsed.payload)
    with tempfile.TemporaryDirectory() as td:
        msg_path = pathlib.Path(td) / "msg.bin"
        sig_path = pathlib.Path(td) / "sig.p7"
        msg_path.write_bytes(signing_buf)
        sig_path.write_bytes(parsed.pkcs7_der)
        _run_openssl(
            [
                "cms",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-in",
                str(sig_path),
                "-content",
                str(msg_path),
                "-CAfile",
                str(signer_cert),
                "-purpose",
                "any",
                "-no_check_time",
                "-out",
                os.devnull,
            ]
        )
    return parsed


# ---------------------------------------------------------------------------
# PE/COFF Authenticode digest, certificate table, signing & verification


@dataclass(frozen=True)
class PeSection:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_ptr: int


@dataclass(frozen=True)
class PeImageInfo:
    is_pe32_plus: bool
    machine: int
    pe_offset: int
    opt_offset: int
    size_of_opt_header: int
    size_of_headers: int
    checksum_offset: int
    checksum: int
    cert_dir_offset: int
    cert_table_offset: int
    cert_table_size: int
    sections: tuple[PeSection, ...]


def parse_pe_image(data: bytes) -> PeImageInfo:
    """Strictly parse PE32/PE32+ headers, security directory, and section table."""
    total = len(data)
    if total < 64 or data[:2] != b"MZ":
        raise SecureBootError("not a PE/COFF image (missing MZ magic)")
    (pe_off,) = struct.unpack_from("<I", data, 0x3C)
    if pe_off < 64 or pe_off + 24 > total or data[pe_off : pe_off + 4] != b"PE\0\0":
        raise SecureBootError("invalid PE signature or e_lfanew out of bounds")

    machine, num_sections, _ts, _sym_ptr, _num_sym, size_of_opt, _chars = struct.unpack_from(
        "<HHIIIHH", data, pe_off + 4
    )
    opt_off = pe_off + 24
    if opt_off + size_of_opt > total or size_of_opt < 96:
        raise SecureBootError("PE optional header truncated or out of bounds")

    (magic,) = struct.unpack_from("<H", data, opt_off)
    if magic == PE32_PLUS_MAGIC:
        is_pe32_plus = True
        num_rva_off = opt_off + 108
        data_dirs_off = opt_off + 112
        min_opt_size = 112 + (IMAGE_DIRECTORY_ENTRY_SECURITY + 1) * 8
    elif magic == PE32_MAGIC:
        is_pe32_plus = False
        num_rva_off = opt_off + 92
        data_dirs_off = opt_off + 96
        min_opt_size = 96 + (IMAGE_DIRECTORY_ENTRY_SECURITY + 1) * 8
    else:
        raise SecureBootError(f"unsupported PE optional header magic {magic:#06x}")

    if size_of_opt < min_opt_size:
        raise SecureBootError("PE optional header too small to hold security data directory")

    (size_of_headers,) = struct.unpack_from("<I", data, opt_off + 60)
    checksum_off = opt_off + 64
    (checksum,) = struct.unpack_from("<I", data, checksum_off)
    (num_rva_and_sizes,) = struct.unpack_from("<I", data, num_rva_off)
    if num_rva_and_sizes <= IMAGE_DIRECTORY_ENTRY_SECURITY:
        raise SecureBootError("PE optional header lacks security data directory entry")

    cert_dir_off = data_dirs_off + IMAGE_DIRECTORY_ENTRY_SECURITY * 8
    cert_table_off, cert_table_size = struct.unpack_from("<II", data, cert_dir_off)

    sec_table_off = opt_off + size_of_opt
    sec_table_end = sec_table_off + num_sections * 40
    if sec_table_end > total or size_of_headers < sec_table_end or size_of_headers > total:
        raise SecureBootError("PE section table or SizeOfHeaders out of bounds")

    if cert_table_size > 0:
        if cert_table_off < size_of_headers or cert_table_off + cert_table_size != total:
            raise SecureBootError(
                f"PE certificate table [{cert_table_off}, {cert_table_off + cert_table_size}) "
                f"must reside at end of image (len={total})"
            )
    elif cert_table_off != 0:
        raise SecureBootError("PE certificate table has non-zero offset with zero size")

    file_end = total - cert_table_size
    sections: list[PeSection] = []
    seen_names: set[str] = set()
    for i in range(num_sections):
        off = sec_table_off + i * 40
        raw_name = data[off : off + 8]
        try:
            name = raw_name.rstrip(b"\0").decode("ascii")
        except UnicodeDecodeError as exc:
            raise SecureBootError(f"non-ASCII PE section name at index {i}") from exc
        if name in seen_names:
            raise SecureBootError(f"duplicate PE section {name!r}")
        seen_names.add(name)
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        if raw_size > 0:
            if raw_ptr < size_of_headers or raw_ptr + raw_size > file_end:
                raise SecureBootError(f"PE section {name!r} raw range [{raw_ptr}, {raw_ptr + raw_size}) out of bounds")
        sections.append(PeSection(name=name, virtual_size=vsize, virtual_address=vaddr, raw_size=raw_size, raw_ptr=raw_ptr))

    return PeImageInfo(
        is_pe32_plus=is_pe32_plus,
        machine=machine,
        pe_offset=pe_off,
        opt_offset=opt_off,
        size_of_opt_header=size_of_opt,
        size_of_headers=size_of_headers,
        checksum_offset=checksum_off,
        checksum=checksum,
        cert_dir_offset=cert_dir_off,
        cert_table_offset=cert_table_off,
        cert_table_size=cert_table_size,
        sections=tuple(sections),
    )


def pe_authenticode_sha256(data: bytes) -> bytes:
    """Compute the Microsoft PE/COFF Authenticode SHA-256 digest of a PE image.

    Excludes the 4-byte PE CheckSum field, the 8-byte Certificate Table data
    directory entry, and the appended Certificate Table itself, hashing headers,
    sections sorted by PointerToRawData, and any remaining non-certificate data.
    """
    info = parse_pe_image(data)
    h = hashlib.sha256()
    # 1. Hash from start of file to CheckSum (excluding 4-byte CheckSum).
    h.update(data[0 : info.checksum_offset])
    # 2. Hash from after CheckSum to Certificate Table Data Directory (excluding 8-byte entry).
    h.update(data[info.checksum_offset + 4 : info.cert_dir_offset])
    # 3. Hash from after Certificate Table Data Directory to SizeOfHeaders.
    h.update(data[info.cert_dir_offset + 8 : info.size_of_headers])

    # 4. Sort non-empty sections ascending by PointerToRawData and hash each.
    sum_hashed = info.size_of_headers
    non_empty = sorted((s for s in info.sections if s.raw_size > 0), key=lambda s: s.raw_ptr)
    prev_end = info.size_of_headers
    for sec in non_empty:
        if sec.raw_ptr < prev_end:
            raise SecureBootError(f"overlapping PE section {sec.name!r} at {sec.raw_ptr} < {prev_end}")
        h.update(data[sec.raw_ptr : sec.raw_ptr + sec.raw_size])
        sum_hashed += sec.raw_size
        prev_end = sec.raw_ptr + sec.raw_size

    # 5. Hash any remaining bytes before the Certificate Table.
    file_end = len(data) - info.cert_table_size
    if file_end > sum_hashed:
        h.update(data[sum_hashed:file_end])

    return h.digest()


def extract_pe_sections(data: bytes) -> dict[str, bytes]:
    """Return mapping of PE section name -> logical section bytes."""
    info = parse_pe_image(data)
    out: dict[str, bytes] = {}
    for s in info.sections:
        length = min(s.virtual_size, s.raw_size) if s.virtual_size else s.raw_size
        out[s.name] = data[s.raw_ptr : s.raw_ptr + length]
    return out


def compute_pe_checksum(data: bytes, checksum_offset: int) -> int:
    """Compute standard PE/COFF 32-bit image checksum (16-bit carry-folded sum + file length)."""
    acc = 0
    length = len(data)
    # Process 16-bit little-endian words, skipping the 4-byte checksum field.
    pos = 0
    while pos < length:
        if pos == checksum_offset:
            pos += 4
            continue
        if pos + 2 <= length:
            word = data[pos] | (data[pos + 1] << 8)
        else:
            word = data[pos]
        acc += word
        acc = (acc & 0xFFFF) + (acc >> 16)
        pos += 2
    acc = (acc & 0xFFFF) + (acc >> 16)
    return (acc + length) & 0xFFFFFFFF


def extract_authenticode_pkcs7(data: bytes) -> bytes:
    """Extract the PKCS#7 SignedData blob from a PE image's WIN_CERTIFICATE table."""
    info = parse_pe_image(data)
    if info.cert_table_size == 0:
        raise SecureBootError("PE image has no Authenticode certificate table (unsigned)")
    if info.cert_table_size < 8:
        raise SecureBootError("PE certificate table truncated (< 8 bytes)")
    table = data[info.cert_table_offset : info.cert_table_offset + info.cert_table_size]
    dw_length, w_rev, w_type = struct.unpack_from("<IHH", table, 0)
    if w_rev != WIN_CERT_REVISION_2_0:
        raise SecureBootError(f"unsupported WIN_CERTIFICATE revision {w_rev:#06x}")
    if w_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA:
        raise SecureBootError(f"unsupported WIN_CERTIFICATE type {w_type:#06x}, expected PKCS_SIGNED_DATA")
    if dw_length <= 8 or dw_length > info.cert_table_size:
        raise SecureBootError(f"invalid WIN_CERTIFICATE dwLength {dw_length} (table size {info.cert_table_size})")
    return table[8:dw_length]


def sign_uki_python(
    uki_in: pathlib.Path,
    uki_out: pathlib.Path,
    key_path: pathlib.Path,
    cert_path: pathlib.Path,
) -> dict:
    """Sign a PE/COFF UKI using pure-Python Authenticode digest + OpenSSL CMS PKCS#7."""
    raw = bytearray(uki_in.read_bytes())
    info = parse_pe_image(bytes(raw))
    if info.cert_table_size > 0:
        # Strip any prior certificate table cleanly before re-signing.
        raw = raw[: info.cert_table_offset]
        struct.pack_into("<II", raw, info.cert_dir_offset, 0, 0)

    # Pad image to 8-byte alignment before hashing/appending WIN_CERTIFICATE (PE Authenticode spec).
    pad = (-len(raw)) % 8
    if pad:
        raw.extend(b"\x00" * pad)

    digest = pe_authenticode_sha256(bytes(raw))
    spc_der = build_spc_indirect_data_sha256(digest)

    with tempfile.TemporaryDirectory() as td:
        spc_path = pathlib.Path(td) / "spc.der"
        p7_path = pathlib.Path(td) / "sig.p7"
        spc_path.write_bytes(spc_der)
        _run_openssl(
            [
                "cms",
                "-sign",
                "-binary",
                "-in",
                str(spc_path),
                "-signer",
                str(cert_path),
                "-inkey",
                str(key_path),
                "-outform",
                "DER",
                "-out",
                str(p7_path),
                "-md",
                "sha256",
                "-econtent_type",
                SPC_INDIRECT_DATA_OID,
                "-nodetach",
            ]
        )
        pkcs7_der = p7_path.read_bytes()

    dw_length = 8 + len(pkcs7_der)
    cert_entry = struct.pack("<IHH", dw_length, WIN_CERT_REVISION_2_0, WIN_CERT_TYPE_PKCS_SIGNED_DATA) + pkcs7_der
    cert_pad = (-len(cert_entry)) % 8
    cert_table = cert_entry + (b"\x00" * cert_pad)

    cert_offset = len(raw)
    raw.extend(cert_table)
    struct.pack_into("<II", raw, info.cert_dir_offset, cert_offset, len(cert_table))
    csum = compute_pe_checksum(bytes(raw), info.checksum_offset)
    struct.pack_into("<I", raw, info.checksum_offset, csum)

    uki_out.parent.mkdir(parents=True, exist_ok=True)
    uki_out.write_bytes(bytes(raw))
    return {
        "tool": "python-openssl",
        "output": str(uki_out),
        "authenticode_sha256": digest.hex(),
        "file_sha256": hashlib.sha256(raw).hexdigest(),
        "certificate_table_bytes": len(cert_table),
        "size_bytes": len(raw),
    }


def sign_uki(
    uki_in: pathlib.Path,
    uki_out: pathlib.Path,
    key_path: pathlib.Path,
    cert_path: pathlib.Path,
    tool: str = "auto",
) -> dict:
    """Sign a UKI (.efi) using `sbsign`, `pesign`, or pure-Python+OpenSSL Authenticode."""
    if tool not in ("auto", "sbsign", "pesign", "python"):
        raise SecureBootError(f"unsupported signing tool {tool!r}")

    if tool == "sbsign" or (tool == "auto" and shutil.which("sbsign")):
        if not shutil.which("sbsign"):
            raise SecureBootError("sbsign not installed on PATH")
        uki_out.parent.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(
            ["sbsign", "--key", str(key_path), "--cert", str(cert_path), "--output", str(uki_out), str(uki_in)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise SecureBootError(f"sbsign failed: {proc.stderr.strip() or proc.stdout.strip()}")
        signed_bytes = uki_out.read_bytes()
        info = parse_pe_image(signed_bytes)
        return {
            "tool": "sbsign",
            "output": str(uki_out),
            "authenticode_sha256": pe_authenticode_sha256(signed_bytes).hex(),
            "file_sha256": hashlib.sha256(signed_bytes).hexdigest(),
            "certificate_table_bytes": info.cert_table_size,
            "size_bytes": len(signed_bytes),
        }

    if tool == "pesign":
        if not shutil.which("pesign"):
            raise SecureBootError("pesign not installed on PATH")
        raise SecureBootError("pesign requires an NSS token database; use sbsign or python for PEM key/cert files")

    return sign_uki_python(uki_in, uki_out, key_path, cert_path)


def load_dbx_digests(path: pathlib.Path) -> set[str]:
    """Load revoked lowercase hex SHA-256 digests from JSON, UEFI .esl, or UEFI .auth."""
    raw = path.read_bytes()
    if path.suffix.lower() == ".json" or raw.lstrip().startswith(b"{"):
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SecureBootError(f"invalid dbx JSON {path}: {exc}") from exc
        items = doc.get("revoked_sha256", [])
        if not isinstance(items, list):
            raise SecureBootError("dbx JSON `revoked_sha256` must be a list")
        out: set[str] = set()
        for item in items:
            if not isinstance(item, str) or not HEX64_RE.match(item.lower()):
                raise SecureBootError(f"invalid SHA-256 digest in dbx JSON: {item!r}")
            out.add(item.lower())
        return out

    # Support .auth (EFI_VARIABLE_AUTHENTICATION_2) by peeling the auth header.
    esl_bytes = raw
    if path.suffix.lower() == ".auth":
        esl_bytes = parse_auth_var(raw).payload
    elif len(raw) >= 40 and struct.unpack_from("<HH", raw, 20) == (WIN_CERT_REVISION_2_0, WIN_CERT_TYPE_EFI_GUID):
        esl_bytes = parse_auth_var(raw).payload

    out = set()
    for sig_list in parse_esl(esl_bytes):
        if sig_list.signature_type == EFI_CERT_SHA256_GUID:
            for entry in sig_list.entries:
                out.add(entry.data.hex())
    return out


def verify_uki(
    uki_path: pathlib.Path,
    *,
    cert_path: pathlib.Path | None = None,
    dbx_path: pathlib.Path | None = None,
    tool: str = "auto",
    check_cmdline_policy: bool = False,
    expected_roothash: str | None = None,
) -> dict:
    """Verify a signed UKI's PE structure, Authenticode digest, signature, and dbx status."""
    data = uki_path.read_bytes()
    info = parse_pe_image(data)
    auth_digest = pe_authenticode_sha256(data)
    auth_hex = auth_digest.hex()
    file_hex = hashlib.sha256(data).hexdigest()

    # Check dbx revocations first (fail closed).
    dbx_count = 0
    if dbx_path is not None:
        revoked = load_dbx_digests(dbx_path)
        dbx_count = len(revoked)
        if auth_hex in revoked:
            raise SecureBootError(f"UKI revoked by dbx (authenticode SHA-256 {auth_hex})")
        if file_hex in revoked:
            raise SecureBootError(f"UKI revoked by dbx (file SHA-256 {file_hex})")

    pkcs7_der = extract_authenticode_pkcs7(data)
    verifier_used = "structure-only"

    if cert_path is not None:
        if tool == "sbverify" or (tool == "auto" and shutil.which("sbverify")):
            if not shutil.which("sbverify"):
                raise SecureBootError("sbverify not installed on PATH")
            proc = subprocess.run(
                ["sbverify", "--cert", str(cert_path), str(uki_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                raise SecureBootError(f"sbverify failed: {proc.stderr.strip() or proc.stdout.strip()}")
            verifier_used = "sbverify"
        else:
            with tempfile.TemporaryDirectory() as td:
                p7_path = pathlib.Path(td) / "sig.p7"
                out_spc = pathlib.Path(td) / "spc.der"
                p7_path.write_bytes(pkcs7_der)
                _run_openssl(
                    [
                        "cms",
                        "-verify",
                        "-binary",
                        "-inform",
                        "DER",
                        "-in",
                        str(p7_path),
                        "-CAfile",
                        str(cert_path),
                        "-purpose",
                        "any",
                        "-no_check_time",
                        "-out",
                        str(out_spc),
                    ]
                )
                signed_digest = parse_spc_indirect_data_sha256(out_spc.read_bytes())
                if signed_digest != auth_digest:
                    raise SecureBootError(
                        f"Authenticode digest mismatch: signed {signed_digest.hex()} != computed {auth_hex}"
                    )
            verifier_used = "python-openssl"

    cmdline_result = None
    if check_cmdline_policy or expected_roothash is not None:
        sections = extract_pe_sections(data)
        if ".cmdline" not in sections:
            raise SecureBootError("UKI is missing .cmdline PE section")
        cmdline_text = sections[".cmdline"].rstrip(b"\x00").decode("ascii", errors="strict")
        cmdline_result = check_uki_cmdline(cmdline_text, expected_roothash=expected_roothash)

    return {
        "verified": True,
        "verifier": verifier_used,
        "pe_format": "pe32+" if info.is_pe32_plus else "pe32",
        "machine": info.machine,
        "authenticode_sha256": auth_hex,
        "file_sha256": file_hex,
        "certificate_table_bytes": info.cert_table_size,
        "dbx_checked_entries": dbx_count,
        "cmdline": cmdline_result,
    }


# ---------------------------------------------------------------------------
# UKI kernel cmdline Secure Boot + dm-verity enforcement


def extract_verity_roothash_from_cmdline(cmdline_text: str) -> str | None:
    """Extract a 64-hex dm-verity root hash from `verity.root_hash=...` or `dm-mod.create=...`."""
    try:
        tokens = shlex.split(cmdline_text)
    except ValueError as exc:
        raise SecureBootError(f"malformed kernel cmdline quoting: {exc}") from exc

    for tok in tokens:
        if tok.startswith("verity.root_hash="):
            val = tok.split("=", 1)[1].lower()
            if not HEX64_RE.match(val) or val == "0" * 64:
                raise SecureBootError(f"invalid verity.root_hash value {val!r}")
            return val
        if tok.startswith("dm-mod.create="):
            create_val = tok.split("=", 1)[1]
            parts = create_val.split(",", 4)
            if len(parts) < 5:
                raise SecureBootError("malformed dm-mod.create table")
            fields = parts[4].split()
            # 0 <sectors> verity 1 <data_dev> <hash_dev> <dbs> <hbs> <blocks> <start> sha256 <roothash> <salt> ...
            if len(fields) >= 12 and fields[2] == "verity" and fields[10] == "sha256":
                val = fields[11].lower()
                if not HEX64_RE.match(val) or val == "0" * 64:
                    raise SecureBootError(f"invalid dm-verity roothash in dm-mod.create: {val!r}")
                return val
    return None


def check_uki_cmdline(
    cmdline_text: str,
    *,
    expected_roothash: str | None = None,
    require_lockdown: bool = True,
    require_module_sig_enforce: bool = True,
) -> dict:
    """Validate Secure Boot & dm-verity hardening flags on a UKI kernel command line."""
    try:
        tokens = shlex.split(cmdline_text)
    except ValueError as exc:
        raise SecureBootError(f"malformed kernel cmdline quoting: {exc}") from exc

    token_set = set(tokens)
    violations: list[str] = []

    for bad in sorted(FORBIDDEN_CMDLINE_EXACT & token_set):
        violations.append(f"forbidden weakening flag present: {bad}")
    for tok in tokens:
        if tok.startswith("init=/bin/") or tok.startswith("init=/sbin/"):
            violations.append(f"forbidden interactive init override: {tok}")

    if "ro" not in token_set:
        violations.append("missing required `ro` read-only root flag")

    if require_lockdown and "lockdown=confidentiality" not in token_set:
        violations.append("missing required `lockdown=confidentiality` flag")

    if require_module_sig_enforce and "module.sig_enforce=1" not in token_set:
        violations.append("missing required `module.sig_enforce=1` flag")

    roothash: str | None = None
    try:
        roothash = extract_verity_roothash_from_cmdline(cmdline_text)
    except SecureBootError as exc:
        violations.append(str(exc))

    if roothash is None:
        violations.append("missing dm-verity root hash (`verity.root_hash=<sha256>` or `dm-mod.create=... verity ...`)")
    elif expected_roothash is not None:
        want = expected_roothash.strip().lower()
        if not HEX64_RE.match(want):
            raise SecureBootError(f"invalid expected_roothash {expected_roothash!r}")
        if roothash != want:
            violations.append(f"dm-verity root hash mismatch: got {roothash}, expected {want}")

    if violations:
        raise SecureBootError("UKI cmdline hardening failed: " + "; ".join(violations))

    return {
        "ok": True,
        "ro": True,
        "lockdown_confidentiality": "lockdown=confidentiality" in token_set,
        "module_sig_enforce": "module.sig_enforce=1" in token_set,
        "verity_root_hash": roothash,
    }


# ---------------------------------------------------------------------------
# OVMF Secure Boot Varstore & First-Boot Enrollment Bundle


def create_enrollment_bundle(
    keys_dir: pathlib.Path,
    out_dir: pathlib.Path,
    *,
    owner_guid: str = DEFAULT_OWNER_GUID,
    dbx_path: pathlib.Path | None = None,
    ovmf_vars_template: pathlib.Path | None = None,
    ovmf_vars_out: pathlib.Path | None = None,
    timestamp: datetime | None = None,
) -> dict:
    """Create a deterministic UEFI Secure Boot enrollment bundle and optionally enroll OVMF_VARS.fd."""
    ts = timestamp or datetime.now(timezone.utc)
    out_dir.mkdir(parents=True, exist_ok=True)

    variables: dict[str, dict[str, str]] = {}
    for var_name, signer_tier in (("PK", "PK"), ("KEK", "PK"), ("db", "KEK")):
        crt = keys_dir / f"{var_name}.crt"
        signer_key = keys_dir / f"{signer_tier}.key"
        signer_crt = keys_dir / f"{signer_tier}.crt"
        if not crt.exists():
            raise SecureBootError(f"missing certificate {crt}")
        der = cert_pem_to_der(crt)
        esl = build_esl_x509(der, owner_guid)
        esl_out = out_dir / f"{var_name}.esl"
        esl_out.write_bytes(esl)
        auth_out = out_dir / f"{var_name}.auth"
        if signer_key.exists() and signer_crt.exists():
            auth = build_auth_var(var_name, esl, signer_key, signer_crt, timestamp=ts, append=False)
            auth_out.write_bytes(auth)
            auth_sha = hashlib.sha256(auth).hexdigest()
        else:
            existing_auth = keys_dir / f"{var_name}.auth"
            if not existing_auth.exists():
                raise SecureBootError(f"missing {signer_key} or pre-signed {existing_auth}")
            shutil.copyfile(existing_auth, auth_out)
            auth_sha = hashlib.sha256(auth_out.read_bytes()).hexdigest()
        variables[var_name] = {
            "vendor_guid": VARIABLE_VENDOR_GUIDS[var_name],
            "esl": str(esl_out),
            "esl_sha256": hashlib.sha256(esl).hexdigest(),
            "auth": str(auth_out),
            "auth_sha256": auth_sha,
            "cert_sha256": hashlib.sha256(der).hexdigest(),
        }

    if dbx_path is not None:
        digests = sorted(load_dbx_digests(dbx_path))
        if digests:
            dbx_esl = build_esl_sha256([bytes.fromhex(h) for h in digests], owner_guid)
            dbx_esl_out = out_dir / "dbx.esl"
            dbx_esl_out.write_bytes(dbx_esl)
            dbx_entry = {
                "vendor_guid": EFI_IMAGE_SECURITY_DATABASE_GUID,
                "esl": str(dbx_esl_out),
                "esl_sha256": hashlib.sha256(dbx_esl).hexdigest(),
                "revoked_count": str(len(digests)),
            }
            kek_key = keys_dir / "KEK.key"
            kek_crt = keys_dir / "KEK.crt"
            if kek_key.exists() and kek_crt.exists():
                dbx_auth = build_auth_var("dbx", dbx_esl, kek_key, kek_crt, timestamp=ts, append=True)
                dbx_auth_out = out_dir / "dbx.auth"
                dbx_auth_out.write_bytes(dbx_auth)
                dbx_entry["auth"] = str(dbx_auth_out)
                dbx_entry["auth_sha256"] = hashlib.sha256(dbx_auth).hexdigest()
            variables["dbx"] = dbx_entry

    # First-boot UEFI Shell enrollment script (enrolls db -> KEK -> PK last so SetupMode stays open until PK).
    nsh_lines = [
        "# NineLives UEFI Secure Boot enrollment script (Setup Mode -> User Mode)",
        "# Enrolls ONLY NineLives keys (no Microsoft third-party UEFI CA; S13).",
        "dmpstore -d PK",
        "efi-updatevar -f db.auth db",
        "efi-updatevar -f KEK.auth KEK",
    ]
    if "dbx" in variables and "auth" in variables["dbx"]:
        nsh_lines.append("efi-updatevar -a -f dbx.auth dbx")
    nsh_lines.append("efi-updatevar -f PK.auth PK")
    (out_dir / "enroll.nsh").write_text("\n".join(nsh_lines) + "\n", encoding="ascii")

    # Recommended virt-fw-vars command (never passes --enroll-redhat / --add-microsoft).
    virt_fw_cmd = [
        "virt-fw-vars",
        "--input",
        str(ovmf_vars_template or pathlib.Path("OVMF_VARS_4M.fd")),
        "--output",
        str(ovmf_vars_out or (out_dir / "OVMF_VARS.enrolled.fd")),
        "--secure-boot",
        "--set-pk",
        owner_guid,
        str(keys_dir / "PK.crt"),
        "--add-kek",
        owner_guid,
        str(keys_dir / "KEK.crt"),
        "--add-db",
        owner_guid,
        str(keys_dir / "db.crt"),
    ]

    ovmf_enrolled = False
    if ovmf_vars_template is not None and ovmf_vars_out is not None:
        if shutil.which("virt-fw-vars"):
            ovmf_vars_out.parent.mkdir(parents=True, exist_ok=True)
            proc = subprocess.run(virt_fw_cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise SecureBootError(f"virt-fw-vars failed: {proc.stderr.strip() or proc.stdout.strip()}")
            ovmf_enrolled = True

    bundle_manifest = {
        "schema_version": 1,
        "owner_guid": owner_guid,
        "created_at": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "secure_boot_enable": True,
        "custom_mode": False,
        "microsoft_uefi_ca_enrolled": False,
        "enrollment_order": ["db", "KEK", *(("dbx",) if "dbx" in variables else ()), "PK"],
        "variables": variables,
        "ovmf_enrolled": ovmf_enrolled,
        "virt_fw_vars_command": virt_fw_cmd,
    }
    (out_dir / "enrollment-manifest.json").write_text(json.dumps(bundle_manifest, indent=2) + "\n", encoding="utf-8")
    return bundle_manifest


# ---------------------------------------------------------------------------
# dbx Revocation List management


def create_dbx_revocation(
    *,
    digests_hex: list[str],
    uki_paths: list[pathlib.Path],
    out_esl: pathlib.Path,
    owner_guid: str = DEFAULT_OWNER_GUID,
    existing_dbx: pathlib.Path | None = None,
    out_json: pathlib.Path | None = None,
    out_auth: pathlib.Path | None = None,
    kek_key: pathlib.Path | None = None,
    kek_cert: pathlib.Path | None = None,
    append: bool = True,
    timestamp: datetime | None = None,
) -> dict:
    """Create or update a dbx revocation list (.esl, optional .auth and nl-update .json)."""
    collected: set[str] = set()
    if existing_dbx is not None and existing_dbx.exists():
        collected.update(load_dbx_digests(existing_dbx))

    for raw_hex in digests_hex:
        norm = raw_hex.strip().lower()
        if not HEX64_RE.match(norm):
            raise SecureBootError(f"invalid SHA-256 hex digest: {raw_hex!r}")
        collected.add(norm)

    for uki in uki_paths:
        digest = pe_authenticode_sha256(uki.read_bytes()).hex()
        collected.add(digest)

    if not collected:
        raise SecureBootError("dbx-revoke requires at least one --sha256 or --uki entry")

    ordered = sorted(collected)
    esl_bytes = build_esl_sha256([bytes.fromhex(h) for h in ordered], owner_guid)
    out_esl.parent.mkdir(parents=True, exist_ok=True)
    out_esl.write_bytes(esl_bytes)

    result: dict = {
        "owner_guid": owner_guid,
        "revoked_sha256": ordered,
        "esl": str(out_esl),
        "esl_sha256": hashlib.sha256(esl_bytes).hexdigest(),
    }

    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(
            json.dumps({"owner_guid": owner_guid, "revoked_sha256": ordered}, indent=2) + "\n",
            encoding="utf-8",
        )
        result["json"] = str(out_json)

    if out_auth is not None:
        if kek_key is None or kek_cert is None:
            raise SecureBootError("signing dbx.auth requires both --kek-key and --kek-cert")
        auth_bytes = build_auth_var(
            "dbx",
            esl_bytes,
            kek_key,
            kek_cert,
            timestamp=timestamp or datetime.now(timezone.utc),
            append=append,
        )
        out_auth.parent.mkdir(parents=True, exist_ok=True)
        out_auth.write_bytes(auth_bytes)
        result["auth"] = str(out_auth)
        result["auth_sha256"] = hashlib.sha256(auth_bytes).hexdigest()

    return result


# ---------------------------------------------------------------------------
# CLI


def _parse_iso_timestamp(raw: str | None) -> datetime | None:
    if raw is None:
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise SecureBootError(f"invalid ISO-8601 timestamp {raw!r}: {exc}") from exc
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)

    p_kg = sub.add_parser("keygen", help="Generate 3-tier Secure Boot key hierarchy (PK, KEK, db)")
    p_kg.add_argument("--out-dir", type=pathlib.Path, required=True)
    p_kg.add_argument("--algorithm", choices=("rsa4096", "ecdsa-p256"), default="rsa4096")
    p_kg.add_argument("--owner-guid", default=DEFAULT_OWNER_GUID)
    p_kg.add_argument("--org", default="NineLives")
    p_kg.add_argument("--pk-days", type=int, default=3650)
    p_kg.add_argument("--kek-days", type=int, default=1825)
    p_kg.add_argument("--db-days", type=int, default=365)
    p_kg.add_argument("--timestamp", default=None, help="ISO-8601 UTC timestamp for deterministic .auth vars")

    p_esl = sub.add_parser("make-esl", help="Build EFI_SIGNATURE_LIST (.esl) and optional .auth variable")
    p_esl.add_argument("--cert", type=pathlib.Path, default=None, help="X.509 PEM/DER certificate")
    p_esl.add_argument("--sha256", action="append", default=[], help="32-byte hex SHA-256 hash (repeatable)")
    p_esl.add_argument("--owner-guid", default=DEFAULT_OWNER_GUID)
    p_esl.add_argument("--out", type=pathlib.Path, required=True, help="Output .esl file path")
    p_esl.add_argument("--auth-out", type=pathlib.Path, default=None, help="Optional signed .auth output path")
    p_esl.add_argument("--var-name", choices=("PK", "KEK", "db", "dbx"), default=None)
    p_esl.add_argument("--signer-key", type=pathlib.Path, default=None)
    p_esl.add_argument("--signer-cert", type=pathlib.Path, default=None)
    p_esl.add_argument("--append", action="store_true", help="Set EFI_VARIABLE_APPEND_WRITE on .auth")
    p_esl.add_argument("--timestamp", default=None, help="ISO-8601 UTC timestamp for .auth")

    p_sign = sub.add_parser("sign-uki", help="Sign a UKI (.efi) with PE/COFF Authenticode")
    p_sign.add_argument("--uki", type=pathlib.Path, required=True)
    p_sign.add_argument("--key", type=pathlib.Path, required=True)
    p_sign.add_argument("--cert", type=pathlib.Path, required=True)
    p_sign.add_argument("--out", type=pathlib.Path, required=True)
    p_sign.add_argument("--tool", choices=("auto", "sbsign", "pesign", "python"), default="auto")

    p_ver = sub.add_parser("verify-uki", help="Verify a signed UKI (.efi) against db cert, dbx, and cmdline")
    p_ver.add_argument("--uki", type=pathlib.Path, required=True)
    p_ver.add_argument("--cert", type=pathlib.Path, default=None)
    p_ver.add_argument("--dbx", type=pathlib.Path, default=None)
    p_ver.add_argument("--tool", choices=("auto", "sbverify", "python"), default="auto")
    p_ver.add_argument("--check-cmdline", action="store_true")
    p_ver.add_argument("--expected-roothash", default=None)

    p_cmd = sub.add_parser("check-cmdline", help="Verify Secure Boot & dm-verity hardening in UKI cmdline")
    src = p_cmd.add_mutually_exclusive_group(required=True)
    src.add_argument("--uki", type=pathlib.Path, default=None)
    src.add_argument("--cmdline", default=None)
    p_cmd.add_argument("--expected-roothash", default=None)
    p_cmd.add_argument("--allow-compiled-lockdown", action="store_true")
    p_cmd.add_argument("--allow-compiled-no-modules", action="store_true")

    p_enr = sub.add_parser("enroll-bundle", help="Build UEFI Secure Boot enrollment bundle & optional OVMF_VARS")
    p_enr.add_argument("--keys-dir", type=pathlib.Path, required=True)
    p_enr.add_argument("--out-dir", type=pathlib.Path, required=True)
    p_enr.add_argument("--owner-guid", default=DEFAULT_OWNER_GUID)
    p_enr.add_argument("--dbx", type=pathlib.Path, default=None)
    p_enr.add_argument("--ovmf-vars-template", type=pathlib.Path, default=None)
    p_enr.add_argument("--ovmf-vars-out", type=pathlib.Path, default=None)
    p_enr.add_argument("--timestamp", default=None)

    p_dbx = sub.add_parser("dbx-revoke", help="Revoke UKI Authenticode SHA-256 digest(s) in dbx")
    p_dbx.add_argument("--sha256", action="append", default=[], help="Lowercase hex SHA-256 digest to revoke")
    p_dbx.add_argument("--uki", type=pathlib.Path, action="append", default=[], help="UKI .efi whose Authenticode hash to revoke")
    p_dbx.add_argument("--existing-dbx", type=pathlib.Path, default=None)
    p_dbx.add_argument("--out-esl", type=pathlib.Path, required=True)
    p_dbx.add_argument("--out-json", type=pathlib.Path, default=None)
    p_dbx.add_argument("--out-auth", type=pathlib.Path, default=None)
    p_dbx.add_argument("--kek-key", type=pathlib.Path, default=None)
    p_dbx.add_argument("--kek-cert", type=pathlib.Path, default=None)
    p_dbx.add_argument("--replace", action="store_true", help="Clear APPEND_WRITE on dbx.auth (replace dbx)")
    p_dbx.add_argument("--owner-guid", default=DEFAULT_OWNER_GUID)
    p_dbx.add_argument("--timestamp", default=None)

    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        if args.command == "keygen":
            out = generate_key_hierarchy(
                args.out_dir,
                algorithm=args.algorithm,
                owner_guid=args.owner_guid,
                org_prefix=args.org,
                pk_days=args.pk_days,
                kek_days=args.kek_days,
                db_days=args.db_days,
                timestamp=_parse_iso_timestamp(args.timestamp),
            )
        elif args.command == "make-esl":
            if args.cert is not None and args.sha256:
                raise SecureBootError("pass either --cert or --sha256, not both")
            if args.cert is not None:
                esl_bytes = build_esl_x509(cert_pem_to_der(args.cert), args.owner_guid)
                sig_type = EFI_CERT_X509_GUID
            elif args.sha256:
                digests = []
                for h in args.sha256:
                    norm = h.strip().lower()
                    if not HEX64_RE.match(norm):
                        raise SecureBootError(f"invalid SHA-256 hex digest {h!r}")
                    digests.append(bytes.fromhex(norm))
                esl_bytes = build_esl_sha256(digests, args.owner_guid)
                sig_type = EFI_CERT_SHA256_GUID
            else:
                raise SecureBootError("make-esl requires --cert or --sha256")
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_bytes(esl_bytes)
            out = {
                "esl": str(args.out),
                "signature_type": sig_type,
                "owner_guid": args.owner_guid,
                "size_bytes": len(esl_bytes),
                "sha256": hashlib.sha256(esl_bytes).hexdigest(),
            }
            if args.auth_out is not None:
                if not args.var_name or not args.signer_key or not args.signer_cert:
                    raise SecureBootError("--auth-out requires --var-name, --signer-key, and --signer-cert")
                auth_bytes = build_auth_var(
                    args.var_name,
                    esl_bytes,
                    args.signer_key,
                    args.signer_cert,
                    timestamp=_parse_iso_timestamp(args.timestamp),
                    append=args.append,
                )
                args.auth_out.parent.mkdir(parents=True, exist_ok=True)
                args.auth_out.write_bytes(auth_bytes)
                out["auth"] = str(args.auth_out)
                out["auth_sha256"] = hashlib.sha256(auth_bytes).hexdigest()
        elif args.command == "sign-uki":
            out = sign_uki(args.uki, args.out, args.key, args.cert, tool=args.tool)
        elif args.command == "verify-uki":
            out = verify_uki(
                args.uki,
                cert_path=args.cert,
                dbx_path=args.dbx,
                tool=args.tool,
                check_cmdline_policy=args.check_cmdline,
                expected_roothash=args.expected_roothash,
            )
        elif args.command == "check-cmdline":
            if args.uki is not None:
                sections = extract_pe_sections(args.uki.read_bytes())
                if ".cmdline" not in sections:
                    raise SecureBootError("UKI is missing .cmdline section")
                text = sections[".cmdline"].rstrip(b"\x00").decode("ascii", errors="strict")
            else:
                text = args.cmdline
            out = check_uki_cmdline(
                text,
                expected_roothash=args.expected_roothash,
                require_lockdown=not args.allow_compiled_lockdown,
                require_module_sig_enforce=not args.allow_compiled_no_modules,
            )
        elif args.command == "enroll-bundle":
            out = create_enrollment_bundle(
                args.keys_dir,
                args.out_dir,
                owner_guid=args.owner_guid,
                dbx_path=args.dbx,
                ovmf_vars_template=args.ovmf_vars_template,
                ovmf_vars_out=args.ovmf_vars_out,
                timestamp=_parse_iso_timestamp(args.timestamp),
            )
        elif args.command == "dbx-revoke":
            out = create_dbx_revocation(
                digests_hex=args.sha256,
                uki_paths=args.uki,
                out_esl=args.out_esl,
                owner_guid=args.owner_guid,
                existing_dbx=args.existing_dbx,
                out_json=args.out_json,
                out_auth=args.out_auth,
                kek_key=args.kek_key,
                kek_cert=args.kek_cert,
                append=not args.replace,
                timestamp=_parse_iso_timestamp(args.timestamp),
            )
        else:
            raise SecureBootError(f"unknown command: {args.command}")
    except SecureBootError as exc:
        print(f"secure_boot: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
