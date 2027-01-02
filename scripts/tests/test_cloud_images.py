"""Unit tests for scripts/build_cloud_image.py (#13).

Run from the repository root: python3 -m unittest scripts/tests/test_cloud_images.py
"""
from __future__ import annotations

import contextlib
import gzip
import hashlib
import io
import json
import pathlib
import struct
import sys
import tarfile
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import build_cloud_image as bci  # noqa: E402


def _make_sample_disk(path: pathlib.Path, size: int = 8192) -> bytes:
    """Create a deterministic pseudo-disk image with non-zero and zero regions."""
    buf = bytearray(size)
    # GPT-like header signature at LBA 1 plus recognizable payload patterns.
    buf[0:16] = b"NL-TEST-DISK-V1\n"
    if size >= 1024:
        buf[512:520] = b"EFI PART"
    if size >= 4096:
        buf[4096:4128] = bytes(range(32))
    path.write_bytes(bytes(buf))
    return bytes(buf)


def _read_qcow2_v3(path: pathlib.Path) -> tuple[dict, bytes]:
    """Independent minimal QCOW2 v3 reader to verify round-trip guest bytes."""
    blob = path.read_bytes()
    header = struct.unpack(">4sIQIIQIIQQIIQQQQII", blob[:104])
    meta = {
        "magic": header[0],
        "version": header[1],
        "cluster_bits": header[4],
        "size": header[5],
        "l1_size": header[7],
        "l1_table_offset": header[8],
        "refcount_table_offset": header[9],
        "refcount_table_clusters": header[10],
        "refcount_order": header[16],
        "header_length": header[17],
    }
    cluster_size = 1 << meta["cluster_bits"]
    l2_entries = cluster_size // 8
    virtual_size = meta["size"]
    num_vc = (virtual_size + cluster_size - 1) // cluster_size
    out = bytearray()
    for vc in range(num_vc):
        l1_idx = vc // l2_entries
        l2_idx = vc % l2_entries
        l1_entry = struct.unpack_from(">Q", blob, meta["l1_table_offset"] + l1_idx * 8)[0]
        l2_off = l1_entry & 0x00FFFFFFFFFFFE00
        if l2_off == 0:
            cluster_data = b"\x00" * cluster_size
        else:
            l2_entry = struct.unpack_from(">Q", blob, l2_off + l2_idx * 8)[0]
            data_off = l2_entry & 0x00FFFFFFFFFFFE00
            if data_off == 0:
                cluster_data = b"\x00" * cluster_size
            else:
                cluster_data = blob[data_off : data_off + cluster_size]
        out.extend(cluster_data)
    return meta, bytes(out[:virtual_size])


class TestGcpPackaging(unittest.TestCase):
    def test_deterministic_tar_gz_and_alignment(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src = root / "in.raw"
            raw_bytes = _make_sample_disk(src, size=10240)
            align = 65536  # 64 KiB in test mode for fast execution

            r1 = bci.build_cloud_image(
                input_path=src,
                provider="gcp",
                out_dir=root / "out1",
                name="ninelives-test",
                arch="x86_64",
                source_date_epoch=0,
                gcp_align_bytes=align,
            )
            r2 = bci.build_cloud_image(
                input_path=src,
                provider="gcp",
                out_dir=root / "out2",
                name="ninelives-test",
                arch="x86_64",
                source_date_epoch=0,
                gcp_align_bytes=align,
            )

            b1 = r1["artifact_path"].read_bytes()
            b2 = r2["artifact_path"].read_bytes()
            self.assertEqual(b1, b2, "two GCP builds must be byte-for-byte identical")
            self.assertEqual(
                r1["descriptor"]["artifact"]["sha256"],
                r2["descriptor"]["artifact"]["sha256"],
            )
            self.assertEqual(hashlib.sha256(b1).hexdigest(), r1["descriptor"]["artifact"]["sha256"])

            # Gzip header mtime bytes [4:8] must be zero for source_date_epoch=0.
            self.assertEqual(b1[4:8], b"\x00\x00\x00\x00")

            # Raw tar header must be GNU oldgnu ('ustar  \0') with single 'disk.raw' member.
            tar_bytes = gzip.decompress(b1)
            self.assertEqual(tar_bytes[257:265], b"ustar  \x00")

            with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
                members = tf.getmembers()
                self.assertEqual([m.name for m in members], ["disk.raw"])
                m = members[0]
                self.assertEqual(m.size, align)
                self.assertEqual(m.size % align, 0)
                self.assertEqual(m.mtime, 0)
                self.assertEqual(m.uid, 0)
                self.assertEqual(m.gid, 0)
                self.assertEqual(m.uname, "")
                self.assertEqual(m.gname, "")
                extracted = tf.extractfile(m).read()
                self.assertEqual(extracted[: len(raw_bytes)], raw_bytes)
                self.assertEqual(extracted[len(raw_bytes) :], b"\x00" * (align - len(raw_bytes)))

            desc = json.loads(r1["descriptor_path"].read_text(encoding="utf-8"))
            self.assertEqual(desc["provider"], "gcp")
            self.assertEqual(desc["gce_architecture"], "X86_64")
            features = [f["type"] for f in desc["gce_image"]["guestOsFeatures"]]
            self.assertIn("UEFI_COMPATIBLE", features)
            self.assertIn("GVNIC", features)
            self.assertIn("SEV_CAPABLE", features)
            self.assertFalse(desc["security"]["cloud_init"])
            self.assertTrue(desc["security"]["guest_imds_blocked"])

    def test_gcp_default_1gib_alignment_math(self) -> None:
        self.assertEqual(bci.GCP_ALIGN_BYTES, 1 << 30)
        self.assertEqual(bci.aligned_size(1, bci.GCP_ALIGN_BYTES), 1 << 30)
        self.assertEqual(bci.aligned_size(1 << 30, bci.GCP_ALIGN_BYTES), 1 << 30)
        self.assertEqual(bci.aligned_size((1 << 30) + 512, bci.GCP_ALIGN_BYTES), 2 << 30)

    def test_gcp_arm64_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src = root / "in.raw"
            _make_sample_disk(src, size=4096)
            res = bci.build_cloud_image(
                input_path=src,
                provider="gcp",
                out_dir=root / "out",
                name="NineLives_ARM64.v1",
                arch="aarch64",
                gcp_align_bytes=4096,
            )
            desc = res["descriptor"]
            self.assertEqual(desc["architecture"], "arm64")
            self.assertEqual(desc["gce_architecture"], "ARM64")
            self.assertEqual(desc["gce_image"]["architecture"], "ARM64")
            self.assertEqual(desc["gce_image"]["name"], "ninelives-arm64-v1")
            features = [f["type"] for f in desc["gce_image"]["guestOsFeatures"]]
            self.assertEqual(features, ["UEFI_COMPATIBLE", "GVNIC"])


class TestAzureVhdPackaging(unittest.TestCase):
    def test_vhd_footer_binary_layout_checksum_and_1mib_alignment(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src = root / "in.raw"
            # Intentionally not 1 MiB-aligned (1 MiB + 1536 bytes -> pads to 2 MiB).
            raw_bytes = _make_sample_disk(src, size=bci.MIB + 1536)

            r1 = bci.build_cloud_image(
                input_path=src,
                provider="azure",
                out_dir=root / "out1",
                name="ninelives-azure",
                arch="x86_64",
                source_date_epoch=0,
            )
            r2 = bci.build_cloud_image(
                input_path=src,
                provider="azure",
                out_dir=root / "out2",
                name="ninelives-azure",
                arch="x86_64",
                source_date_epoch=0,
            )

            vhd_bytes = r1["artifact_path"].read_bytes()
            self.assertEqual(vhd_bytes, r2["artifact_path"].read_bytes(), "Azure VHD must be deterministic")

            expected_disk = 2 * bci.MIB
            self.assertEqual(len(vhd_bytes), expected_disk + 512)
            self.assertEqual(vhd_bytes[: len(raw_bytes)], raw_bytes)
            self.assertEqual(vhd_bytes[len(raw_bytes) : expected_disk], b"\x00" * (expected_disk - len(raw_bytes)))

            footer = vhd_bytes[-512:]
            self.assertEqual(len(footer), 512)
            # Raw struct checks directly against Microsoft VHD v1.0 specification.
            self.assertEqual(footer[0:8], b"conectix")
            self.assertEqual(struct.unpack(">I", footer[8:12])[0], 0x00000002)
            self.assertEqual(struct.unpack(">I", footer[12:16])[0], 0x00010000)
            self.assertEqual(struct.unpack(">Q", footer[16:24])[0], 0xFFFFFFFFFFFFFFFF)
            self.assertEqual(footer[28:32], b"nliv")
            self.assertEqual(footer[36:40], b"Wi2k")
            self.assertEqual(struct.unpack(">Q", footer[40:48])[0], expected_disk)
            self.assertEqual(struct.unpack(">Q", footer[48:56])[0], expected_disk)
            self.assertEqual(struct.unpack(">I", footer[60:64])[0], 2)  # Fixed disk

            # Independent one's-complement checksum check.
            stored_cksum = struct.unpack(">I", footer[64:68])[0]
            computed_cksum = (~(sum(footer[:64]) + sum(footer[68:]))) & 0xFFFFFFFF
            self.assertEqual(stored_cksum, computed_cksum)

            parsed = bci.parse_vhd_footer(footer)
            self.assertTrue(parsed["checksum_valid"])
            self.assertTrue(parsed["reserved_zero"])
            self.assertEqual(parsed["saved_state"], 0)
            c, h, s = bci.vhd_chs(expected_disk)
            self.assertEqual((parsed["cylinders"], parsed["heads"], parsed["sectors_per_track"]), (c, h, s))
            self.assertGreater(c, 0)
            self.assertGreaterEqual(h, 4)
            self.assertIn(s, (17, 31, 63, 255))

            # Flipping any byte must invalidate checksum verification.
            tampered = bytearray(footer)
            tampered[0] ^= 0x01
            self.assertFalse(bci.parse_vhd_footer(bytes(tampered))["checksum_valid"])

            desc = json.loads(r1["descriptor_path"].read_text(encoding="utf-8"))
            self.assertEqual(desc["provider"], "azure")
            self.assertEqual(desc["azure_architecture"], "x64")
            self.assertEqual(desc["hyper_v_generation"], "V2")
            self.assertEqual(desc["artifact"]["virtual_disk_bytes"], expected_disk)
            self.assertEqual(desc["artifact"]["alignment_bytes"], bci.MIB)
            self.assertEqual(desc["artifact"]["size_bytes"], expected_disk + 512)
            self.assertEqual(desc["gallery_image_definition"]["hyperVGeneration"], "V2")

    def test_vhd_chs_across_size_regimes(self) -> None:
        # Small (< 16 MiB), medium (~500 MiB), large (~10 GiB), and max-capped (> 127 GiB)
        for disk_bytes in (bci.MIB, 128 * bci.MIB, 10 * bci.GIB, 200 * bci.GIB):
            c, h, s = bci.vhd_chs(disk_bytes)
            self.assertGreater(c, 0)
            self.assertLessEqual(c, 65535)
            self.assertGreaterEqual(h, 4)
            self.assertLessEqual(h, 16)
            self.assertIn(s, (17, 31, 63, 255))


class TestAwsPackaging(unittest.TestCase):
    def test_aws_x86_64_and_arm64_descriptors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src = root / "in.raw"
            raw_bytes = _make_sample_disk(src, size=8192)
            expected_sha = hashlib.sha256(raw_bytes).hexdigest()

            res_x64 = bci.build_cloud_image(
                input_path=src,
                provider="aws",
                out_dir=root / "x64",
                name="ninelives-x86-64",
                arch="x86_64",
                boot_mode="uefi",
            )
            desc_x64 = json.loads(res_x64["descriptor_path"].read_text(encoding="utf-8"))
            self.assertEqual(desc_x64["provider"], "aws")
            self.assertEqual(desc_x64["architecture"], "x86_64")
            self.assertEqual(desc_x64["artifact"]["sha256"], expected_sha)
            reg_x64 = desc_x64["register_image"]
            self.assertEqual(reg_x64["Architecture"], "x86_64")
            self.assertTrue(reg_x64["EnaSupport"])
            self.assertEqual(reg_x64["ImdsSupport"], "v2.0")
            self.assertEqual(reg_x64["BootMode"], "uefi")
            self.assertEqual(reg_x64["TpmSupport"], "v2.0")
            self.assertEqual(desc_x64["import_image"]["BootMode"], "uefi")
            self.assertEqual(desc_x64["security"]["join_config_partition"]["type_guid"], bci.CONFIG_PARTITION_TYPE_GUID)

            res_arm = bci.build_cloud_image(
                input_path=src,
                provider="aws",
                out_dir=root / "arm64",
                name="ninelives-arm64",
                arch="arm64",
                boot_mode="uefi-preferred",
            )
            desc_arm = json.loads(res_arm["descriptor_path"].read_text(encoding="utf-8"))
            reg_arm = desc_arm["register_image"]
            self.assertEqual(reg_arm["Architecture"], "arm64")
            self.assertTrue(reg_arm["EnaSupport"])
            self.assertEqual(reg_arm["ImdsSupport"], "v2.0")
            self.assertEqual(reg_arm["BootMode"], "uefi-preferred")
            self.assertNotIn("TpmSupport", reg_arm)


class TestGenericAndQcow2Packaging(unittest.TestCase):
    def test_generic_raw_deterministic_and_lossless(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src = root / "in.raw"
            raw_bytes = _make_sample_disk(src, size=16384)
            r1 = bci.build_cloud_image(
                input_path=src, provider="generic-raw", out_dir=root / "o1", name="nl-hetzner", arch="x86_64"
            )
            r2 = bci.build_cloud_image(
                input_path=src, provider="generic-raw", out_dir=root / "o2", name="nl-hetzner", arch="x86_64"
            )
            gz1 = r1["artifact_path"].read_bytes()
            self.assertEqual(gz1, r2["artifact_path"].read_bytes())
            self.assertEqual(gzip.decompress(gz1), raw_bytes)
            self.assertIn("hetzner", r1["descriptor"]["recommended_targets"])
            self.assertIn("digitalocean", r1["descriptor"]["recommended_targets"])

    def test_qcow2_v3_deterministic_sparse_and_lossless(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src = root / "sparse.raw"
            # 10 clusters (640 KiB): only cluster 0 and cluster 7 are non-zero.
            buf = bytearray(10 * bci.QCOW2_CLUSTER_SIZE)
            buf[0:64] = b"CLUSTER-0-HEADER" * 4
            buf[7 * bci.QCOW2_CLUSTER_SIZE : 7 * bci.QCOW2_CLUSTER_SIZE + 32] = b"CLUSTER-7-PAYLOAD-DATA-123456789"
            src.write_bytes(bytes(buf))

            r1 = bci.build_cloud_image(
                input_path=src, provider="qcow2", out_dir=root / "o1", name="nl-kvm", arch="x86_64"
            )
            r2 = bci.build_cloud_image(
                input_path=src, provider="qcow2", out_dir=root / "o2", name="nl-kvm", arch="x86_64"
            )
            q1 = r1["artifact_path"].read_bytes()
            self.assertEqual(q1, r2["artifact_path"].read_bytes(), "QCOW2 output must be deterministic")

            meta, reconstructed = _read_qcow2_v3(r1["artifact_path"])
            self.assertEqual(meta["magic"], b"QFI\xfb")
            self.assertEqual(meta["version"], 3)
            self.assertEqual(meta["size"], len(buf))
            self.assertEqual(reconstructed, bytes(buf))
            # Only 2 non-zero data clusters allocated out of 10 virtual clusters.
            self.assertEqual(r1["descriptor"]["artifact"]["allocated_data_clusters"], 2)
            self.assertLess(len(q1), len(buf))


class TestValidationAndCli(unittest.TestCase):
    def test_rejects_missing_and_invalid_input(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            with self.assertRaises(FileNotFoundError):
                bci.build_cloud_image(
                    input_path=root / "does-not-exist.raw",
                    provider="aws",
                    out_dir=root / "out",
                    name="nl-img",
                )
            empty = root / "empty.raw"
            empty.write_bytes(b"")
            with self.assertRaises(ValueError):
                bci.build_cloud_image(input_path=empty, provider="aws", out_dir=root / "out", name="nl-img")
            with self.assertRaises(ValueError):
                bci.build_cloud_image(input_path=root, provider="aws", out_dir=root / "out", name="nl-img")

    def test_rejects_unknown_provider_invalid_arch_and_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src = root / "in.raw"
            _make_sample_disk(src, size=4096)

            with self.assertRaises(ValueError):
                bci.build_cloud_image(input_path=src, provider="oracle-unknown", out_dir=root / "out", name="nl-img")
            with self.assertRaises(ValueError):
                bci.build_cloud_image(input_path=src, provider="aws", out_dir=root / "out", name="nl-img", arch="i386")
            with self.assertRaises(ValueError):
                bci.build_cloud_image(
                    input_path=src, provider="aws", out_dir=root / "out", name="nl-img", boot_mode="legacy-bios"
                )

            for bad_name in ("../escape", "sub/name", "a\\b", "..", ".hidden", "bad..name", "", "has space"):
                with self.subTest(bad_name=bad_name):
                    with self.assertRaises(ValueError):
                        bci.build_cloud_image(input_path=src, provider="aws", out_dir=root / "out", name=bad_name)

            with self.assertRaises(ValueError):
                bci.build_cloud_image(
                    input_path=src, provider="azure", out_dir=root / "out", name="nl-img", azure_align_bytes=4096
                )
            with self.assertRaises(ValueError):
                bci.build_cloud_image(
                    input_path=src, provider="gcp", out_dir=root / "out", name="nl-img", source_date_epoch=-1
                )

    def test_cli_success_and_failure_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src = root / "in.raw"
            _make_sample_disk(src, size=4096)

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = bci.main(
                    [
                        "--input",
                        str(src),
                        "--provider",
                        "aws",
                        "--arch",
                        "x86_64",
                        "--name",
                        "cli-test",
                        "--out",
                        str(root / "out"),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("packaged aws (x86_64): cli-test.raw", stdout.getvalue())
            sums = (root / "out" / "cli-test.aws.sha256").read_text(encoding="ascii")
            self.assertIn("cli-test.raw", sums)
            self.assertIn("cli-test.aws.json", sums)

            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc_bad = bci.main(
                    [
                        "--input",
                        str(src),
                        "--provider",
                        "bogus",
                        "--name",
                        "cli-test",
                        "--out",
                        str(root / "out"),
                    ]
                )
            self.assertEqual(rc_bad, 1)
            self.assertIn("unknown provider", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
