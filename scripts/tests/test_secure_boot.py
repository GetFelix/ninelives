"""Unit and CLI tests for scripts/secure_boot.py (#9, S13)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import io
import json
import os
import pathlib
import shutil
import stat
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import secure_boot as sb  # noqa: E402


def build_synthetic_pe32_plus_uki(
    sections: list[tuple[str, bytes]],
    *,
    pe32: bool = False,
) -> bytes:
    """Build a minimal valid PE32 or PE32+ UKI image suitable for Authenticode signing."""
    pe_off = 0x80
    opt_size = 224 if pe32 else 240
    sec_table_off = pe_off + 24 + opt_size
    sec_table_end = sec_table_off + len(sections) * 40
    size_of_headers = (sec_table_end + 511) & ~511

    img = bytearray(size_of_headers)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, pe_off)
    img[pe_off : pe_off + 4] = b"PE\0\0"
    machine = 0x014C if pe32 else 0x8664
    struct.pack_into("<HHIIIHH", img, pe_off + 4, machine, len(sections), 0, 0, 0, opt_size, 0x0022)

    opt_off = pe_off + 24
    magic = sb.PE32_MAGIC if pe32 else sb.PE32_PLUS_MAGIC
    struct.pack_into("<H", img, opt_off, magic)
    struct.pack_into("<I", img, opt_off + 60, size_of_headers)
    num_rva_off = opt_off + (92 if pe32 else 108)
    struct.pack_into("<I", img, num_rva_off, 16)

    rva = 0x1000
    for idx, (name, body) in enumerate(sections):
        raw_ptr = len(img)
        raw_size = max(512, (len(body) + 511) & ~511)
        img.extend(body)
        img.extend(b"\x00" * (raw_size - len(body)))

        sh = sec_table_off + idx * 40
        img[sh : sh + 8] = name.encode("ascii").ljust(8, b"\x00")[:8]
        struct.pack_into("<IIII", img, sh + 8, len(body), rva, raw_size, raw_ptr)
        rva += (raw_size + 0xFFF) & ~0xFFF

    return bytes(img)


def run_cli(*args: str) -> tuple[int, str, str]:
    out_buf, err_buf = io.StringIO(), io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = sb.main(list(args))
    return rc, out_buf.getvalue(), err_buf.getvalue()


class TestPeAuthenticode(unittest.TestCase):
    def test_authenticode_digest_ignores_checksum_and_cert_table_but_detects_tampering(self):
        roothash = hashlib.sha256(b"ninelives-root").hexdigest()
        cmdline = f"ro lockdown=confidentiality module.sig_enforce=1 verity.root_hash={roothash}".encode()
        unsigned = build_synthetic_pe32_plus_uki([(".linux", b"kernel-v1-bytes"), (".cmdline", cmdline)])

        d_unsigned = sb.pe_authenticode_sha256(unsigned)
        self.assertEqual(len(d_unsigned), 32)

        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            sb.generate_tier_key(p, "db", "NineLives Test db", algorithm="ecdsa-p256", days=30)
            in_uki = p / "unsigned.efi"
            out_uki = p / "signed.efi"
            in_uki.write_bytes(unsigned)
            meta = sb.sign_uki(in_uki, out_uki, p / "db.key", p / "db.crt", tool="python")
            self.assertEqual(meta["authenticode_sha256"], d_unsigned.hex())

            signed_bytes = bytearray(out_uki.read_bytes())
            self.assertEqual(sb.pe_authenticode_sha256(bytes(signed_bytes)), d_unsigned)

            # Mutating PE CheckSum (opt_off + 64 = 0x80 + 24 + 64 = 0xD8) does NOT alter digest.
            info = sb.parse_pe_image(bytes(signed_bytes))
            struct.pack_into("<I", signed_bytes, info.checksum_offset, 0xCAFEBABE)
            self.assertEqual(sb.pe_authenticode_sha256(bytes(signed_bytes)), d_unsigned)

            # Mutating a byte inside the appended Certificate Table does NOT alter digest.
            signed_bytes[info.cert_table_offset + 12] ^= 0xFF
            self.assertEqual(sb.pe_authenticode_sha256(bytes(signed_bytes)), d_unsigned)

            # Flipping a byte inside the .linux section DOES alter the Authenticode digest!
            linux_sec = next(s for s in info.sections if s.name == ".linux")
            signed_bytes[linux_sec.raw_ptr] ^= 0x01
            self.assertNotEqual(sb.pe_authenticode_sha256(bytes(signed_bytes)), d_unsigned)

    def test_pe32_variant_and_malformed_pe_rejected(self):
        pe32_img = build_synthetic_pe32_plus_uki([(".linux", b"x86-kernel")], pe32=True)
        info = sb.parse_pe_image(pe32_img)
        self.assertFalse(info.is_pe32_plus)
        self.assertEqual(len(sb.pe_authenticode_sha256(pe32_img)), 32)

        with self.assertRaises(sb.SecureBootError):
            sb.parse_pe_image(b"not-a-pe")

        bad_sig = bytearray(pe32_img)
        bad_sig[0x80:0x84] = b"BAD!"
        with self.assertRaises(sb.SecureBootError):
            sb.parse_pe_image(bytes(bad_sig))

        dup = build_synthetic_pe32_plus_uki([(".cmdline", b"ro"), (".cmdline", b"rw")])
        with self.assertRaises(sb.SecureBootError):
            sb.parse_pe_image(dup)


class TestEslAndAuthVars(unittest.TestCase):
    def test_esl_x509_and_sha256_binary_layout_and_roundtrip(self):
        owner = sb.DEFAULT_OWNER_GUID
        fake_der = b"\x30\x82\x00\x10" + b"\xaa" * 16
        esl_x509 = sb.build_esl_x509(fake_der, owner)
        # Header = 28 bytes, entry = 16 (owner) + len(fake_der)
        self.assertEqual(len(esl_x509), 28 + 16 + len(fake_der))
        parsed = sb.parse_esl(esl_x509)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].signature_type, sb.EFI_CERT_X509_GUID)
        self.assertEqual(parsed[0].entries[0].owner_guid, owner)
        self.assertEqual(parsed[0].entries[0].data, fake_der)

        d1 = hashlib.sha256(b"bad-uki-1").digest()
        d2 = hashlib.sha256(b"bad-uki-2").digest()
        esl_sha = sb.build_esl_sha256([d1, d2], owner)
        self.assertEqual(len(esl_sha), 28 + 2 * 48)
        parsed_sha = sb.parse_esl(esl_sha)
        self.assertEqual(parsed_sha[0].signature_type, sb.EFI_CERT_SHA256_GUID)
        self.assertEqual([e.data for e in parsed_sha[0].entries], [d1, d2])

        # Concatenated ESL lists parse cleanly.
        both = sb.parse_esl(esl_x509 + esl_sha)
        self.assertEqual(len(both), 2)

        # Truncated ESL fails closed.
        with self.assertRaises(sb.SecureBootError):
            sb.parse_esl(esl_sha[:-3])

    def test_auth_var_signing_and_verification(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            ts = datetime(2027, 1, 2, 12, 0, 0, tzinfo=timezone.utc)
            manifest = sb.generate_key_hierarchy(p, algorithm="ecdsa-p256", timestamp=ts)
            self.assertFalse(manifest["microsoft_uefi_ca_enrolled"])

            # Private keys must be 0600.
            for tier in ("PK", "KEK", "db"):
                mode = stat.S_IMODE(os.stat(p / f"{tier}.key").st_mode)
                self.assertEqual(mode, 0o600)

            # PK signs PK and KEK; KEK signs db.
            pk_parsed = sb.verify_auth_var((p / "PK.auth").read_bytes(), "PK", p / "PK.crt")
            self.assertEqual(pk_parsed.timestamp, ts)
            sb.verify_auth_var((p / "KEK.auth").read_bytes(), "KEK", p / "PK.crt")
            sb.verify_auth_var((p / "db.auth").read_bytes(), "db", p / "KEK.crt")

            # Verifying db.auth against PK.crt (wrong signer) must fail!
            with self.assertRaises(sb.SecureBootError):
                sb.verify_auth_var((p / "db.auth").read_bytes(), "db", p / "PK.crt")

            # Tampering a payload byte in db.auth must fail!
            tampered = bytearray((p / "db.auth").read_bytes())
            tampered[-1] ^= 0x01
            with self.assertRaises(sb.SecureBootError):
                sb.verify_auth_var(bytes(tampered), "db", p / "KEK.crt")


class TestCmdlineHardening(unittest.TestCase):
    def test_accepts_verity_root_hash_and_dm_mod_create(self):
        rh = hashlib.sha256(b"root-fs-v1").hexdigest()
        res1 = sb.check_uki_cmdline(
            f"ro lockdown=confidentiality module.sig_enforce=1 verity.root_hash={rh}",
            expected_roothash=rh,
        )
        self.assertTrue(res1["ok"])
        self.assertEqual(res1["verity_root_hash"], rh)

        salt = "aa" * 16
        dm_line = (
            "init=/usr/lib/ninelives/init ro lockdown=confidentiality module.sig_enforce=1 "
            f'dm-mod.create="root,,,ro,0 8192 verity 1 /dev/vda2 /dev/vda3 4096 4096 1024 0 sha256 {rh} {salt} 1 panic_on_corruption"'
        )
        res2 = sb.check_uki_cmdline(dm_line, expected_roothash=rh)
        self.assertEqual(res2["verity_root_hash"], rh)

    def test_rejects_missing_flags_mismatch_and_weakening_options(self):
        rh = hashlib.sha256(b"root-fs-v2").hexdigest()
        other = hashlib.sha256(b"other-root").hexdigest()

        bad_lines = [
            f"lockdown=confidentiality module.sig_enforce=1 verity.root_hash={rh}",  # missing ro
            f"ro module.sig_enforce=1 verity.root_hash={rh}",  # missing lockdown=confidentiality
            f"ro lockdown=confidentiality verity.root_hash={rh}",  # missing module.sig_enforce=1
            "ro lockdown=confidentiality module.sig_enforce=1",  # missing dm-verity
            f"ro lockdown=confidentiality module.sig_enforce=1 verity.root_hash={'0' * 64}",  # zero hash
            f"ro rw lockdown=confidentiality module.sig_enforce=1 verity.root_hash={rh}",  # rw forbidden
            f"ro mitigations=off lockdown=confidentiality module.sig_enforce=1 verity.root_hash={rh}",
            f"ro nokaslr lockdown=confidentiality module.sig_enforce=1 verity.root_hash={rh}",
            f"ro lockdown=confidentiality module.sig_enforce=1 init=/bin/sh verity.root_hash={rh}",
        ]
        for line in bad_lines:
            with self.assertRaises(sb.SecureBootError, msg=f"expected failure for {line!r}"):
                sb.check_uki_cmdline(line)

        with self.assertRaises(sb.SecureBootError):
            sb.check_uki_cmdline(
                f"ro lockdown=confidentiality module.sig_enforce=1 verity.root_hash={rh}",
                expected_roothash=other,
            )


class TestEndToEndCli(unittest.TestCase):
    def test_full_cli_lifecycle_sign_verify_revoke_and_enroll(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            keys_dir = p / "keys"
            bundle_dir = p / "enroll"
            roothash = hashlib.sha256(b"e2e-root-image").hexdigest()
            cmdline = (
                f"init=/usr/lib/ninelives/init ro lockdown=confidentiality "
                f"module.sig_enforce=1 verity.root_hash={roothash}"
            ).encode("ascii")

            unsigned_uki = p / "ninelives-unsigned.efi"
            signed_uki = p / "ninelives-signed.efi"
            unsigned_uki.write_bytes(
                build_synthetic_pe32_plus_uki([(".linux", b"linux-kernel-payload"), (".cmdline", cmdline)])
            )

            # 1. keygen (ecdsa-p256 for fast CI run)
            rc, stdout, stderr = run_cli(
                "keygen",
                "--out-dir",
                str(keys_dir),
                "--algorithm",
                "ecdsa-p256",
                "--timestamp",
                "2027-01-02T12:00:00Z",
            )
            self.assertEqual(rc, 0, stderr)
            kg = json.loads(stdout)
            self.assertFalse(kg["microsoft_uefi_ca_enrolled"])

            # 2. make-esl standalone
            rc, stdout, stderr = run_cli(
                "make-esl",
                "--cert",
                str(keys_dir / "db.crt"),
                "--out",
                str(p / "custom-db.esl"),
                "--auth-out",
                str(p / "custom-db.auth"),
                "--var-name",
                "db",
                "--signer-key",
                str(keys_dir / "KEK.key"),
                "--signer-cert",
                str(keys_dir / "KEK.crt"),
            )
            self.assertEqual(rc, 0, stderr)
            self.assertEqual(json.loads(stdout)["signature_type"], sb.EFI_CERT_X509_GUID)

            # 3. sign-uki
            rc, stdout, stderr = run_cli(
                "sign-uki",
                "--uki",
                str(unsigned_uki),
                "--key",
                str(keys_dir / "db.key"),
                "--cert",
                str(keys_dir / "db.crt"),
                "--out",
                str(signed_uki),
                "--tool",
                "python",
            )
            self.assertEqual(rc, 0, stderr)
            sign_info = json.loads(stdout)

            # 4. verify-uki with db.crt + cmdline + expected roothash succeeds.
            rc, stdout, stderr = run_cli(
                "verify-uki",
                "--uki",
                str(signed_uki),
                "--cert",
                str(keys_dir / "db.crt"),
                "--tool",
                "python",
                "--check-cmdline",
                "--expected-roothash",
                roothash,
            )
            self.assertEqual(rc, 0, stderr)
            ver = json.loads(stdout)
            self.assertTrue(ver["verified"])
            self.assertEqual(ver["authenticode_sha256"], sign_info["authenticode_sha256"])

            # 5. verify-uki fails with wrong cert (KEK.crt) or tampered image.
            rc, _, stderr = run_cli(
                "verify-uki",
                "--uki",
                str(signed_uki),
                "--cert",
                str(keys_dir / "KEK.crt"),
                "--tool",
                "python",
            )
            self.assertNotEqual(rc, 0)

            tampered_uki = p / "tampered.efi"
            tb = bytearray(signed_uki.read_bytes())
            tb[0x400] ^= 0xFF
            tampered_uki.write_bytes(bytes(tb))
            rc, _, stderr = run_cli(
                "verify-uki",
                "--uki",
                str(tampered_uki),
                "--cert",
                str(keys_dir / "db.crt"),
                "--tool",
                "python",
            )
            self.assertNotEqual(rc, 0)
            self.assertIn("digest mismatch", stderr)

            # 6. check-cmdline directly on signed UKI.
            rc, stdout, stderr = run_cli(
                "check-cmdline",
                "--uki",
                str(signed_uki),
                "--expected-roothash",
                roothash,
            )
            self.assertEqual(rc, 0, stderr)
            self.assertTrue(json.loads(stdout)["ok"])

            # 7. dbx-revoke UKI -> verify-uki refuses it via .esl, .auth, and .json!
            dbx_esl = p / "dbx.esl"
            dbx_auth = p / "dbx.auth"
            dbx_json = p / "dbx.json"
            rc, stdout, stderr = run_cli(
                "dbx-revoke",
                "--uki",
                str(signed_uki),
                "--out-esl",
                str(dbx_esl),
                "--out-auth",
                str(dbx_auth),
                "--out-json",
                str(dbx_json),
                "--kek-key",
                str(keys_dir / "KEK.key"),
                "--kek-cert",
                str(keys_dir / "KEK.crt"),
            )
            self.assertEqual(rc, 0, stderr)
            self.assertIn(sign_info["authenticode_sha256"], json.loads(stdout)["revoked_sha256"])
            sb.verify_auth_var(dbx_auth.read_bytes(), "dbx", keys_dir / "KEK.crt", append=True)

            for dbx_file in (dbx_esl, dbx_auth, dbx_json):
                rc, _, stderr = run_cli(
                    "verify-uki",
                    "--uki",
                    str(signed_uki),
                    "--cert",
                    str(keys_dir / "db.crt"),
                    "--dbx",
                    str(dbx_file),
                    "--tool",
                    "python",
                )
                self.assertNotEqual(rc, 0, f"expected dbx rejection for {dbx_file.name}")
                self.assertIn("revoked by dbx", stderr)

            # 8. enroll-bundle produces PK/KEK/db/dbx artifacts & enroll.nsh (no Microsoft CA).
            rc, stdout, stderr = run_cli(
                "enroll-bundle",
                "--keys-dir",
                str(keys_dir),
                "--out-dir",
                str(bundle_dir),
                "--dbx",
                str(dbx_esl),
            )
            self.assertEqual(rc, 0, stderr)
            eb = json.loads(stdout)
            self.assertFalse(eb["microsoft_uefi_ca_enrolled"])
            self.assertEqual(eb["enrollment_order"], ["db", "KEK", "dbx", "PK"])
            self.assertTrue((bundle_dir / "enroll.nsh").exists())
            self.assertTrue((bundle_dir / "enrollment-manifest.json").exists())
            self.assertNotIn("--add-microsoft", eb["virt_fw_vars_command"])

    @unittest.skipUnless(
        shutil.which("sbsign") and shutil.which("sbverify"),
        "sbsign/sbverify not installed in this environment",
    )
    def test_sbsign_and_sbverify_interop(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            sb.generate_tier_key(p, "db", "NineLives sbsign db", algorithm="rsa4096", days=30)
            in_uki = p / "in.efi"
            out_uki = p / "out.efi"
            in_uki.write_bytes(build_synthetic_pe32_plus_uki([(".linux", b"kernel-sbsign-test")]))
            sb.sign_uki(in_uki, out_uki, p / "db.key", p / "db.crt", tool="sbsign")
            res = sb.verify_uki(out_uki, cert_path=p / "db.crt", tool="sbverify")
            self.assertEqual(res["verifier"], "sbverify")
            self.assertTrue(res["verified"])


if __name__ == "__main__":
    unittest.main()
