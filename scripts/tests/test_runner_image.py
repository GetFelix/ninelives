"""Unit tests for scripts/runner_image.py and its CI verification (#508)."""
import hashlib
import pathlib
import re
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import runner_image as ri  # noqa: E402


def parse_newc_entries(archive: bytes) -> list[tuple[str, int, bytes]]:
    """Parse an SVR4 newc cpio archive into (name, mode, body) tuples."""
    entries: list[tuple[str, int, bytes]] = []
    pos = 0
    while pos < len(archive):
        assert archive[pos:pos + 6] == b"070701", f"bad cpio magic at {pos}"
        hdr = archive[pos:pos + 110].decode("ascii")
        mode = int(hdr[14:22], 16)
        filesize = int(hdr[54:62], 16)
        namesize = int(hdr[94:102], 16)
        name_start = pos + 110
        name = archive[name_start:name_start + namesize - 1].decode("utf-8")
        body_start = (name_start + namesize + 3) & ~3
        body = archive[body_start:body_start + filesize]
        pos = (body_start + filesize + 3) & ~3
        if name == "TRAILER!!!":
            break
        entries.append((name, mode, body))
    return entries


class Initramfs(unittest.TestCase):
    def test_deterministic_and_aligned_with_expected_layout(self):
        a = ri.build_initramfs(b"\x7fELFrunner", b"\x7fELFmke2fs")
        b = ri.build_initramfs(b"\x7fELFrunner", b"\x7fELFmke2fs")
        self.assertEqual(a, b)
        self.assertEqual(len(a) % 512, 0)
        entries = dict((name, (mode, body)) for name, mode, body in parse_newc_entries(a))
        for d in ("dev", "etc", "proc", "run", "sbin", "sys"):
            self.assertEqual(entries[d][0] & 0o170000, 0o040000, d)
        self.assertEqual(entries["init"], (0o100755, b"\x7fELFrunner"))
        self.assertEqual(entries["sbin/mke2fs"], (0o100755, b"\x7fELFmke2fs"))

    def test_extra_shared_libs_are_sorted_and_included(self):
        archive = ri.build_initramfs(
            b"\x7fELFrunner",
            extra_entries=[
                ("lib/x86_64-linux-gnu/libc.so.6", 0o100755, b"LIBC"),
                ("lib", 0o040755, b""),
                ("lib/x86_64-linux-gnu", 0o040755, b""),
            ],
        )
        parsed = parse_newc_entries(archive)
        names = [name for name, _, _ in parsed]
        self.assertEqual(names, sorted(names))
        entries = dict((name, (mode, body)) for name, mode, body in parsed)
        self.assertEqual(entries["lib"][0], 0o040755)
        self.assertEqual(entries["lib/x86_64-linux-gnu"][0], 0o040755)
        self.assertEqual(entries["lib/x86_64-linux-gnu/libc.so.6"], (0o100755, b"LIBC"))

    def test_cmdline_and_sbat_harden_guest_kernel(self):
        for arch, console in (("x86_64", "ttyS0"), ("aarch64", "ttyAMA0")):
            cmd = ri.guest_cmdline(arch)
            self.assertIn("rdinit=/init", cmd)
            self.assertIn(f"console={console}", cmd)
            self.assertIn("panic=5", cmd)
            self.assertIn("init_on_alloc=1", cmd)
            self.assertIn("init_on_free=1", cmd)
            self.assertIn("slab_nomerge", cmd)
        self.assertIn("ninelives-runner,1,NineLives App Runner,nl-runner", ri.SBAT)
        rel = ri.os_release("0123456789abcdef0123456789abcdef01234567")
        self.assertIn("ID=ninelives-runner", rel)
        self.assertIn("BUILD_ID=0123456789ab", rel)


class BuildAndWorkflow(unittest.TestCase):
    def test_build_image_writes_raw_efi_and_verifiable_sha256(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            runner = root / "nl-runner"
            kernel = root / "bzImage"
            out = root / "out"
            runner.write_bytes(b"\x7fELFrunner")
            kernel.write_bytes(b"KERNEL")

            def fake_run(cmd: list[str], env=None) -> None:
                if cmd[0] == "ukify":
                    out_arg = next(a for a in cmd if a.startswith("--output="))
                    pathlib.Path(out_arg.split("=", 1)[1]).write_bytes(b"MZ-UKI-BYTES")
                elif cmd[0] == "systemd-repart":
                    pathlib.Path(cmd[-1]).write_bytes(b"GPT-DISK-BYTES")
                else:
                    raise AssertionError(f"unexpected command: {cmd}")

            with mock.patch.object(ri, "run", side_effect=fake_run) as mocked:
                raw_path = ri.build_image(
                    runner_path=runner,
                    kernel_path=kernel,
                    arch="x86_64",
                    commit="abcdef0123456789",
                    source_date_epoch=1700000000,
                    out_dir=out,
                )
            self.assertEqual(mocked.call_count, 2)
            self.assertEqual(raw_path, out / "nl-runner-x86_64.raw")
            self.assertTrue((out / "nl-runner-x86_64.efi").is_file())
            expected_digest = hashlib.sha256(b"GPT-DISK-BYTES").hexdigest()
            self.assertEqual(
                (out / "nl-runner-x86_64.sha256").read_text(encoding="utf-8"),
                f"{expected_digest}  nl-runner-x86_64.raw\n",
            )

    def test_unsupported_arch_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            with self.assertRaises(ValueError):
                ri.build_image(p / "r", p / "k", "riscv64", "deadbeef", 1700000000, p / "out")

    def test_ci_builds_and_verifies_runner_images_for_both_arches(self):
        ci = (SCRIPTS.parent / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for job, arch in (("image-runner", "x86_64"), ("image-runner-aarch64", "aarch64")):
            m = re.search(rf"^  {re.escape(job)}:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)", ci, re.M | re.S)
            self.assertIsNotNone(m, job)
            body = m.group(1)
            self.assertIn("scripts/runner_image.py --self-test", body, job)
            self.assertIn(f"sha256sum -c nl-runner-{arch}.sha256", body, job)
            self.assertIn(f"name: image-runner-{arch}", body, job)


if __name__ == "__main__":
    unittest.main()
