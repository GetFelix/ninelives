"""The guest boot test's pin checks and console verdict (#329)."""
import os
import pathlib
import sys
import tempfile
import tomllib
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
REPO = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))
import guest_boot as gb  # noqa: E402

INDEX = "https://cloud.debian.org/images/cloud/trixie"
BUILD = "20261201-1234"
NAME = f"debian-13-genericcloud-amd64-{BUILD}.qcow2"
DIGEST = "ab" * 64


def pin(**over):
    p = {"index": INDEX, "name": "debian-13-genericcloud-amd64",
         "url": f"{INDEX}/{BUILD}/{NAME}", "sums": f"{INDEX}/{BUILD}/SHA512SUMS", "sha512": DIGEST}
    p.update(over)
    return p


# A console as a passing boot prints it, cut down.
CONSOLE = f"""\
[    0.000000] Linux version 6.12.0-1-cloud-amd64
ci-info: +++++++++++++++++++++++++++++++++++Net device info++++++++++++++++++++++++++++++++++++
ci-info: | Device |  Up  |   Address   |      Mask     | Scope  |     Hw-Address    |
ci-info: |  nic0  | True |  10.0.2.15  | 255.255.255.0 | global | 52:54:00:12:34:56 |
ci-info: |   lo   | True |  127.0.0.1  |   255.0.0.0   |  host  |         .         |
\x1b[0m[   12.1] cloud-init[512]: ci-info: +++++++Authorized keys from /home/nl/.ssh/authorized_keys for user nl++++++++
cloud-init[512]: ci-info: | Keytype | Fingerprint (sha256) | Options | Comment |
cloud-init[512]: ci-info: | ssh-ed25519 | {gb.key_fingerprint(gb.KEY_BLOB)} | - | nl-guest-boot-test |
\r
Debian GNU/Linux 13 nl-guest-boot ttyS0\r
\r
nl-guest-boot login: \r
[   15.3] cloud-init[640]: Cloud-init v. 25.1.4 finished at Tue, 01 Dec 2026 12:00:00 +0000. Datasource DataSourceNoCloud [seed=/dev/vdb].  Up 15.30 seconds
"""


class Sums(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(gb.parse_sums(f"{DIGEST}  {NAME}\n\n{'cd' * 64}  other.raw\n"),
                         {NAME: DIGEST, "other.raw": "cd" * 64})

    def test_refused(self):
        for bad in (f"{DIGEST}\n", f"{DIGEST[:-2]}  {NAME}\n", f"{DIGEST}  a b\n",
                    f"{DIGEST}  {NAME}\n{'cd' * 64}  {NAME}\n", f"{DIGEST.upper()}  {NAME}\n"):
            with self.assertRaises(ValueError, msg=bad):
                gb.parse_sums(bad)


class DriverArgs(unittest.TestCase):
    LINES = ["-machine", "q35,accel=kvm,kernel-irqchip=split,smm=off,pflash1=fw-vars", "-cpu", "host",
             "-blockdev", "driver=raw,node-name=disk0,file=disk0-file,read-only=off",
             "-device", "ide-hd,bus=ide.0,drive=disk0", "-netdev", "tap,id=nic0,fd=6"]

    def test_only_what_the_machine_lacks_changes(self):
        got, uefi = gb.driver_args(self.LINES, "kvm")
        self.assertTrue(uefi)
        self.assertEqual({i for i, (a, b) in enumerate(zip(self.LINES, got)) if a != b}, {5, 9})
        self.assertEqual(got[5], "driver=qcow2,node-name=disk0,file=disk0-file,read-only=off")
        self.assertEqual(got[9], "user,id=nic0")
        got, _ = gb.driver_args(self.LINES, "tcg")
        self.assertEqual(got[1], "q35,accel=tcg,smm=off,pflash1=fw-vars")
        self.assertEqual(got[3], "max")
        self.assertFalse(gb.driver_args([l.replace(",pflash1=fw-vars", "") for l in self.LINES], "tcg")[1])

    def test_a_driver_that_changed_is_refused(self):
        for i in (1, 3, 5, 9):
            with self.assertRaises(ValueError, msg=self.LINES[i]):
                gb.driver_args([l for j, l in enumerate(self.LINES) if j != i], "tcg")
        with self.assertRaises(ValueError):
            gb.driver_args(self.LINES + ["tap,id=nic0,fd=7"], "kvm")


class Spawn(unittest.TestCase):
    def test_the_fds_are_where_the_pool_puts_them(self):
        """The first on 0 and the rest from 3, whatever numbers they had."""
        with tempfile.TemporaryDirectory() as d:
            fds = []
            for n in range(4):
                path = pathlib.Path(d) / str(n)
                path.write_text(str(n))
                fds.append(os.open(path, os.O_RDONLY))
            code = ("import os; print([os.read(n, 9).decode() for n in (0, 3, 4, 5)], "
                    "os.path.exists('/proc/self/fd/100'))")
            with open(pathlib.Path(d) / "out", "w+") as out:
                saved = os.dup(1)
                os.dup2(out.fileno(), 1)
                try:
                    # In an order that would overwrite some, were they moved one by one.
                    self.assertEqual(gb.spawn([sys.executable, "-I", "-c", code], fds[::-1]).wait(), 0)
                finally:
                    os.dup2(saved, 1)
                    os.close(saved)
                    for fd in fds:
                        os.close(fd)
                out.seek(0)
                self.assertEqual(out.read(), "['3', '2', '1', '0'] False\n")


class Pins(unittest.TestCase):
    def test_a_pin(self):
        self.assertEqual(gb.pin_errors(pin()), [])

    def test_refused(self):
        cases = {
            "index": pin(index="http://cloud.debian.org/images/cloud/trixie"),
            "url": pin(url=f"{INDEX}/latest/{NAME}"),
            "url ": pin(url=f"https://example.com/{BUILD}/{NAME}"),
            "url  ": pin(url=f"{INDEX}/{BUILD}/sub/{NAME}"),
            "url   ": pin(url=f"{INDEX}/{BUILD}/debian-13-genericcloud-amd64-20261101-0001.qcow2"),
            "sums": pin(sums=f"{INDEX}/20261101-0001/SHA512SUMS"),
            "sha512": pin(sha512="AB" * 64),
        }
        for want, p in cases.items():
            errors = gb.pin_errors(p)
            self.assertTrue(any(e.startswith(want.strip() + ":") for e in errors), (want, errors))

    def test_newest_build(self):
        html = '<a href="20261101-0001/">x</a><a href="daily/">d</a><a href="20261201-1234/">y</a><a href="latest/">'
        self.assertEqual(gb.newest_build(html), "20261201-1234")
        self.assertIsNone(gb.newest_build('<a href="latest/">'))

    def test_the_pin_file(self):
        p = tomllib.loads((REPO / "plugins/vm-qemu/guest-images.toml").read_text())["debian"]
        self.assertEqual(p["index"], INDEX)
        if "url" in p:
            self.assertEqual(gb.pin_errors(p), [])


class Verdict(unittest.TestCase):
    def test_a_passing_console(self):
        self.assertEqual(gb.verdict(CONSOLE), ([], []))

    def test_each_part_missing(self):
        for cut, what in [
            ("Datasource DataSourceNoCloud", "NoCloud"),
            ("nl-guest-boot login:", "login prompt"),
            ("|  nic0  | True |  10.0.2.15", "nic0"),
            ("for user nl+", "key table"),
            (gb.key_fingerprint(gb.KEY_BLOB), "fingerprint"),
        ]:
            log = CONSOLE.replace(cut, "something else")
            missing, errors = gb.verdict(log)
            self.assertTrue(any(what in m for m in missing), (cut, missing))
            self.assertEqual(errors, [])

    def test_a_nic_not_renamed_is_missing(self):
        log = CONSOLE.replace("|  nic0  |", "|  ens3  |")
        self.assertTrue(any("nic0" in m for m in gb.verdict(log)[0]))

    def test_errors(self):
        for bad in ("cloud-init[512]: Traceback (most recent call last):",
                    "[   10.0] cloud-init[512]: 2026-12-01 WARNING: Invalid cloud-config provided:",
                    "cloud-init[512]: [ERROR]: Failed to apply network config"):
            self.assertEqual(len(gb.verdict(CONSOLE + bad + "\n")[1]), 1, bad)

    def test_fingerprint(self):
        # ssh-keygen -E sha256 prints the same digest in base64; cloud-init prints it as hex pairs.
        fp = gb.key_fingerprint(gb.KEY_BLOB)
        self.assertRegex(fp, r"^([0-9a-f]{2}:){31}[0-9a-f]{2}$")


if __name__ == "__main__":
    unittest.main()
