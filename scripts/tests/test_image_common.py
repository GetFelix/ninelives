"""Unit tests for scripts/image_common.py and scripts/image_lock.py."""
import io
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tarfile
import tomllib
import tempfile
import unittest
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import image_common as ic  # noqa: E402
import image_lock  # noqa: E402


class Versions(unittest.TestCase):
    def test_dpkg_order(self):
        order = ["1.0~rc1", "1.0", "1.0-1", "1.0-1+b1", "1.0+deb13u1", "1:0.5", "2:0.1"]
        for lo, hi in zip(order, order[1:]):
            self.assertEqual(ic.vercmp(lo, hi), -1, (lo, hi))
            self.assertEqual(ic.vercmp(hi, lo), 1, (lo, hi))
        self.assertEqual(ic.vercmp("2.41-12+deb13u4", "2.41-12+deb13u4"), 0)
        self.assertEqual(ic.vercmp("1.9", "1.10"), -1)

    def test_dependency_names(self):
        self.assertEqual(ic.dep_alternatives("libc6 (>= 2.34), a:any | b, "), [["libc6"], ["a", "b"]])


class Deb822(unittest.TestCase):
    def test_paragraphs_and_continuations(self):
        paras = ic.parse_deb822("Package: a\nDepends: x,\n y\n\nPackage: b\n")
        self.assertEqual(paras[0]["Depends"], "x,\ny")
        self.assertEqual(paras[1]["Package"], "b")

    def test_higher_version_wins(self):
        pk = ic.parse_packages("Package: a\nVersion: 1.0\n\nPackage: a\nVersion: 1.0+deb13u1\n\nPackage: b\nVersion: 2\n")
        self.assertEqual(pk["a"]["Version"], "1.0+deb13u1")

    def test_release_hashes(self):
        text = "Origin: x\nSHA256:\n " + "a" * 64 + " 10 main/binary-amd64/Packages.xz\n"
        self.assertEqual(ic.release_hashes(text), {"main/binary-amd64/Packages.xz": ("a" * 64, 10)})


def make_deb(members) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as tar:
        for name, kind, payload in members:
            info = tarfile.TarInfo(name)
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif kind == "link":
                info.type, info.linkname = tarfile.SYMTYPE, payload
                tar.addfile(info)
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
                tar.addfile(info)
            else:
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
    data = buf.getvalue()

    def entry(name, body):
        return name.ljust(16).encode() + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6) + b"100644".ljust(8) + \
            str(len(body)).ljust(10).encode() + b"`\n" + body + (b"\n" if len(body) & 1 else b"")

    return b"!<arch>\n" + entry("debian-binary", b"2.0\n") + entry("data.tar.xz", data)


class Debs(unittest.TestCase):
    def test_members(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "x.deb"
            p.write_bytes(make_deb([("./usr/", "dir", None), ("./usr/.hidden", "file", b"hi"), ("./bin", "link", "usr/bin")]))
            got = {m.path: m for m in ic.deb_members(p)}
            self.assertEqual(got["/usr"].kind, "dir")
            self.assertEqual(got["/usr/.hidden"].sha256, "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4")
            self.assertEqual(got["/bin"].link, "usr/bin")

    def test_special_files_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "x.deb"
            p.write_bytes(make_deb([("./f", "fifo", None)]))
            with self.assertRaises(ValueError):
                ic.deb_members(p)


DEP5 = """Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: x

Files: *
Copyright: 2020 Someone
License: GPL-2+
 The text of the license
 .
 continues here.

# A comment line is not a field.
Files: lib/*
Copyright: 2021 Someone else
License: Expat or Apache-2.0

License: Expat
 A stand-alone license paragraph names no files.
"""


class Copyright(unittest.TestCase):
    def deb(self, d: str, members) -> pathlib.Path:
        p = pathlib.Path(d) / "x.deb"
        p.write_bytes(make_deb(members))
        return p

    def test_reads_the_packages_own_copyright_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.deb(d, [("./usr/share/doc/x/", "dir", None), ("./usr/share/doc/x/copyright", "file", DEP5.encode())])
            self.assertEqual(ic.deb_copyright(p, "x"), (DEP5, None))

    def test_a_linked_doc_dir_names_its_target(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.deb(d, [("./usr/share/doc/libx1", "link", "x-base")])
            self.assertEqual(ic.deb_copyright(p, "libx1"), (None, "x-base"))

    def test_no_copyright_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.deb(d, [("./usr/share/doc/y/copyright", "file", b"not x's")])
            self.assertEqual(ic.deb_copyright(p, "x"), (None, None))

    def test_dep5_licenses_come_from_files_paragraphs(self):
        self.assertEqual(ic.dep5_licenses(DEP5), ["Expat or Apache-2.0", "GPL-2+"])

    def test_a_file_not_in_the_machine_readable_format_is_unknown(self):
        self.assertEqual(ic.dep5_licenses("This package was debianized by someone.\nLicense: GPL\n"), [])
        self.assertEqual(ic.dep5_licenses(" starts with a continuation\n"), [])
        self.assertEqual(ic.dep5_licenses(""), [])


def elf(flags_stack=6, load_flags=5, needed=("libc.so.6",)) -> bytes:
    """A tiny ELF64 with PT_LOAD, PT_DYNAMIC and PT_GNU_STACK."""
    strtab = b"\0" + b"".join(n.encode() + b"\0" for n in needed)
    offs, o = [], 1
    for n in needed:
        offs.append(o)
        o += len(n) + 1
    dyn = b"".join(struct.pack("<qQ", 1, off) for off in offs) + struct.pack("<qQ", 5, 0x1000 + 0x200) + struct.pack("<qQ", 0, 0)
    phoff, phnum = 64, 3
    dyn_off = 64 + 56 * phnum
    str_off = dyn_off + len(dyn)
    total = str_off + len(strtab)
    hdr = bytearray(64)
    hdr[:4] = b"\x7fELF"
    hdr[4], hdr[5] = 2, 1
    struct.pack_into("<HH", hdr, 16, 3, 62)
    struct.pack_into("<Q", hdr, 32, phoff)
    struct.pack_into("<HH", hdr, 54, 56, phnum)
    # The string table sits at virtual address 0x1200 inside the one PT_LOAD, which maps file offset 0 to 0x1000.
    ph = struct.pack("<IIQQQQQQ", 1, load_flags, 0, 0x1000, 0x1000, 0x1000, 0x1000, 0x1000)
    ph += struct.pack("<IIQQQQQQ", 2, 6, dyn_off, 0x1000 + dyn_off, 0, len(dyn), len(dyn), 8)
    ph += struct.pack("<IIQQQQQQ", 0x6474E551, flags_stack, 0, 0, 0, 0, 0, 16)
    body = bytes(hdr) + ph + dyn
    body += b"\0" * (0x200 - len(body)) if len(body) < 0x200 else b""
    return body + strtab


class Elfs(unittest.TestCase):
    def test_needed_and_flags(self):
        e = ic.Elf(elf())
        self.assertEqual(e.needed, ["libc.so.6"])
        self.assertFalse(e.executable_stack)
        self.assertFalse(e.writable_executable)

    def test_executable_stack(self):
        self.assertTrue(ic.Elf(elf(flags_stack=7)).executable_stack)

    def test_writable_executable_segment(self):
        self.assertTrue(ic.Elf(elf(load_flags=7)).writable_executable)

    def test_not_elf(self):
        with self.assertRaises(ValueError):
            ic.Elf(b"#!/bin/sh\n")


class Lock(unittest.TestCase):
    def test_repository_lock_is_consistent(self):
        self.assertEqual(image_lock.check(), [])

    def universe(self):
        def st(name, deps="", provides="", essential=None):
            d = {"Package": name, "Version": "1", "Depends": deps, "Provides": provides}
            if essential:
                d["Essential"] = "yes"
            return d
        return {"a": st("a", "b | c, libc6 (>= 1)"), "b": st("b"), "c": st("c"), "libc6": st("libc6"),
                "awk-impl": st("awk-impl", provides="awk"), "u": st("u", "awk"), "e": st("e", essential=True)}

    def test_closure_takes_first_alternative_and_providers(self):
        self.assertEqual(image_lock.closure(self.universe(), ["a", "u"], False), ["a", "awk-impl", "b", "libc6", "u"])

    def test_essential_packages_are_roots(self):
        self.assertIn("e", image_lock.closure(self.universe(), ["b"], True))

    def test_unknown_root_fails(self):
        with self.assertRaises(SystemExit):
            image_lock.closure(self.universe(), ["nope"], False)

    def test_unresolvable_dependency_fails(self):
        u = self.universe()
        u["x"] = {"Package": "x", "Version": "1", "Depends": "ghost"}
        with self.assertRaises(SystemExit):
            image_lock.closure(u, ["x"], False)


@unittest.skipUnless(shutil.which("gpg") and shutil.which("gpgv"), "needs gpg and gpgv")
class InRelease(unittest.TestCase):
    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.gnupg = self.d / "gnupg"
        self.gnupg.mkdir(mode=0o700)
        self.keys = self.d / "keys"
        self.keys.mkdir()

    def key(self, name):
        subprocess.run(["gpg", "--homedir", str(self.gnupg), "--batch", "--passphrase", "", "--quick-gen-key", name, "ed25519", "sign", "never"],
                       check=True, capture_output=True)
        fpr = subprocess.run(["gpg", "--homedir", str(self.gnupg), "--with-colons", "--list-keys", name], check=True, capture_output=True,
                             text=True).stdout
        fpr = next(ln.split(":")[9] for ln in fpr.splitlines() if ln.startswith("fpr"))
        pub = subprocess.run(["gpg", "--homedir", str(self.gnupg), "--armor", "--export", fpr], check=True, capture_output=True, text=True).stdout
        return fpr, pub

    def sign(self, fpr, text):
        src = self.d / "Release"
        src.write_text(text)
        out = self.d / "InRelease"
        subprocess.run(["gpg", "--homedir", str(self.gnupg), "--batch", "--yes", "--local-user", fpr, "--clearsign", "-o", str(out), str(src)],
                       check=True, capture_output=True)
        return out

    def test_pinned_signature_passes_and_text_is_the_signed_text(self):
        fpr, pub = self.key("a")
        (self.keys / "a.asc").write_text(pub)
        out = self.sign(fpr, "Suite: x\n")
        self.assertEqual(ic.verify_inrelease(out, self.keys, {fpr}).strip(), "Suite: x")

    def test_unpinned_signer_fails(self):
        fpr, pub = self.key("a")
        fpr2, pub2 = self.key("b")
        (self.keys / "a.asc").write_text(pub)
        (self.keys / "b.asc").write_text(pub2)
        out = self.sign(fpr2, "Suite: x\n")
        with self.assertRaises(ValueError):
            ic.verify_inrelease(out, self.keys, {fpr})

    def test_altered_text_fails(self):
        fpr, pub = self.key("a")
        (self.keys / "a.asc").write_text(pub)
        out = self.sign(fpr, "Suite: x\n")
        out.write_text(out.read_text().replace("Suite: x", "Suite: y"))
        with self.assertRaises(ValueError):
            ic.verify_inrelease(out, self.keys, {fpr})

    def test_repository_keys_dearmor_and_match_fingerprints(self):
        keys = ic.IMAGES / "keys" / "debian"
        fprs, errors = ic.load_fingerprints(keys / "fingerprints")
        self.assertEqual(errors, [])
        found = set()
        for p in keys.glob("*.asc"):
            ic.dearmor(p.read_text())
            out = subprocess.run(["gpg", "--show-keys", "--with-colons", str(p)], capture_output=True, text=True).stdout
            found.add(next(ln.split(":")[9] for ln in out.splitlines() if ln.startswith("fpr")))
        self.assertEqual(found, fprs)



class Variants(unittest.TestCase):
    # What every variant installs: the time service's allow-all program
    # (chronyd loads its own filter) and chronyd's config (#59).
    EVERY = {ic.TIME_SECCOMP: ic.ALLOW_ALL, ic.CHRONY_CONF: (ic.IMAGES / "chrony.conf").read_bytes()}

    @staticmethod
    def network(arch: str | None = None) -> dict:
        """The network service's two programs (images/init.toml, every variant)."""
        arch = arch or ic.target_arch()
        return {f"/usr/lib/ninelives/seccomp/{p}.bpf": ic.image_seccomp.compile_profile(p, arch)
                for p in ("network", "network-parse")}

    # The production image's own services (#5, #6): the join, then Felix,
    # felixd, their renewal helpers and nl-tpm.
    PRODUCTION = ["join", "nl-tpm", "renew-controlplane", "renew-broker", "renew-felixd",
                  "renew-felixd-system", "renew-credentials", "renew-links", "renew-figures", "control-plane", "form", "broker", "broker-storage", "felixd",
                  "felixd-core", "felixd-system", "credentials", "links", "figures", "figures-core", "figures-storage", "security-relay"]

    def test_production_adds_the_join_and_felix(self):
        config = ic.tomllib.loads(ic.variant_init_config("production").decode())
        base = ic.load_toml(ic.IMAGES / "init.toml")
        self.assertEqual(config["machine"], base["machine"])
        self.assertEqual([s["name"] for s in config["service"]], [s["name"] for s in base["service"]] + self.PRODUCTION)
        services = {s["name"]: s for s in config["service"]}
        join = services["join"]
        self.assertTrue(join["first_boot"])
        self.assertEqual((join["kind"], join["phase"]), ("once", 2))
        self.assertEqual(join["exec"][:3], ["/usr/lib/ninelives/nl-join", "--data", base["machine"]["data_mount"]])
        self.assertEqual(join["seccomp"], "/usr/lib/ninelives/seccomp/join.bpf")
        # Every service after the join that takes a value from it starts
        # after it, and every name the issuer may send is one a service takes.
        names = sorted({n for s in config["service"] for n in s.get("join_env", [])})
        self.assertEqual(join["exec"][3:], ["--join-env", ",".join(names)])
        for s in config["service"]:
            if s["name"] in self.PRODUCTION[1:]:
                self.assertGreater(s["phase"], join["phase"], s["name"])
        users = {(u["name"], u["uid"], u["gid"]) for u in ic.variant_users("production")["user"]}
        for s in config["service"]:
            owner = s.get("renews", s.get("role_variant_of", s["name"]))
            self.assertIn((owner, s["uid"], s["gid"]), users, s["name"])
        programs = ["join", "tpm", "renew", "felix-controlplane", "form", "felix-broker", "felixd", "credentials", "links", "figures", "security-relay"]
        self.assertEqual(ic.variant_files("production"),
                         {**self.EVERY, **self.network(),
                          **{f"/usr/lib/ninelives/seccomp/{p}.bpf": ic.image_seccomp.compile_profile(p, ic.target_arch())
                                           for p in programs}})

    def test_only_the_production_image_joins(self):
        for variant in ("test", "development", "issuer"):
            services = ic.tomllib.loads(ic.variant_init_config(variant).decode())["service"]
            self.assertFalse([s["name"] for s in services if s.get("first_boot")], variant)

    def test_the_test_variant_adds_its_services_users_and_program(self):
        config = ic.tomllib.loads(ic.variant_init_config("test").decode())
        base = ic.load_toml(ic.IMAGES / "init.toml")
        self.assertEqual(config["machine"], base["machine"])
        self.assertEqual(config["mount"], base["mount"])
        names = [s["name"] for s in config["service"]]
        self.assertEqual(names, ["time", "time-host", "network", "network-parse", "smoke-controlplane", "smoke-broker", "smoke-felixd", "probe-crash", "probe-deaf", "probe-fs", "probe-creds", "nl-inspect", "probe-orphans",
                                 "probe-sysctl", "probe-env", "probe-cgroup", "probe-limits",
                                 "probe-escalate", "probe-links", "probe-secret", "probe-pool",
                                 "probe-vm", "probe-daemon", "probe-dump", "probe-nosys", "probe-refused", "probe-trace",
                                 "probe-fill", "probe-flood", "probe-writer"])
        users = ic.variant_users("test")
        by_uid = {u["uid"]: u["name"] for u in users["user"]}
        groups = {g["gid"] for g in users["group"]}
        for s in config["service"]:
            self.assertEqual(by_uid.get(s["uid"]), s["name"])
            self.assertIn(s["gid"], groups)
            # The smoke services run Felix and felixd under their own
            # profiles (#272), probe-refused under figures' to see it refuse
            # (#370); every other probe under the allow-all program.
            if s["name"] in ("time", "time-host"):
                self.assertEqual(s["seccomp"], ic.TIME_SECCOMP)
            elif s["name"].startswith("network"):
                self.assertEqual(s["seccomp"], f"/usr/lib/ninelives/seccomp/{s['name']}.bpf")
            elif s["name"] == "probe-refused":
                self.assertEqual(s["seccomp"], "/usr/lib/ninelives/seccomp/figures.bpf")
            elif not s["name"].startswith("smoke-"):
                self.assertEqual(s["seccomp"], ic.TEST_SECCOMP)
            if s["name"] not in ("time", "time-host", "network", "network-parse"):
                self.assertEqual(s["exec"][:2], ["/usr/lib/ninelives/init", "probe"])
        for arch in ("x86_64", "aarch64"):
            profiles = {f"/usr/lib/ninelives/seccomp/{p}.bpf": ic.image_seccomp.compile_profile(p, arch)
                        for p in ("felix-controlplane", "felix-broker", "felixd", "figures", "vm-escape")}
            self.assertEqual(ic.variant_files("test", arch), {
                **profiles,
                ic.TEST_SECCOMP: ic.ALLOW_ALL,
                ic.TEST_KERNEL_CONFIG: (ic.ROOT / "kernel" / "resolved" / f"qemu-{arch}.config").read_bytes(),
                ic.TEST_SYSCTLS: ic.policy_sysctls(arch), **self.EVERY, **self.network(arch)})
        # BPF_RET | BPF_K, SECCOMP_RET_ALLOW: one whole instruction.
        self.assertEqual(len(ic.ALLOW_ALL), 8)
        self.assertEqual(int.from_bytes(ic.ALLOW_ALL[:2], "little"), 0x06)
        self.assertEqual(int.from_bytes(ic.ALLOW_ALL[4:], "little"), 0x7FFF0000)

    def test_probe_envs_arguments_repeat_its_env_table(self):
        config = ic.tomllib.loads(ic.variant_init_config("test").decode())
        probe = next(s for s in config["service"] if s["name"] == "probe-env")
        self.assertEqual(probe["exec"][2], "env")
        pairs = dict(a.split("=", 1) for a in probe["exec"][3:])
        self.assertEqual(len(pairs), len(probe["exec"]) - 3)
        self.assertEqual(pairs, probe["env"])
        self.assertTrue(any(" " in v for v in pairs.values()))
        self.assertNotIn("join_env", probe)

    def test_probe_cgroups_other_service_runs_beside_it(self):
        config = ic.tomllib.loads(ic.variant_init_config("test").decode())
        services = {s["name"]: s for s in config["service"]}
        probe = services["probe-cgroup"]
        self.assertEqual(probe["exec"][2:3], ["cgroup"])
        other = services[probe["exec"][3]]
        self.assertEqual(len(probe["exec"]), 4)
        self.assertNotEqual(other["uid"], probe["uid"])
        self.assertEqual(other["kind"], "long-running")
        self.assertEqual(other["phase"], probe["phase"])
        self.assertNotIn("write", probe["landlock"])
        self.assertIn("/sys/fs/cgroup", probe["landlock"]["read"])

    def test_probe_limits_reads_its_state_directory_and_writes_nothing(self):
        config = ic.tomllib.loads(ic.variant_init_config("test").decode())
        probe = {s["name"]: s for s in config["service"]}["probe-limits"]
        self.assertEqual(probe["exec"][2:], ["limits"])
        self.assertNotIn("write", probe["landlock"])
        self.assertIn(f"/var/lib/ninelives/{probe['state_dir']}", probe["landlock"]["read"])
        self.assertIn("/sys/fs/cgroup", probe["landlock"]["read"])
        self.assertIn("quota", probe)

    def test_probe_escalates_other_service_runs_beside_it_and_it_writes_nothing(self):
        config = ic.tomllib.loads(ic.variant_init_config("test").decode())
        services = {s["name"]: s for s in config["service"]}
        probe = services["probe-escalate"]
        self.assertEqual(probe["exec"][2:3], ["escalate"])
        self.assertEqual(len(probe["exec"]), 4)
        other = services[probe["exec"][3]]
        self.assertNotEqual(other["uid"], probe["uid"])
        self.assertEqual(other["kind"], "long-running")
        self.assertEqual(other["phase"], probe["phase"])
        self.assertNotIn("write", probe["landlock"])
        self.assertNotIn("ambient", probe)
        self.assertIn("/sys/fs/cgroup", probe["landlock"]["read"])

    def test_probe_links_writes_only_its_state_directory(self):
        config = ic.tomllib.loads(ic.variant_init_config("test").decode())
        probe = {s["name"]: s for s in config["service"]}["probe-links"]
        self.assertEqual(probe["exec"][2:], ["links"])
        # The test init plants its link in this directory (init/src/fault.rs).
        self.assertEqual(probe["state_dir"], "probe-links")
        own = f"/var/lib/ninelives/{probe['state_dir']}"
        self.assertEqual(probe["landlock"]["write"], [own])
        self.assertIn(own, probe["landlock"]["read"])
        self.assertNotIn("/run", " ".join(probe["landlock"]["read"]))

    def test_probe_secret_reads_the_credentials_and_writes_nothing(self):
        config = ic.tomllib.loads(ic.variant_init_config("test").decode())
        probe = {s["name"]: s for s in config["service"]}["probe-secret"]
        self.assertEqual(probe["exec"][2:], ["secret"])
        # The whole credentials directory, so only the owner and mode keep
        # it out of the others' (init/src/probe/secret.rs).
        self.assertIn("/var/lib/ninelives/credentials", probe["landlock"]["read"])
        self.assertNotIn("write", probe["landlock"])
        self.assertNotIn("state_dir", probe)
        self.assertNotIn("ambient", probe)

    def test_probe_daemon_is_long_running_and_writes_only_its_state_directory(self):
        config = ic.tomllib.loads(ic.variant_init_config("test").decode())
        probe = {s["name"]: s for s in config["service"]}["probe-daemon"]
        self.assertEqual(probe["exec"][2:], ["daemon"])
        # The init restarts it after its first exit, which is the point.
        self.assertEqual(probe["kind"], "long-running")
        own = f"/var/lib/ninelives/{probe['state_dir']}"
        self.assertEqual(probe["landlock"]["write"], [own])
        self.assertIn("/sys/fs/cgroup", probe["landlock"]["read"])

    def test_probe_dump_is_long_running_and_writes_only_its_state_directory(self):
        config = ic.tomllib.loads(ic.variant_init_config("test").decode())
        probe = {s["name"]: s for s in config["service"]}["probe-dump"]
        self.assertEqual(probe["exec"][2:], ["dump"])
        # The init restarts it after its crash, which is the point.
        self.assertEqual(probe["kind"], "long-running")
        own = f"/var/lib/ninelives/{probe['state_dir']}"
        self.assertEqual(probe["landlock"]["write"], [own])
        self.assertIn(own, probe["landlock"]["read"])

    def test_probe_nosys_runs_once_under_the_allow_all_program(self):
        config = ic.tomllib.loads(ic.variant_init_config("test").decode())
        probe = {s["name"]: s for s in config["service"]}["probe-nosys"]
        self.assertEqual(probe["exec"][2:], ["nosys"])
        self.assertEqual(probe["kind"], "once")
        # The refusal must be the kernel's ENOSYS, so no filter may stand in front of it.
        self.assertTrue(probe["seccomp"].endswith("/test-allow.bpf"))
        self.assertNotIn("write", probe["landlock"])

    def test_probe_trace_runs_once_under_the_allow_all_program_without_a_write_rule(self):
        config = ic.tomllib.loads(ic.variant_init_config("test").decode())
        probe = {s["name"]: s for s in config["service"]}["probe-trace"]
        self.assertEqual(probe["exec"][2:], ["trace"])
        self.assertEqual(probe["kind"], "once")
        # Yama must be what refuses it, so no filter may stand in front of ptrace.
        self.assertTrue(probe["seccomp"].endswith("/test-allow.bpf"))
        # Its /proc/self/mem write is refused by Landlock as well as the kernel.
        self.assertNotIn("write", probe["landlock"])
        self.assertIn("/proc", probe["landlock"]["read"])

    def test_probe_fill_fills_its_own_quota_and_writes_nowhere_else(self):
        config = ic.tomllib.loads(ic.variant_init_config("test").decode())
        probe = {s["name"]: s for s in config["service"]}["probe-fill"]
        self.assertEqual(probe["exec"][2:], ["fill", "8"])
        # The MiB it is told is its own quota, so it knows where EDQUOT must come.
        self.assertEqual(probe["quota"], "8M")
        self.assertEqual(probe["kind"], "once")
        self.assertEqual(probe["landlock"]["write"], [f"/var/lib/ninelives/{probe['state_dir']}"])

    def test_the_test_config_may_hold_only_services(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "test").mkdir()
            (d / "init.toml").write_text("version = 1\n")
            (d / "test" / "init.toml").write_text("[[service]]\nname = \"a\"\n")
            self.assertEqual(ic.variant_init_config("test", d), b"version = 1\n\n[[service]]\nname = \"a\"\n")
            (d / "test" / "init.toml").write_text("[machine]\nhostname = \"x\"\n")
            with self.assertRaises(ValueError):
                ic.variant_init_config("test", d)

    def test_a_console_service_is_refused_in_every_variant(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "test").mkdir()
            (d / "production").mkdir()
            (d / "production" / "init.toml").write_text("")
            (d / "init.toml").write_text('version = 1\n')
            (d / "test" / "init.toml").write_text('[[service]]\nname = "sh"\nconsole = true\n')
            self.assertEqual(ic.variant_init_config("production", d), b"version = 1\n\n")
            with self.assertRaisesRegex(ValueError, "no `console` service"):
                ic.variant_init_config("test", d)
            (d / "init.toml").write_text('version = 1\n[[service]]\nname = "sh"\nconsole = true\n')
            with self.assertRaisesRegex(ValueError, "no `console` service"):
                ic.variant_init_config("production", d)

    def test_the_development_variant_adds_one_console_shell(self):
        config = ic.tomllib.loads(ic.variant_init_config("development").decode())
        self.assertEqual(config["machine"], ic.load_toml(ic.IMAGES / "init.toml")["machine"])
        shells = [s for s in config["service"] if s.get("console")]
        self.assertEqual([s["name"] for s in shells], ["nl-shell"])
        shell = shells[0]
        self.assertEqual(shell["seccomp"], ic.DEV_SECCOMP)
        self.assertEqual(shell["exec"][0], "/usr/bin/dash")
        users = ic.variant_users("development")
        self.assertIn(("nl-shell", shell["uid"]), {(u["name"], u["uid"]) for u in users["user"]})
        # Its group is nl-stop, the request FIFO's.
        self.assertIn(("nl-stop", shell["gid"]), {(g["name"], g["gid"]) for g in users["group"]})
        self.assertEqual(ic.variant_files("development"), {ic.DEV_SECCOMP: ic.ALLOW_ALL, **self.EVERY, **self.network()})
        target = {"triplet": "x86_64-linux-gnu", "ld_so": "ld-linux-x86-64.so.2"}
        self.assertEqual(ic.variant_shells("development", target), ({"/usr/bin/dash"}, {"dash"}))
        removals = ic.load_removals(ic.ROOT / "rootfs" / "removals.toml")
        self.assertIn("dash", removals)
        self.assertNotIn("dash", ic.variant_removals("development", removals))
        self.assertEqual(ic.variant_removals("production", removals), removals)
        names = [p["name"] for p in ic.variant_packages("development")]
        self.assertEqual(names, [p["name"] for p in ic.variant_packages("production")] + ["dash"])
        paths = [e["path"] for e in ic.variant_executables("development", target)]
        self.assertEqual(paths, [e["path"] for e in ic.variant_executables("test", target)] + ["/usr/bin/dash"])
        # The other variants hold no shell and add no package or executable.
        for variant in ("production", "test"):
            self.assertEqual(ic.variant_shells(variant, target), (set(), set()))
            self.assertEqual(ic.variant_packages(variant), ic.load_toml(ic.IMAGES / "packages.toml")["package"])

    def test_the_issuer_variant_fixes_the_role_and_adds_nl_issuer(self):
        config = ic.tomllib.loads(ic.variant_init_config("issuer").decode())
        base = ic.load_toml(ic.IMAGES / "init.toml")["machine"]
        self.assertEqual(config["machine"], {**base, "role": "issuer"})
        services = {s["name"]: s for s in config["service"]}
        self.assertEqual(sorted(services), ["network", "network-parse", "nl-issuer", "nl-issuer-serve",
                                            "nl-people", "nl-people-serve", "time", "time-host"])
        # The base config's time and network services run on the issuer too, on its role.
        time = services.pop("time")
        self.assertEqual((time["roles"], time["seccomp"]), (["issuer"], ic.TIME_SECCOMP))
        for name in ("time-host", "network", "network-parse"):
            self.assertEqual(services.pop(name)["roles"], ["issuer"])
        provision, serve = services["nl-issuer"], services["nl-issuer-serve"]
        self.assertEqual(provision["kind"], "once")
        self.assertEqual(provision["config_partition"], "issuer/registry")
        self.assertEqual(provision["exec"][:2], [ic.ISSUER_BIN, "provision"])
        self.assertEqual(serve["exec"][:2], [ic.ISSUER_BIN, "serve"])
        self.assertEqual(serve["state_of"], "nl-issuer")
        self.assertEqual((serve["uid"], serve["gid"]), (provision["uid"], provision["gid"]))
        self.assertGreater(serve["phase"], provision["phase"])
        self.assertEqual(serve["listen"], ["tcp/7443"])
        # nl-people the same way, at its own uid, on its own partition and port.
        people, people_serve = services["nl-people"], services["nl-people-serve"]
        self.assertEqual(provision["partition_label"], "ninelives-config")
        self.assertEqual(people["partition_label"], "ninelives-people")
        self.assertEqual(people["config_partition"], "people/config")
        self.assertEqual(people["exec"][:2], [ic.PEOPLE_BIN, "provision"])
        self.assertEqual(people_serve["exec"][:2], [ic.PEOPLE_BIN, "serve"])
        self.assertEqual(people_serve["state_of"], "nl-people")
        self.assertEqual((people_serve["uid"], people_serve["gid"]), (people["uid"], people["gid"]))
        self.assertNotEqual(people["uid"], provision["uid"])
        self.assertEqual(people["phase"], provision["phase"])
        self.assertGreater(people_serve["phase"], people["phase"])
        self.assertEqual(people_serve["listen"], ["tcp/7444"])
        for s in services.values():
            self.assertEqual(s["roles"], ["issuer"])
            self.assertEqual(s["seccomp"], ic.ISSUER_SECCOMP)
        users = ic.variant_users("issuer")
        self.assertIn(("nl-issuer", provision["uid"], provision["gid"]),
                      {(u["name"], u["uid"], u["gid"]) for u in users["user"]})
        self.assertIn(("nl-people", people["uid"], people["gid"]),
                      {(u["name"], u["uid"], u["gid"]) for u in users["user"]})
        self.assertEqual(ic.variant_files("issuer"), {ic.ISSUER_SECCOMP: ic.ALLOW_ALL, **self.EVERY, **self.network()})
        target = {"triplet": "x86_64-linux-gnu", "ld_so": "ld-linux-x86-64.so.2"}
        for arch, ld_so, needed in (("x86_64", "ld-linux-x86-64.so.2", ["libgcc_s.so.1", "libc.so.6", "ld-linux-x86-64.so.2"]),
                                    ("aarch64", "ld-linux-aarch64.so.1", ["libgcc_s.so.1", "libc.so.6"])):
            t = {"triplet": f"{arch}-linux-gnu", "ld_so": ld_so}
            entries = ic.for_arch(ic.variant_executables("issuer", t), arch)
            self.assertEqual([e["path"] for e in entries],
                             [e["path"] for e in ic.for_arch(ic.variant_executables("test", t), arch)]
                             + [ic.ISSUER_BIN, ic.PEOPLE_BIN])
            # The loader is DT_NEEDED on x86_64 only.
            self.assertEqual(entries[-2]["needed"], needed)
            self.assertEqual(entries[-1]["needed"], needed)
        # No package and no shell of its own.
        self.assertEqual(ic.variant_packages("issuer"), ic.variant_packages("production"))
        self.assertEqual(ic.variant_shells("issuer", target), (set(), set()))
        # Only the issuer variant's machine has a role.
        for variant in ("production", "test", "development"):
            self.assertNotIn("role", ic.tomllib.loads(ic.variant_init_config(variant).decode())["machine"])

    def test_the_issuer_role_goes_into_the_one_machine_table(self):
        self.assertEqual(ic.fix_issuer_role(b"version = 1\n\n[machine]\nhostname = \"x\"\n"),
                         b"version = 1\n\n[machine]\nrole = \"issuer\"\nhostname = \"x\"\n")
        with self.assertRaisesRegex(ValueError, "already has a role"):
            ic.fix_issuer_role(b'[machine]\nrole = "core"\n')
        with self.assertRaisesRegex(ValueError, "0 \\[machine\\] tables"):
            ic.fix_issuer_role(b"version = 1\n")

    def test_only_the_development_variant_may_mark_a_shell(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "packages.toml").write_text('[[package]]\nname = "dash"\nshell = true\n')
            (d / "development").mkdir()
            (d / "development" / "packages.toml").write_text("")
            target = {"triplet": "t", "ld_so": "l"}
            with self.assertRaisesRegex(ValueError, "only the development variant"):
                ic.variant_shells("production", target, d)

    def test_the_development_variant_needs_exactly_one_console_service(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "development").mkdir()
            (d / "init.toml").write_text("version = 1\n")
            (d / "development" / "init.toml").write_text('[[service]]\nname = "a"\n')
            with self.assertRaisesRegex(ValueError, "exactly one `console` service"):
                ic.variant_init_config("development", d)
            (d / "development" / "init.toml").write_text('[[service]]\nname = "a"\nconsole = true\n')
            self.assertIn(b"console = true", ic.variant_init_config("development", d))

    def test_the_inspector_reads_the_reviewed_config_where_the_image_puts_it(self):
        # K4: init/src/probe/kernel.rs names the path the test image writes.
        rust = (ic.ROOT / "init" / "src" / "probe" / "kernel.rs").read_text()
        self.assertIn(f'pub(crate) const REVIEWED_CONFIG: &str = "{ic.TEST_KERNEL_CONFIG}";', rust)
        # The build's own architecture's config, and only the test image has one.
        with mock.patch.dict(os.environ, {"NL_ARCH": "aarch64"}):
            self.assertEqual(ic.variant_files("test")[ic.TEST_KERNEL_CONFIG],
                             (ic.RESOLVED / "qemu-aarch64.config").read_bytes())
        self.assertNotIn(ic.TEST_KERNEL_CONFIG, ic.variant_files("development"))

    def test_the_inspector_reads_policy_sysctls_where_the_image_puts_them(self):
        # K6: init/src/probe/kernel.rs names the path the test image writes.
        rust = (ic.ROOT / "init" / "src" / "probe" / "kernel.rs").read_text()
        self.assertIn(f'pub(crate) const REVIEWED_SYSCTLS: &str = "{ic.TEST_SYSCTLS}";', rust)
        x86 = ic.policy_sysctls("x86_64").decode()
        arm = ic.policy_sysctls("aarch64").decode()
        self.assertIn("kernel.yama.ptrace_scope = 3\n", x86)
        self.assertIn("fs.suid_dumpable = 0\n", arm)
        # perf_event_paranoid is x86's own: aarch64 builds no perf events.
        self.assertIn("kernel.perf_event_paranoid = 2\n", x86)
        self.assertNotIn("perf_event_paranoid", arm)
        lines = x86.splitlines()
        self.assertEqual(lines, sorted(lines))
        self.assertNotIn(ic.TEST_SYSCTLS, ic.variant_files("development"))

    def test_a_policy_sysctl_that_is_not_a_name_and_a_number_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            policy = pathlib.Path(d) / "policy.toml"
            for bad in ('"kernel/x" = "1"', '"kernel.x" = "1 2"', '"x" = "1"', '"kernel.x" = "on"'):
                policy.write_text(f"[common.sysctl]\n{bad}\n")
                with self.assertRaises(ValueError, msg=bad):
                    ic.policy_sysctls("x86_64", policy)
            policy.write_text('[common.sysctl]\n"kernel.b" = "2"\n"kernel.a" = "1"\n')
            self.assertEqual(ic.policy_sysctls("x86_64", policy), b"kernel.a = 1\nkernel.b = 2\n")

    def test_an_unknown_variant_is_refused(self):
        for f in (ic.variant_init_config, ic.variant_users, ic.variant_files, ic.variant_packages):
            with self.assertRaises(ValueError):
                f("staging")




class LockMirror(unittest.TestCase):
    """image_lock.generate --mirror (#102): a kept store answers without the network."""

    def run_universe(self, mirror, present):
        import hashlib
        import lzma
        from unittest import mock
        index = lzma.compress(b"Package: a\nVersion: 1\n")
        digest = hashlib.sha256(index).hexdigest()
        snap, rel = "20261118T000000Z", "main/binary-amd64/Packages.xz"
        got = []

        def download(url, dest):
            got.append(url)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(index if url.endswith("Packages.xz") else b"signed")
        with tempfile.TemporaryDirectory() as d:
            work = pathlib.Path(d) / "work"
            m = pathlib.Path(d) / "mirror" if mirror else None
            for archive, suite in image_lock.suites_for("trixie")[:present]:
                base = m / "archive" / archive / snap / "dists" / suite
                (base / rel).parent.mkdir(parents=True)
                (base / "InRelease").write_bytes(b"signed")
                (base / rel).write_bytes(index)
            with mock.patch.object(ic, "download", download), \
                    mock.patch.object(ic, "load_fingerprints", return_value=({}, [])), \
                    mock.patch.object(ic, "verify_inrelease", return_value="text") as verify, \
                    mock.patch.object(ic, "release_hashes", return_value={rel: (digest, len(index))}):
                universe, inrelease = image_lock.load_universe(snap, "amd64", "trixie", work, m)
                kept = sorted(str(q.relative_to(m)) for q in m.rglob("*") if q.is_file()) if m else []
            return got, verify.call_count, universe, len(inrelease), kept

    def test_without_a_mirror_every_file_is_downloaded(self):
        got, verified, universe, n, _ = self.run_universe(False, 0)
        self.assertEqual(len(got), 6)
        self.assertEqual((verified, n, list(universe)), (3, 3, ["a"]))

    def test_a_mirror_answers_what_it_holds_and_keeps_the_rest(self):
        got, verified, universe, n, kept = self.run_universe(True, 2)
        # Only the security suite was missing: its InRelease and index.
        self.assertEqual(len(got), 2)
        self.assertTrue(all("debian-security" in u for u in got))
        self.assertEqual(len(kept), 6)
        # What the mirror held is verified as a download would be.
        self.assertEqual((verified, n, list(universe)), (3, 3, ["a"]))

    def test_an_index_that_does_not_match_its_inrelease_fails(self):
        from unittest import mock
        with mock.patch.object(ic, "sha256_file", return_value="0" * 64):
            with self.assertRaises(SystemExit):
                self.run_universe(True, 3)


if __name__ == "__main__":
    unittest.main()


class UidRanges(unittest.TestCase):
    """users.toml's [[uid_range]] against the init config's pools (0017)."""

    USERS = {
        "user": [{"name": "felixd", "uid": 1105, "gid": 1105}],
        "group": [{"name": "felixd", "gid": 1105}, {"name": "felixd-pool", "gid": 2100}],
        "uid_range": [{"first": 200000, "count": 4, "gid": 2100, "service": "felixd",
                       "requirement": "0017: felixd's Wasm workers"}],
    }
    CONFIG = {"service": [{"name": "felixd", "children": {"uids": {"first": 200000, "count": 4}, "gid": 2100}}]}

    def problems(self, users=None, config=None):
        return ic.uid_range_problems(users or self.USERS, config if config is not None else self.CONFIG)

    def changed(self, **range_values):
        users = {**self.USERS, "uid_range": [{**self.USERS["uid_range"][0], **range_values}]}
        return users

    def test_a_range_matching_its_pool_passes(self):
        self.assertEqual(self.problems(), [])

    def test_every_variant_passes(self):
        for variant in ic.VARIANTS:
            with self.subTest(variant=variant):
                config = tomllib.loads(ic.variant_init_config(variant).decode("utf-8"))
                self.assertEqual(ic.uid_range_problems(ic.variant_users(variant), config), [])

    def test_a_range_is_in_the_pool_range(self):
        for first, count in ((1105, 4), (65534, 4), (0x7FFFFFFE, 4), (200000, 0)):
            with self.subTest(first=first, count=count):
                self.assertIn("users: uid_range felixd must lie within 65536 to 2147483647",
                              self.problems(self.changed(first=first, count=count)))

    def test_ranges_do_not_overlap_or_hold_a_named_user(self):
        users = {**self.USERS, "uid_range": self.USERS["uid_range"] + [
            {"first": 200003, "count": 2, "gid": 2101, "service": "vm", "requirement": "0017"}],
                 "user": self.USERS["user"] + [{"name": "worker", "uid": 200001, "gid": 2100}],
                 "group": self.USERS["group"] + [{"name": "vm-pool", "gid": 2101}]}
        found = self.problems(users)
        self.assertIn("users: uid_range vm overlaps felixd's", found)
        self.assertIn("users: uid_range felixd holds the named user worker", found)

    def test_the_group_is_named_for_the_service(self):
        self.assertIn("users: uid_range felixd: gid 2101 must be the group felixd-pool",
                      self.problems(self.changed(gid=2101)))

    def test_keys_are_exact(self):
        users = self.changed(note="x")
        self.assertTrue(any("must have exactly" in f for f in self.problems(users)))

    def test_each_pool_has_its_range_and_each_range_a_pool(self):
        self.assertIn("users: service felixd has a pool and no uid_range",
                      self.problems({**self.USERS, "uid_range": []}))
        self.assertIn("users: uid_range felixd is for no service's pool", self.problems(config={}))
        self.assertIn("users: uid_range felixd is not its pool's uids and gid in the init config",
                      self.problems(self.changed(count=5)))
