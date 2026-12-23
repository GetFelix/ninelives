import pathlib
import re
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import image_common as ic  # noqa: E402
import image_seccomp as sp  # noqa: E402

ALLOW, DENY = sp.RET_ALLOW, sp.RET_DENY
AF_UNIX, AF_INET, AF_INET6, AF_NETLINK = 1, 2, 10, 16
SOCK_STREAM, SOCK_DGRAM, SOCK_CLOEXEC = 1, 2, 0x80000
FIONBIO, TIOCGWINSZ = 0x5421, 0x5413


def run(data: bytes, nr: int, args: tuple[int, ...] = ()) -> int:
    """A classic BPF interpreter for what image_seccomp emits, over a
    seccomp_data of nr, an architecture that does not matter here, and args."""
    prog = sp.decode(data)
    sd = struct.pack("<iI", nr, 0) + struct.pack("<Q", 0) + b"".join(
        struct.pack("<Q", a) for a in (*args, *(0,) * (6 - len(args))))
    pc, acc = 0, 0
    for _ in range(len(prog) + 1):
        code, jt, jf, k = prog[pc]
        if code == sp.LD_W_ABS:
            acc = struct.unpack_from("<I", sd, k)[0]
            pc += 1
        elif code == sp.ALU_AND_K:
            acc &= k
            pc += 1
        elif code == sp.JMP_JA:
            pc += 1 + k
        elif code == sp.JMP_JEQ_K:
            pc += 1 + (jt if acc == k else jf)
        elif code == sp.RET_K:
            return k
        else:
            raise AssertionError(f"opcode {code:#x}")
    raise AssertionError("the program did not return")


class Tables(unittest.TestCase):
    def test_both_architectures_with_known_numbers(self):
        t = sp.load_tables()
        self.assertEqual(sorted(t), sorted(sp.ARCHES))
        x, a = t["x86_64"], t["aarch64"]
        self.assertEqual((x["read"], x["openat"], x["clone3"], x["socket"]), (0, 257, 435, 41))
        self.assertEqual((a["read"], a["openat"], a["clone3"], a["socket"]), (63, 56, 435, 198))
        self.assertNotIn("open", a)
        self.assertNotIn("poll", a)

    def test_file_setattr_is_the_number_the_launcher_refuses(self):
        src = (sp.ROOT / "init" / "src" / "service_filter.rs").read_text()
        nr = int(re.search(r"SYS_FILE_SETATTR: libc::c_long = (\d+);", src).group(1))
        for arch in sp.ARCHES:
            self.assertEqual(sp.load_tables()[arch]["file_setattr"], nr)

    def test_the_file_is_what_tables_from_writes(self):
        head = sp.TABLES.read_text().splitlines()[:4]
        self.assertTrue(head[-1].endswith("do not edit by hand."), head)


class Profiles(unittest.TestCase):
    def test_every_profile_compiles_for_both_architectures_and_checks(self):
        names = sp.profile_names()
        self.assertEqual(names, ["felix-broker", "felix-controlplane", "felixd", "join", "vm-escape"])
        for name in names:
            for arch in sp.ARCHES:
                data = sp.compile_profile(name, arch)
                self.assertEqual(sp.check_program(data), [], (name, arch))
                prog = sp.decode(data)
                self.assertEqual(prog[0], (sp.LD_W_ABS, 0, 0, sp.NR), "loads the number first")
                self.assertEqual(prog[-1], (sp.RET_K, 0, 0, DENY))
                self.assertEqual(DENY & 0xFFFF, 129)
                self.assertLessEqual(len(prog), sp.MAX_INSNS)

    def test_listed_calls_pass_and_the_rest_get_ekeyrejected(self):
        for name in sp.profile_names():
            profile = sp.load_profile(name)
            for arch in sp.ARCHES:
                t = sp.load_tables()[arch]
                data = sp.compile_profile(name, arch)
                plain = {c for r in profile["allow"] if "args" not in r for c in r["calls"] if c in t}
                for call in plain:
                    self.assertEqual(run(data, t[call]), ALLOW, (name, arch, call))
                for call in ("ptrace", "mount", "bpf", "keyctl", "init_module", "kexec_load", "setuid",
                             "unshare", "setns", "perf_event_open", "process_vm_readv", "io_uring_setup",
                             "execveat", "userfaultfd", "chroot", "pivot_root", "kill"):
                    self.assertEqual(run(data, t[call]), DENY, (name, arch, call))
                self.assertEqual(run(data, 1023), DENY)

    def test_socket_families_and_ioctls(self):
        for name in ("felix-broker", "felix-controlplane", "felixd", "join"):
            for arch in sp.ARCHES:
                t = sp.load_tables()[arch]
                data = sp.compile_profile(name, arch)
                sock = t["socket"]
                self.assertEqual(run(data, sock, (AF_INET, SOCK_STREAM | SOCK_CLOEXEC)), ALLOW)
                self.assertEqual(run(data, sock, (AF_INET6, SOCK_STREAM)), ALLOW)
                self.assertEqual(run(data, sock, (AF_NETLINK, SOCK_DGRAM)), DENY)
                self.assertEqual(run(data, sock, (AF_UNIX, SOCK_STREAM)), DENY)
                # The whole 64 bits are compared, not the low word alone.
                self.assertEqual(run(data, sock, (AF_INET | 1 << 32, SOCK_STREAM)), DENY)
                self.assertEqual(run(data, t["ioctl"], (0, FIONBIO)), ALLOW)
                self.assertEqual(run(data, t["ioctl"], (0, TIOCGWINSZ)), DENY)
                self.assertEqual(run(data, t["ioctl"], (0, FIONBIO | 1 << 32)), DENY)

    def test_the_join_has_one_stream_socket_and_writes_the_partition_on_fd_3_only(self):
        for arch in sp.ARCHES:
            t = sp.load_tables()[arch]
            data = sp.compile_profile("join", arch)
            self.assertEqual(run(data, t["socket"], (AF_INET, SOCK_DGRAM | SOCK_CLOEXEC)), DENY)
            self.assertEqual(run(data, t["socketpair"], (AF_UNIX, SOCK_STREAM)), DENY)
            for call in ("pwrite64", "fdatasync"):
                self.assertEqual(run(data, t[call], (3,)), ALLOW)
                self.assertEqual(run(data, t[call], (4,)), DENY)
            self.assertEqual(run(data, t["pread64"], (4,)), ALLOW)
            for call in ("clone3", "clone", "execveat", "bind", "listen", "accept4", "sendmsg"):
                self.assertEqual(run(data, t[call]), DENY, call)

    def test_felixd_and_its_workers(self):
        for arch in sp.ARCHES:
            t = sp.load_tables()[arch]
            data = sp.compile_profile("felixd", arch)
            # The pool path (felixd#379): a channel pair, sent with SCM_RIGHTS.
            self.assertEqual(run(data, t["socketpair"], (AF_UNIX, SOCK_STREAM)), ALLOW)
            self.assertEqual(run(data, t["socketpair"], (AF_INET, SOCK_STREAM)), DENY)
            for call in ("sendmsg", "recvmsg", "memfd_create", "membarrier"):
                self.assertEqual(run(data, t[call]), ALLOW, call)
            self.assertEqual(run(data, t["prctl"], (4, 0)), ALLOW)          # PR_SET_DUMPABLE
            self.assertEqual(run(data, t["prctl"], (1, 9)), DENY)           # PR_SET_PDEATHSIG
            # Starting workers itself: refused.
            for call in ("wait4", "waitid", "dup3", "kill", "pidfd_send_signal", "clone", "pidfd_open"):
                self.assertEqual(run(data, t[call]), DENY, call)

    def test_the_brokers_prctl_options(self):
        t = sp.load_tables()["x86_64"]
        data = sp.compile_profile("felix-broker", "x86_64")
        for option in (15, 41, 0x53564D41):
            self.assertEqual(run(data, t["prctl"], (option,)), ALLOW)
        for option in (1, 4, 22, 38):   # PDEATHSIG, DUMPABLE, SECCOMP, NO_NEW_PRIVS
            self.assertEqual(run(data, t["prctl"], (option,)), DENY)


class Checks(unittest.TestCase):
    def insns(self, *prog):
        return sp.encode(list(prog))

    def test_a_good_program(self):
        self.assertEqual(sp.check_program(self.insns((sp.LD_W_ABS, 0, 0, 0), (sp.JMP_JEQ_K, 0, 1, 0),
                                                     (sp.RET_K, 0, 0, ALLOW), (sp.RET_K, 0, 0, DENY))), [])

    def test_any_other_default_or_return_is_refused(self):
        for k in (ALLOW, 0x80000000, 0, 0x00050000 | 38, 0x00050000 | 1, 0x7FC00000):
            problems = sp.check_program(self.insns((sp.LD_W_ABS, 0, 0, 0), (sp.RET_K, 0, 0, k)))
            self.assertTrue(problems, hex(k))

    def test_bad_jumps_loads_and_sizes(self):
        self.assertTrue(sp.check_program(self.insns((sp.JMP_JEQ_K, 5, 0, 0), (sp.RET_K, 0, 0, DENY))))
        self.assertTrue(sp.check_program(self.insns((sp.JMP_JA, 0, 0, 1), (sp.RET_K, 0, 0, DENY))))
        self.assertTrue(sp.check_program(self.insns((sp.LD_W_ABS, 0, 0, 64), (sp.RET_K, 0, 0, DENY))))
        self.assertTrue(sp.check_program(self.insns((0x07, 0, 0, 0), (sp.RET_K, 0, 0, DENY))))
        self.assertTrue(sp.check_program(b"\0" * 7))
        self.assertTrue(sp.check_program(b""))

    def test_profile_mistakes(self):
        cases = {
            'program = "x"\n[[allow]]\nwhy = "w"\ncalls = ["not_a_call"]\n': "no architecture",
            'program = "x"\n[[allow]]\nwhy = "w"\ncalls = ["read", "read"]\n': "twice",
            'program = "x"\n[[allow]]\ncalls = ["read"]\n': "`why`",
            'program = "x"\n[[allow]]\nwhy = "w"\ncalls = ["socket"]\nargs = [{ arg = 6, in = [1] }]\n': "0 to 5",
            'program = "x"\n[[allow]]\nwhy = "w"\ncalls = ["ioctl"]\nargs = [{ arg = 1, mask = 15, in = [16] }]\n': "values",
            'program = "x"\ndefault = "allow"\n[[allow]]\nwhy = "w"\ncalls = ["read"]\n': "only",
        }
        with tempfile.TemporaryDirectory() as d:
            (pathlib.Path(d) / "syscalls.toml").write_bytes(sp.TABLES.read_bytes())
            for text, why in cases.items():
                (pathlib.Path(d) / "bad.toml").write_text(text)
                with self.assertRaisesRegex(ValueError, why):
                    sp.compile_profile("bad", "x86_64", pathlib.Path(d))


class Pools(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.profiles = pathlib.Path(self.dir.name)
        (self.profiles / "syscalls.toml").write_bytes(sp.TABLES.read_bytes())
        (self.profiles / "worker.toml").write_text('program = "w"\n[[allow]]\nwhy = "w"\ncalls = ["read"]\n')

    def tearDown(self):
        self.dir.cleanup()

    def config(self, service_profile: str = "") -> dict:
        service = {"name": "svc", "children": {"seccomp": f"{sp.INSTALL_DIR}/worker.bpf"}}
        if service_profile:
            service["seccomp"] = f"{sp.INSTALL_DIR}/{service_profile}.bpf"
        return {"service": [service]}

    def test_a_profile_only_a_pool_names_is_compiled(self):
        files = sp.programs_for(self.config(), "x86_64", self.profiles)
        self.assertEqual(files, {f"{sp.INSTALL_DIR}/worker.bpf": sp.compile_profile("worker", "x86_64", self.profiles)})

    def test_a_pools_profile_may_not_allow_a_namespace_or_a_mount(self):
        for call in ("unshare", "setns", "mount", "fsmount"):
            (self.profiles / "worker.toml").write_text(
                f'program = "w"\n[[allow]]\nwhy = "w"\ncalls = ["read", "{call}"]\n')
            with self.assertRaisesRegex(ValueError, f"allows {call}"):
                sp.programs_for(self.config(), "x86_64", self.profiles)
        # The same profile as a service's own is not a pool's.
        (self.profiles / "svc.toml").write_text('program = "s"\n[[allow]]\nwhy = "w"\ncalls = ["unshare"]\n')
        (self.profiles / "worker.toml").write_text('program = "w"\n[[allow]]\nwhy = "w"\ncalls = ["read"]\n')
        self.assertIn(f"{sp.INSTALL_DIR}/svc.bpf", sp.programs_for(self.config("svc"), "x86_64", self.profiles))


class Listeners(unittest.TestCase):
    """A profile that allows `listen` is only for a service with a TCP port
    to listen on (#272): an unbound `listen` takes a port Landlock's bind
    right does not cover."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.profiles = pathlib.Path(self.dir.name)
        (self.profiles / "syscalls.toml").write_bytes(sp.TABLES.read_bytes())
        (self.profiles / "server.toml").write_text(
            'program = "s"\n[[allow]]\nwhy = "s"\ncalls = ["socket", "bind", "listen", "accept4"]\n')

    def tearDown(self):
        self.dir.cleanup()

    def config(self, **ports) -> dict:
        return {"service": [{"name": "svc", "seccomp": f"{sp.INSTALL_DIR}/server.bpf", **ports}]}

    def test_listen_needs_a_tcp_port(self):
        for ports in ({}, {"listen": ["udp/53"]}, {"listen_local": ["udp/9000"]}):
            with self.assertRaisesRegex(ValueError, "allows listen, but the service lists no TCP port"):
                sp.programs_for(self.config(**ports), "x86_64", self.profiles)
        for ports in ({"listen": ["tcp/7000"]}, {"listen_local": ["tcp/9100"]}):
            self.assertIn(f"{sp.INSTALL_DIR}/server.bpf", sp.programs_for(self.config(**ports), "x86_64", self.profiles))

    def test_a_child_pool_never_listens(self):
        # Whatever its service lists: a pool's children have no port.
        config = {"service": [{"name": "svc", "seccomp": "/usr/lib/other.bpf", "listen": ["tcp/7000"],
                               "children": {"seccomp": f"{sp.INSTALL_DIR}/server.bpf"}}]}
        with self.assertRaisesRegex(ValueError, "svc's child pool.*allows listen"):
            sp.programs_for(config, "x86_64", self.profiles)

    def test_the_images_services_pass(self):
        for variant in ic.VARIANTS:
            config = ic.tomllib.loads(ic.variant_init_config(variant).decode())
            for service in config.get("service", []):
                stem = service.get("seccomp", "").removeprefix(sp.INSTALL_DIR + "/").removesuffix(".bpf")
                if stem in sp.profile_names():
                    self.assertEqual(sp.listen_problems(service, sp.load_profile(stem), stem), [], service["name"])


class Image(unittest.TestCase):
    def test_the_test_variant_installs_the_profiles_its_smoke_services_name(self):
        config = ic.tomllib.loads(ic.variant_init_config("test").decode())
        by_name = {s["name"]: s for s in config["service"]}
        want = {"smoke-controlplane": "felix-controlplane", "smoke-broker": "felix-broker", "smoke-felixd": "felixd"}
        for arch in sp.ARCHES:
            files = ic.variant_files("test", arch)
            for service, profile in want.items():
                path = f"{sp.INSTALL_DIR}/{profile}.bpf"
                self.assertEqual(by_name[service]["seccomp"], path)
                self.assertEqual(files[path], sp.compile_profile(profile, arch))
                # The program the profile was recorded from is the one the service runs.
                self.assertIn(sp.load_profile(profile)["program"], by_name[service]["exec"])
            self.assertNotIn(f"{sp.INSTALL_DIR}/join.bpf", files)

    def test_the_smoke_services_landlock_is_narrowed(self):
        config = ic.tomllib.loads(ic.variant_init_config("test").decode())
        for s in config["service"]:
            if not s["name"].startswith("smoke-"):
                continue
            ll = s["landlock"]
            own = f"/var/lib/ninelives/{s['state_dir']}"
            self.assertEqual(ll["execute"], ["/usr/lib"])
            self.assertEqual(sorted(set(ll.get("read", [])) - {own}), ["/etc/ld.so.cache", "/proc"])
            self.assertEqual(ll.get("write", []), [] if s["name"] == "smoke-felixd" else [own])
            self.assertNotIn("devices", ll)


if __name__ == "__main__":
    unittest.main()
