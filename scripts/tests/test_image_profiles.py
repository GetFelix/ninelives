"""Deployment profiles in the image build, and the compute profile's volumes partition
(images/profiles/, docs/components/volumes-partition.md)."""
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import check_image as ci  # noqa: E402
import image_assemble as asm  # noqa: E402
import image_common as ic  # noqa: E402
import image_stage as st  # noqa: E402
import volumes_templates as vt  # noqa: E402

FS_UUID = "3f2d6a1e-8c4b-5e7f-9a0d-1b2c3d4e5f60"
MIB = 1 << 20


def superblock(size: int, **change) -> bytes:
    """A superblock as volumes_templates.py's mkfs.xfs writes it, enough for the check."""
    sb = bytearray(vt.BLOCK)
    sb[0:4] = b"XFSB"
    struct.pack_into(">I", sb, 4, vt.BLOCK)
    struct.pack_into(">Q", sb, 8, size // vt.BLOCK)
    sb[32:48] = uuid.UUID(FS_UUID).bytes
    struct.pack_into(">I", sb, 88, vt.agcount(size))
    struct.pack_into(">H", sb, 100, ci.XFS_VERSIONNUM)
    struct.pack_into(">H", sb, 102, vt.BLOCK)
    sb[108:118] = vt.LABEL.encode()
    for off, value in ((200, ci.XFS_FEATURES2), (208, ci.XFS_COMPAT), (212, ci.XFS_RO_COMPAT),
                       (216, ci.XFS_INCOMPAT), (220, ci.XFS_LOG_INCOMPAT)):
        struct.pack_into(">I", sb, off, value)
    for off, value in change.items():
        sb[int(off.lstrip("o"))] = value
    struct.pack_into("<I", sb, 224, vt.crc32c(bytes(sb[:224]) + bytes(4) + bytes(sb[228:])))
    return bytes(sb)


def template(power: int, sb: bytes | None = None, zero=((1, 3),), blocks=(0, 9)) -> bytes:
    size = 1 << power
    data = (sb or superblock(size)) + b"\1" * vt.BLOCK * (len(blocks) - 1)
    return vt.encode(size, list(zero), list(blocks), data)


def first_block(data: bytes, number: int) -> bytes:
    """A template whose first block number is changed, which encode() refuses to write."""
    nranges = struct.unpack_from("<I", data, 16)[0]
    at = 24 + 16 * nranges
    return data[:at] + struct.pack("<Q", number) + data[at + 8:]


class Profiles(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)

    def test_base_has_no_file_and_changes_nothing(self):
        self.assertEqual(ic.load_profile("base"), ic.BASE_PROFILE)
        (self.dir / "base.toml").write_text('profile = "base"\n')
        with self.assertRaises(ValueError):
            ic.load_profile("base", self.dir)

    def test_the_compute_profile(self):
        p = ic.load_profile("compute")
        self.assertEqual(p, {"profile": "compute", "kernel": "compute", "volumes": True, "seal": False,
                             "arch": ["x86_64", "aarch64"],
                             "programs": ["nl-net-bridge", "nl-guest-dhcp", "nl-vm-driver", "nl-storage-local",
                                          "nl-storage-replicated", "nl-disk-relay", "nl-storage-box",
                                          "nl-backup", "nl-tunnel", "nl-guest", "nl-vm-console"]})
        for arch in ("x86_64", "aarch64"):
            self.assertTrue(ic.kernel_resolved(arch, p).exists(), arch)
        self.assertEqual(ic.kernel_resolved("x86_64", ic.BASE_PROFILE).name, "qemu-x86_64.config")

    def test_seal_is_for_a_profile_with_volumes(self):
        for text in ('profile = "p"\nseal = true\n', 'profile = "p"\nvolumes = true\nseal = "yes"\n'):
            (self.dir / "p.toml").write_text(text)
            with self.assertRaises(ValueError, msg=text):
                ic.load_profile("p", self.dir)
        (self.dir / "p.toml").write_text('profile = "p"\nvolumes = true\nseal = true\n')
        self.assertTrue(ic.load_profile("p", self.dir)["seal"])

    def test_a_profile_file_is_held_to_its_keys(self):
        for text in ('profile = "other"\n', 'profile = "p"\nplugins = []\n', 'profile = "p"\nkernel = "nosuch"\n',
                     'profile = "p"\nvolumes = "yes"\n', 'profile = "p"\nprograms = ["nl-sh"]\n',
                     'profile = "p"\nprograms = "nl-vm-driver"\n', 'profile = "p"\nprograms = ["nl-vm-driver", "nl-vm-driver"]\n'):
            (self.dir / "p.toml").write_text(text)
            with self.assertRaises(ValueError, msg=text):
                ic.load_profile("p", self.dir)
        for name in ("Compute", "../compute", "", "nosuch"):
            with self.assertRaises(ValueError, msg=name):
                ic.load_profile(name, self.dir)

    def test_its_programs_are_pinned_executables_of_its_own(self):
        # Each program the profile installs is in its executables.toml, with
        # its libraries pinned, and only there: no other image has one.
        compute = ic.load_profile("compute")
        own = ic.load_toml(ic.IMAGES / "profiles" / "compute" / "executables.toml")["executable"]
        paths = {e["path"] for e in own}
        for name in compute["programs"]:
            self.assertIn(f"{ic.JOIN_DIR}/{name}", paths, name)
        base = {e["path"] for e in ic.load_toml(ic.IMAGES / "executables.toml")["executable"]}
        self.assertFalse({f"{ic.JOIN_DIR}/{n}" for n in ic.PROGRAMS} & base)

    def test_every_profiles_production_image_has_what_a_joined_machine_runs(self):
        own = list(ic.PRODUCTION_PROGRAMS)
        self.assertEqual(own, ["nl-credentials", "nl-links", "nl-figures", "nl-security-relay"])
        paths = [f"{ic.JOIN_DIR}/{name}" for name in own]
        for profile in (ic.BASE_PROFILE, ic.load_profile("compute")):
            for variant in ic.VARIANTS:
                has = own if variant == "production" else []
                programs = ic.variant_programs(variant, profile)
                self.assertEqual(list(programs), has + list(profile["programs"]), variant)
                for arch in profile["arch"]:
                    target = ic.load_toml(ic.target_path(arch))
                    listed = [e["path"] for e in ic.for_arch(ic.variant_executables(variant, target, profile=profile), arch)
                              if e["path"] in paths]
                    self.assertEqual(listed, paths if has else [], (variant, arch))
        # No profile installs one by itself, which would put it in there twice.
        for name in own:
            (self.dir / "p.toml").write_text(f'profile = "p"\nprograms = ["{name}"]\n')
            with self.assertRaises(ValueError):
                ic.load_profile("p", self.dir)

    def test_nl_profile_picks_it(self):
        old = os.environ.get("NL_PROFILE")
        try:
            os.environ.pop("NL_PROFILE", None)
            self.assertEqual(ic.target_profile()["profile"], "base")
            os.environ["NL_PROFILE"] = "compute"
            self.assertEqual(ic.target_profile()["profile"], "compute")
            os.environ["NL_PROFILE"] = "nosuch"
            with self.assertRaises(SystemExit):
                ic.target_profile()
        finally:
            os.environ.pop("NL_PROFILE", None)
            if old is not None:
                os.environ["NL_PROFILE"] = old

    def test_the_sums_partition_is_one_percent_rounded_up(self):
        self.assertEqual(ic.volumes_sizes({"sizes": {"volumes_mib": 512}}), (512, 6))
        self.assertEqual(ic.volumes_sizes({"sizes": {"volumes_mib": 1000}}), (1000, 10))
        self.assertEqual(ic.volumes_sizes({"sizes": {"volumes_mib": 1001}}), (1001, 11))
        for bad in (511, None, "512"):
            with self.assertRaises(ValueError):
                ic.volumes_sizes({"sizes": {"volumes_mib": bad}})
        for arch in ("x86_64", "aarch64"):
            ic.volumes_sizes(ic.load_toml(ic.target_path(arch)))

    def test_a_profile_may_have_budget_limits_of_its_own(self):
        budget = {"x86_64": {"uki": 1, "raw": 2, "compute": {"uki": 3}}}
        self.assertEqual(ic.budget_for("x86_64", ic.BASE_PROFILE, budget), {"uki": 1, "raw": 2})
        self.assertEqual(ic.budget_for("x86_64", ic.load_profile("compute"), budget), {"uki": 3, "raw": 2})
        with self.assertRaises(ValueError):
            ic.budget_for("x86_64", ic.load_profile("compute"), {"x86_64": {"uki": 1, "compute": {"disk": 3}}})
        for arch in ("x86_64", "aarch64"):
            real = ic.budget_for(arch, ic.load_profile("compute"))
            self.assertGreater(real["uki"], ic.budget_for(arch, ic.BASE_PROFILE)["uki"], arch)

    def test_os_release_names_a_profile_but_base_stays_as_it_was(self):
        base = asm.os_release("production", "a" * 40, ic.BASE_PROFILE)
        self.assertNotIn("NINELIVES_PROFILE", base)
        self.assertTrue(asm.os_release("production", "a" * 40, ic.load_profile("compute")).endswith("NINELIVES_PROFILE=compute\n"))
        self.assertEqual(st.os_release("test", "b" * 40), st.os_release("test", "b" * 40, ic.BASE_PROFILE))
        self.assertIn("NINELIVES_PROFILE=compute\n", st.os_release("test", "b" * 40, ic.load_profile("compute")))

    def test_the_test_image_holds_the_profiles_kernel_config(self):
        files = ic.variant_files("test", "x86_64", profile=ic.load_profile("compute"))
        self.assertEqual(files[ic.TEST_KERNEL_CONFIG], (ic.RESOLVED / "qemu-compute-x86_64.config").read_bytes())
        self.assertEqual(ic.variant_files("test", "x86_64")[ic.TEST_KERNEL_CONFIG],
                         (ic.RESOLVED / "qemu-x86_64.config").read_bytes())


class ProfileLists(unittest.TestCase):
    """images/profiles/<name>/: what a profile's root adds to the image's lists."""

    def setUp(self):
        self.compute = ic.load_profile("compute")
        self.target = ic.load_toml(ic.target_path("x86_64"))

    def test_the_compute_root_keeps_qemu_and_base_does_not(self):
        names = lambda profile: {p["name"] for p in ic.variant_packages("production", profile=profile)}
        base, compute = names(ic.BASE_PROFILE), names(self.compute)
        self.assertNotIn("qemu-system-x86", base)
        self.assertIn("qemu-system-x86", compute)
        self.assertLessEqual(base, compute)
        execs = {e["path"] for e in ic.variant_executables("production", self.target, profile=self.compute)}
        self.assertIn("/usr/bin/qemu-system-x86_64", execs)
        self.assertNotIn("/usr/bin/qemu-system-x86_64",
                         {e["path"] for e in ic.variant_executables("production", self.target, profile=ic.BASE_PROFILE)})

    def test_the_compute_services_are_the_production_images_only(self):
        # [guest] in every variant; the compute services and their users only
        # where a join gives them a role and Felix's settings.
        services = ("net-bridge", "storage-local", "guest-dhcp", "tunnel", "vm-qemu", "vm-guest", "vm-console")
        for variant in ("production", "test", "development"):
            config = ic.tomllib.loads(ic.variant_init_config(variant, profile=self.compute).decode())
            names = {s["name"] for s in config["service"]}
            self.assertEqual(config["guest"]["lease_s"], 600, variant)
            users = {u["name"] for u in ic.variant_users(variant, profile=self.compute)["user"]}
            if variant == "production":
                self.assertLessEqual(set(services), names)
                self.assertLessEqual(set(services), users)
                self.assertEqual(ic.uid_range_problems(ic.variant_users(variant, profile=self.compute), config), [])
            else:
                self.assertFalse(set(services) & names, variant)
                self.assertFalse(set(services) & users, variant)
        base = ic.tomllib.loads(ic.variant_init_config("production", profile=ic.BASE_PROFILE).decode())
        self.assertNotIn("guest", base)

    def test_vm_guest_reaches_only_vm_qemus_app_socket_and_felix(self):
        config = ic.tomllib.loads(ic.variant_init_config("production", profile=self.compute).decode())
        services = {s["name"]: s for s in config["service"]}
        qemu, guest, renew = services["vm-qemu"], services["vm-guest"], services["renew-vm-guest"]
        console, renew_console = services["vm-console"], services["renew-vm-console"]
        at = qemu["exec"].index("--app-peer")
        self.assertEqual(int(qemu["exec"][at + 1]), guest["uid"])
        at_console = qemu["exec"].index("--console-proxy")
        self.assertEqual(int(qemu["exec"][at_console + 1]), console["uid"])
        self.assertEqual(qemu["run_dir"]["mode"], 0o750)
        self.assertIn(qemu["run_dir"]["gid"], guest["groups"])
        self.assertIn(qemu["run_dir"]["gid"], console["groups"])
        self.assertEqual(
            [s["name"] for s in config["service"] if qemu["run_dir"]["gid"] in s.get("groups", [])],
            ["vm-guest", "vm-console"],
        )
        self.assertEqual(guest["env"]["NL_APP_SOCKET"], "/run/ninelives/vm-qemu/app")
        self.assertEqual(guest["connect"], ["udp/5000", "tcp/8443"])
        self.assertNotIn("listen", guest)
        self.assertNotIn("listen_local", guest)
        self.assertEqual(guest["seccomp"], "/usr/lib/ninelives/seccomp/vm-guest.bpf")
        self.assertEqual(renew["renews"], "vm-guest")
        self.assertEqual(renew["uid"], guest["uid"])
        self.assertEqual(renew["gid"], guest["gid"])
        self.assertIn("/var/lib/ninelives/credentials/vm-guest", renew["landlock"]["write"])
        self.assertIn("/var/lib/ninelives/credentials/vm-guest", guest["landlock"]["read"])
        self.assertNotIn("write", guest["landlock"])
        self.assertGreater(guest["phase"], qemu["phase"])
        self.assertEqual(console["connect"], ["udp/5000", "tcp/8443"])
        self.assertNotIn("listen", console)
        self.assertNotIn("listen_local", console)
        self.assertEqual(console["seccomp"], "/usr/lib/ninelives/seccomp/vm-console.bpf")
        self.assertEqual(renew_console["renews"], "vm-console")
        self.assertEqual(renew_console["uid"], console["uid"])
        self.assertEqual(renew_console["gid"], console["gid"])
        self.assertIn("/var/lib/ninelives/credentials/vm-console", renew_console["landlock"]["write"])
        self.assertIn("/var/lib/ninelives/credentials/vm-console", console["landlock"]["read"])
        self.assertNotIn("write", console["landlock"])
        self.assertGreater(console["phase"], qemu["phase"])

    def test_the_pool_takes_the_longest_command_line_vm_qemu_writes(self):
        # vm-qemu checks every command line it writes against MAX_ARGS, and
        # the pool refuses one over its args_max: the two must be the same.
        text = (ic.ROOT / "plugins" / "vm-qemu" / "src" / "command.rs").read_text()
        most = int(re.search(r"^pub const MAX_ARGS: usize = (\d+);$", text, re.M).group(1))
        config = ic.tomllib.loads(ic.variant_init_config("production", profile=self.compute).decode())
        pool = next(s for s in config["service"] if s["name"] == "vm-qemu")["children"]
        self.assertEqual(pool["args_max"], most)

    def test_the_responders_lease_is_the_guests(self):
        config = ic.tomllib.loads(ic.variant_init_config("production", profile=self.compute).decode())
        dhcp = next(s for s in config["service"] if s["name"] == "guest-dhcp")
        at = dhcp["exec"].index("--lease-seconds")
        self.assertEqual(int(dhcp["exec"][at + 1]), config["guest"]["lease_s"])

    def test_net_bridge_takes_each_of_its_peers_uids(self):
        config = ic.tomllib.loads(ic.variant_init_config("production", profile=self.compute).decode())
        services = {s["name"]: s for s in config["service"]}
        bridge = services["net-bridge"]
        for flag, name in (("--driver", "vm-qemu"), ("--responder", "guest-dhcp"), ("--tunnel", "tunnel")):
            peer = services[name]
            self.assertEqual(int(bridge["exec"][bridge["exec"].index(flag) + 1]), peer["uid"], name)
            # Its socket's directory lets them in by this group.
            self.assertIn(bridge["run_dir"]["gid"], peer["groups"], name)

    def test_a_disk_goes_from_the_driver_to_the_relay_to_the_service(self):
        config = ic.tomllib.loads(ic.variant_init_config("production", profile=self.compute).decode())
        services = {s["name"]: s for s in config["service"]}

        def flag(name, flag):
            command = services[name]["exec"]
            return command[command.index(flag) + 1]
        for name, peer in (("storage-local", "vm-qemu"), ("disk-relay", "vm-qemu"), ("storage-replicated", "disk-relay"),
                           ("box-relay", "vm-qemu"), ("storage-box", "box-relay")):
            self.assertEqual(int(flag(name, "--vm-driver")), services[peer]["uid"], name)
            self.assertIn(services[name]["run_dir"]["gid"], services[peer]["groups"], name)
        for relay, service in (("disk-relay", "storage-replicated"), ("box-relay", "storage-box")):
            self.assertEqual(flag(relay, "--service"), f"/run/ninelives/{service}/attach")
            # The VM driver has the relays' sockets at these paths built in.
            self.assertEqual(flag(relay, "--attach"), f"/run/ninelives/{relay}/attach")

    def test_only_storage_boxs_service_reaches_the_boxes_ports(self):
        config = ic.tomllib.loads(ic.variant_init_config("production", profile=self.compute).decode())
        for port in ("tcp/111", "tcp/635", "tcp/892", "tcp/2049", "tcp/3260", "tcp/20048"):
            self.assertEqual([s["name"] for s in config["service"] if port in s.get("connect", [])], ["storage-box"])

    def test_storage_local_alone_has_images_fetched(self):
        config = ic.tomllib.loads(ic.variant_init_config("production", profile=self.compute).decode())
        services = {s["name"]: s for s in config["service"]}
        backup, store = services["backup"], services["storage-local"]

        def flag(service, flag):
            return service["exec"][service["exec"].index(flag) + 1]
        self.assertEqual(flag(store, "--backup"), flag(backup, "--socket"))
        self.assertEqual(int(flag(backup, "--peer")), store["uid"])
        self.assertEqual([s["name"] for s in config["service"] if backup["run_dir"]["gid"] in s.get("groups", [])], ["storage-local"])
        # The bucket is reached by it and not by who has the volumes.
        self.assertIn("tcp/443", backup["connect"])
        self.assertIn("tcp/9443", backup["connect"])
        self.assertEqual(flag(backup, "--ca"), "/var/lib/ninelives/trust/cluster.pem")
        self.assertIn("/var/lib/ninelives/trust", backup["landlock"]["read"])
        self.assertEqual(store["connect"], ["udp/5000"])

    def test_what_shares_the_volumes_partition_reads_what_the_others_promised(self):
        config = ic.tomllib.loads(ic.variant_init_config("production", profile=self.compute).decode())
        stores = {s["name"]: s for s in config["service"] if s.get("volumes_dir")}
        self.assertEqual(sorted(stores), ["storage-local", "storage-replicated"])
        for name, other in (("storage-local", "storage-replicated"), ("storage-replicated", "storage-local")):
            s = stores[name]
            says = {f: s["exec"][s["exec"].index(f) + 1] for f in ("--promised", "--beside")}
            self.assertEqual(says, {"--promised": f"/run/ninelives/{name}/promised", "--beside": f"/run/ninelives/{other}/promised"})
            self.assertIn(stores[other]["run_dir"]["gid"], s["groups"])
            self.assertIn(f"/run/ninelives/{other}", s["landlock"]["read"])

    def test_the_joins_list_is_every_services_join_env(self):
        for profile in (ic.BASE_PROFILE, self.compute):
            config = ic.tomllib.loads(ic.variant_init_config("production", profile=profile).decode())
            join = next(s for s in config["service"] if s.get("first_boot"))
            listed = join["exec"][join["exec"].index(ic.JOIN_ENV_FLAG) + 1].split(",")
            want = sorted({n for s in config["service"] for n in s.get("join_env", [])}, key=str.encode)
            self.assertEqual(listed, want)
        self.assertIn("NINELIVES_INCARNATION", listed)

    def test_a_profiles_service_takes_the_place_of_one_of_its_name(self):
        base = ic.tomllib.loads(ic.variant_init_config("production", profile=ic.BASE_PROFILE).decode())
        compute = ic.tomllib.loads(ic.variant_init_config("production", profile=self.compute).decode())
        names = [s["name"] for s in compute["service"]]
        self.assertEqual(names.count("figures"), 1)
        figures = {s["name"]: s for s in compute["service"]}["figures"]
        self.assertEqual(figures["env"]["NL_FIGURES_PORTS"], "felixd=127.0.0.1:9103 vm-driver=127.0.0.1:9102")
        self.assertEqual(figures["connect_local"], ["tcp/9102", "tcp/9103"])
        was = {s["name"]: s for s in base["service"]}["figures"]
        self.assertEqual(was["env"]["NL_FIGURES_PORTS"], "felixd=127.0.0.1:9103")
        self.assertEqual(was["connect_local"], ["tcp/9103"])
        # A role variant runs its service's exec, so the two differ in nothing
        # else that init check holds them to.
        for key in ("exec", "uid", "gid", "seccomp", "phase", "kind", "roles"):
            self.assertEqual(figures[key], was[key], key)
        vm_qemu = {s["name"]: s for s in compute["service"]}["vm-qemu"]
        port = vm_qemu["exec"][vm_qemu["exec"].index("--metrics") + 1]
        self.assertIn(f"vm-driver={port}", figures["env"]["NL_FIGURES_PORTS"].split())
        self.assertEqual(vm_qemu["listen_local"], ["tcp/" + port.rsplit(":", 1)[1]])
        self.assertEqual(vm_qemu["exec"][vm_qemu["exec"].index("--io-device") + 1], "auto")
        self.assertIn("/proc", vm_qemu["landlock"]["read"])

    def test_without_services_cuts_a_table_and_its_comment_only(self):
        text = (b'[machine]\nrole = "x"\n\n# a\n[[service]]\nname = "a"\n\n'
                b'# b, two lines\n# of it\n[[service]]\nname = "b"\n[service.children]\nexec = "/q"\n\n'
                b'[[service]]\nname = "c"\n')
        cut = ic.without_services(text, ["b"])
        self.assertEqual(cut, b'[machine]\nrole = "x"\n\n# a\n[[service]]\nname = "a"\n\n[[service]]\nname = "c"\n')
        self.assertEqual(ic.without_services(text, ["z"]), text)
        both = ic.tomllib.loads(ic.without_services(text, ["a", "c"]).decode())
        self.assertEqual([s["name"] for s in both["service"]], ["b"])
        self.assertEqual(both["machine"], {"role": "x"})

    def test_with_join_env_rewrites_only_the_joins_list(self):
        text = (b'[[service]]\nname = "join"\nfirst_boot = true\nexec = ["/j", "--join-env", "A"]\n'
                b'[[service]]\nname = "s"\njoin_env = ["B", "A"]\n')
        self.assertIn(b'"--join-env", "A,B"', ic.with_join_env(text))
        same = text.replace(b'"A"]\n[[', b'"A,B"]\n[[')
        self.assertEqual(ic.with_join_env(same), same)
        no_join = b'[[service]]\nname = "s"\njoin_env = ["B"]\n'
        self.assertEqual(ic.with_join_env(no_join), no_join)
        twice = text + b'# "--join-env", "A"\n'
        with self.assertRaises(ValueError):
            ic.with_join_env(twice)

    def test_removals_add_the_profiles_and_drop_what_it_keeps(self):
        removals = ic.load_removals(ic.ROOT / "rootfs" / "removals.toml")
        base = ic.variant_removals("production", removals, profile=ic.BASE_PROFILE)
        compute = ic.variant_removals("production", removals, profile=self.compute)
        self.assertIn("libblkid1", base)
        self.assertNotIn("libblkid1", compute)
        self.assertNotIn("ipxe-qemu", base)
        self.assertIn("ipxe-qemu", compute)
        kept = {p["name"] for p in ic.variant_packages("production", profile=self.compute)}
        self.assertFalse(kept & set(compute))

    def test_prune_and_public_keys_are_the_profiles_and_filled_in(self):
        self.assertEqual(ic.profile_prune(self.target, ic.BASE_PROFILE), [])
        paths = [p for rule in ic.profile_prune(self.target, self.compute) for p in rule["paths"]]
        self.assertIn("/usr/lib/x86_64-linux-gnu/qemu", paths)
        self.assertFalse([p for p in paths if "{" in p])
        self.assertTrue(all(rule.get("reason") for rule in ic.profile_prune(self.target, self.compute)))
        base = {k["path"] for k in ic.public_keys(self.target, ic.BASE_PROFILE)}
        compute = {k["path"] for k in ic.public_keys(self.target, self.compute)}
        gio = "/usr/lib/x86_64-linux-gnu/libgio-2.0.so.0.8400.4"
        self.assertNotIn(gio, base)
        self.assertEqual(compute, base | {gio})

    def test_each_lock_resolves_the_profiles_built_for_it(self):
        x86 = {p["name"] for p in ic.every_root_package("x86_64")}
        arm = {p["name"] for p in ic.every_root_package("aarch64")}
        self.assertIn("qemu-system-x86", x86)
        self.assertNotIn("qemu-system-x86", arm)
        self.assertIn("qemu-system-arm", arm)
        self.assertIn("qemu-efi-aarch64", arm)
        self.assertNotIn("qemu-system-arm", x86)
        self.assertNotIn("ovmf", arm)

    def test_aarch64_compute_init_config_names_aavmf_and_qemu_aarch64(self):
        for arch, qemu, fw in (("x86_64", "/usr/bin/qemu-system-x86_64", "/usr/share/OVMF"),
                               ("aarch64", "/usr/bin/qemu-system-aarch64", "/usr/share/AAVMF")):
            config = ic.tomllib.loads(ic.variant_init_config("production", profile=self.compute, arch=arch).decode())
            vm_qemu = next(s for s in config["service"] if s["name"] == "vm-qemu")
            self.assertEqual(vm_qemu["children"]["exec"], qemu, arch)
            self.assertIn(fw, vm_qemu["landlock"]["read"], arch)

    def test_a_profile_is_refused_on_an_arch_it_is_not_built_for(self):
        saved = {k: os.environ.get(k) for k in ("NL_PROFILE", "NL_ARCH")}
        profiles = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, profiles)
        (profiles / "x86only.toml").write_text('profile = "x86only"\narch = ["x86_64"]\n')
        orig_dir = ic.PROFILES_DIR
        try:
            ic.PROFILES_DIR = profiles
            os.environ["NL_PROFILE"] = "x86only"
            os.environ["NL_ARCH"] = "aarch64"
            with self.assertRaises(SystemExit):
                ic.target_profile()
            os.environ["NL_ARCH"] = "x86_64"
            self.assertEqual(ic.target_profile()["profile"], "x86only")
        finally:
            ic.PROFILES_DIR = orig_dir
            for k, v in saved.items():
                os.environ.pop(k, None)
                if v is not None:
                    os.environ[k] = v

    def test_a_profiles_list_holds_only_its_table(self):
        images = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, images)
        (images / "profiles" / "p").mkdir(parents=True)
        (images / "profiles" / "p.toml").write_text('profile = "p"\n')
        (images / "packages.toml").write_text("")
        (images / "profiles" / "p" / "packages.toml").write_text('[[package]]\nname = "a"\nreason = "r"\n')
        profile = ic.load_profile("p", images / "profiles")
        self.assertEqual([p["name"] for p in ic.variant_packages("production", images, profile)], ["a"])
        (images / "profiles" / "p" / "packages.toml").write_text('[[executable]]\npath = "/x"\n')
        with self.assertRaises(ValueError):
            ic.variant_packages("production", images, profile)


class Partitions(unittest.TestCase):
    TARGET = {"architecture": "x86_64", "root_type": "root-x86-64",
              "sizes": {"esp_mib": 256, "config_mib": 1, "data_mib": 128, "volumes_mib": 512}}

    def definitions(self, marker):
        d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        f = d / "f"
        f.write_bytes(b"")
        asm.repart_definitions(d, self.TARGET, MIB, MIB, d, f, f, f, marker)
        return {p.name: p.read_text() for p in sorted(d.glob("*.conf"))}

    def test_base_has_seven_partitions(self):
        self.assertEqual(len(self.definitions(None)), 7)

    def test_volumes_come_last_with_the_marker_and_sums_after(self):
        marker = pathlib.Path("/m")
        defs = self.definitions(marker)
        self.assertEqual(list(defs)[-2:], ["70-volumes.conf", "80-volumes-sums.conf"])
        self.assertIn("Label=ninelives-volumes\n", defs["70-volumes.conf"])
        self.assertIn("CopyBlocks=/m\n", defs["70-volumes.conf"])
        self.assertIn(f"SizeMaxBytes={512 * MIB}\n", defs["70-volumes.conf"])
        self.assertIn(f"SizeMinBytes={6 * MIB}\n", defs["80-volumes-sums.conf"])
        self.assertNotIn("CopyBlocks", defs["80-volumes-sums.conf"])

    def test_the_marker_is_inits(self):
        source = (SCRIPTS.parent / "init" / "src" / "volumes.rs").read_text()
        self.assertIn('MARKER_TEXT: &[u8] = b"' + asm.VOLUMES_MARKER_TEXT.decode().replace("\n", "\\n") + '"', source)
        self.assertEqual(len(asm.VOLUMES_MARKER), 512)

    def parts(self):
        sizes = [("esp", 256), ("ninelives-root-a", 64), ("ninelives-verity-a", 1), ("ninelives-root-b", 64),
                 ("ninelives-verity-b", 1), ("ninelives-config", 1), ("ninelives-data", 128),
                 ("ninelives-volumes", 512), ("ninelives-volumes-sums", 6)]
        types = dict(ci.gpt_partitions("x86_64", True))
        out, at = [], MIB
        for name, mib in sizes:
            out.append({"name": name, "type": types[name], "offset": at, "size": mib * MIB})
            at += mib * MIB
        return out

    def test_the_table_with_volumes(self):
        self.assertEqual(ci.check_gpt(self.parts(), self.TARGET["sizes"], True, "x86_64", True), [])
        # A base image's check refuses the two extra partitions, and the other way round.
        self.assertTrue(ci.check_gpt(self.parts(), self.TARGET["sizes"], True, "x86_64", False))
        self.assertTrue(ci.check_gpt(self.parts()[:-2], self.TARGET["sizes"], True, "x86_64", True))

    def test_the_sums_partition_is_after_volumes_and_one_percent(self):
        for change in ({"size": 5 * MIB}, {"offset": self.parts()[-1]["offset"] + MIB}):
            parts = self.parts()
            parts[-1] = {**parts[-1], **change}
            self.assertTrue(any("ninelives-volumes-sums" in o
                                for o in ci.check_gpt(parts, self.TARGET["sizes"], True, "x86_64", True)), change)
        parts = self.parts()
        parts[-2] = {**parts[-2], "offset": parts[-2]["offset"] + 512}
        self.assertTrue(ci.check_gpt(parts, self.TARGET["sizes"], True, "x86_64", True))

    def test_the_disk_holds_the_marker_and_zeros(self):
        self.assertEqual(ci.check_volumes_disk(asm.VOLUMES_MARKER, True, True), [])
        self.assertTrue(ci.check_volumes_disk(bytes(512), True, True))
        self.assertTrue(ci.check_volumes_disk(asm.VOLUMES_MARKER, False, True))
        self.assertTrue(ci.check_volumes_disk(asm.VOLUMES_MARKER, True, False))

    def test_zero_range(self):
        with tempfile.NamedTemporaryFile() as f:
            f.write(b"\0" * 1000 + b"x" + b"\0" * 1000)
            f.flush()
            p = pathlib.Path(f.name)
            self.assertTrue(ci.zero_range(p, 0, 1000))
            self.assertFalse(ci.zero_range(p, 0, 1001))
            self.assertTrue(ci.zero_range(p, 1001, 1000))
            self.assertFalse(ci.zero_range(p, 1001, 2000))


class Templates(unittest.TestCase):
    def test_a_good_template_passes(self):
        for power in (29, 42):
            self.assertEqual(ci.check_volumes_template(f"{power}.tpl", template(power), FS_UUID), [], power)

    def test_each_fault_is_found(self):
        cases = {
            "name": ("28.tpl", template(29)),
            "size against name": ("30.tpl", template(29)),
            "magic": ("29.tpl", b"NLXFS2\0\0" + template(29)[8:]),
            "truncated": ("29.tpl", template(29)[:-1]),
            "not from 0": ("29.tpl", first_block(template(29), 1)),
            "not ascending": ("29.tpl", template(29, blocks=(0, 9, 9), zero=((2, 3),))),
            "block in a zeroed range": ("29.tpl", template(29, zero=((5, 5),))),
            "outside": ("29.tpl", template(29, blocks=(0, 1 << 17))),
            "range outside": ("29.tpl", template(29, zero=(((1 << 17) - 1, 2),))),
            "checksum": ("29.tpl", template(29, sb=superblock(1 << 29)[:300] + b"\1" + superblock(1 << 29)[301:])),
            "in progress": ("29.tpl", template(29, sb=superblock(1 << 29, o126=1))),
            "sector size": ("29.tpl", template(29, sb=superblock(1 << 29, o102=0x02))),
            "a feature": ("29.tpl", template(29, sb=superblock(1 << 29, o215=0x1F))),
            "label": ("29.tpl", template(29, sb=superblock(1 << 29, o108=ord("x")))),
            "uuid": ("29.tpl", template(29, sb=superblock(1 << 29, o40=0))),
            "groups": ("42.tpl", template(42, sb=superblock(1 << 42, o91=4))),
        }
        for what, (name, data) in cases.items():
            self.assertTrue(ci.check_volumes_template(name, data, FS_UUID), what)

    def entries(self, names, data=None, mount=True):
        return [ci.Entry(f"{ic.VOLUMES_DIR}/{n}", "file", 0o444, content=data or template(int(n.split(".")[0])))
                for n in names] + ([ci.Entry(ic.VOLUMES_MOUNT, "dir", 0o555)] if mount else [])

    def test_exactly_the_fourteen(self):
        all_ = [f"{p}.tpl" for p in range(29, 43)]
        self.assertEqual(ci.check_volumes_templates(self.entries(all_), True, FS_UUID), [])
        self.assertTrue(ci.check_volumes_templates(self.entries(all_, mount=False), True, FS_UUID))
        self.assertTrue(ci.check_volumes_templates(
            self.entries(all_) + [ci.Entry(ic.VOLUMES_MOUNT + "/x", "file", 0o444, content=b"")], True, FS_UUID))
        self.assertTrue(ci.check_volumes_templates(self.entries([]), False, FS_UUID))
        self.assertTrue(ci.check_volumes_templates(self.entries(all_[1:]), True, FS_UUID))
        self.assertTrue(ci.check_volumes_templates(self.entries(all_ + ["43.tpl"]), True, FS_UUID))
        self.assertTrue(ci.check_volumes_templates(self.entries(all_[:1]), False, FS_UUID))
        self.assertEqual(ci.check_volumes_templates([], False, FS_UUID), [])

    def test_the_seal_switch_only_with_seal(self):
        switch = ci.Entry(ic.SEAL_SWITCH, "file", 0o444, content=ic.SEAL_TEXT)
        self.assertEqual(ci.check_seal_switch([switch], True), [])
        self.assertEqual(ci.check_seal_switch([], False), [])
        self.assertTrue(ci.check_seal_switch([], True))
        self.assertTrue(ci.check_seal_switch([switch], False))
        self.assertTrue(ci.check_seal_switch([ci.Entry(ic.SEAL_SWITCH, "file", 0o444, content=b"x")], True))
        self.assertTrue(ci.check_seal_switch([ci.Entry(ic.SEAL_SWITCH, "file", 0o644, content=ic.SEAL_TEXT)], True))
        source = (SCRIPTS.parent / "init" / "src" / "sealed.rs").read_text()
        self.assertIn(f'SWITCH: &str = "{ic.SEAL_SWITCH}";', source)

    def test_the_paths_are_inits(self):
        source = (SCRIPTS.parent / "init" / "src" / "volumes.rs").read_text()
        self.assertIn(f'MOUNT_DIR: &str = "{ic.VOLUMES_MOUNT}";', source)
        self.assertIn(f'TEMPLATES: &str = "{ic.VOLUMES_DIR}";', source)
        self.assertIn(f'PARTITION: &str = "{asm.VOLUMES_LABEL}";', source)

    def test_staging_takes_exactly_the_fourteen(self):
        d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        for p in range(29, 43):
            (d / f"{p}.tpl").write_bytes(template(p))
        files = st.volumes_templates(d)
        self.assertEqual(sorted(files), sorted(f"{ic.VOLUMES_DIR}/{p}.tpl" for p in range(29, 43)))
        (d / "43.tpl").write_bytes(b"")
        with self.assertRaises(SystemExit):
            st.volumes_templates(d)
        (d / "43.tpl").unlink()
        (d / "29.tpl").write_bytes(b"junk")
        with self.assertRaises(SystemExit):
            st.volumes_templates(d)


def tmpfs() -> str | None:
    d = "/dev/shm"
    return d if os.path.isdir(d) and os.access(d, os.W_OK) else None


@unittest.skipUnless(shutil.which("mkfs.xfs") and tmpfs(), "needs mkfs.xfs and a tmpfs")
class RealTemplates(unittest.TestCase):
    def test_what_mkfs_xfs_writes_passes_the_check(self):
        work = pathlib.Path(tempfile.mkdtemp(dir=tmpfs()))
        try:
            for power in (vt.SMALLEST, vt.SMALLEST + 3):
                size = 1 << power
                f = work / "volumes.xfs"
                with f.open("wb") as h:
                    h.truncate(size)
                subprocess.run(vt.mkfs_args(f, size, FS_UUID), check=True)
                fd = os.open(f, os.O_RDONLY)
                zero, blocks, data = vt.scan(fd, 1_766_620_800)
                os.close(fd)
                f.unlink()
                self.assertEqual(ci.check_volumes_template(f"{power}.tpl", vt.encode(size, zero, blocks, data), FS_UUID), [])
        finally:
            shutil.rmtree(work)


class LanGuests(unittest.TestCase):
    """Optional [lan].guests toggle via NL_LAN_GUESTS (#583; off by default)."""

    def setUp(self):
        self.compute = ic.load_profile("compute")
        self.old = os.environ.pop("NL_LAN_GUESTS", None)

    def tearDown(self):
        os.environ.pop("NL_LAN_GUESTS", None)
        if self.old is not None:
            os.environ["NL_LAN_GUESTS"] = self.old

    def test_off_by_default_leaves_all_images_without_lan(self):
        for variant, profile in (("production", ic.BASE_PROFILE), ("issuer", ic.BASE_PROFILE), ("production", self.compute)):
            raw = ic.variant_init_config(variant, profile=profile)
            self.assertEqual(raw, ic.variant_init_config(variant, profile=profile, lan_guests=[]))
            self.assertNotIn("lan", ic.tomllib.loads(raw.decode()), (variant, profile["profile"]))

    def test_nl_lan_guests_adds_lan_table_to_base_issuer_and_compute(self):
        os.environ["NL_LAN_GUESTS"] = "10.77.0.192/26, 10.77.12.0/24"
        for variant, profile in (("production", ic.BASE_PROFILE), ("issuer", ic.BASE_PROFILE), ("production", self.compute)):
            cfg = ic.tomllib.loads(ic.variant_init_config(variant, profile=profile).decode())
            self.assertEqual(cfg["lan"], {"guests": ["10.77.0.192/26", "10.77.12.0/24"]}, (variant, profile["profile"]))
        compute_cfg = ic.tomllib.loads(ic.variant_init_config("production", profile=self.compute).decode())
        self.assertIn("guest", compute_cfg)

    def test_invalid_or_duplicate_cidrs_are_refused(self):
        for bad in (
            "10.77.0.1/24",        # host bits set
            "10.0.0.0/7",          # prefix < 8
            "10.0.0.0/33",         # prefix > 32
            "10.77.0.0/08",        # leading zero in prefix
            "10.77.0.192",         # missing prefix
            "fd00::/64",           # IPv6 not allowed
            "10.77.0.192/26,",     # empty trailing item
            ",10.77.0.192/26",     # empty leading item
            "10.77.0.192/26,10.77.0.192/26",  # duplicate
        ):
            with self.assertRaises(ValueError, msg=bad):
                ic.parse_lan_guests(bad)
        os.environ["NL_LAN_GUESTS"] = "10.77.0.1/24"
        with self.assertRaises(SystemExit):
            ic.target_lan_guests()

    def test_compute_refuses_lan_range_outside_guest_machines(self):
        with self.assertRaises(ValueError):
            ic.variant_init_config("production", profile=self.compute, lan_guests=["192.168.100.0/24"])

    def test_image_sh_forwards_nl_lan_guests(self):
        text = (ic.ROOT / "tools" / "image.sh").read_text(encoding="utf-8")
        self.assertIn("NL_LAN_GUESTS", text)


if __name__ == "__main__":
    unittest.main()
