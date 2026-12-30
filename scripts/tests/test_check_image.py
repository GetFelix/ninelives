"""One seeded violation per check in scripts/check_image.py, and a clean tree that passes them all."""
import pathlib
import struct
import sys
import tempfile
import tomllib
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(SCRIPTS / "tests"))
import check_image as ci  # noqa: E402
import image_assemble as asm  # noqa: E402
import image_common as ic  # noqa: E402
from test_image_common import elf  # noqa: E402

USERS = ic.load_toml(ic.IMAGES / "users.toml")
PASSWD = "".join(f"{u['name']}:x:{u['uid']}:{u['gid']}:{u['name']}:{u['home']}:{u['shell']}\n" for u in USERS["user"])
GROUP = "".join(f"{g['name']}:x:{g['gid']}:\n" for g in USERS["group"])


def clean():
    return [
        ci.Entry("/", "dir", 0o555),
        ci.Entry("/etc", "dir", 0o555),
        ci.Entry("/etc/passwd", "file", 0o444, content=PASSWD.encode()),
        ci.Entry("/etc/group", "file", 0o444, content=GROUP.encode()),
        ci.Entry("/usr", "dir", 0o555),
        ci.Entry("/usr/bin", "dir", 0o555),
        ci.Entry("/usr/bin/tool", "file", 0o555, content=elf()),
        ci.Entry("/usr/lib", "dir", 0o555),
        ci.Entry("/usr/lib/libx.so.1", "file", 0o444, content=elf(needed=())),
        ci.Entry("/usr/share", "dir", 0o555),
        ci.Entry("/usr/share/data", "file", 0o444, content=b"data"),
        ci.Entry("/bin", "symlink", 0o777, link="usr/bin"),
    ]


EXECS = [{"path": "/usr/bin/tool", "needed": ["libc.so.6"]}, {"path": "/usr/lib/*.so.*"}]


class Ran:
    def __init__(self, returncode, stdout, stderr):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def with_(entries, *extra, drop=()):
    return [e for e in entries if e.path not in drop] + list(extra)


def chrony(text: bytes = None) -> list:
    if text is None:
        text = (ic.IMAGES / "chrony.conf").read_bytes()
    return [ci.Entry(ci.CHRONY_CONF, "file", 0o444, content=text)]


class Chrony(unittest.TestCase):
    """chronyd's config holds what S15 and PID 1's clock policy need (#59)."""

    def test_the_images_config_passes(self):
        self.assertEqual(ci.check_chrony(chrony()), [])

    def test_a_missing_config_fails(self):
        self.assertIn("not a file", ci.check_chrony([])[0])

    def test_chronyd_finds_its_account(self):
        # It looks `user` up before it does anything else, and stops without it.
        name = ci.CHRONY_REQUIRED["user"]
        config = tomllib.loads((ic.IMAGES / "init.toml").read_text())
        service = next(s for s in config["service"] if s["name"] == "time")
        self.assertIn(ci.PASSWD, service["landlock"]["read"])
        users = tomllib.loads((ic.IMAGES / "users.toml").read_text())["user"]
        self.assertEqual([u["uid"] for u in users if u["name"] == name], [service["uid"]])

    def test_each_required_directive_is_needed_once_with_its_value(self):
        base = (ic.IMAGES / "chrony.conf").read_text()
        for name in ci.CHRONY_REQUIRED:
            dropped = "\n".join(l for l in base.splitlines() if not l.startswith(name + " ") and l != name)
            self.assertTrue([x for x in ci.check_chrony(chrony(dropped.encode())) if f"`{name}" in x], name)
            doubled = base + base.splitlines()[[l.split(" ")[0] for l in base.splitlines()].index(name)] + "\n"
            self.assertTrue(ci.check_chrony(chrony(doubled.encode())), name)
        loose = base.replace("maxslewrate 500", "maxslewrate 83333")
        self.assertIn("maxslewrate", ci.check_chrony(chrony(loose.encode()))[0])

    def test_a_plain_ntp_source_fails_and_an_nts_one_passes(self):
        base = (ic.IMAGES / "chrony.conf").read_text()
        for line in ("server 10.77.0.1 iburst", "pool pool.ntp.org", "peer 10.77.0.2"):
            self.assertIn("unauthenticated", ci.check_chrony(chrony((base + line + "\n").encode()))[0], line)
        self.assertEqual(ci.check_chrony(chrony((base + "server time.cloudflare.com iburst nts\n").encode())), [])

    def test_an_include_fails(self):
        base = (ic.IMAGES / "chrony.conf").read_text()
        for line in ("include /etc/chrony/conf.d/*.conf", "confdir /etc/chrony/conf.d", "sourcedir /run/chrony-dhcp"):
            self.assertIn("elsewhere", ci.check_chrony(chrony((base + line + "\n").encode()))[0], line)

    def test_comments_do_not_count(self):
        base = (ic.IMAGES / "chrony.conf").read_text()
        self.assertEqual(ci.check_chrony(chrony((base + "# server 10.77.0.1\n! pool x\n").encode())), [])


class Checks(unittest.TestCase):
    def test_clean_tree_passes_every_check(self):
        e = clean()
        self.assertEqual(ci.check_setuid(e) + ci.check_xattrs(e) + ci.check_ownership(e) + ci.check_special(e, {}), [])
        self.assertEqual(ci.check_users(e, USERS) + ci.check_executables(e, EXECS) + ci.check_elf(e) + ci.check_needed(e, EXECS), [])
        self.assertEqual(ci.check_secrets(e), [])

    def test_setuid_file(self):
        self.assertTrue(ci.check_setuid(with_(clean(), ci.Entry("/usr/bin/su", "file", 0o4555))))

    def test_setgid_directory(self):
        self.assertTrue(ci.check_setuid(with_(clean(), ci.Entry("/var", "dir", 0o2555))))

    def test_timestamp_not_source_date_epoch(self):
        self.assertEqual(ci.check_times([ci.Entry("/a", "file", mtime=5)], 5), [])
        self.assertTrue(ci.check_times([ci.Entry("/a", "file", mtime=6)], 5))

    def test_file_capability_attribute(self):
        self.assertTrue(ci.check_xattrs(with_(clean(), ci.Entry("/usr/bin/ping", "file", 0o555, xattrs=["security.capability"]))))

    def test_write_bit(self):
        self.assertTrue(ci.check_ownership(with_(clean(), ci.Entry("/etc/x", "file", 0o644))))

    def test_world_writable(self):
        out = ci.check_ownership(with_(clean(), ci.Entry("/tmp", "dir", 0o1777)))
        self.assertTrue(any("world-writable" in o for o in out))

    def test_file_owned_by_uid_1(self):
        self.assertTrue(ci.check_ownership(with_(clean(), ci.Entry("/etc/x", "file", 0o444, uid=1))))

    def test_fifo(self):
        self.assertTrue(ci.check_special(with_(clean(), ci.Entry("/run/x", "fifo")), {}))

    def test_relative_link_inside_the_root_passes(self):
        e = with_(clean(), ci.Entry("/usr/share/doc", "dir", 0o555), ci.Entry("/usr/share/doc/README", "file", 0o444),
                  ci.Entry("/usr/share/doc/FAQ", "symlink", 0o777, link="README"),
                  ci.Entry("/usr/lib/up", "symlink", 0o777, link="../share/data"))
        self.assertEqual(ci.check_special(e, {}), [])

    def test_dangling_relative_link_fails(self):
        self.assertTrue(ci.check_special(with_(clean(), ci.Entry("/lib32", "symlink", 0o777, link="usr/lib32")), {}))

    def test_link_into_writable_storage(self):
        e = with_(clean(), ci.Entry("/var/lib/ninelives", "dir", 0o555),
                  ci.Entry("/etc/l", "symlink", 0o777, link="/var/lib/ninelives/x"),
                  ci.Entry("/var/lib/ninelives/x", "file", 0o444))
        self.assertTrue(ci.check_special(e, {}))

    def test_link_out_of_root_needs_listing(self):
        e = with_(clean(), ci.Entry("/etc/resolv.conf", "symlink", 0o777, link="/run/resolv/resolv.conf"))
        self.assertTrue(ci.check_special(e, {}))
        self.assertEqual(ci.check_special(e, {"/etc/resolv.conf": "/run/resolv/resolv.conf"}), [])

    def test_extra_passwd_entry(self):
        e = with_(clean(), ci.Entry("/etc/passwd", "file", 0o444, content=(PASSWD + "evil:x:1:1::/:/bin/sh\n").encode()),
                  drop=["/etc/passwd"])
        self.assertTrue(ci.check_users(e, USERS))

    def test_unlocked_shadow_entry(self):
        e = with_(clean(), ci.Entry("/etc/shadow", "file", 0o444, content=b"root:$6$abc:1::::::\n"))
        self.assertTrue(ci.check_users(e, USERS))

    def test_script_with_shebang(self):
        e = with_(clean(), ci.Entry("/usr/bin/run", "file", 0o555, content=b"#!/bin/sh\n"))
        out = ci.check_executables(e, EXECS)
        self.assertTrue(any("starts with #!" in o for o in out))

    def test_dash_binary(self):
        e = with_(clean(), ci.Entry("/usr/bin/dash", "file", 0o555, content=elf()))
        self.assertTrue(any("shell or interpreter" in o for o in ci.check_executables(e, EXECS + [{"path": "/usr/bin/dash"}])))

    def test_the_development_shell_passes_only_where_marked(self):
        e = with_(clean(), ci.Entry("/usr/bin/dash", "file", 0o555, content=elf()))
        allow = EXECS + [{"path": "/usr/bin/dash", "shell": True}]
        self.assertEqual(ci.check_executables(e, allow, frozenset({"/usr/bin/dash"})), [])
        # Another shell is still refused beside it.
        e = with_(e, ci.Entry("/usr/bin/bash", "file", 0o555, content=elf()))
        out = ci.check_executables(e, allow + [{"path": "/usr/bin/bash"}], frozenset({"/usr/bin/dash"}))
        self.assertTrue(any("shell or interpreter: /usr/bin/bash" in o for o in out))
        self.assertFalse(any("/usr/bin/dash" in o for o in out))

    def test_shell_in_allowlist_is_refused(self):
        self.assertTrue(any("shell or interpreter" in o for o in ci.check_executables(clean(), EXECS + [{"path": "/usr/bin/bash"}])))

    def test_filesystem_tool_is_refused(self):
        e = with_(clean(), ci.Entry("/usr/sbin/mke2fs", "file", 0o555, content=elf()))
        self.assertTrue(any("filesystem tool: /usr/sbin/mke2fs" in o for o in ci.check_executables(e, EXECS + [{"path": "/usr/sbin/mke2fs"}])))
        for name in ("e2fsck", "resize2fs", "tune2fs", "debugfs", "mkfs.ext4", "fsck.ext4"):
            self.assertTrue(any("filesystem tool" in o for o in ci.check_executables(clean(), EXECS + [{"path": f"/usr/sbin/{name}"}])), name)
        self.assertFalse(any("filesystem tool" in o for o in ci.check_executables(clean(), EXECS + [{"path": "/usr/lib/felix/felix-broker"}])))

    def test_unlisted_executable(self):
        e = with_(clean(), ci.Entry("/usr/bin/other", "file", 0o555, content=elf()))
        self.assertTrue(any("not in images/executables.toml" in o for o in ci.check_executables(e, EXECS)))

    def test_stale_allowlist_entry(self):
        self.assertTrue(ci.check_executables(clean(), EXECS + [{"path": "/usr/bin/gone"}]))

    def test_executable_stack(self):
        e = with_(clean(), ci.Entry("/usr/lib/liby.so.1", "file", 0o444, content=elf(flags_stack=7)))
        self.assertTrue(ci.check_elf(e))

    def test_pruned_library_something_still_needs(self):
        e = with_(clean(), ci.Entry("/usr/bin/tool", "file", 0o555, content=elf(needed=("libgone.so.1",))), drop=["/usr/bin/tool"])
        self.assertTrue(ci.check_needed_resolve(e))
        self.assertEqual(ci.check_needed_resolve(with_(e, ci.Entry("/usr/lib/libgone.so.1", "file", 0o444, content=elf(needed=())))), [])

    def test_changed_dt_needed(self):
        e = with_(clean(), ci.Entry("/usr/bin/tool", "file", 0o555, content=elf(needed=("libc.so.6", "libssl.so.3"))), drop=["/usr/bin/tool"])
        self.assertTrue(ci.check_needed(e, EXECS))

    def stage_for(self, installed, keep_names):
        return {"installed": [{"name": n, "version": "1", "sha256": "a" * 64, "kept": n in keep_names} for n in installed]}

    def lock_for(self, names):
        return {"root": {"package": [{"name": n, "version": "1", "sha256": "a" * 64} for n in names]}}

    def test_package_sets_that_match_pass(self):
        stage = self.stage_for(["libc6", "dash"], {"libc6"})
        self.assertEqual(ci.check_packages(stage, [{"name": "libc6"}], {"dash": "shell"}, self.lock_for(["libc6", "dash"])), [])

    def test_new_dependency_is_not_dropped_silently(self):
        # libc6 gained a dependency: installed, in neither list. The build used to remove it and pass.
        stage = self.stage_for(["libc6", "dash", "libnew"], {"libc6"})
        out = ci.check_packages(stage, [{"name": "libc6"}], {"dash": "shell"}, self.lock_for(["libc6", "dash", "libnew"]))
        self.assertTrue(any("libnew" in o for o in out))

    def test_missing_package_and_stale_removal(self):
        stage = self.stage_for(["libc6"], {"libc6"})
        out = ci.check_packages(stage, [{"name": "libc6"}, {"name": "base-files"}], {"dash": "shell"}, self.lock_for(["libc6"]))
        self.assertTrue(any("base-files" in o for o in out) and any("dash" in o for o in out))

    def test_a_kept_shell_package_needs_the_development_mark(self):
        stage = self.stage_for(["libc6", "dash"], {"libc6", "dash"})
        keep = [{"name": "libc6"}, {"name": "dash"}]
        lock = self.lock_for(["libc6", "dash"])
        self.assertTrue(any("shell or interpreter" in o for o in ci.check_packages(stage, keep, {"dash": "shell"}, lock)))
        self.assertEqual(ci.check_packages(stage, keep, {}, lock, frozenset({"dash"})), [])

    def test_lock_mismatch(self):
        stage = self.stage_for(["libc6"], {"libc6"})
        lock = {"root": {"package": [{"name": "libc6", "version": "2", "sha256": "a" * 64}]}}
        self.assertTrue(ci.check_packages(stage, [{"name": "libc6"}], {}, lock))

    def test_package_manager_kept_is_refused(self):
        stage = self.stage_for(["apt"], {"apt"})
        self.assertTrue(any("package manager" in o for o in ci.check_packages(stage, [{"name": "apt"}], {}, self.lock_for(["apt"]))))

    def test_repository_removals_and_packages_are_disjoint_and_cover_the_lock(self):
        # Each profile's kept and removed sets are apart, and together the
        # profiles built for the architecture cover its lock's root.
        for arch in ("x86_64", "aarch64"):
            lock = {p["name"] for p in ic.load_toml(ic.lock_path(arch))["root"]["package"]}
            covered = set()
            for profile in ic.all_profiles():
                if arch not in profile["arch"]:
                    continue
                removals = ic.variant_removals("production", ic.load_removals(ic.ROOT / "rootfs" / "removals.toml", arch=arch),
                                               profile=profile, arch=arch)
                keep = {p["name"] for p in ic.variant_packages("production", profile=profile, arch=arch)}
                self.assertFalse(keep & set(removals), (arch, profile["profile"]))
                covered |= keep | set(removals)
            self.assertEqual(ic.package_set_errors(lock, covered, {}), [], arch)

    def origins(self, entries):
        return {e.path: {"type": e.kind, "package": "p", "sha256": e.sha256() if e.kind == "file" else "", "link": e.link}
                for e in entries if e.kind != "dir"}

    def test_every_file_has_an_origin(self):
        e = clean()
        self.assertEqual(ci.check_origins(e, self.origins(e)), [])
        o = self.origins(e)
        del o["/usr/share/data"]
        self.assertTrue(ci.check_origins(e, o))

    def test_changed_file_has_no_matching_origin(self):
        e = clean()
        o = self.origins(e)
        o["/usr/share/data"]["sha256"] = "0" * 64
        self.assertTrue(ci.check_origins(e, o))

    def test_empty_unexplained_directory(self):
        e = with_(clean(), ci.Entry("/opt", "dir", 0o555))
        self.assertTrue(ci.check_origins(e, self.origins(clean())))

    def test_faketime_left_in_the_root(self):
        self.assertEqual(ci.check_faketime(clean()), [])
        e = with_(clean(), ci.Entry("/usr/lib/ninelives-faketime", "dir", 0o555),
                  ci.Entry("/usr/lib/ninelives-faketime/libfaketime.so.1", "file", 0o444, content=b"x"))
        self.assertEqual(len(ci.check_faketime(e)), 2)
        # A renamed copy is caught by what it holds; a text file naming it is not a copy.
        for mark in ci.FAKETIME_MARKS:
            e = with_(clean(), ci.Entry("/usr/lib/x86_64-linux-gnu/libz.so.9", "file", 0o444,
                                        content=b"\x7fELF\x02\x01\x01" + b"\0" * 9 + mark + b".1\0"))
            self.assertEqual(len(ci.check_faketime(e)), 1, mark)
            self.assertIn("under another name", ci.check_faketime(e)[0])
        e = with_(clean(), ci.Entry("/usr/share/doc/x/README", "file", 0o444, content=b"see libfaketime.so.1"))
        self.assertEqual(ci.check_faketime(e), [])

    def test_kernel_module_in_the_root(self):
        self.assertEqual(ci.check_modules(clean()), [])
        planted = ["/usr/lib/modules/6.18.64/kernel/fs/foo.ko", "/lib/modules/x/modules.dep",
                   "/opt/evil.ko.zst", "/opt/evil.ko.xz", "/opt/evil.ko.gz", "/opt/evil.ko"]
        e = with_(clean(), ci.Entry("/usr/lib/modules", "dir", 0o555),
                  *[ci.Entry(p, "file", 0o444, content=b"x") for p in planted])
        self.assertEqual(sorted(x.split(": ")[1].split()[0] for x in ci.check_modules(e)), sorted(planted))
        # An empty modules directory, and names that only look alike, pass.
        e = with_(clean(), ci.Entry("/usr/lib/modules", "dir", 0o555),
                  ci.Entry("/usr/share/doc/a.kor", "file", 0o444, content=b"x"),
                  ci.Entry("/usr/lib/libko.so", "file", 0o444, content=b"x"))
        self.assertEqual(ci.check_modules(e), [])

    def test_init_check_runs_the_images_init_on_the_images_config(self):
        image = with_(clean(), ci.Entry(ci.INIT, "file", 0o555, content=b"the image's init"),
                      ci.Entry(ci.INIT_CONFIG, "file", 0o444, content=b"[machine]\n"))
        seen = []

        def run(argv, **kw):
            if argv[1] == "probe":
                seen.append(tuple(argv[1:]))
                return Ran(2, "", "init: runs only as PID 1\n")
            seen.append((pathlib.Path(argv[0]).read_bytes(), argv[1], *(pathlib.Path(a).read_bytes() for a in argv[2:])))
            return Ran(0, "init check: ok\n", "")
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(ci.check_init_config(image, pathlib.Path(d), run), [])
        self.assertEqual(seen, [(b"the image's init", "check", b"[machine]\n", PASSWD.encode(), GROUP.encode()),
                                ("probe", "exit", "0")])

    def test_the_filters_are_what_the_images_init_compiles(self):
        compiled = {"own.bpf": b"own", "launcher.bpf": b"launcher", "firewall-core.batch": b"batch"}

        def run(argv, **kw):
            self.assertEqual(argv[1], "filters")
            for name, data in compiled.items():
                (pathlib.Path(argv[3]) / name).write_bytes(data)
            return Ran(0, "", "")

        def image(files):
            return with_(clean(), ci.Entry(ci.INIT, "file", 0o555, content=b"init"),
                         ci.Entry(ci.INIT_CONFIG, "file", 0o444, content=b"[machine]\n"),
                         *(ci.Entry(f"{ci.FILTERS_DIR}/{n}", "file", 0o444, content=d) for n, d in files.items()))

        def check(files):
            with tempfile.TemporaryDirectory() as d:
                return ci.check_filters(image(files), pathlib.Path(d), run)
        self.assertEqual(check(compiled), [])
        # A program cut short, one missing, one extra.
        out = check({**compiled, "own.bpf": b"ow"})
        self.assertEqual(out, [f"filters: {ci.FILTERS_DIR}/own.bpf is not what the image's init compiles from its init.toml"])
        out = check({n: d for n, d in compiled.items() if n != "launcher.bpf"})
        self.assertEqual(out, [f"filters: {ci.FILTERS_DIR}/launcher.bpf is not in the image"])
        out = check({**compiled, "service.bpf": b"x"})
        self.assertEqual(len(out), 1)
        self.assertIn("does not write it", out[0])
        # The launcher's prefix in the service prefix's place.
        swapped = {**compiled, "own.bpf": compiled["launcher.bpf"]}
        self.assertEqual(len(check(swapped)), 1)

    def test_only_the_test_images_init_has_the_probe(self):
        image = with_(clean(), ci.Entry(ci.INIT, "file", 0o555, content=b"x"),
                      ci.Entry(ci.INIT_CONFIG, "file", 0o444, content=b"x"))

        def check(probe_exit, **kw):
            # A fresh directory each time: the copied init is left read-only.
            with tempfile.TemporaryDirectory() as d:
                run = lambda argv, **k: Ran(probe_exit if argv[1] == "probe" else 0, "", "")  # noqa: E731
                return ci.check_init_config(image, pathlib.Path(d), run, **kw)
        self.assertEqual(check(2), [])
        self.assertEqual(check(0, variant="test"), [])
        out = check(0)
        self.assertEqual(len(out), 1)
        self.assertIn("a production image's init exits 2", out[0])
        out = check(2, variant="test")
        self.assertIn("a test image's init exits 0", out[0])

    def test_init_check_failure_is_a_violation_with_what_it_said(self):
        image = with_(clean(), ci.Entry(ci.INIT, "file", 0o555, content=b"x"),
                      ci.Entry(ci.INIT_CONFIG, "file", 0o444, content=b"x"))
        with tempfile.TemporaryDirectory() as d:
            out = ci.check_init_config(image, pathlib.Path(d), lambda *a, **k: Ran(1, "", "services[0].uid: not in users\n"))
        self.assertEqual(len(out), 1)
        self.assertIn("exit 1", out[0])
        self.assertIn("services[0].uid: not in users", out[0])

    def test_init_check_needs_its_files_in_the_root(self):
        with tempfile.TemporaryDirectory() as d:
            out = ci.check_init_config(clean(), pathlib.Path(d), lambda *a, **k: self.fail("ran"))
        self.assertEqual(len(out), 2)
        image = with_(clean(), ci.Entry(ci.INIT, "file", 0o555, content=b"x"),
                      ci.Entry(ci.INIT_CONFIG, "file", 0o444, content=b"x"), drop=["/etc/group"])
        with tempfile.TemporaryDirectory() as d:
            out = ci.check_init_config(image, pathlib.Path(d), lambda *a, **k: self.fail("ran"))
        self.assertEqual(out, [f"init check: {ci.GROUP} is not a file in the sealed root"])
        image = with_(clean(), ci.Entry(ci.INIT, "symlink", 0o777, link="/tmp/x"),
                      ci.Entry(ci.INIT_CONFIG, "file", 0o444, content=b"x"))
        with tempfile.TemporaryDirectory() as d:
            out = ci.check_init_config(image, pathlib.Path(d), lambda *a, **k: self.fail("ran"))
        self.assertEqual(out, [f"init check: {ci.INIT} is not a file in the sealed root"])

    def test_init_check_that_cannot_run_is_a_violation(self):
        image = with_(clean(), ci.Entry(ci.INIT, "file", 0o555, content=b"x"),
                      ci.Entry(ci.INIT_CONFIG, "file", 0o444, content=b"x"))

        def run(*a, **k):
            raise OSError(8, "Exec format error")
        with tempfile.TemporaryDirectory() as d:
            out = ci.check_init_config(image, pathlib.Path(d), run)
        self.assertEqual(len(out), 1)
        self.assertIn("did not run", out[0])

    def test_planted_secret(self):
        e = with_(clean(), ci.Entry("/etc/key", "file", 0o444, content=b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc"))
        self.assertTrue(ci.check_secrets(e))
        e = with_(clean(), ci.Entry("/etc/tok", "file", 0o444, content=b"token ghp_" + b"a" * 36))
        self.assertTrue(ci.check_secrets(e))

    def test_published_test_key(self):
        path, key = "/usr/lib/x/libtls.so", b"-----BEGIN RSA PRIVATE KEY-----\nabc"
        lib = ci.Entry(path, "file", 0o444, content=key + b"\0" + key)
        listed = [{"path": path, "package": "libtls", "keys": 2, "reason": "self-test keys"}]
        origins = {path: {"origin": "deb", "package": "libtls", "sha256": lib.sha256()}}
        self.assertEqual(ci.check_secrets(with_(clean(), lib), listed, origins), [])
        # Not listed; from elsewhere; changed since; another key beside them.
        self.assertTrue(ci.check_secrets(with_(clean(), lib), [], origins))
        self.assertTrue(ci.check_secrets(with_(clean(), lib), listed, {}))
        self.assertTrue(ci.check_secrets(with_(clean(), lib), listed, {path: {**origins[path], "sha256": "0" * 64}}))
        self.assertTrue(ci.check_secrets(with_(clean(), lib), [{**listed[0], "keys": 1}], origins))
        # A token in a listed file, a key in another file, and a stale line.
        token = ci.Entry(path, "file", 0o444, content=key + key + b" ghp_" + b"a" * 36)
        self.assertTrue(ci.check_secrets(with_(clean(), token), listed, {path: {**origins[path], "sha256": token.sha256()}}))
        self.assertTrue(ci.check_secrets(with_(clean(), lib, ci.Entry("/etc/key", "file", 0o444, content=key)), listed, origins))
        self.assertTrue(ci.check_secrets(clean(), listed, origins))

    def test_changed_command_line(self):
        policy = ci.kc.load_policy(ci.kc.KERNEL / "policy.toml", "x86_64")
        target = ic.load_toml(ic.IMAGES / "qemu-x86_64" / "target.toml")
        good = asm.cmdline(target, policy, 16, 2, "a" * 64, "b" * 64)
        self.assertEqual(ci.check_cmdline(good, good, policy), [])
        self.assertTrue(ci.check_cmdline(good + " mitigations=off", good, policy))
        self.assertTrue(ci.check_cmdline(good.replace(" oops=panic", ""), good, policy))

    def test_esp_with_an_extra_file(self):
        self.assertEqual(ci.check_esp(["EFI", "EFI/BOOT", "EFI/BOOT/BOOTX64.EFI"], b"u", b"u"), [])
        self.assertTrue(ci.check_esp(["EFI", "EFI/BOOT", "EFI/BOOT/BOOTX64.EFI", "loader/loader.conf"], b"u", b"u"))
        self.assertTrue(ci.check_esp(["EFI", "EFI/BOOT", "EFI/BOOT/BOOTX64.EFI"], b"x", b"u"))

    def test_esp_sector_size_must_be_512(self):
        def sector(n):
            b = bytearray(512)
            struct.pack_into("<H", b, 11, n)
            b[510:512] = b"\x55\xaa"
            return bytes(b)
        self.assertEqual(ci.check_esp_sector(sector(512)), [])
        self.assertTrue(any("4096" in e for e in ci.check_esp_sector(sector(4096))))
        self.assertTrue(ci.check_esp_sector(b"\0" * 512))

    def test_oversized_root(self):
        self.assertEqual(ci.check_budget({"root_erofs": 10}, {"root_erofs": 20}), [])
        self.assertTrue(ci.check_budget({"root_erofs": 30}, {"root_erofs": 20}))

    GPT_SIZES = {"esp_mib": 256, "config_mib": 1, "data_mib": 128}

    def parts(self):
        sz = {"esp": 256 << 20, "ninelives-root-a": 4 << 20, "ninelives-verity-a": 1 << 20, "ninelives-root-b": 4 << 20,
              "ninelives-verity-b": 1 << 20, "ninelives-config": 1 << 20, "ninelives-data": 128 << 20}
        return [{"name": n, "type": t, "size": sz[n]} for n, t in ci.GPT_PARTITIONS]

    def test_partition_table(self):
        self.assertEqual(ci.check_gpt(self.parts(), self.GPT_SIZES, True), [])

    def test_wrong_partition_table(self):
        parts = self.parts()
        self.assertTrue(ci.check_gpt(parts[:-1], self.GPT_SIZES, True))
        parts[1] = {**parts[1], "type": "0" * 8 + "-0000-0000-0000-000000000000"}
        self.assertTrue(ci.check_gpt(parts, self.GPT_SIZES, True))

    def test_esp_and_config_sizes_are_fixed(self):
        for name in ("esp", "ninelives-config"):
            parts = [{**p, "size": p["size"] * 2} if p["name"] == name else p for p in self.parts()]
            self.assertTrue(any(name in o for o in ci.check_gpt(parts, self.GPT_SIZES, True)), name)

    def test_b_slot_must_match_a(self):
        parts = [{**p, "size": 5 << 20} if p["name"] == "ninelives-root-b" else p for p in self.parts()]
        self.assertTrue(ci.check_gpt(parts, self.GPT_SIZES, True))

    def test_config_partition_must_be_zeros(self):
        self.assertTrue(any("zeros" in o for o in ci.check_gpt(self.parts(), self.GPT_SIZES, False)))

    def issuer_parts(self):
        sz = {p["name"]: p["size"] for p in self.parts()} | {"ninelives-people": 1 << 20}
        return [{"name": n, "type": t, "size": sz[n]} for n, t in ci.gpt_partitions("x86_64", variant="issuer")]

    def test_the_issuer_image_has_nl_people_s_partition_after_the_config_partition(self):
        names = [n for n, _ in ci.gpt_partitions("x86_64", variant="issuer")]
        self.assertEqual(names[5:], ["ninelives-config", "ninelives-people", "ninelives-data"])
        self.assertEqual(ci.check_gpt(self.issuer_parts(), self.GPT_SIZES, True, "x86_64", variant="issuer"), [])
        # Its own type, not the config partition's.
        types = dict(ci.gpt_partitions("x86_64", variant="issuer"))
        self.assertNotEqual(types["ninelives-people"], types["ninelives-config"])
        # Only the issuer image has it.
        for variant in ("production", "test", "development"):
            self.assertNotIn("ninelives-people", [n for n, _ in ci.gpt_partitions("x86_64", variant=variant)])
        self.assertTrue(ci.check_gpt(self.issuer_parts(), self.GPT_SIZES, True, "x86_64", variant="production"))
        self.assertTrue(ci.check_gpt(self.parts(), self.GPT_SIZES, True, "x86_64", variant="issuer"))

    def test_nl_people_s_partition_is_1_mib(self):
        parts = [{**p, "size": 2 << 20} if p["name"] == "ninelives-people" else p for p in self.issuer_parts()]
        self.assertTrue(any("ninelives-people" in o
                            for o in ci.check_gpt(parts, self.GPT_SIZES, True, "x86_64", variant="issuer")))

    SPLASH = b"BM splash"

    def uki(self, **extra):
        return {".linux": b"kernel", ".cmdline": b"x", ".osrel": b"y", ".sbat": b"z", ".splash": self.SPLASH,
                ".text": b"", ".uname": b"6", **extra}

    def test_uki_sections(self):
        import hashlib
        k = hashlib.sha256(b"kernel").hexdigest()
        self.assertEqual(ci.check_uki_sections(self.uki(), k, self.SPLASH), [])
        for sec in (".initrd", ".ucode", ".dtb", ".profile", ".pcrsig"):
            self.assertTrue(ci.check_uki_sections(self.uki(**{sec: b"x"}), k, self.SPLASH), sec)
        for gone in (".sbat", ".splash"):
            out = ci.check_uki_sections({k_: v for k_, v in self.uki().items() if k_ != gone}, k, self.SPLASH)
            self.assertEqual(out, [f"UKI: missing section {gone}"])

    def test_uki_splash_must_be_the_committed_file(self):
        import hashlib
        k = hashlib.sha256(b"kernel").hexdigest()
        self.assertEqual(ci.check_uki_sections(self.uki(**{".splash": b"BM other"}), k, self.SPLASH),
                         ["UKI: .splash is not boot/splash.bmp"])

    def test_uki_kernel_must_be_the_artifacts(self):
        self.assertTrue(ci.check_uki_sections(self.uki(), "0" * 64, self.SPLASH))

    def test_glob_star_stops_at_slash(self):
        self.assertTrue(ci.glob_match("/usr/lib/x.so", "/usr/lib/*.so"))
        self.assertFalse(ci.glob_match("/usr/lib/sub/x.so", "/usr/lib/*.so"))

    def test_nested_file_is_not_let_in_by_a_star(self):
        e = with_(clean(), ci.Entry("/usr/lib/deep/er.so.1", "file", 0o444, content=elf(needed=())))
        out = ci.check_executables(e, EXECS)
        self.assertTrue(any("not in images/executables.toml" in o for o in out))

    def test_interpreter_matched_by_a_pattern_is_refused(self):
        for name in ("python3.13", "bash", "perl5.40.1", "busybox", "sh", "mawk"):
            e = with_(clean(), ci.Entry("/usr/bin/" + name, "file", 0o555, content=elf()))
            out = ci.check_executables(e, EXECS + [{"path": "/usr/bin/*"}])
            self.assertTrue(any("shell or interpreter: /usr/bin/" + name in o for o in out), name)


class ReadTree(unittest.TestCase):
    """The checks see an erofs image without mounting it: modes, owners and xattrs come from the format."""
    SAMPLE = pathlib.Path(__file__).resolve().parent / "fixtures" / "sample.erofs"

    def test_the_seeded_violations_are_found_in_a_real_image(self):
        entries = ci.read_tree(self.SAMPLE)
        self.assertTrue(any("/big" in v and "4755" in v for v in ci.check_setuid(entries)))
        self.assertTrue(any("/small" in v and "user.note" in v for v in ci.check_xattrs(entries)))
        self.assertTrue(ci.check_ownership(entries))
        self.assertTrue(ci.check_times(entries, 1))
        self.assertEqual(ci.check_times(entries, 1700000000), [])

    def test_contents_are_readable_for_the_content_checks(self):
        entries = {e.path: e for e in ci.read_tree(self.SAMPLE)}
        self.assertEqual(entries["/small"].content(), b"hello\n")
        self.assertEqual(len(entries["/big"].sha256()), 64)


class Formats(unittest.TestCase):
    def test_dm_create_roundtrip(self):
        policy = ci.kc.load_policy(ci.kc.KERNEL / "policy.toml", "x86_64")
        target = ic.load_toml(ic.IMAGES / "qemu-x86_64" / "target.toml")
        line = asm.cmdline(target, policy, 800, 100, "a" * 64, "b" * 64)
        self.assertEqual(ci.dm_create(line), {"sectors": 800, "blocks": 100, "roothash": "a" * 64, "salt": "b" * 64})
        self.assertTrue(line.startswith("init=/usr/lib/ninelives/init console=ttyS0,115200 ro rootfstype=erofs root=/dev/dm-0 "))

    def test_pe_sections(self):
        pe = 0x80
        data = bytearray(0x400)
        data[:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, pe)
        data[pe:pe + 4] = b"PE\0\0"
        struct.pack_into("<H", data, pe + 6, 1)
        struct.pack_into("<H", data, pe + 20, 0)
        sec = pe + 24
        data[sec:sec + 8] = b".cmdline"
        struct.pack_into("<IIII", data, sec + 8, 5, 0, 512, 0x200)
        data[0x200:0x205] = b"hello"
        self.assertEqual(ci.pe_sections(bytes(data)), {".cmdline": b"hello"})

    def test_duplicate_pe_section_is_refused(self):
        pe = 0x80
        data = bytearray(0x600)
        data[:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, pe)
        data[pe:pe + 4] = b"PE\0\0"
        struct.pack_into("<H", data, pe + 6, 2)
        for i, off in enumerate((0x200, 0x300)):
            sec = pe + 24 + i * 40
            data[sec:sec + 8] = b".cmdline"
            struct.pack_into("<IIII", data, sec + 8, 5, 0, 256, off)
        with self.assertRaises(ValueError):
            ci.pe_sections(bytes(data))

    def test_gpt_reader(self):
        import uuid
        img = bytearray(512 * 40)
        img[512:520] = b"EFI PART"
        struct.pack_into("<QII", img, 512 + 72, 2, 128, 128)
        e = 512 * 2
        img[e:e + 16] = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b").bytes_le
        img[e + 16:e + 32] = uuid.UUID(int=5).bytes_le
        struct.pack_into("<QQ", img, e + 32, 34, 37)
        img[e + 56:e + 56 + 8] = "esp".encode("utf-16-le")
        with tempfile.NamedTemporaryFile() as f:
            f.write(img)
            f.flush()
            self.assertEqual(ci.read_gpt(pathlib.Path(f.name)),
                             [{"type": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "uuid": str(uuid.UUID(int=5)), "name": "esp",
                               "offset": 34 * 512, "size": 4 * 512}])

    TARGET = {"architecture": "x86_64", "disk_seed": "6c8d5c3e-9a64-4e0b-8f41-2b7a6f0c1d11", "sizes": {"data_mib": 128}}

    def superblock(self, **change) -> bytes:
        import uuid
        sb = bytearray(1024)
        v = {"magic": 0xEF53, "log_block": 2, "blocks": 32768, "compat": ci.EXT4_COMPAT, "incompat": ci.EXT4_INCOMPAT,
             "ro_compat": ci.EXT4_RO_COMPAT, "state": 1, "errors": 2, "mntopts": 0, "inode_size": 256, "prj": 12,
             "time": 1700000000, "mtime": 0, "label": asm.DATA_LABEL.encode(),
             "uuid": asm.derived_uuid(self.TARGET["disk_seed"], "x86_64", "data"),
             "seed": asm.derived_uuid(self.TARGET["disk_seed"], "x86_64", "data", "hash-seed"), **change}
        struct.pack_into("<I", sb, 0x04, v["blocks"])
        struct.pack_into("<I", sb, 0x18, v["log_block"])
        struct.pack_into("<II", sb, 0x2C, v["mtime"], v["time"])
        struct.pack_into("<HHH", sb, 0x38, v["magic"], v["state"], v["errors"])
        struct.pack_into("<H", sb, 0x58, v["inode_size"])
        struct.pack_into("<III", sb, 0x5C, v["compat"], v["incompat"], v["ro_compat"])
        sb[0x68:0x78] = uuid.UUID(v["uuid"]).bytes
        sb[0x78:0x78 + len(v["label"])] = v["label"]
        sb[0xEC:0xFC] = uuid.UUID(v["seed"]).bytes
        struct.pack_into("<I", sb, 0x100, v["mntopts"])
        struct.pack_into("<I", sb, 0x108, v["time"])
        struct.pack_into("<I", sb, 0x26C, v["prj"])
        return bytes(sb)

    def test_data_filesystem(self):
        self.assertEqual(ci.check_data_fs(self.superblock(), self.TARGET, 1700000000), [])

    def test_data_filesystem_violations(self):
        for change, word in ((dict(magic=0), "no ext4"), (dict(blocks=65536), "MiB"), (dict(incompat=ci.EXT4_INCOMPAT | 0x8000), "incompat"),
                             (dict(ro_compat=ci.EXT4_RO_COMPAT & ~0x2000), "ro_compat"), (dict(compat=0x3C | 0x200), "compat"),
                             (dict(state=0), "clean"), (dict(errors=1), "remount-ro"), (dict(mntopts=0x0C), "mount options"),
                             (dict(inode_size=128), "256"), (dict(prj=0), "quota inode"), (dict(label=b"other"), "label"),
                             (dict(uuid="00000000-0000-0000-0000-000000000001"), "UUID"),
                             (dict(seed="00000000-0000-0000-0000-000000000001"), "hash seed"), (dict(time=5), "time"),
                             (dict(mtime=1700000001), "mounted")):
            errors = ci.check_data_fs(self.superblock(**change), self.TARGET, 1700000000)
            self.assertTrue(any(word in e for e in errors), (change, errors))

    @unittest.skipUnless(__import__("shutil").which("mke2fs"), "mke2fs is not installed")
    def test_built_data_filesystem_passes_and_is_reproducible(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = pathlib.Path(d) / "a", pathlib.Path(d) / "b"
            target = {**self.TARGET, "sizes": {"data_mib": 16}}
            asm.data_filesystem(a, target, 1700000000)
            asm.data_filesystem(b, target, 1700000000)
            self.assertEqual(a.read_bytes(), b.read_bytes())
            self.assertEqual(ci.check_data_fs(a.read_bytes()[1024:2048], target, 1700000000), [])

    def test_derived_values_are_stable(self):
        self.assertEqual(asm.derived_uuid("6c8d5c3e-9a64-4e0b-8f41-2b7a6f0c1d11", "x86_64", "disk"),
                         asm.derived_uuid("6c8d5c3e-9a64-4e0b-8f41-2b7a6f0c1d11", "x86_64", "disk"))
        self.assertNotEqual(asm.verity_salt("a" * 40), asm.verity_salt("b" * 40))
        self.assertEqual(len(asm.verity_salt("a" * 40)), 64)


if __name__ == "__main__":
    unittest.main()
