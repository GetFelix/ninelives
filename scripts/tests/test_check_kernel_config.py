"""Unit tests for scripts/check_kernel_config.py.

Run from the repository root: python3 -m unittest discover -s scripts/tests
"""
import json
import pathlib
import subprocess
import sys
import tempfile
import tomllib
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import check_kernel_config as ckc  # noqa: E402

FIX = SCRIPTS / "tests" / "fixtures" / "kernel"
SCRIPT = SCRIPTS / "check_kernel_config.py"


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "--policy", str(FIX / "policy.toml"),
         "--fragments-dir", str(FIX / "fragments"), *args],
        capture_output=True, text=True,
    )


def config_errors(resolved_text: str, arch: str = "x86_64") -> list[str]:
    policy = ckc.load_policy(FIX / "policy.toml", arch)
    resolved = ckc.parse_config(resolved_text, "resolved")
    fragments = {
        p.name: ckc.parse_config(p.read_text(), p.name)
        for p in ckc.fragment_paths(FIX / "fragments", arch, "qemu")
    }
    upstream = {}
    for rel in ("kernel/configs/hardening.config", f"arch/{ckc.SRCARCH[arch]}/configs/hardening.config"):
        path = FIX / "source" / rel
        if path.is_file():
            upstream[rel] = ckc.parse_config(path.read_text(), rel)
    symbols = ckc.kconfig_symbols(FIX / "source", arch)
    return ckc.check_config(resolved, fragments, upstream, policy, symbols)


GOOD = (FIX / "resolved-good.config").read_text()


class ConfigCheck(unittest.TestCase):
    def test_good_config_passes(self):
        self.assertEqual(config_errors(GOOD), [])

    def test_cli_good_config_passes(self):
        r = run("config", "--arch", "x86_64", "--target", "qemu",
                "--config", str(FIX / "resolved-good.config"), "--source", str(FIX / "source"))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_io_uring_enabled_fails(self):
        # The seeded failure kernel.md's test plan asks for.
        errors = config_errors(GOOD + "CONFIG_IO_URING=y\n")
        self.assertEqual(errors, ["policy: CONFIG_IO_URING must not be set, is y"])

    def test_cli_io_uring_enabled_fails(self):
        with tempfile.TemporaryDirectory() as d:
            bad = pathlib.Path(d) / ".config"
            bad.write_text(GOOD + "CONFIG_IO_URING=y\n")
            r = run("config", "--arch", "x86_64", "--target", "qemu",
                    "--config", str(bad), "--source", str(FIX / "source"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("CONFIG_IO_URING must not be set", r.stderr)

    def test_must_set_missing_fails(self):
        errors = config_errors(GOOD.replace("CONFIG_SECURITY=y\n", ""))
        self.assertIn("policy: CONFIG_SECURITY must be y, is not set", errors)

    def test_string_value_compared_exactly(self):
        errors = config_errors(GOOD.replace('"landlock,lockdown,yama"', '"landlock,lockdown,yama,bpf"'))
        self.assertTrue(any("CONFIG_LSM must be" in e for e in errors), errors)

    def test_fragment_line_that_did_not_land_fails(self):
        errors = config_errors(GOOD.replace("CONFIG_MITIGATION_RETPOLINE=y\n", ""))
        self.assertIn(
            "x86_64.config: CONFIG_MITIGATION_RETPOLINE=y did not land, resolved is not set", errors)

    def test_upstream_line_that_did_not_land_fails(self):
        errors = config_errors(GOOD.replace("CONFIG_X86_KERNEL_IBT=y\n", ""))
        self.assertIn(
            "arch/x86/configs/hardening.config: CONFIG_X86_KERNEL_IBT=y did not land, resolved is not set",
            errors)

    def test_upstream_unset_line_that_got_set_fails(self):
        errors = config_errors(GOOD + "CONFIG_PROC_KCORE=y\n")
        self.assertIn(
            "kernel/configs/hardening.config: CONFIG_PROC_KCORE=not set did not land, resolved is y", errors)

    def test_not_applied_entry_that_landed_is_stale(self):
        errors = config_errors(GOOD + "CONFIG_STRICT_MODULE_RWX=y\n")
        self.assertIn("policy: CONFIG_STRICT_MODULE_RWX is listed as not applied but landed; remove the entry",
                      errors)

    def test_misspelt_option_fails(self):
        # The seeded misspelling kernel.md's test plan asks for: an "is not
        # set" line for an option that does not exist would otherwise pass.
        with tempfile.TemporaryDirectory() as d:
            frag = pathlib.Path(d)
            (frag / "common.config").write_text(
                (FIX / "fragments" / "common.config").read_text()
                + "\n# S6: misspelt.\n# CONFIG_IO_URNIG is not set\n")
            (frag / "x86_64.config").write_text((FIX / "fragments" / "x86_64.config").read_text())
            r = subprocess.run(
                [sys.executable, "-I", str(SCRIPT), "--policy", str(FIX / "policy.toml"),
                 "--fragments-dir", str(frag), "config", "--arch", "x86_64", "--target", "qemu",
                 "--config", str(FIX / "resolved-good.config"), "--source", str(FIX / "source")],
                capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("CONFIG_IO_URNIG is not an option in this kernel tree", r.stderr)

    def test_unlisted_mitigation_fails(self):
        with tempfile.TemporaryDirectory() as d:
            src = pathlib.Path(d)
            (src / "arch" / "x86").mkdir(parents=True)
            (src / "Kconfig").write_text((FIX / "source" / "Kconfig").read_text())
            (src / "arch" / "x86" / "Kconfig").write_text(
                (FIX / "source" / "arch" / "x86" / "Kconfig").read_text()
                + "config MITIGATION_NEW\n\tbool \"new\"\n")
            symbols = ckc.kconfig_symbols(src, "x86_64")
        policy = ckc.load_policy(FIX / "policy.toml", "x86_64")
        errors = ckc.check_config(ckc.parse_config(GOOD, "r"), {}, {}, policy, symbols)
        self.assertIn("policy: CONFIG_MITIGATION_NEW exists in this tree but is not in the x86_64 set "
                      "or not_applicable table", errors)

    def test_not_applicable_counts_as_listed_and_must_stay_unset(self):
        policy = ckc.Policy(tomllib.loads(
            '[x86_64]\nall_listed = ["CONFIG_MITIGATION_"]\n'
            '[x86_64.not_applicable]\nCONFIG_MITIGATION_RETPOLINE = "r"\n'), "x86_64")
        symbols = {"CONFIG_MITIGATION_RETPOLINE"}
        self.assertEqual(ckc.check_config({}, {}, {}, policy, symbols), [])
        errors = ckc.check_config({"CONFIG_MITIGATION_RETPOLINE": "y"}, {}, {}, policy, symbols)
        self.assertEqual(errors, ["policy: CONFIG_MITIGATION_RETPOLINE is listed as not applicable but is y"])

    def test_other_architectures_kconfig_is_ignored(self):
        self.assertNotIn("CONFIG_ARM64_ONLY", ckc.kconfig_symbols(FIX / "source", "x86_64"))
        self.assertIn("CONFIG_ARM64_ONLY", ckc.kconfig_symbols(FIX / "source", "aarch64"))

    def test_option_in_two_fragments_fails(self):
        policy = ckc.load_policy(FIX / "policy.toml", "x86_64")
        frags = {"a.config": {"CONFIG_SECURITY": "y"}, "b.config": {"CONFIG_SECURITY": "y"}}
        errors = ckc.check_config(ckc.parse_config(GOOD, "r"), frags, {}, policy)
        self.assertIn("b.config: CONFIG_SECURITY is also in a.config", errors)

    def test_override_of_upstream_needs_an_entry(self):
        policy = ckc.load_policy(FIX / "policy.toml", "x86_64")
        frags = {"a.config": {"CONFIG_STRICT_KERNEL_RWX": ckc.UNSET}}
        up = {"hardening.config": {"CONFIG_STRICT_KERNEL_RWX": "y"}}
        errors = ckc.check_config(ckc.parse_config(GOOD, "r"), frags, up, policy)
        self.assertIn(
            "a.config: CONFIG_STRICT_KERNEL_RWX overrides hardening.config without a policy.toml "
            "upstream_not_applied entry", errors)


class PolicyShape(unittest.TestCase):
    def policy(self, text: str) -> ckc.Policy:
        return ckc.Policy(tomllib.loads(text), "x86_64")

    def test_set_and_unset_conflict(self):
        p = self.policy('[common]\nunset = ["CONFIG_A"]\n[common.set]\nCONFIG_A = "y"\n')
        self.assertIn("policy: CONFIG_A is both set and unset", p.errors)

    def test_arch_contradicting_common(self):
        p = self.policy('[common.set]\nCONFIG_A = "y"\n[x86_64.set]\nCONFIG_A = "n"\n')
        self.assertIn("policy: CONFIG_A set to 'y' and 'n'", p.errors)

    def test_bad_option_name(self):
        p = self.policy('[common]\nunset = ["IO_URING"]\n')
        self.assertIn("policy: 'IO_URING' is not a CONFIG_ option name", p.errors)

    def test_required_word_that_is_an_image_parameter(self):
        p = self.policy('[common.cmdline]\nrequired = ["console=ttyS0"]\nimage_keys = ["console"]\n')
        self.assertIn("policy: required word 'console=ttyS0' is also an image parameter", p.errors)

    def test_image_prefix_must_end_with_a_dot(self):
        p = self.policy('[common.cmdline]\nimage_prefixes = ["dm"]\n')
        self.assertIn("policy: image prefix 'dm' must end with '.'", p.errors)


class Fragments(unittest.TestCase):
    def lint(self, text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "f.config"
            path.write_text(text)
            return ckc.lint_fragment(path)

    def test_option_without_reason_fails(self):
        errors = self.lint("# Header.\n\nCONFIG_A=y\n")
        self.assertEqual(len(errors), 1)
        self.assertIn(":3: option without a", errors[0])

    def test_comment_without_who_is_not_a_reason(self):
        self.assertEqual(len(self.lint("# just a note\nCONFIG_A=y\n")), 1)

    def test_unset_line_without_reason_fails(self):
        self.assertEqual(len(self.lint("\n# CONFIG_A is not set\n")), 1)

    def test_group_under_one_reason_passes(self):
        self.assertEqual(self.lint("# S2: why.\n# more why.\nCONFIG_A=y\n# CONFIG_B is not set\n"), [])

    def test_blank_line_ends_the_group(self):
        self.assertEqual(len(self.lint("# S2: why.\nCONFIG_A=y\n\nCONFIG_B=y\n")), 1)

    def test_comment_between_options_fails(self):
        errors = self.lint("# S2: why.\nCONFIG_A=y\n# S3: other.\nCONFIG_B=y\n")
        self.assertTrue(any("comment after options" in e for e in errors), errors)

    def test_garbage_line_fails(self):
        self.assertTrue(self.lint("# S2: why.\nCONFIG_A y\n"))

    def test_repository_fragments_and_policy_lint_clean(self):
        r = subprocess.run([sys.executable, "-I", str(SCRIPT), "lint"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


class Cmdline(unittest.TestCase):
    GOOD = ('init=/usr/lib/ninelives/init console=ttyS0,115200 ro '
            'dm-mod.create="root,,,ro,0 8 verity 1 /dev/vda2 /dev/vda3 4096 4096 1 0 sha256 aa bb" '
            'panic=10 pti=on sysctl.kernel.kptr_restrict=2\n')

    def errors(self, text: str, arch: str = "x86_64") -> list[str]:
        return ckc.check_cmdline(text, ckc.load_policy(FIX / "policy.toml", arch))

    def test_good_line_passes(self):
        self.assertEqual(self.errors(self.GOOD), [])

    def test_quoted_value_is_one_word(self):
        words = ckc.split_cmdline(self.GOOD)
        self.assertIn("dm-mod.create=root,,,ro,0 8 verity 1 /dev/vda2 /dev/vda3 4096 4096 1 0 sha256 aa bb",
                      words)

    def test_missing_word_fails(self):
        self.assertEqual(self.errors(self.GOOD.replace(" pti=on", "")),
                         ["cmdline: missing required word 'pti=on'"])

    def test_arch_word_not_required_elsewhere(self):
        self.assertEqual(self.errors(self.GOOD.replace(" pti=on", ""), "aarch64"), [])

    def test_unlisted_words_fail(self):
        # Each of these got past the old denylist; the allowlist rejects them all.
        for word in ("nokaslr", "lsm=selinux", "mitigations=off", "spectre_v2=off", "rw",
                     "mitigations=auto,no_user_kernel", "slub_merge", "init_on_free=n",
                     "init_on_free=no", "init_on_free=false", "init-on-free=0",
                     "clearcpuid=smep", "id_aa64pfr1.bt=0", "dm_verity.require_signatures=0"):
            with self.subTest(word=word):
                self.assertIn(f"cmdline: {word!r} is neither required nor an image parameter policy.toml allows",
                              self.errors(self.GOOD + " " + word))

    def test_unlisted_words_fail_on_aarch64_too(self):
        line = self.GOOD.replace(" pti=on", "") + " id_aa64pfr1.bt=0"
        self.assertEqual(self.errors(line, "aarch64"),
                         ["cmdline: 'id_aa64pfr1.bt=0' is neither required nor an image parameter policy.toml allows"])

    def test_dashes_and_underscores_compare_alike(self):
        # The kernel reads dm_mod.x as dm-mod.x, so a dashed spelling can neither
        # slip past a required key nor be refused where the underscore is allowed.
        self.assertEqual(self.errors(self.GOOD + " dm_mod.waitfor=/dev/vda2"), [])
        self.assertNotEqual(self.errors(self.GOOD + " sysctl.kernel.kptr-restrict=0"), [])

    def test_sysctl_keys_are_compared_exactly(self):
        # The kernel maps sysctl.* to a /proc/sys path as written, so the dashed
        # spelling sets nothing and must not satisfy the required one.
        errors = self.errors(self.GOOD.replace("sysctl.kernel.kptr_restrict=2",
                                               "sysctl.kernel.kptr-restrict=2"))
        self.assertNotEqual(errors, [])
        self.assertTrue(any("sysctl.kernel.kptr_restrict=2" in e for e in errors), errors)

    def test_repository_policy_takes_an_image_line(self):
        for arch in ckc.SRCARCH:
            policy = ckc.load_policy(ckc.KERNEL / "policy.toml", arch)
            line = ('root=/dev/dm-0 rootfstype=erofs init=/usr/lib/ninelives/init console=ttyS0 '
                    'dm-mod.create="root,,,ro,0 8 verity 1 /dev/vda2 /dev/vda3 4096 4096 1 0 sha256 aa bb" '
                    + " ".join(policy.required))
            with self.subTest(arch=arch):
                self.assertEqual(ckc.check_cmdline(line, policy), [])
                self.assertEqual(len(ckc.check_cmdline(line + " init_on_free=n", policy)), 1)

    def test_flag_word_with_a_value_conflicts(self):
        self.assertIn("cmdline: 'ro=0' conflicts with required 'ro'", self.errors(self.GOOD + " ro=0"))

    def test_later_override_of_required_value_fails(self):
        self.assertIn("cmdline: 'panic=0' conflicts with required 'panic=10'",
                      self.errors(self.GOOD + " panic=0"))

    def test_sysctl_with_other_value_fails(self):
        self.assertIn(
            "cmdline: 'sysctl.kernel.kptr_restrict=1' conflicts with required 'sysctl.kernel.kptr_restrict=2'",
            self.errors(self.GOOD + " sysctl.kernel.kptr_restrict=1"))

    def test_unlisted_sysctl_fails(self):
        self.assertIn("cmdline: 'sysctl.kernel.panic_on_warn=1' is neither required nor an image parameter "
                      "policy.toml allows",
                      self.errors(self.GOOD + " sysctl.kernel.panic_on_warn=1"))

    def test_words_after_double_dash_do_not_count(self):
        line = self.GOOD.replace(" pti=on", "") + " -- pti=on"
        self.assertIn("cmdline: missing required word 'pti=on'", self.errors(line))

    def test_cli_seeded_missing_and_unlisted(self):
        # The seeded line kernel.md's test plan asks for: one word missing, one not allowed.
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "cmdline"
            path.write_text(self.GOOD.replace(" panic=10", "") + " nokaslr\n")
            r = run("cmdline", "--arch", "x86_64", "--cmdline", str(path))
        self.assertEqual(r.returncode, 1)
        self.assertIn("missing required word 'panic=10'", r.stderr)
        self.assertIn("'nokaslr' is neither required nor an image parameter", r.stderr)

    def test_emitted_line_passes(self):
        r = run("emit", "--arch", "x86_64", "cmdline")
        self.assertEqual(self.errors(r.stdout), [])


class Hardening(unittest.TestCase):
    def setUp(self):
        self.report = json.loads((FIX / "hardening-report.json").read_text())
        self.exceptions = tomllib.loads((FIX / "hardening-exceptions.toml").read_text())["exception"]

    def test_unexcused_failure_fails(self):
        errors = ckc.check_hardening(self.report, self.exceptions, "x86_64")
        self.assertEqual(errors, ["kernel-hardening-checker: cmdline panic_on_warn: FAIL: is not found"])

    def test_exception_is_per_architecture(self):
        errors = ckc.check_hardening(self.report, self.exceptions, "aarch64")
        self.assertIn("kernel-hardening-checker: kconfig CONFIG_RANDSTRUCT_FULL: FAIL: is not found", errors)

    def test_exception_that_now_passes_is_stale(self):
        exc = [{"option": "CONFIG_BUG", "arch": ["x86_64"], "reason": "r"}]
        self.assertIn("hardening-exceptions: CONFIG_BUG now passes; remove the exception",
                      ckc.check_hardening(self.report[:1], exc, "x86_64"))

    def test_exception_for_unknown_option_is_stale(self):
        exc = [{"option": "CONFIG_GONE", "arch": ["x86_64"], "reason": "r"}]
        self.assertIn("hardening-exceptions: CONFIG_GONE is not in the checker's report; remove or rename it",
                      ckc.check_hardening(self.report[:1], exc, "x86_64"))

    def test_exception_needs_a_reason(self):
        exc = [{"option": "CONFIG_RANDSTRUCT_FULL", "arch": ["x86_64"], "reason": " "}]
        self.assertIn("hardening-exceptions: CONFIG_RANDSTRUCT_FULL has no reason",
                      ckc.check_hardening(self.report[:2], exc, "x86_64"))

    def test_one_failing_entry_of_a_repeated_option_fails(self):
        report = self.report[:1] + [dict(self.report[0], check_result="FAIL: no", check_result_bool=False)]
        self.assertEqual(ckc.check_hardening(report, [], "x86_64"),
                         ["kernel-hardening-checker: kconfig CONFIG_BUG: FAIL: no"])


if __name__ == "__main__":
    unittest.main()


class Profiles(unittest.TestCase):
    """A deployment profile's fragments and its changes to the policy (0015, #347)."""

    BASE = ('[common]\nunset = ["CONFIG_KVM", "CONFIG_IO_URING"]\n'
            '[common.set]\nCONFIG_SECURITY = "y"\n'
            '[x86_64.not_applicable]\nCONFIG_MITIGATION_VMSCAPE = "no KVM"\n')

    def policy(self, profile: str, fragment_unsets: set[str] = frozenset()) -> ckc.Policy:
        p = ckc.Policy(tomllib.loads(self.BASE), "x86_64")
        p.apply_profile(tomllib.loads(profile), "compute", set(fragment_unsets))
        return p

    def test_a_lift_turns_an_unset_option_into_a_set_one(self):
        p = self.policy('[common.lift]\nCONFIG_KVM = "VMs"\n[common.set]\nCONFIG_KVM = "y"\n')
        self.assertEqual(p.errors, [])
        self.assertNotIn("CONFIG_KVM", p.unset)
        self.assertEqual(p.set["CONFIG_KVM"], "y")
        self.assertIn("CONFIG_IO_URING", p.unset)

    def test_a_lift_of_what_nothing_turns_off_fails(self):
        p = self.policy('[common.lift]\nCONFIG_KVMM = "typo"\n')
        self.assertIn("profile compute: lift CONFIG_KVMM, which neither policy.toml's unset list nor a "
                      "base fragment turns off", p.errors)

    def test_a_lift_of_a_base_fragments_unset_line_passes(self):
        p = self.policy('[common.lift]\nCONFIG_VIRTUALIZATION = "menu"\n', {"CONFIG_VIRTUALIZATION"})
        self.assertEqual(p.errors, [])

    def test_a_lift_needs_a_reason(self):
        p = self.policy('[common.lift]\nCONFIG_KVM = " "\n[common.set]\nCONFIG_KVM = "y"\n')
        self.assertIn("profile compute: lift CONFIG_KVM has no reason", p.errors)

    def test_setting_what_the_base_unsets_needs_a_lift(self):
        p = self.policy('[common.set]\nCONFIG_IO_URING = "y"\n')
        self.assertIn("profile compute: CONFIG_IO_URING is set but policy.toml unsets it and no lift says why",
                      p.errors)

    def test_a_profile_cannot_change_a_base_value(self):
        p = self.policy('[common.set]\nCONFIG_SECURITY = "n"\n')
        self.assertIn("profile compute: CONFIG_SECURITY set to 'n', policy.toml has 'y'", p.errors)

    def test_applicable_must_be_in_not_applicable(self):
        p = self.policy('[x86_64]\napplicable = ["CONFIG_MITIGATION_VMSCAPE", "CONFIG_OTHER"]\n'
                        '[x86_64.set]\nCONFIG_MITIGATION_VMSCAPE = "y"\n')
        self.assertEqual(p.errors, ["profile compute: CONFIG_OTHER is applicable but not in policy.toml's not_applicable"])
        self.assertNotIn("CONFIG_MITIGATION_VMSCAPE", p.not_applicable)

    def test_a_profile_adds_command_line_words(self):
        p = self.policy('[x86_64.cmdline]\nrequired = ["kvm.nx_huge_pages=force"]\n')
        self.assertEqual(ckc.check_cmdline("", p), ["cmdline: missing required word 'kvm.nx_huge_pages=force'"])

    def test_a_profile_cannot_add_sysctls(self):
        p = self.policy('[common.sysctl]\n"vm.x" = "1"\n')
        self.assertIn("profile compute: sysctls, upstream_not_applied and all_listed are the base policy's",
                      p.errors)

    def test_a_profile_fragment_overrides_a_lifted_base_line(self):
        p = self.policy('[common.lift]\nCONFIG_KVM = "VMs"\n[common.set]\nCONFIG_KVM = "y"\n')
        frags = {"common.config": {"CONFIG_KVM": ckc.UNSET}, "profile-compute.config": {"CONFIG_KVM": "y"}}
        resolved = ckc.parse_config("CONFIG_SECURITY=y\nCONFIG_KVM=y\n", "r")
        self.assertEqual(ckc.check_config(resolved, frags, {}, p), [])

    def test_a_profile_fragment_overriding_an_unlifted_line_fails(self):
        p = self.policy("")
        frags = {"common.config": {"CONFIG_TUN": ckc.UNSET}, "profile-compute.config": {"CONFIG_TUN": "y"}}
        resolved = ckc.parse_config("CONFIG_SECURITY=y\nCONFIG_TUN=y\n", "r")
        self.assertIn("profile-compute.config: CONFIG_TUN is also in common.config",
                      ckc.check_config(resolved, frags, {}, p))

    def test_a_lift_no_profile_fragment_sets_fails(self):
        p = self.policy('[common.lift]\nCONFIG_VIRTUALIZATION = "menu"\n', {"CONFIG_VIRTUALIZATION"})
        frags = {"common.config": {"CONFIG_VIRTUALIZATION": ckc.UNSET}}
        resolved = ckc.parse_config("CONFIG_SECURITY=y\n", "r")
        self.assertIn("profile: CONFIG_VIRTUALIZATION is lifted but no profile fragment sets it",
                      ckc.check_config(resolved, frags, {}, p))

    def test_profile_fragments_come_after_the_targets(self):
        names = [p.name for p in ckc.fragment_paths(ckc.KERNEL / "fragments", "x86_64", "qemu", "compute")]
        self.assertEqual(names, ["common.config", "x86_64.config", "qemu.config", "qemu-x86_64.config",
                                 "profile-compute.config", "profile-compute-x86_64.config"])
        self.assertNotIn("profile-compute.config",
                         [p.name for p in ckc.fragment_paths(ckc.KERNEL / "fragments", "x86_64", "qemu")])

    def test_hardening_exceptions_can_be_limited_to_profiles(self):
        report = [{"type": "kconfig", "option_name": "CONFIG_SCHED_CORE", "check_result": "FAIL: is not set",
                   "check_result_bool": False}]
        exc = [{"option": "CONFIG_SCHED_CORE", "arch": ["x86_64"], "profiles": ["base"], "reason": "r"}]
        self.assertEqual(ckc.check_hardening(report, exc, "x86_64"), [])
        self.assertEqual(ckc.check_hardening(report, exc, "x86_64", "compute"),
                         ["kernel-hardening-checker: kconfig CONFIG_SCHED_CORE: FAIL: is not set"])

    def test_repository_compute_configs_land_their_fragments_and_policy(self):
        # The resolved configs CI compares byte for byte; this needs no tree.
        for arch in ckc.SRCARCH:
            policy = ckc.load_policy(ckc.KERNEL / "policy.toml", arch, "compute")
            self.assertEqual(policy.errors, [], arch)
            resolved = ckc.parse_config((ckc.KERNEL / "resolved" / f"qemu-compute-{arch}.config").read_text(), arch)
            frags = {p.name: ckc.parse_config(p.read_text(), p.name)
                     for p in ckc.fragment_paths(ckc.KERNEL / "fragments", arch, "qemu", "compute")}
            # Without the tree there is no upstream hardening.config to hold its entries to.
            errors = [e for e in ckc.check_config(resolved, frags, {}, policy) if "upstream_not_applied lists" not in e]
            self.assertEqual(errors, [], arch)
            self.assertEqual(resolved["CONFIG_KVM"], "y")
            self.assertIs(resolved.get("CONFIG_VHOST_NET", ckc.UNSET), ckc.UNSET)

    def test_repository_guest_configs_land_their_fragments_and_policy(self):
        for arch in ckc.SRCARCH:
            policy = ckc.load_policy(ckc.KERNEL / "policy.toml", arch, "guest")
            self.assertEqual(policy.errors, [], arch)
            resolved = ckc.parse_config((ckc.KERNEL / "resolved" / f"qemu-guest-{arch}.config").read_text(), arch)
            frags = {p.name: ckc.parse_config(p.read_text(), p.name)
                     for p in ckc.fragment_paths(ckc.KERNEL / "fragments", arch, "qemu", "guest")}
            errors = [e for e in ckc.check_config(resolved, frags, {}, policy) if "upstream_not_applied lists" not in e]
            self.assertEqual(errors, [], arch)
            for sym in ("CONFIG_BLK_DEV_INITRD", "CONFIG_VIRTIO_CONSOLE", "CONFIG_OVERLAY_FS", "CONFIG_IPC_NS"):
                self.assertEqual(resolved[sym], "y", (arch, sym))
            # Still none of these, in a guest as on a machine.
            for sym in ("CONFIG_MODULES", "CONFIG_USER_NS", "CONFIG_NET_NS", "CONFIG_KVM", "CONFIG_RD_GZIP"):
                self.assertIs(resolved.get(sym, ckc.UNSET), ckc.UNSET, (arch, sym))

    def test_the_base_policy_still_turns_kvm_off(self):
        for arch in ckc.SRCARCH:
            policy = ckc.load_policy(ckc.KERNEL / "policy.toml", arch)
            self.assertIn("CONFIG_KVM", policy.unset)
            self.assertNotIn("kvm.nx_huge_pages=force", policy.required)


class MicrocodeAndMitigations(unittest.TestCase):
    """S17 (#61): built-in bare-metal microcode, AMD SHA table check, and cmdline mitigations."""

    BASE_X86 = {
        "CONFIG_CPU_MITIGATIONS": "y",
        "CONFIG_MICROCODE": "y",
        "CONFIG_MICROCODE_LATE_LOADING": ckc.UNSET,
        "CONFIG_FW_LOADER": "y",
        "CONFIG_EXTRA_FIRMWARE_DIR": '"firmware"',
        "CONFIG_EXTRA_FIRMWARE": '"amd-ucode/microcode_amd_fam19h.bin intel-ucode/06-8f-08"',
    }

    def test_bare_metal_fragments_include_microcode_fragment_and_lint_clean(self):
        names = [p.name for p in ckc.fragment_paths(ckc.KERNEL / "fragments", "x86_64", "bare-metal")]
        self.assertEqual(names, ["common.config", "x86_64.config", "bare-metal-x86_64.config"])
        self.assertEqual(ckc.lint_fragment(ckc.KERNEL / "fragments" / "bare-metal-x86_64.config"), [])
        parsed = ckc.parse_config((ckc.KERNEL / "fragments" / "bare-metal-x86_64.config").read_text(), "bm")
        resolved = {**self.BASE_X86, **parsed}
        self.assertEqual(ckc.check_microcode(resolved, "x86_64", "bare-metal"), [])

    def test_bare_metal_microcode_checks_blobs_and_amd_sha_table(self):
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            fw = root / "firmware"
            (fw / "amd-ucode").mkdir(parents=True)
            (fw / "intel-ucode").mkdir(parents=True)
            amd_bytes = b"fake-amd-microcode-container"
            (fw / "amd-ucode" / "microcode_amd_fam19h.bin").write_bytes(amd_bytes)
            (fw / "intel-ucode" / "06-8f-08").write_bytes(b"fake-intel-microcode")
            sha = hashlib.sha256(amd_bytes).hexdigest()
            shas_c = root / "amd_shas.c"
            shas_c.write_text(f'static const char *shas[] = {{ "{sha}" }};\n')
            self.assertEqual(
                ckc.check_microcode(self.BASE_X86, "x86_64", "bare-metal", fw, shas_c),
                [],
            )
            # An unapproved AMD microcode digest fails CI check 6.
            shas_c.write_text('static const char *shas[] = { "' + ("0" * 64) + '" };\n')
            errors = ckc.check_microcode(self.BASE_X86, "x86_64", "bare-metal", fw, shas_c)
            self.assertTrue(any("not in the pinned kernel's amd_shas.c table" in e for e in errors), errors)
            # Missing blob fails.
            (fw / "intel-ucode" / "06-8f-08").unlink()
            errors = ckc.check_microcode(self.BASE_X86, "x86_64", "bare-metal", fw)
            self.assertTrue(any("missing built-in firmware blob" in e for e in errors), errors)

    def test_bare_metal_microcode_rejects_empty_late_loading_or_traversal(self):
        self.assertTrue(ckc.check_microcode({**self.BASE_X86, "CONFIG_EXTRA_FIRMWARE": '""'}, "x86_64", "bare-metal"))
        self.assertTrue(ckc.check_microcode({**self.BASE_X86, "CONFIG_MICROCODE_LATE_LOADING": "y"}, "x86_64", "bare-metal"))
        self.assertTrue(ckc.check_microcode({**self.BASE_X86, "CONFIG_EXTRA_FIRMWARE": '"amd-ucode/a.bin"'}, "x86_64", "bare-metal"))
        self.assertTrue(ckc.check_microcode({**self.BASE_X86, "CONFIG_EXTRA_FIRMWARE": '"intel-ucode/a"'}, "x86_64", "bare-metal"))
        bad_path = {**self.BASE_X86, "CONFIG_EXTRA_FIRMWARE": '"amd-ucode/../evil intel-ucode/06-8f-08"'}
        errors = ckc.check_microcode(bad_path, "x86_64", "bare-metal")
        self.assertTrue(any("relative path without '..'" in e for e in errors), errors)

    def test_aarch64_microcode_check_verifies_arm64_mitigations_without_extra_firmware(self):
        good_arm = {
            "CONFIG_CPU_MITIGATIONS": "y",
            "CONFIG_UNMAP_KERNEL_AT_EL0": "y",
            "CONFIG_MITIGATE_SPECTRE_BRANCH_HISTORY": "y",
        }
        self.assertEqual(ckc.check_microcode(good_arm, "aarch64", "bare-metal"), [])
        self.assertTrue(ckc.check_microcode({**good_arm, "CONFIG_UNMAP_KERNEL_AT_EL0": ckc.UNSET}, "aarch64", "bare-metal"))

    def test_cmdline_rejects_all_s17_mitigation_and_microcode_disablers(self):
        policy = ckc.load_policy(ckc.KERNEL / "policy.toml", "x86_64")
        base = ('root=/dev/dm-0 rootfstype=erofs init=/usr/lib/ninelives/init console=ttyS0 '
                + " ".join(policy.required))
        self.assertEqual(ckc.check_cmdline(base, policy), [])
        for bad in (
            "dis_ucode_ldr",
            "mitigations=off",
            "pti=off",
            "nopti",
            "nospectre_v1",
            "nospectre_v2",
            "l1tf=off",
            "mds=off",
            "tsx=on",
            "spectre_bhi=off",
            "retbleed=off",
            "spec_store_bypass_disable=off",
            "gather_data_sampling=off",
            "reg_file_data_sampling=off",
            "tsa=off",
        ):
            with self.subTest(bad=bad):
                self.assertNotEqual(ckc.check_cmdline(base + " " + bad, policy), [])

    def test_cli_microcode_subcommand(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = pathlib.Path(d) / ".config"
            cfg.write_text("\n".join(f"{k}={v}" for k, v in self.BASE_X86.items() if v is not None) + "\n")
            r = run("microcode", "--arch", "x86_64", "--target", "bare-metal", "--config", str(cfg))
            self.assertEqual(r.returncode, 0, r.stderr)
            cfg.write_text("CONFIG_CPU_MITIGATIONS=y\nCONFIG_MICROCODE=y\nCONFIG_FW_LOADER=y\nCONFIG_EXTRA_FIRMWARE=\"\"\n")
            r = run("microcode", "--arch", "x86_64", "--target", "bare-metal", "--config", str(cfg))
            self.assertEqual(r.returncode, 1)
            self.assertIn("CONFIG_EXTRA_FIRMWARE", r.stderr)

