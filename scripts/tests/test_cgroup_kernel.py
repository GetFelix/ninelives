"""Every cgroup file the init writes or reads exists only when the kernel
builds its controller's options (docs/components/kernel.md, "What the init
needs from the kernel"). A file with no option here, an option policy.toml
does not require, or a resolved config without it fails, so a kernel that
lacks a controller fails CI before a boot stops in `emergency` at the
file's chown (0017's cpu.max and io.max did).

Run from the repository root: python3 -m unittest discover -s scripts/tests
"""
import pathlib
import re
import sys
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import check_kernel_config as ckc  # noqa: E402

ROOT = SCRIPTS.parent
INIT_SRC = ROOT / "init" / "src"

# Each interface file to the options that make it exist.
OPTIONS = {
    "cgroup.events": ["CONFIG_CGROUPS"],
    "cgroup.kill": ["CONFIG_CGROUPS"],
    "cgroup.procs": ["CONFIG_CGROUPS"],
    "cgroup.subtree_control": ["CONFIG_CGROUPS"],
    "cpu.weight": ["CONFIG_CGROUP_SCHED", "CONFIG_FAIR_GROUP_SCHED"],
    "cpu.max": ["CONFIG_CGROUP_SCHED", "CONFIG_FAIR_GROUP_SCHED", "CONFIG_CFS_BANDWIDTH"],
    "memory.low": ["CONFIG_MEMCG"],
    "memory.max": ["CONFIG_MEMCG"],
    "memory.min": ["CONFIG_MEMCG"],
    "memory.oom.group": ["CONFIG_MEMCG"],
    "io.weight": ["CONFIG_BLK_CGROUP", "CONFIG_BLK_CGROUP_IOCOST"],
    "io.cost.qos": ["CONFIG_BLK_CGROUP", "CONFIG_BLK_CGROUP_IOCOST"],
    "io.max": ["CONFIG_BLK_CGROUP", "CONFIG_BLK_DEV_THROTTLING"],
    "pids.max": ["CONFIG_CGROUP_PIDS"],
}

FILE = re.compile(r'"((?:cgroup|cpu|memory|io|pids)\.[a-z_.]+)"')


def files_named() -> set[str]:
    """The cgroup interface files named as string literals in the init's
    production source (tests are left out: they may name files the init does
    not use)."""
    found = set()
    for path in INIT_SRC.rglob("*.rs"):
        if path.name == "tests.rs" or "tests" in path.relative_to(INIT_SRC).parts[:-1]:
            continue
        found |= set(FILE.findall(path.read_text(encoding="utf-8")))
    return found


class CgroupFilesHaveTheirKernel(unittest.TestCase):
    def test_every_file_the_init_names_has_its_options_listed(self):
        named = files_named()
        self.assertIn("cpu.max", named)
        self.assertIn("io.max", named)
        self.assertEqual(sorted(named - OPTIONS.keys()), [], "a cgroup file with no kernel option listed here")

    def test_policy_requires_every_option_on_both_architectures(self):
        needed = {o for f in files_named() for o in OPTIONS[f]}
        for arch in ckc.SRCARCH:
            policy = ckc.load_policy(ckc.KERNEL / "policy.toml", arch)
            missing = sorted(o for o in needed if policy.set.get(o) != "y")
            self.assertEqual(missing, [], arch)

    def test_every_resolved_config_has_every_option(self):
        needed = {o for f in files_named() for o in OPTIONS[f]}
        configs = sorted((ckc.KERNEL / "resolved").glob("*.config"))
        self.assertTrue(configs)
        for path in configs:
            resolved = ckc.parse_config(path.read_text(encoding="utf-8"), path.name)
            missing = sorted(o for o in needed if resolved.get(o) != "y")
            self.assertEqual(missing, [], path.name)


if __name__ == "__main__":
    unittest.main()
