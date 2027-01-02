"""Which CI jobs a change runs (#276)."""
import json
import pathlib
import re
import subprocess
import sys
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import ci_changes as cc  # noqa: E402

CRATES = [
    "examples",
    "library_programs",
    "init",
    "fx",
    "mission_control",
    "storage_local",
    "ops",
    "vm_backup",
    "ipam",
    "vm_images",
    "vm_import",
    "vm_runner",
    "vm_guest",
    "vm_door",
    "vm_console",
    "net_bridge",
    "guest_dhcp",
    "network",
    "library",
    "web",
    "web_routes",
    "web_gateway",
    "vm_qemu",
    "security_relay",
    "vm_driver",
    "vm_placement",
    "admission",
    "names",
    "library_workload",
    "credentials",
    "credentials_service",
    "figures",
    "figures_service",
    "links",
    "apps_service",
    "figures_workloads",
    "controllers",
    "tunnel",
    "models",
    "volume_copies",
    "vm_ha",
    "storage_replicated",
    "driver_host",
    "storage_local_driver",
    "storage_replicated_driver",
    "storage_box",
    "storage_box_driver",
    "join",
    "fuzz",
    "trust",
    "update",
    "issuer",
]
# Crate jobs that run on an arm runner, with their crate's own output.
CRATE_ARM = ["init-aarch64"]


def required(workflow: str) -> list[str]:
    """The jobs that ci-ok, which main requires, waits for."""
    return re.search(r"(?s)name: CI ok\n.*?\n    needs:\n((?:      - [^\n]+\n)+)", workflow).group(1).replace("- ", "").split()


def ran(event: str, *files: str) -> set[str]:
    out = cc.outputs(event, list(files))
    return {k for k, v in out.items() if v == "true"}


def arches(event: str, *files: str) -> list[str]:
    return [k["arch"] for k in json.loads(cc.outputs(event, list(files))["kernels"])]


class Outputs(unittest.TestCase):
    def test_anything_but_a_pull_request_runs_everything(self):
        for event in ("push", "schedule", "workflow_dispatch"):
            self.assertEqual(ran(event), {"run", "full", "compute", "sources", "guest_boot", "fx_cluster", "failover", *CRATES}, event)
            self.assertEqual(arches(event), ["x86_64", "aarch64"])

    def test_docs_and_the_site_run_no_image_and_no_crate_job(self):
        self.assertEqual(ran("pull_request", "docs/design.md", "site/data/milestones.toml", "README.md"), set())
        self.assertEqual(arches("pull_request", "docs/design.md"), ["x86_64"])

    def test_each_crate_runs_its_own_job_and_those_that_build_from_it(self):
        self.assertEqual(ran("pull_request", "tools/fx/src/run.rs"), {"fx", "fx_cluster"})
        self.assertEqual(ran("pull_request", "tools/reader/src/walk.rs"), {"fx", "mission_control", "apps_service", "fx_cluster"})
        self.assertEqual(ran("pull_request", "tools/start/src/ready.rs"), {"fx", "mission_control", "apps_service", "fx_cluster"})
        self.assertEqual(ran("pull_request", "tools/mission-control/src/main.rs"), {"mission_control"})
        self.assertEqual(ran("pull_request", "plugins/storage-local/src/store.rs"), {"storage_local", "vm_driver", "storage_local_driver"})
        # nl-backup fetches images with its record and checks; storage-local
        # keeps them, and the VM driver and storage-local's driver link it.
        self.assertEqual(ran("pull_request", "plugins/vm-images/src/lib.rs"), {"vm_images", "vm_backup", "storage_local", "vm_driver", "storage_local_driver", "controllers", "admission", "links", "fx_cluster", "fx"})
        # fx reads backups with it.
        self.assertEqual(ran("pull_request", "plugins/vm-import/src/vma.rs"), {"vm_import", "fx"})
        self.assertEqual(ran("pull_request", "plugins/vm-console/src/lib.rs"), {"vm_console", "vm_driver", "vm_guest"})
        self.assertEqual(ran("pull_request", "plugins/vm-guest/src/channel.rs"), {"vm_guest"})
        self.assertEqual(ran("pull_request", "plugins/vm-door/src/lib.rs"), {"vm_door"})
        self.assertEqual(ran("pull_request", "ops/src/journal.rs"), {"ops", "admission"})
        self.assertEqual(ran("pull_request", "plugins/vm-backup/src/retention.rs"), {"vm_backup", "links", "storage_local_driver", "vm_driver", "admission", "controllers", "fx"})
        self.assertEqual(ran("pull_request", "plugins/ipam/src/lib.rs"), {"ipam", "controllers", "admission", "fx", "fx_cluster"})
        # Who keeps to a quota, who decides on one, and who shows it.
        self.assertEqual(ran("pull_request", "plugins/quota/src/lib.rs"),
                         {"ipam", "vm_placement", "vm_driver", "controllers", "admission", "fx", "fx_cluster", "mission_control"})
        self.assertEqual(ran("pull_request", "system/controllers/ipam/src/lib.rs"), {"controllers", "fx_cluster"})
        self.assertEqual(ran("pull_request", "system/tunnel/list/src/list.rs"), {"controllers", "tunnel", "fx_cluster"})
        self.assertEqual(ran("pull_request", "system/tunnel/service/src/list.rs"), {"tunnel"})
        self.assertEqual(ran("pull_request", "system/machine-felix/src/lib.rs"), {"credentials_service", "figures_service", "links", "tunnel", "fx", "storage_box_driver"})
        self.assertEqual(ran("pull_request", "plugins/guest-dhcp/src/lib.rs"), {"guest_dhcp"})
        self.assertIn("library_programs", ran("pull_request", "library/programs/order-check/src/rules.rs"))
        self.assertIn("library_programs", ran("pull_request", "library/modules/order-check.wasm"))
        self.assertNotIn("library_programs", ran("pull_request", "library/src/entry.rs"))
        self.assertEqual(ran("pull_request", "library/entries/getfelix/latest-value.toml"), {"library", "library_programs", "library_workload", "fx", "mission_control", "controllers", "admission", "apps_service"})
        self.assertEqual(ran("pull_request", "system/library/src/lib.rs"), {"library_workload"})
        self.assertEqual(ran("pull_request", "examples/order-shop/src/main.rs"), {"examples"})
        self.assertEqual(ran("pull_request", "system/models/src/ledger.rs"), {"models"})
        self.assertEqual(ran("pull_request", "web/src/site.rs"), {"web", "web_gateway"})
        self.assertEqual(ran("pull_request", "scripts/web_certs_test.sh"), {"web"})
        self.assertEqual(
            ran("pull_request", "system/web/src/spec.rs"),
            {"web_routes", "web_gateway", "admission", "fx", "mission_control", "apps_service", "fx_cluster"},
        )
        self.assertEqual(ran("pull_request", "system/web-gateway/src/gateway.rs"), {"web_gateway"})
        # The network service is in every image: its own job and the image's.
        self.assertEqual(ran("pull_request", "network/src/client.rs"), {"network", "run"})
        # The responder links net-bridge's taps socket messages, and the VM
        # driver asks that socket for its taps.
        self.assertEqual(ran("pull_request", "plugins/net-bridge/src/lib.rs"), {"net_bridge", "guest_dhcp", "vm_driver", "tunnel"})
        self.assertEqual(ran("pull_request", "plugins/vm-qemu/src/command.rs"), {"vm_qemu", "vm_driver", "vm_placement", "controllers", "guest_boot", "admission", "fx", "fx_cluster"})
        # The placement controller checks the spec it writes with vm-qemu's, and
        # the VM driver's test runs it with both drivers.
        self.assertEqual(ran("pull_request", "plugins/vm-placement/src/pick.rs"), {"vm_placement", "vm_driver", "controllers", "admission", "fx", "fx_cluster"})
        # The name service is a workload of its own, in no image yet; fx and
        # mission control read names by the program's own crate.
        self.assertEqual(ran("pull_request", "system/names/src/decide.rs"), {"names", "fx", "mission_control", "apps_service"})
        self.assertEqual(ran("pull_request", "system/credentials/src/book.rs"), {"credentials", "credentials_service", "links", "storage_box_driver", "tunnel", "admission", "fx", "mission_control"})
        self.assertEqual(ran("pull_request", "system/credentials-service/src/desk.rs"), {"credentials_service", "fx"})
        self.assertEqual(ran("pull_request", "system/figures/src/fold.rs"), {"figures", "figures_service", "figures_workloads", "admission"})
        # fx's test holds the programs it starts to their specs there.
        self.assertIn("fx", ran("pull_request", "system/controllers/README.md"))
        self.assertEqual(ran("pull_request", "system/admission/src/vms.rs"), {"admission", "fx_cluster", "fx"})
        self.assertEqual(ran("pull_request", "system/credentials-service/Cargo.lock"), {"credentials_service", "fx", "run"})
        self.assertEqual(ran("pull_request", "system/figures-service/src/port.rs"), {"figures_service"})
        self.assertEqual(ran("pull_request", "system/links/src/ask.rs"), {"links", "fx"})
        self.assertEqual(ran("pull_request", "system/views/src/lib.rs"), {"credentials_service", "links", "storage_local_driver", "vm_driver", "fx"})
        # It reads the log as fx does, and publishes a request as fx does.
        self.assertEqual(ran("pull_request", "system/apps-service/src/look.rs"), {"apps_service"})
        self.assertEqual(ran("pull_request", "system/figures-workloads/alerts/src/lib.rs"), {"figures_workloads"})
        self.assertEqual(ran("pull_request", "plugins/volume-copies/src/record.rs"), {"volume_copies", "controllers", "fx_cluster", "storage_replicated_driver"})
        self.assertEqual(ran("pull_request", "plugins/vm-ha/src/step.rs"), {"vm_ha", "controllers", "fx_cluster"})
        self.assertEqual(ran("pull_request", "plugins/storage-replicated/src/gate.rs"), {"storage_replicated", "storage_replicated_driver", "storage_box", "storage_box_driver", "vm_backup"})
        # nl-backup keeps a repository on an NFS share with storage-box's client.
        self.assertEqual(ran("pull_request", "plugins/storage-box/src/nfs.rs"), {"storage_box", "storage_box_driver", "vm_backup"})
        self.assertEqual(ran("pull_request", "plugins/storage-box-driver/src/disks.rs"), {"storage_box_driver"})
        self.assertEqual(ran("pull_request", "security-relay/src/relay.rs"), {"security_relay"})
        self.assertEqual(ran("pull_request", "plugins/vm-driver/src/act.rs"), {"vm_driver"})
        # The VM driver runs on the shared host loop.
        self.assertEqual(ran("pull_request", "plugins/driver-host/src/lib.rs"), {"driver_host", "vm_driver", "vm_guest", "storage_local_driver", "guest_dhcp", "storage_replicated_driver", "storage_box_driver"})
        self.assertEqual(ran("pull_request", "plugins/storage-local-driver/src/plugin.rs"), {"storage_local_driver", "vm_driver"})
        self.assertEqual(ran("pull_request", "plugins/storage-replicated-driver/src/plugin.rs"), {"storage_replicated_driver"})
        self.assertEqual(ran("pull_request", "scripts/replicated_kill_test.py"), {"storage_replicated_driver"})
        # The driver links storage-local's attach socket messages.
        self.assertEqual(ran("pull_request", "plugins/storage-local/src/attach/wire.rs"), {"storage_local", "vm_driver", "storage_local_driver"})
        # nl-issuer is in the issuer image, which the formation test boots.
        self.assertEqual(ran("pull_request", "issuer/src/lib.rs") - {"run"}, {"issuer", "security_relay"})
        self.assertIn("run", ran("pull_request", "issuer/src/lib.rs"))
        # The issuer, trust updater, and the fuzz targets build from the join,
        # and every image holds its programs (#5), so the x86_64 image jobs run too.
        self.assertEqual(ran("pull_request", "join/src/lib.rs") - {"run"}, {"join", "fuzz", "trust", "issuer", "fx", "security_relay", "web", "web_gateway"})
        self.assertIn("run", ran("pull_request", "join/src/lib.rs"))
        self.assertEqual(ran("pull_request", "trust/src/bundle.rs"), {"trust"})
        self.assertEqual(ran("pull_request", "update/src/manifest.rs"), {"update"})

    def test_files_a_crates_tests_read_run_it(self):
        self.assertIn("init", ran("pull_request", "docs/components/init.md"))
        self.assertIn("init", ran("pull_request", "images/test/init.toml"))
        self.assertIn("fx", ran("pull_request", "images/components.toml"))
        for f in ("scripts/mission_control_pages.py", "scripts/mission_control_live.py", "scripts/mission_control_policy.py",
                  ".github/workflows/mission-control.yml"):
            self.assertEqual(ran("pull_request", f), {"mission_control"}, f)
        # The issuer job joins a machine to it with these, and the formation
        # test boots the images with the join test's pieces.
        self.assertEqual(ran("pull_request", "scripts/join_test.py") - {"run"}, {"issuer"})
        self.assertIn("issuer", ran("pull_request", "scripts/check_image.py"))

    def test_the_workflow_and_the_unsafe_check_run_every_crate_job(self):
        for f in (".github/workflows/ci.yml", "scripts/check_unsafe.py"):
            self.assertTrue(set(CRATES) <= ran("pull_request", f), f)

    def test_an_image_change_runs_x86_64_and_waits_for_main_for_aarch64(self):
        for f in ("init/src/main.rs", "images/init.toml", "scripts/image_stage.py", "scripts/fault_image.py",
                  "tools/boot.sh", "rootfs/x", "join/src/renewd.rs", "network/src/client.rs",
                  "system/credentials-service/Cargo.lock", "system/links/Cargo.lock", "system/figures-service/Cargo.lock", "issuer/src/serve.rs", "scripts/formation_test.py", "scripts/dhcp_server.py", "scripts/join_test.py"):
            self.assertIn("run", ran("pull_request", f), f)
            self.assertNotIn("full", ran("pull_request", f), f)
            self.assertEqual(arches("pull_request", f), ["x86_64"], f)

    def test_a_pin_or_anything_aarch64_runs_the_whole_set(self):
        for f in ("images/components.toml", "images/debian.lock", "images/debian-aarch64.lock", "images/tools.toml",
                  "images/packages.toml", "kernel/VERSION", "kernel/fragments/arm64.config", "init/rust-toolchain.toml",
                  "images/qemu-aarch64/mkosi.conf", "scripts/arch.sh", ".github/workflows/ci.yml"):
            self.assertTrue({"run", "full"} <= ran("pull_request", f), f)
            self.assertEqual(arches("pull_request", f), ["x86_64", "aarch64"], f)

    def test_a_pin_outside_the_image_does_not_run_the_image(self):
        # The full set adds to the image jobs; it never runs them alone.
        self.assertNotIn("full", ran("pull_request", "tools/fx/rust-toolchain.toml"))

    def test_the_image_paths_are_the_ones_the_workflow_had(self):
        # The regex the kernel-changes job ran inline before #276, kept whole.
        # join/ was added with #5, when the images started holding its programs,
        # and network/ with the network service's; issuer/ and the formation
        # test's scripts with the formation test (#6), the volumes partition's
        # templates with the compute image (#584), and the credential service's
        # lock with the service (#613).
        before = (r"^(kernel/|images/|rootfs/|init/|join/|network/|"
                  r"system/(credentials-service|links|figures-service)/(Cargo\.lock|rust-toolchain\.toml)$|"
                  r"issuer/|boot/|tools/(image|boot)\.sh$|scripts/(arch\.sh|base_image\.py|"
                  r"bootstrap\.sh|check_kernel_config\.py|fetch_kernel\.py|kernel_build\.sh|image[-_a-z]*\.(py|sh)|"
                  r"init[-_a-z]*\.(py|sh)|pin_toolchain\.py|boot[-_a-z]*\.(py|sh)|fault_image\.py|fetch_image\.py|"
                  r"sigstore_verify\.py|check_image\.py|faketime(_lib\.py|\.sh)|"
                  r"formation_test\.py|join_test\.py|dhcp_server\.py|volumes_templates\.py)$|\.github/workflows/ci\.yml$)")
        self.assertEqual(cc.IMAGE.pattern, re.compile(before).pattern)

    def test_the_command_writes_github_output_lines(self):
        out = subprocess.run([sys.executable, "-I", str(SCRIPTS / "ci_changes.py"), "--event", "pull_request"],
                             input="tools/fx/src/run.rs\n\n", capture_output=True, text=True, check=True).stdout
        lines = dict(l.split("=", 1) for l in out.splitlines())
        self.assertEqual(lines["fx"], "true")
        self.assertEqual(lines["run"], "false")
        self.assertEqual(json.loads(lines["kernels"]), cc.KERNELS[:1])


class Workflow(unittest.TestCase):
    """The workflow uses every output, and each job reads the right one."""

    def setUp(self):
        self.ci = (SCRIPTS.parent / ".github" / "workflows" / "ci.yml").read_text()

    def job(self, name: str) -> str:
        m = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)", self.ci, re.M | re.S)
        self.assertIsNotNone(m, name)
        return m.group(1)

    def test_crate_jobs_wait_for_their_own_output(self):
        for crate in CRATES:
            job = self.job(crate.replace("_", "-"))
            self.assertIn("needs: kernel-changes", job, crate)
            self.assertIn(f"if: needs.kernel-changes.outputs.{crate} == 'true'", job, crate)

    def test_mission_controls_pages_open_when_it_changes(self):
        job = self.job("mission-control-pages")
        self.assertIn("needs: kernel-changes", job)
        self.assertIn("if: needs.kernel-changes.outputs.mission_control == 'true'", job)
        self.assertIn("mission-control-pages", required(self.job("ci-ok")))

    def test_aarch64_and_the_second_build_wait_for_full(self):
        jobs = re.findall(r"^  ([a-z0-9-]+):\n", self.ci, re.M)
        # init-aarch64 is a crate job, the init's unit tests on an arm
        # runner, and runs with the init job instead.
        second = [j for j in jobs if (j.endswith("-aarch64") and j not in CRATE_ARM) or j in
                  ("kernel-rebuild", "init-rebuild", "image-rebuild", "image-compare")]
        self.assertGreaterEqual(len(second), 17)
        for j in second:
            self.assertIn("needs.kernel-changes.outputs.full == 'true'", self.job(j), j)

    def test_the_init_runs_on_arm_with_the_init_job(self):
        for job in CRATE_ARM:
            self.assertIn("needs: kernel-changes", self.job(job), job)
            self.assertIn("if: needs.kernel-changes.outputs.init == 'true'", self.job(job), job)

    def test_the_kernel_matrix_comes_from_the_output(self):
        self.assertIn("include: ${{ fromJSON(needs.kernel-changes.outputs.kernels) }}", self.job("kernel"))

    def test_the_job_runs_this_script(self):
        self.assertIn("scripts/ci_changes.py", self.job("kernel-changes"))



class Sources(unittest.TestCase):
    def test_a_pin_of_a_source_or_its_scripts_makes_the_archive(self):
        for f in ("images/components.toml", "images/debian.lock", "images/debian-aarch64.lock", "kernel/VERSION",
                  "kernel/resolved/qemu-x86_64.config", "scripts/image_sources.py", "scripts/image_lock.py",
                  "scripts/image_common.py", ".github/workflows/ci.yml"):
            self.assertIn("sources", ran("pull_request", f), f)

    def test_others_do_not(self):
        for f in ("init/src/main.rs", "images/init.toml", "kernel/README.md", "scripts/image_sbom.py", "docs/requirements.md"):
            self.assertNotIn("sources", ran("pull_request", f), f)

    def test_the_job_is_one_main_requires(self):
        ci = (SCRIPTS.parent / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("if: needs.kernel-changes.outputs.sources == 'true'", ci)
        self.assertIn("image-sources", required(ci))


class Compute(unittest.TestCase):
    def test_its_inputs_run_it_with_the_image(self):
        for f in ("images/profiles/compute.toml", "kernel/profiles/compute.toml", "kernel/fragments/profile-compute.config",
                  "kernel/resolved/qemu-compute-x86_64.config", "scripts/volumes_templates.py", "init/src/volumes.rs",
                  "init/src/volumes/tests.rs", "scripts/image-build.sh", "scripts/check_image.py", "tools/image.sh",
                  "images/tools.toml", "images/budget.toml", "images/debian.lock", "images/profiles/compute/packages.toml",
                  "plugins/vm-driver/Cargo.lock", "plugins/vm-guest/Cargo.lock", "plugins/vm-backup/Cargo.lock", "plugins/net-bridge/rust-toolchain.toml", "system/tunnel/Cargo.lock", "scripts/init_toolchain.py",
                  "scripts/init-build.sh", "scripts/image_inventory.py", "images/seccomp/qemu.toml",
                  "images/seccomp/vm-qemu.toml", "images/seccomp/vm-guest.toml", "images/profiles/compute/production/init.toml", ".github/workflows/ci.yml"):
            self.assertTrue({"run", "compute"} <= ran("pull_request", f), f)

    def test_the_vm_cluster_test_runs_whole_when_it_changes(self):
        self.assertTrue({"run", "compute", "failover"} <= ran("pull_request", "scripts/vm_cluster_test.py"))
        self.assertNotIn("failover", ran("pull_request", "images/profiles/compute.toml"))

    def test_the_network_security_test_runs_compute_and_has_a_workflow_job(self):
        self.assertTrue({"run", "compute"} <= ran("pull_request", "scripts/vm_network_security_test.py"))
        ci = (SCRIPTS.parent / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("  vm-network-security:\n", ci)
        self.assertIn("scripts/vm_network_security_test.py", ci)

    def test_others_do_not(self):
        # Anything under kernel/ moves a pin and runs everything (`full`).
        for f in ("init/src/main.rs", "images/init.toml", "images/test/init.toml", "rootfs/prune.toml",
                  "plugins/vm-driver/src/lib.rs", "system/tunnel/service/src/main.rs", "docs/components/volumes-partition.md"):
            self.assertNotIn("compute", ran("pull_request", f), f)

    def test_the_jobs_wait_for_it(self):
        ci = (SCRIPTS.parent / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for job in ("kernel-compute", "programs-compute", "image-compute", "boot-compute"):
            m = re.search(rf"^  {job}:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)", ci, re.M | re.S)
            self.assertIsNotNone(m, job)
            self.assertIn("if: needs.kernel-changes.outputs.compute == 'true'", m.group(1), job)
        for job in ("kernel-compute", "programs-compute", "image-compute", "boot-compute"):
            self.assertIn(job, required(ci))


class GuestBoot(unittest.TestCase):
    def test_its_inputs_run_it(self):
        for f in ("plugins/vm-qemu/src/seed.rs", "plugins/vm-qemu/guest-images.toml",
                  "scripts/guest_boot.py", "tools/guest-boot.sh", "scripts/boot-run.sh",
                  "images/tools.toml", "images/debian.lock", ".github/workflows/ci.yml"):
            self.assertIn("guest_boot", ran("pull_request", f), f)

    def test_others_do_not(self):
        for f in ("init/src/main.rs", "plugins/storage-local/src/lib.rs", "docs/components/init.md",
                  "images/debian-aarch64.lock", "scripts/guest_boot_notes.py"):
            self.assertNotIn("guest_boot", ran("pull_request", f), f)


class FxCluster(unittest.TestCase):
    def test_its_inputs_run_it(self):
        for f in ("tools/fx/src/typed.rs", "tools/fx/tests/cluster.rs", "tools/reader/src/volumes.rs",
                  "tools/start/src/ready.rs", "system/controllers/ipam/src/lib.rs", "system/admission/src/vms.rs",
                  "plugins/ipam/src/alloc.rs", "plugins/vm-placement/src/pick.rs", "plugins/vm-qemu/src/lib.rs",
                  "plugins/vm-images/src/library/controller.rs", "system/controllers/images/src/lib.rs",
                  "scripts/fx_e2e.py", "images/components.toml", "images/tools.toml", ".github/workflows/ci.yml"):
            self.assertIn("fx_cluster", ran("pull_request", f), f)

    def test_others_do_not(self):
        for f in ("init/src/main.rs", "plugins/vm-driver/src/lib.rs", "plugins/storage-local/src/lib.rs",
                  "tools/mission-control/src/main.rs", "docs/components/fx.md", "scripts/tests/test_fx_e2e.py"):
            self.assertNotIn("fx_cluster", ran("pull_request", f), f)

    def test_the_job_waits_for_it_and_main_requires_it(self):
        ci = (SCRIPTS.parent / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        m = re.search(r"^  fx-cluster:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)", ci, re.M | re.S)
        self.assertIsNotNone(m)
        self.assertIn("if: needs.kernel-changes.outputs.fx_cluster == 'true'", m.group(1))
        self.assertIn("fx_cluster: ${{ steps.diff.outputs.fx_cluster }}", ci)
        self.assertIn("fx-cluster", required(ci))
        # A run that skips, on a pin older than the test needs or with no input
        # changed, counts as passed.
        ok = re.search(r"^  ci-ok:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)", ci, re.M | re.S).group(1)
        self.assertIn("(success|skipped)", ok)


if __name__ == "__main__":
    unittest.main()
