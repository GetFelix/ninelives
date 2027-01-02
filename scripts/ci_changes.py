#!/usr/bin/env python3
"""Which CI jobs a change needs (#276).

  git diff --name-only BASE HEAD | ci_changes.py --event pull_request
  ci_changes.py --event push < /dev/null

Prints one `name=value` line per output of the `kernel-changes` job, for
`$GITHUB_OUTPUT`:

- `run`: the x86_64 image jobs (kernel, init binary, image, boot, tests,
  formation): the change touches what goes into an image or the scripts
  that build and boot it.
- `full`: on top of `run`, every aarch64 job and the second build and
  compare. A push to main, the daily run and a run by hand always set it; a
  pull request sets it only when it changes a pin (images/components.toml,
  the Debian locks, the tools, the kernel, a Rust toolchain), anything
  aarch64, or the workflows themselves. Everything else waits for the next
  push to main or the daily run.
- `kernels`: the kernel job's matrix, x86_64 only unless `full`.
- one per Rust crate job, the names in CRATES: the change touches that crate, a crate it builds from, a file
  outside it that its tests read, or what every crate job runs.
- `sources`: the source archive (S12): what it is made from and the scripts
  that make it.
- `compute`: the compute profile's kernel and image (images/profiles/compute.toml),
  x86_64 only: on top of `run`, with `full` or when the change touches the
  profile, its kernel options, the volumes partition or the scripts that
  build and check a profile's image.
- `guest_boot`: the guest boot test (#329): a Debian cloud image booted
  with the seed vm-qemu builds. vm-qemu, its guest image pin, the test's
  scripts, and boot-run.sh and the boot set it prepares qemu from.
- `fx_cluster`: fx's volumes, networks and VMs on a broker
  (scripts/fx_e2e.py): fx and what it reads with, the two controllers and
  their crates, admission, the script, and the felix and felixd pins.
- `failover`: the VM cluster test also loses a machine
  (scripts/vm_cluster_test.py --failover), about half an hour more: of the
  pull requests only for one that changes the test.

Anything but a pull request runs everything. `lint` and `python` always
run and are not listed.
"""
import argparse
import json
import re
import sys

# What goes into an image, and the scripts that build, boot and check it.
# join/ is in every image since #5 (nl-join, nl-tpm, nl-renew, nl-form), and
# network/ since the network service (nl-network). Of the production image's
# own programs (nl-credentials, nl-links, nl-figures), what decides which crates the image
# build vendors for them: their code has its crate's own job. issuer/ is the issuer
# image's nl-issuer, and the formation test's ceremony, which boots it
# beside the production image (scripts/formation_test.py, with the DHCP
# server and the join test's pieces it uses).
IMAGE = re.compile(
    r"^(kernel/|images/|rootfs/|init/|join/|network/|system/(credentials-service|links|figures-service)/(Cargo\.lock|rust-toolchain\.toml)$|"
    r"issuer/|boot/|tools/(image|boot)\.sh$|"
    r"scripts/(arch\.sh|base_image\.py|bootstrap\.sh|check_kernel_config\.py|fetch_kernel\.py|kernel_build\.sh|"
    r"image[-_a-z]*\.(py|sh)|init[-_a-z]*\.(py|sh)|pin_toolchain\.py|boot[-_a-z]*\.(py|sh)|fault_image\.py|"
    r"fetch_image\.py|sigstore_verify\.py|check_image\.py|faketime(_lib\.py|\.sh)|"
    r"formation_test\.py|join_test\.py|dhcp_server\.py|volumes_templates\.py)$|\.github/workflows/ci\.yml$)")

# The compute profile's own inputs, beyond what every image build reads: the
# profile, the kernel options it adds, the volumes partition (its templates
# and PID 1's side), the scripts that make a profile's image differ, and the
# pins of the plugins' programs it installs (their locks and toolchains, and
# the build that vendors them): a lock that names an unpinned source fails
# only there. The programs' code has its crates' own jobs.
COMPUTE = re.compile(
    r"^(images/(profiles/|qemu-(x86_64|aarch64)/target\.toml$|budget\.toml$|seccomp/(net-bridge|storage-local|storage-replicated|storage-box|disk-relay|backup|guest-dhcp|vm-qemu|vm-guest|vm-console|qemu|tunnel)\.toml$)|"
    r"(plugins/(net-bridge|guest-dhcp|vm-backup|vm-driver|vm-guest|vm-console|storage-local-driver|storage-replicated-driver|storage-box-driver)|system/tunnel)/(Cargo\.lock|rust-toolchain\.toml)$|"
    r"scripts/(init-build\.sh|init_toolchain\.py|image_inventory\.py|image_sbom\.py)$|"
    r"kernel/(profiles/compute\.toml|fragments/profile-compute[-a-z0-9_]*\.config|resolved/qemu-compute-(x86_64|aarch64)\.config|policy\.toml)$|"
    r"init/src/volumes|scripts/(volumes_templates|image_assemble|image_stage|image_common|check_image|image_hardening|vm_cluster_test|vm_network_security_test)\.py$|"
    r"scripts/(image-build|kernel_build)\.sh$|tools/image\.sh$|\.github/workflows/ci\.yml$)")

# A pin, anything aarch64, or the workflows: the change can break what only
# the aarch64 jobs or the second build see.
FULL = re.compile(
    r"^(images/(components\.toml|tools\.toml|packages\.toml|debian[-a-z0-9]*\.lock)$|kernel/|"
    r"(.*/)?rust-toolchain\.toml$|scripts/(arch\.sh|pin_toolchain\.py|init_toolchain\.py|image_lock\.py)$|"
    r".*aarch64.*|\.github/workflows/)")

# Every crate job runs these.
CRATES_COMMON = re.compile(r"^(\.github/workflows/ci\.yml|scripts/check_unsafe\.py)$")

# Each crate job's inputs: its crate, the crates it builds from, and the
# files outside them its tests read.
CRATES = {
    "init": re.compile(r"^(init/|images/|docs/components/init\.md$)"),
    "fx": re.compile(r"^(tools/(fx|reader|start)/|join/|library/|system/admission/src/|system/(names|credentials|credentials-service|links|views|machine-felix|web)/|system/controllers/README\.md$|plugins/(vm-import|vm-images|vm-backup|vm-placement|ipam|quota|vm-qemu)/|images/components\.toml$)"),
    "mission_control": re.compile(
        r"^(tools/(mission-control|reader|start)/|system/(names|credentials|web)/|library/|plugins/quota/|tools/fx/Cargo\.toml$|scripts/mission_control_(pages|live|policy)\.py$|images/(components|tools)\.toml$|\.github/workflows/mission-control\.yml$)"),
    "storage_local": re.compile(r"^plugins/(storage-local|vm-images)/"),
    "ops": re.compile(r"^ops/"),
    "vm_backup": re.compile(r"^plugins/(vm-backup|vm-images|storage-box|storage-replicated)/"),
    # The job also tests plugins/quota/ by itself.
    "ipam": re.compile(r"^plugins/(ipam|quota)/"),
    "vm_images": re.compile(r"^plugins/vm-images/"),
    "vm_import": re.compile(r"^plugins/vm-import/"),
    "vm_runner": re.compile(r"^plugins/vm-runner/"),
    "vm_guest": re.compile(r"^plugins/(vm-guest|vm-runner|vm-console|driver-host)/"),
    "vm_door": re.compile(r"^plugins/vm-door/"),
    "vm_console": re.compile(r"^plugins/vm-console/"),
    "guest_dhcp": re.compile(r"^plugins/(guest-dhcp|net-bridge|driver-host)/"),
    "net_bridge": re.compile(r"^plugins/net-bridge/"),
    "network": re.compile(r"^network/"),
    "examples": re.compile(r"^examples/"),
    "library": re.compile(r"^library/"),
    # The job also gets certificates from a test authority.
    "web": re.compile(r"^(web/|join/|scripts/web_certs_test\.sh$)"),
    "web_routes": re.compile(r"^system/web/"),
    "web_gateway": re.compile(r"^(system/(web|web-gateway)|web|join)/"),
    "vm_qemu": re.compile(r"^plugins/vm-qemu/"),
    "security_relay": re.compile(r"^(security-relay/|issuer/|join/)"),
    "vm_driver": re.compile(r"^(plugins/(vm-driver|vm-qemu|vm-placement|quota|storage-local|storage-local-driver|vm-images|vm-backup|net-bridge|driver-host|vm-console)|system/views)/"),
    "driver_host": re.compile(r"^plugins/driver-host/"),
    "storage_local_driver": re.compile(r"^(plugins/(storage-local|storage-local-driver|driver-host|vm-images|vm-backup)|system/views)/"),
    # A volume on a box goes to QEMU through storage-replicated's NBD server.
    "storage_box": re.compile(r"^plugins/(storage-box|storage-replicated)/"),
    "storage_box_driver": re.compile(
        r"^(plugins/(storage-box|storage-box-driver|storage-replicated|driver-host)|system/(credentials|machine-felix))/"
    ),
    "storage_replicated_driver": re.compile(
        r"^(plugins/(storage-replicated|storage-replicated-driver|volume-copies|driver-host)/|scripts/replicated_kill_test\.py$)"
    ),
    "vm_placement": re.compile(r"^plugins/(vm-placement|quota|vm-qemu)/"),
    # NineLives' admission checks each request with the crate that acts on it.
    "admission": re.compile(
        r"^(system/(admission|credentials|figures|web)|plugins/(ipam|quota|vm-backup|vm-images|vm-placement|vm-qemu)|library|ops)/"
    ),
    "names": re.compile(r"^system/names/"),
    # The library's own programs, and the modules kept of them.
    "library_programs": re.compile(r"^(library/(programs|modules|entries)/|scripts/library_modules\.sh$|images/tools\.toml$)"),
    # The program around the library, with the entries it ships.
    "library_workload": re.compile(r"^(system/library/|library/)"),
    "credentials": re.compile(r"^system/credentials/"),
    "credentials_service": re.compile(r"^system/(credentials|credentials-service|machine-felix|views)/"),
    "figures": re.compile(r"^system/figures/"),
    "figures_service": re.compile(r"^system/(figures|figures-service|machine-felix)/"),
    "links": re.compile(r"^(system/(credentials|links|views|machine-felix)|plugins/(vm-images|vm-backup))/"),
    # It reads the log as fx does, and publishes a request as fx does.
    "apps_service": re.compile(r"^(system/(apps-service|names|web)|tools/(reader|start)|library)/"),
    "figures_workloads": re.compile(r"^system/(figures|figures-workloads)/"),
    "controllers": re.compile(r"^(system/controllers|system/tunnel/list|library|plugins/(ipam|quota|vm-backup|vm-ha|vm-images|vm-placement|vm-qemu|volume-copies))/"),
    "tunnel": re.compile(r"^(system/(credentials|tunnel|machine-felix)|plugins/net-bridge)/"),
    "models": re.compile(r"^system/models/"),
    "volume_copies": re.compile(r"^plugins/volume-copies/"),
    "vm_ha": re.compile(r"^plugins/vm-ha/"),
    "storage_replicated": re.compile(r"^plugins/storage-replicated/"),
    "join": re.compile(r"^join/"),
    "fuzz": re.compile(r"^join/"),
    "trust": re.compile(r"^(trust/|join/)"),
    "update": re.compile(r"^update/"),
    # The job also joins a machine to the issuer (scripts/join_test.py).
    "issuer": re.compile(r"^(issuer/|join/|scripts/(join_test|check_image)\.py$)"),
}

# The guest boot test's inputs: vm-qemu (the seed), the image pin, its
# scripts, and what installs qemu and the firmware.
GUEST_BOOT = re.compile(
    r"^(plugins/vm-qemu/|scripts/(guest_boot\.py|boot-run\.sh|bootstrap\.sh|image_lock\.py|fetch_image\.py)$|"
    r"tools/guest-boot\.sh$|images/(tools\.toml|debian\.lock)$)")

# What the fx cluster test runs: fx, the controllers' workloads and the crates
# they decide with, NineLives' admission, its script, and the pins it fetches.
FX_CLUSTER = re.compile(
    r"^(tools/(fx|reader|start)/|system/(controllers|admission|tunnel/list|web)/|"
    r"plugins/(ipam|quota|vm-ha|vm-images|vm-placement|vm-qemu|volume-copies)/|"
    r"scripts/fx_e2e\.py$|images/(components|tools)\.toml$)")

# The test itself, or its first run would be on main.
FAILOVER = re.compile(r"^scripts/vm_cluster_test\.py$")

# The source archive's inputs, and what it is made with.
SOURCES = re.compile(
    r"^(images/(components\.toml|debian[-a-z0-9]*\.lock)$|kernel/(VERSION$|resolved/)|"
    r"scripts/image_(sources|lock|common)\.py$)")

KERNELS = [
    {"arch": "x86_64", "image": "arch/x86/boot/bzImage"},
    {"arch": "aarch64", "image": "arch/arm64/boot/Image"},
]


def outputs(event: str, files: list[str]) -> dict[str, str]:
    """The kernel-changes job's outputs for a run on `event` that changes
    `files` (only read for a pull request)."""
    everything = event != "pull_request"

    def touched(pattern: re.Pattern) -> bool:
        return everything or any(pattern.match(f) for f in files)

    # A compute input that no other image reads (a plugin program's lock)
    # still needs the init and the join, which the compute image waits for.
    run = touched(IMAGE) or touched(COMPUTE)
    full = run and touched(FULL)
    out = {
        "run": run,
        "full": full,
        "kernels": json.dumps(KERNELS if full else KERNELS[:1], separators=(",", ":")),
    }
    common = touched(CRATES_COMMON)
    for name, pattern in CRATES.items():
        out[name] = common or touched(pattern)
    out["compute"] = run and (full or touched(COMPUTE))
    out["sources"] = common or touched(SOURCES)
    out["guest_boot"] = common or touched(GUEST_BOOT)
    out["fx_cluster"] = common or touched(FX_CLUSTER)
    out["failover"] = touched(FAILOVER)
    return {k: (str(v).lower() if isinstance(v, bool) else v) for k, v in out.items()}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--event", required=True, help="GITHUB_EVENT_NAME")
    args = ap.parse_args()
    files = [line.strip() for line in sys.stdin if line.strip()]
    for name, value in outputs(args.event, files).items():
        print(f"{name}={value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
