# images

One directory per build target. `qemu-x86_64/` is the first and `qemu-aarch64/`
the second; cloud images and Raspberry Pi follow. How the image is built, checked, compared and
signed is in [the image build design](../docs/components/image.md).

## What builds today

CI's `image` job builds the x86_64 qemu `production` image from the commit,
checks it and uploads it as the `image-qemu-x86_64` artifact; `image-aarch64`
does the same for aarch64 on an arm64 runner (`image-qemu-aarch64`), and every
job below has an `-aarch64` twin. `kernel-rebuild`, `init-rebuild` and `image-rebuild` build the kernel, the init and the image again on other runners with the paths, CPU count, clock and user name changed (the scripts pin the umask and locale), and `image-compare` fails unless the image's `SHA256SUMS`, the kernel and the init are identical, with a diffoscope report if not. On a pull request the image jobs run only
when it touches what goes into an image, and the aarch64 twins and the second
build and compare run only when it also changes a pin (`components.toml`,
`tools.toml`, `packages.toml`, a Debian lock, the kernel, a Rust toolchain),
anything aarch64 or a workflow; a push to main and the daily run run them all
(`scripts/ci_changes.py`, #276). To run the same
build on a Linux host with docker or podman:

```sh
tools/image.sh --kernel <kernel-qemu-x86_64 artifact dir> --init <init binary> \
  --join <dir with nl-join, nl-tpm, nl-renew and nl-form> --out <dir>
```

`--join` takes the directory `scripts/init-build.sh build --work <dir> --join`
leaves its three programs in (`<dir>/out`); every variant installs them.

For aarch64 set `NL_ARCH=aarch64`, on an arm64 host: the build is native, so the
host, the kernel and the init must all be aarch64.

Nothing built this way is signed or published. The `boot` job boots the image
in qemu; `tools/boot.sh --image <the .raw> --out <dir>` does the same on a
Linux host.

[`production/`](production/) holds what only the production image runs:
the first-boot join, `nl-join` (phase 2, `first_boot`, at its own uid
`join`, with the config partition on fd 3, the TPM and one connection to
the issuer's port; [join design](../docs/components/join.md), #5), then
Felix, felixd, on a core machine the credential service
([credentials](../docs/components/credentials.md)), on a storage machine what signs links
to the bucket ([VM images](../docs/components/vm-images.md)) and on every machine what reports
its figures ([figures](../docs/components/figures.md)). The programs of those three,
`nl-credentials`, `nl-links` and `nl-figures`, no other image has (`scripts/init-build.sh build --work <dir>
--plugins nl-credentials nl-links nl-figures` leaves them beside the join's). The
issuer image is provisioned rather than joined, and the test and
development images join nothing, so none of them has it. The `boot` job's
image has an all-zero config partition, which a non-cloud join refuses
for good with exit 78; the boot check takes the machine's `degraded`
state after that exit, and only after it, as an unprovisioned machine's
(`boot_image.py`, `unprovisioned`).

`image-issuer` builds the `issuer` variant (`NL_VARIANT=issuer`), an issuer
machine's image: the production init, `nl-issuer` (`scripts/init-build.sh
build --work <dir> --issuer`, passed as `tools/image.sh --issuer <file>`)
and [`issuer/`](issuer/)'s provisioning and serving services and their
user, with the machine's role fixed to `issuer`. `boot-issuer` boots it
with `tools/boot.sh --issuer`, which checks that provisioning gets the
config partition, exits 75 and is started again (there is no time client
yet, so it waits at the clock), that serving never starts, and that the
power button powers it off. `image-issuer-aarch64` and
`boot-issuer-aarch64` do the same for aarch64, and `image-compare` holds
`nl-issuer` to the same two-build check as the init.

`image-test` and `image-test-aarch64` build the `test` variant the same way, with
`NL_VARIANT=test` and the test image's init (`scripts/init-build.sh build
--work <dir> --test-image`, the `test-image` feature, which adds `init
probe`). [`test/`](test/) holds what it adds: services appended to
`init.toml`, their users, and the allow-all seccomp program the probes name. `boot-test`
and `boot-test-aarch64` boot it with `tools/boot.sh --services`, which checks that the init
restarts a crashing service with backoff and kills one that ignores
`SIGTERM` at its deadline, and that a service cannot make a file on the
root or run a program from the data partition (S3), and that a service
holds no root ids, capabilities or way back to uid 0 after its `execve`
(#68), and that the inspector, `nl-inspect`, finds no root-owned writable file on a writable mount, no zombie child of PID 1 and every launcher's `oom_score_adj` at -1000 (#98). Its `network` service is a stand-in for the DHCP client: `init probe net` gives a NIC whose MAC starts `52:54:00:4e:4c:` the address 10.77.0.*n*/24, *n* being the MAC's last byte, and leaves any other NIC alone, so VMs booted from one image can reach each other (#265). Its `smoke-controlplane`, `smoke-broker` and `smoke-felixd` services run the Felix and felixd the image ships for the multi-machine smoke test (`scripts/smoke_cluster.py`, CI's `smoke` job): each starts through `init probe planted`, which adds the values the test wrote into its state directory before the first boot, and stays idle when there are none. Each runs under its program's own seccomp profile and a narrowed Landlock ruleset, as a production service would (below). It is never published. Its qemu and UEFI firmware are the `boot` set in the architecture's
lock (`debian.lock`, `debian-aarch64.lock`).

## Seccomp profiles

[`seccomp/`](seccomp/) holds one profile per program a service runs:
`felix-controlplane`, `felix-broker`, `felixd`, `join`, `renew` (`nl-renew`),
`tpm` (`nl-tpm`) and `form` (`nl-form`) so far. Each lists
the calls the program may make by name, a few with conditions on their
arguments, and says where each call comes from. `scripts/image_seccomp.py`
compiles every profile a variant's services name into
`/usr/lib/ninelives/seccomp/NAME.bpf` for the build's architecture, with the
numbers in [`seccomp/syscalls.toml`](seccomp/syscalls.toml), and fails the
build on a program that ends any way but `SECCOMP_RET_ERRNO` with
`EKEYREJECTED`. How the profiles were recorded and what each allows is in
[init.md, "Service profiles"](../docs/components/init.md#service-profiles).

## Pins

Everything the build uses is pinned here, and a change to any of it is a
reviewed pull request.

| File | Pins |
|---|---|
| [`tools.toml`](tools.toml) | mkosi and cosign (release and SHA-256), the SHA-256 of the Sigstore trusted root, the bootstrap container (digest), the Debian snapshot, the release of the root and of the tools, the tools' root packages |
| [`keys/sigstore/`](keys/sigstore/README.md) | the Sigstore trusted root the fetch verifies component signatures against, offline |
| [`debian.lock`](debian.lock), [`debian-aarch64.lock`](debian-aarch64.lock) | for x86_64 and aarch64, every Debian package of the root and of the tools by name, version and SHA-256, and each suite's `InRelease` hash. `scripts/image_lock.py generate` writes it; the build regenerates it and fails on a difference. |
| [`keys/debian/`](keys/debian/) | the Debian archive keys, with their fingerprints, checked against Debian's published ones |
| [`components.toml`](components.toml) | Felix and felixd ([decision 0004](../docs/decisions/0004-components-from-pinned-releases.md)) |

## Allowlists

| File | What the checks hold the image to |
|---|---|
| [`packages.toml`](packages.toml) | the packages in the root, exactly, each with its reason |
| [`users.toml`](users.toml) | `/etc/passwd` and `/etc/group`, exactly |
| [`executables.toml`](executables.toml) | every executable, ELF file and shared library; no shell or interpreter |
| [`symlinks.toml`](symlinks.toml) | links whose target is outside the image |
| [`public-keys.toml`](public-keys.toml) | private keys a Debian package publishes, such as a library's self-test keys |
| [`budget.toml`](budget.toml) | size limits, from the first build plus 20% |

`qemu-ARCH/target.toml` holds the target's console, disk names, UUID seeds,
partition sizes and the names that differ by architecture (kernel image, EFI
fallback loader, root partition type, multiarch directory). `executables.toml`
and `rootfs/prune.toml` take `{triplet}` and `{ld_so}` from it. `scripts/check_components.py` and
`scripts/image_lock.py check` check the pin files' shape in CI.

## How components are checked

`scripts/fetch_image.py` downloads each artifact in `components.toml` and
checks its SHA-256 against the manifest. For a component with a Sigstore
signature it also downloads `SHA256SUMS` and its bundle and runs the pinned
cosign on them with the trusted root in `keys/sigstore/`. Nothing is fetched
to do this. The certificate's identity and issuer must equal the manifest's
exactly, and the artifact's hash must equal both the manifest's and the line
for its file name in the signed `SHA256SUMS`. Any mismatch stops the build. A
component with `kind = "none"` is checked by SHA-256 only, and its manifest
entry links the issue that tracks the missing signature. Both components
are signed today.

`scripts/bump_component.py NAME VERSION` moves one component to a new
release: it verifies the release's signed `SHA256SUMS` the same way and takes
the new hashes from it. The bump workflow (`.github/workflows/bump.yml`) runs
it and opens a draft pull request.
