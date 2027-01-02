#!/usr/bin/env bash
# The kit of the development cluster (scripts/dev_cluster.py): the machine
# images and the tools for this computer's kind, in one folder.
#
#   dev_kit.sh --image PRODUCTION.raw --issuer ISSUER.raw --out DIR [--compute COMPUTE.raw] [--runner-image RUNNER.raw] [--app APP]
#
# The images are the image build's own, for this computer's processor. The
# tools are built here from this commit (fx, admission and the ceremony, with
# the feature that no image build turns on, and the sample shop), from Felix's
# source at the version the images run (felixctl, which Felix releases only as a
# container), or taken from felixd's releases (felixd, and the modules of the
# workload library). When --compute is given, the kit also holds images/compute.raw
# and the system controller modules in wasm/programs/ for nested VMs.
# When --runner-image is given, the kit also holds images/nl-runner.raw for
# 1-click Library container apps.
# Every download is checked against the SHA-256 below or in the library's
# entries. APP is mission control's app bundle, for a Mac.
#
# Runs on macOS and Linux. Needs rustup, cargo, curl and a C compiler.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
image="" issuer="" compute="" runner_image="" out="" app=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --image) image=$2; shift 2 ;;
    --issuer) issuer=$2; shift 2 ;;
    --compute) compute=$2; shift 2 ;;
    --runner-image) runner_image=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    --app) app=$2; shift 2 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ -f $image && -f $issuer && -n $out && ( -z $compute || -f $compute ) && ( -z $runner_image || -f $runner_image ) ]] || { sed -n '2,6p' "$0" | cut -c3- >&2; exit 2; }
mkdir -p "$out"/{images,bin,licenses,wasm/library}
out=$(cd "$out" && pwd)
work=$(mktemp -d)

# felixd's release: the pins of the Linux builds are images/components.toml's.
felixd=v0.2.0-preview.8
case $(uname -sm) in
  "Darwin arm64") target=aarch64-apple-darwin felixd_sha=8ba1f167aacdca905ed25a35a29b423cb046fff43ee719d44368cbdd6b5b9348 ;;
  "Linux x86_64") target=x86_64-unknown-linux-gnu felixd_sha=5ad786947645001e79e580441364dbbae06ff834709d34ea01f788eabf6653c4 ;;
  "Linux aarch64") target=aarch64-unknown-linux-gnu felixd_sha=878f2906ae5ff6b600dbf7daa1a558926d61192e2c53c7d181e965b5416c028a ;;
  *) echo "no kit for $(uname -sm)" >&2; exit 1 ;;
esac
# The releases whose modules library/entries/ names, each by its SHA-256.
library="v0.2.0-preview.4 v0.2.0-preview.5"
# Felix's source, as images/components.toml pins it.
felix=v0.8.1 felix_sha=140e3831c51ae095212ec4eeb4b3c8a320728b69cc520cbf4c8a982bc666aeef

fetch() { # fetch URL SHA256 FILE
  curl --retry 5 --retry-all-errors -fsSLo "$3" "$1"
  echo "$2  $3" | shasum -a 256 -c - >/dev/null || { echo "$1 is not the file pinned" >&2; exit 1; }
}

releases=https://github.com/GetFelix/felixd/releases/download
fetch "$releases/$felixd/felixd-$felixd-$target.tar.gz" "$felixd_sha" "$work/felixd.tar.gz"
mkdir "$work/felixd" && tar -xzf "$work/felixd.tar.gz" -C "$work/felixd"
install -m 755 "$(find "$work/felixd" -type f -name felixd | head -n1)" "$out/bin/felixd"
for license in "$work"/felixd/LICENSE* "$work"/felixd/*/LICENSE*; do
  if [[ -f $license ]]; then install -m 644 "$license" "$out/licenses/felixd-$(basename "$license")"; fi
done
for release in $library; do
  curl --retry 5 --retry-all-errors -fsSL "$releases/$release/SHA256SUMS" | grep '\.wasm$' | while read -r sha name; do
    if grep -qr "sha256:$sha" "$repo/library/entries"; then fetch "$releases/$release/$name" "$sha" "$out/wasm/library/$name"; fi
  done
done
# Those of the library's own programs are in the repository.
for kept in "$repo"/library/modules/*.wasm; do
  if [[ -f $kept ]]; then install -m 644 "$kept" "$out/wasm/library/"; fi
done
[[ $(find "$out/wasm/library" -name '*.wasm' | wc -l) -eq $(grep -hr '^module = ' "$repo/library/entries" | sort -u | wc -l) ]] ||
  { echo "a module that library/entries names is in none of: $library" >&2; exit 1; }

(cd "$repo/tools/fx" && rustup toolchain install && cargo build --locked --release --bin fx)
install -m 755 "$repo/tools/fx/target/release/fx" "$out/bin/fx"
(cd "$repo/system/web-gateway" && rustup toolchain install && cargo build --locked --release --bin nl-web)
install -m 755 "$repo/system/web-gateway/target/release/nl-web" "$out/bin/nl-web"
(cd "$repo/examples/order-shop" && rustup toolchain install && cargo build --locked --release --bin order-shop)
install -m 755 "$repo/examples/order-shop/target/release/order-shop" "$out/bin/order-shop"
(cd "$repo/issuer" && rustup toolchain install && cargo build --locked --release --features test-ceremony --bin nl-test-ceremony)
install -m 755 "$repo/issuer/target/release/nl-test-ceremony" "$out/bin/nl-test-ceremony"

fetch "https://github.com/GetFelix/felix/archive/refs/tags/$felix.tar.gz" "$felix_sha" "$work/felix.tar.gz"
mkdir "$work/felix" && tar -xzf "$work/felix.tar.gz" -C "$work/felix" --strip-components=1
(cd "$work/felix" && rustup toolchain install && cargo build --locked --release -p felixctl --bin felixctl)
install -m 755 "$work/felix/target/release/felixctl" "$out/bin/felixctl"
for license in "$work"/felix/LICENSE*; do install -m 644 "$license" "$out/licenses/felix-$(basename "$license")"; done
for license in "$repo"/LICENSE*; do install -m 644 "$license" "$out/licenses/ninelives-$(basename "$license")"; done

wasm_tools=$(sed -n 's/^wasm_tools = "\(.*\)"/\1/p' "$repo/images/tools.toml")
cargo install wasm-tools --locked --version "$wasm_tools" --root "$work/wasm-tools"
(cd "$repo/system/admission" && rustup toolchain install && rustup target add wasm32-unknown-unknown &&
  cargo build --release --locked --target wasm32-unknown-unknown)
"$work/wasm-tools/bin/wasm-tools" component new \
  "$repo/system/admission/target/wasm32-unknown-unknown/release/nl_admission.wasm" -o "$out/wasm/admission.wasm"
(cd "$repo/system/names" && rustup toolchain install && rustup target add wasm32-unknown-unknown &&
  cargo build --release --locked --target wasm32-unknown-unknown --lib)
"$work/wasm-tools/bin/wasm-tools" component new \
  "$repo/system/names/target/wasm32-unknown-unknown/release/nl_names.wasm" -o "$out/wasm/names.wasm"

if [[ -n $compute ]]; then
  mkdir -p "$out/wasm/programs"
  cp "$out/wasm/admission.wasm" "$out/wasm/programs/admission.wasm"
  cp "$out/wasm/names.wasm" "$out/wasm/programs/names.wasm"
  (cd "$repo/system/controllers" && rustup toolchain install && rustup target add wasm32-unknown-unknown &&
    cargo build --release --locked --target wasm32-unknown-unknown \
      -p nl-ipam-workload -p nl-vm-placement-workload -p nl-images-workload -p nl-tunnel-workload \
      -p nl-volume-copies-workload -p nl-vm-ha-workload -p nl-vm-backup-workload)
  (cd "$repo/system/figures-workloads" && rustup toolchain install && rustup target add wasm32-unknown-unknown &&
    cargo build --release --locked --target wasm32-unknown-unknown \
      -p nl-figures-workload -p nl-alerts-workload)
  wrap() {
    "$work/wasm-tools/bin/wasm-tools" component new \
      "$repo/system/$1/target/wasm32-unknown-unknown/release/$2.wasm" -o "$out/wasm/programs/$3.wasm"
  }
  wrap controllers nl_ipam_workload ipam
  wrap controllers nl_vm_placement_workload vm-placement
  wrap controllers nl_images_workload images
  wrap controllers nl_vm_backup_workload vm-backup
  wrap controllers nl_tunnel_workload tunnel
  wrap controllers nl_volume_copies_workload volume-copies
  wrap controllers nl_vm_ha_workload vm-ha
  wrap figures-workloads nl_figures_workload figures
  wrap figures-workloads nl_alerts_workload alerts
  cp "$compute" "$out/images/compute.raw"
fi

cp "$image" "$out/images/ninelives.raw"
cp "$issuer" "$out/images/issuer.raw"
[[ -z $runner_image ]] || cp "$runner_image" "$out/images/nl-runner.raw"
[[ -z $app ]] || cp -R "$app" "$out/"
git -C "$repo" rev-parse HEAD > "$out/COMMIT"
(cd "$out" && find COMMIT images bin licenses wasm -type f | LC_ALL=C sort | while read -r f; do shasum -a 256 "$f"; done > SHA256SUMS)
rm -r "${work:?}"
cat "$out/SHA256SUMS"
