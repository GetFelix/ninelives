#!/usr/bin/env bash
# Boot the pinned Debian cloud image with the cloud-init seed the VM driver
# would attach (#329), the way CI's guest-boot job does:
#
#   tools/guest-boot.sh --image DISK.qcow2 --seed SEED.iso --out DIR
#
# DISK.qcow2 is `scripts/guest_boot.py fetch`'s output, checked against
# plugins/vm-qemu/guest-images.toml; SEED.iso is `cargo run --example
# guest_seed` in plugins/vm-qemu. qemu and the UEFI firmware are the lock's
# boot set, installed in the pinned container (images/tools.toml) by
# boot-run.sh prepare, as for the image's own boot test. Needs docker or
# podman and network. KVM is used if /dev/kvm exists. DIR gets serial.log
# and guest-boot.txt. Exits non-zero unless the guest shows what the seed
# asked for.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
engine=$(command -v docker || command -v podman) || { echo "needs docker or podman" >&2; exit 1; }
image="" seed="" out=""
abs() { echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; }
while [[ $# -gt 0 ]]; do
  case $1 in
    --image) image=$(abs "$2"); shift 2 ;;
    --seed) seed=$(abs "$2"); shift 2 ;;
    --out) mkdir -p "$2"; out=$(cd "$2" && pwd); shift 2 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ -f $image && -f $seed && -n $out ]] || { echo "usage: tools/guest-boot.sh --image DISK.qcow2 --seed SEED.iso --out DIR" >&2; exit 2; }
container=$(sed -n 's/^image = "\(.*\)"/\1/p' "$repo/images/tools.toml")
opts=()
[[ -e /dev/kvm ]] && opts=(--device /dev/kvm)
# shellcheck disable=SC2016 # expanded in the container
exec "$engine" run --rm "${opts[@]}" -e NL_ARCH=x86_64 \
  -v "$repo":/src:ro -v "$image":/in/disk.qcow2:ro -v "$seed":/in/seed.iso:ro -v "$out":/out \
  "$container" bash -c '
    set -euo pipefail
    trap "chmod -R a+rX /out" EXIT
    /src/scripts/boot-run.sh prepare --work /tmp/work
    pin() { python3 -I /src/scripts/image_lock.py boot-pin "$1"; }
    python3 -I /src/scripts/guest_boot.py run --image /in/disk.qcow2 --seed /in/seed.iso \
      --log /out/serial.log --qemu "$(pin qemu)" \
      --ovmf-code "$(pin firmware_code)" --ovmf-vars "$(pin firmware_vars)" 2>&1 | tee /out/guest-boot.txt'
