#!/usr/bin/env bash
# Boot a built qemu image on a Linux host, the way CI's boot job does:
# the clean boot, then one byte flipped in the root and one in the hash tree.
#
#   NL_ARCH=x86_64|aarch64 tools/boot.sh --image FILE.raw --out DIR [--services | --faults [--cut-after S|random] | --shell | --issuer | --console]
#
# FILE.raw is the image job's output. With --services, FILE.raw is the test
# image (NL_VARIANT=test) and the one boot is the test image's: its probe
# services, then the power button (scripts/boot_image.py --services). With
# --faults, FILE.raw is the test image too, and each fault of
# scripts/fault_image.py boots it twice on one disk (#50). With
# --shell, FILE.raw is the development image (NL_VARIANT=development) and the
# one boot powers off from its shell (scripts/boot_image.py --shell). With
# --issuer, FILE.raw is the issuer image (NL_VARIANT=issuer) and the one boot
# watches provisioning wait and retry, then the power button
# (scripts/boot_image.py --issuer). With
# --console, the image boots with its serial console on this terminal and
# nothing is checked: on the development image, that is its shell. DIR gets one serial log per boot. Needs
# docker or podman and network: python3 and gpgv come from the lock's bootstrap
# set (scripts/bootstrap.sh), qemu and the UEFI firmware from its boot set,
# inside the pinned container (images/tools.toml), not from this host. KVM is used if /dev/kvm exists, otherwise qemu emulates and
# a boot takes minutes. Exits non-zero if any boot is not what it should be.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
engine=$(command -v docker || command -v podman) || { echo "needs docker or podman" >&2; exit 1; }
image="" out="" cmd=all cut_after=1
while [[ $# -gt 0 ]]; do
  case $1 in
    --image) image=$(cd "$(dirname "$2")" && pwd)/$(basename "$2"); shift 2 ;;
    --out) mkdir -p "$2"; out=$(cd "$2" && pwd); shift 2 ;;
    --services) cmd=services; shift ;;
    --faults) cmd=faults; shift ;;
    --cut-after) cut_after=$2; shift 2 ;;
    --shell) cmd=shell; shift ;;
    --issuer) cmd=issuer; shift ;;
    --console) cmd=console; shift ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ -f $image && -n $out ]] || { echo "usage: tools/boot.sh --image FILE.raw --out DIR [--services | --faults [--cut-after S|random] | --shell | --issuer | --console]" >&2; exit 2; }
container=$(sed -n 's/^image = "\(.*\)"/\1/p' "$repo/images/tools.toml")
opts=()
[[ -e /dev/kvm ]] && opts=(--device /dev/kvm)
# The console boot needs this terminal inside the container.
if [[ $cmd == console ]]; then
  [[ -t 0 && -t 1 ]] || { echo "--console needs a terminal" >&2; exit 2; }
  opts+=(-it)
fi
# NL_PROFILE names the image's profile (images/profiles/), whose kernel
# options may add words to the command line the boot checks; base if unset.
exec "$engine" run --rm "${opts[@]}" -e NL_ARCH="${NL_ARCH:-x86_64}" -e NL_PROFILE="${NL_PROFILE:-base}" -e NL_CUT_AFTER="$cut_after" \
  -v "$repo":/src:ro -v "$image":/in/image.raw:ro -v "$out":/out \
  "$container" /src/scripts/boot-run.sh "$cmd" --work /tmp/work --image /in/image.raw --out /out
