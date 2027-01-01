#!/usr/bin/env bash
# Build a qemu image on a Linux host, the way CI does.
# Nothing built here is signed or published (docs/components/image.md).
#
#   NL_ARCH=x86_64|aarch64 tools/image.sh --kernel DIR --init FILE --out DIR [--work DIR]
#       [--store DIR] [--base DIR] [--offline] [--fetch-only]
#
# The build is native: NL_ARCH (x86_64 if unset) must be the host's own
# architecture, and the kernel and init must be of it too. DIR for --kernel
# holds the bzImage (aarch64: Image) and .config of the kernel job's
# kernel-qemu-ARCH artifact; FILE is the init binary
# (cargo build --release --locked in init/). Needs docker or podman, and
# network for the fetch phase. The container has no git: the commit and its
# time are read here and passed in (COMMIT and SOURCE_DATE_EPOCH in the
# environment win, for CI).
#
# Two containers, so nothing that fetched or installed anything runs with the
# relaxed settings. The fetch phase runs as root in a container with the
# engine's default seccomp profile and /proc masking, and is committed. The
# build phase runs from that result as an unprivileged user, never root, with
# seccomp and AppArmor off and /proc unmasked: a user namespace with a fresh
# /proc needs them (docs/components/image.md, "Build environment"). Every path
# is mounted at its own host path, so a build from another checkout or work
# directory sees another path, as the rebuild wants. On Ubuntu 24.04 the host
# also needs kernel.apparmor_restrict_unprivileged_userns=0.
#
# Passed through when set: NL_VARIANT (production, test, development or
# issuer; the test variant needs the test image's init, the issuer variant
# --issuer), NL_PROFILE (base if unset, or a profile in images/profiles/, whose
# kernel --kernel must be), NL_LAN_GUESTS (optional comma-separated IPv4 CIDRs
# for [lan].guests; unset/off by default, #583), NL_FAKETIME_DAYS,
# NL_BUILD_UID, TZ, USER, LOGNAME, HOME. NL_CPUS=0 pins the container to that
# CPU list (docker --cpuset-cpus).
#
# --issuer FILE (the issuer variant, which needs it): FILE is nl-issuer,
# built from this commit with the init's pins (scripts/init-build.sh build
# --issuer), installed at /usr/lib/ninelives/nl-issuer.
#
# --join DIR (every variant needs it, but --fetch-only): DIR holds nl-join,
# nl-tpm, nl-renew and nl-form, built from this commit with the init's pins
# (scripts/init-build.sh build --join), and nl-network (build --network),
# installed in /usr/lib/ninelives.
#
# --felixd FILE (test variant only; #51): install FILE, a felixd built from
# its main branch, in place of the pinned release's, for the nightly test
# against felixd main. FELIXD_COMMIT names the commit it was built from. Such
# an image is never signed or published, and its inventory says what it holds.
#
# The verified store (#102): a build leaves it in WORK/store, and CI keeps it
# as the image-store-qemu-ARCH artifact. --store DIR copies such a store in
# before the fetch phase, which then reads what it holds instead of
# downloading it, checking every file against its pin as it would a download.
# --offline runs the fetch phase with no network, so a store that lacks
# anything fails instead of downloading it; the engine must already have the
# base image, unless --base gives it. --fetch-only stops after the fetch phase.
#
# --base DIR: the pinned base container as an OCI layout, which CI keeps as
# the image-base-qemu-ARCH artifact. scripts/base_image.py (on the host, so
# this needs python3 there) fetches what DIR lacks, or with --offline fetches
# nothing, and checks every blob against the pinned digest; the engine then
# loads it and both phases run from it, so nothing is pulled from the
# registry.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
engine=$(command -v docker || command -v podman) || { echo "needs docker or podman" >&2; exit 1; }
kernel="" init="" out="" work="" store="" base="" felixd="" issuer="" join="" offline=0 fetch_only=0
while [[ $# -gt 0 ]]; do
  case $1 in
    --kernel) kernel=$(cd "$2" && pwd); shift 2 ;;
    --init) init=$(cd "$(dirname "$2")" && pwd)/$(basename "$2"); shift 2 ;;
    --out) mkdir -p "$2"; out=$(cd "$2" && pwd); shift 2 ;;
    --work) mkdir -p "$2"; work=$(cd "$2" && pwd); shift 2 ;;
    --store) store=$(cd "$2" && pwd); shift 2 ;;
    --felixd) felixd=$(cd "$(dirname "$2")" && pwd)/$(basename "$2"); shift 2 ;;
    --issuer) issuer=$(cd "$(dirname "$2")" && pwd)/$(basename "$2"); shift 2 ;;
    --join) join=$(cd "$2" && pwd); shift 2 ;;
    --base) mkdir -p "$2"; base=$(cd "$2" && pwd); shift 2 ;;
    --offline) offline=1; shift ;;
    --fetch-only) fetch_only=1; shift ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ -n $kernel && -n $init && -n $out ]] || { echo "usage: tools/image.sh --kernel DIR --init FILE --out DIR [--work DIR] [--store DIR] [--base DIR] [--felixd FILE] [--issuer FILE] [--join DIR] [--offline] [--fetch-only]" >&2; exit 2; }
if [[ $fetch_only == 0 && -z $join ]]; then
  echo "every variant needs --join DIR, the join's programs and nl-network (scripts/init-build.sh build --join and --network)" >&2; exit 2
fi
if [[ ${NL_VARIANT:-} == issuer ]]; then
  [[ -f $issuer ]] || { echo "the issuer variant needs --issuer FILE" >&2; exit 2; }
elif [[ -n $issuer ]]; then
  echo "--issuer builds only the issuer variant" >&2; exit 2
fi
if [[ -n $felixd ]]; then
  [[ ${NL_VARIANT:-} == test ]] || { echo "--felixd builds only the test variant" >&2; exit 2; }
  [[ -f $felixd && -n ${FELIXD_COMMIT:-} ]] || { echo "--felixd needs the binary and FELIXD_COMMIT" >&2; exit 2; }
fi
if [[ -z $work ]]; then
  work=$(mktemp -d "${TMPDIR:-/tmp}/ninelives-work.XXXXXX")
fi
image=$(sed -n 's/^image = "\(.*\)"/\1/p' "$repo/images/tools.toml")
commit=${COMMIT:-$(git -C "$repo" rev-parse HEAD)}
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$repo" log -1 --format=%ct)}
# podman spells the /proc unmasking differently from docker.
case $engine in
  *podman) proc_opt=unmask=ALL ;;
  *) proc_opt=systempaths=unconfined ;;
esac
env_args=(-e COMMIT="$commit" -e SOURCE_DATE_EPOCH="$epoch" -e NL_ARCH="${NL_ARCH:-x86_64}")
for v in NL_VARIANT NL_PROFILE NL_LAN_GUESTS NL_FAKETIME_DAYS NL_BUILD_UID TZ USER LOGNAME HOME; do
  [[ -z ${!v:-} ]] || env_args+=(-e "$v=${!v}")
done
cpu_args=()
[[ -z ${NL_CPUS:-} ]] || cpu_args=(--cpuset-cpus="$NL_CPUS")
uid=${NL_BUILD_UID:-1000}
build_home=${HOME:-}
if [[ -z $build_home || $build_home == / || $build_home == /root ]]; then build_home=$work/home; fi
mounts=(-v "$repo:$repo:ro" -v "$kernel:$kernel:ro" -v "$(dirname "$init"):$(dirname "$init"):ro" -v "$work:$work")
args=("$repo/scripts/image-build.sh" --kernel "$kernel" --init "$init" --out "$work/out" --work "$work")
if [[ -n $felixd ]]; then
  mounts+=(-v "$(dirname "$felixd"):$(dirname "$felixd"):ro")
  args+=(--felixd "$felixd" --felixd-commit "$FELIXD_COMMIT")
fi
if [[ -n $issuer ]]; then
  # One mount per directory: the engine refuses the same target twice.
  [[ $(dirname "$issuer") == "$(dirname "$init")" ]] || mounts+=(-v "$(dirname "$issuer"):$(dirname "$issuer"):ro")
  args+=(--issuer "$issuer")
fi
if [[ -n $join ]]; then
  [[ $join == "$(dirname "$init")" || ( -n $issuer && $join == "$(dirname "$issuer")" ) ]] || mounts+=(-v "$join:$join:ro")
  args+=(--join "$join")
fi
tag=ninelives-build-$$
cid=""
# shellcheck disable=SC2329  # run by the EXIT trap
cleanup() {
  [[ -z $cid ]] || "$engine" rm -f "$cid" >/dev/null 2>&1 || true
  "$engine" rmi -f "$tag" >/dev/null 2>&1 || true
}
trap cleanup EXIT

if [[ -n $store ]]; then
  [[ $store != "$work/store" ]] || { echo "--store is the work directory's own store" >&2; exit 2; }
  mkdir -p "$work/store"
  cp -R "$store/." "$work/store/"
fi
net_args=()
[[ $offline == 0 ]] || net_args=(--network none)

if [[ -n $base ]]; then
  base_args=(--out "$base" --arch "${NL_ARCH:-x86_64}")
  [[ $offline == 0 ]] || base_args+=(--offline)
  ids=$(python3 -I "$repo/scripts/base_image.py" "${base_args[@]}")
  tar -C "$base" -cf - oci-layout index.json manifest.json blobs | "$engine" load >/dev/null
  # containerd's image store names the image by its manifest's digest,
  # docker's classic store and podman by its config's.
  image=""
  for id in $ids; do
    if "$engine" image inspect "${id#sha256:}" >/dev/null 2>&1; then image=${id#sha256:}; break; fi
  done
  [[ -n $image ]] || { echo "the engine loaded none of: $ids" >&2; exit 1; }
fi

# Phase one: fetch, verify, install the tools, prepare the user.
cid=$("$engine" create "${cpu_args[@]}" "${net_args[@]}" "${env_args[@]}" "${mounts[@]}" "$image" "${args[@]}")
"$engine" start -a "$cid"
"$engine" commit "$cid" "$tag" >/dev/null
"$engine" rm -f "$cid" >/dev/null
cid=""
if [[ $fetch_only == 1 ]]; then
  echo "fetch phase done; the verified store is $work/store"
  exit 0
fi

# Phase two: the build, as the user, in its own user and network namespaces.
rc=0
"$engine" run --rm "${cpu_args[@]}" --user "$uid:$uid" \
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined --security-opt "$proc_opt" \
  "${env_args[@]}" -e NL_IMAGE_PHASE=build -e HOME="$build_home" "${mounts[@]}" \
  "$tag" unshare --user --map-current-user --net -- "${args[@]}" || rc=$?
# A failed run still hands over what it wrote (a rejected check's report).
mkdir -p "$out"
cp -R "$work/out/." "$out/"
exit "$rc"
