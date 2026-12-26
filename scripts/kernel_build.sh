#!/usr/bin/env bash
# Resolve the kernel config and build the kernel for one architecture
# (docs/components/kernel.md). Runs on Linux in CI, never on a Mac.
#
#   kernel_build.sh resolve <x86_64|aarch64> <workdir> [--source DIR] [--offline]
#                                                        verify the tarball, unpack, resolve .config
#   kernel_build.sh resolve <x86_64|aarch64> <workdir> --profile NAME
#                                                        resolve a deployment profile's .config
#                                                        (0015) into <workdir>/out-NAME, from
#                                                        the tree a plain resolve unpacked there
#   kernel_build.sh build   <x86_64|aarch64> <workdir> [--profile NAME]
#                                                        build the kernel image from that .config,
#                                                        or from the profile's in <workdir>/out-NAME
#
# The tree lands in <workdir>/src, the build output in <workdir>/out. The
# tarball and its signature are fetched into <workdir>/download, which is what
# CI keeps as the kernel-source artifact (#102). --source DIR seeds the
# download directory from such a kept source and --offline forbids any
# download; either way fetch_kernel.py checks the files against the pin and the
# signature exactly as it checks a download.
set -euo pipefail

cmd=${1:?command}
arch=${2:?arch}
work=$(realpath -m "${3:?workdir}")
shift 3
fetch_args=()
profile=
while (($#)); do
  case $1 in
    --profile) [[ -n ${2:-} ]] || { echo "--profile takes a NAME" >&2; exit 2; }
      profile=$2; shift 2 ;;
    --source) [[ $cmd == resolve && -n ${2:-} ]] || { echo "--source DIR is for resolve" >&2; exit 2; }
      fetch_args+=(--source "$(realpath -e "$2")"); shift 2 ;;
    --offline) [[ $cmd == resolve ]] || { echo "--offline is for resolve" >&2; exit 2; }
      fetch_args+=(--offline); shift ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
target=qemu

case $arch in
  x86_64) karch=x86 image=bzImage ;;
  aarch64) karch=arm64 image=Image ;;
  *) echo "unknown architecture $arch" >&2; exit 2 ;;
esac

# One toolchain for both architectures; Clang cross-compiles without a
# separate binutils.
export ARCH=$karch LLVM=1
# S5: nothing about the build machine or time ends up in the image.
export KBUILD_BUILD_USER=ninelives KBUILD_BUILD_HOST=ninelives LOCALVERSION=
# Assigned on its own line so a git failure stops the script: an empty
# timestamp would make the build use the wall clock.
if [[ -z ${KBUILD_BUILD_TIMESTAMP:-} ]]; then
  KBUILD_BUILD_TIMESTAMP=$(git -C "$repo" log -1 --format=@%ct)
fi
if [[ -z $KBUILD_BUILD_TIMESTAMP ]]; then
  echo "no build timestamp: git log printed nothing" >&2
  exit 1
fi
export KBUILD_BUILD_TIMESTAMP

# S5: Kconfig asks the compiler whether it takes -march=native
# (CC_HAS_MARCH_NATIVE on x86_64), and the answer comes from the build
# machine's CPU. Two runners can then resolve two configs
# and, with IKCONFIG, build two kernels. Every clang call goes through a
# wrapper that refuses -march=native, so the answer is no on every machine.
# Nothing in the build asks for it otherwise.
real_clang=$(command -v clang || true)
if [[ -z $real_clang || $real_clang == "$work/bin/clang" ]]; then
  echo "no clang on PATH outside $work/bin" >&2
  exit 1
fi
mkdir -p "$work/bin"
cat > "$work/bin/clang" <<EOF
#!/bin/sh
for arg in "\$@"; do
  [ "\$arg" = -march=native ] && exit 1
done
exec '$real_clang' "\$@"
EOF
chmod +x "$work/bin/clang"
export PATH="$work/bin:$PATH"

version=$(python3 -I -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["version"])' "$repo/kernel/VERSION")
src=$work/src/linux-$version
out=$work/out

case $cmd in
  resolve)
    if [[ -n $profile ]]; then
      # The tree a plain resolve verified and unpacked in this workdir; a
      # profile's config never fetches or unpacks on its own.
      [[ ${#fetch_args[@]} -eq 0 ]] || { echo "--profile takes no --source or --offline" >&2; exit 2; }
      [[ -d $src ]] || { echo "no tree at $src: run resolve without --profile first" >&2; exit 1; }
      mapfile -t fragments < <(python3 -I "$repo/scripts/check_kernel_config.py" fragments --arch "$arch" --target "$target" --profile "$profile")
      pout=$work/out-$profile
      rm -rf "$pout"
      mkdir -p "$pout"
      (cd "$src" && ./scripts/kconfig/merge_config.sh -n -O "$pout" \
        kernel/configs/hardening.config "arch/$karch/configs/hardening.config" "${fragments[@]}")
      make -s -C "$src" O="$pout" olddefconfig
      exit 0
    fi
    # fetch_kernel.py checks the hash, then the signature, before anything is unpacked.
    tarball=$(python3 -I "$repo/scripts/fetch_kernel.py" --out "$work/download" "${fetch_args[@]}")
    rm -rf "$work/src" "$out"
    mkdir -p "$work/src" "$out"
    tar -xJf "$tarball" -C "$work/src" --no-same-owner
    mapfile -t fragments < <(python3 -I "$repo/scripts/check_kernel_config.py" fragments --arch "$arch" --target "$target")
    # -n: start from allnoconfig, so anything no fragment names stays off.
    # The arch hardening.config is what "make hardening.config" would add.
    (cd "$src" && ./scripts/kconfig/merge_config.sh -n -O "$out" \
      kernel/configs/hardening.config "arch/$karch/configs/hardening.config" "${fragments[@]}")
    make -s -C "$src" O="$out" olddefconfig
    ;;
  build)
    # A profile's kernel is built in the directory its resolve wrote.
    if [[ -n $profile ]]; then
      [[ $profile =~ ^[a-z][a-z0-9-]*$ ]] || { echo "--profile $profile: not a profile name" >&2; exit 2; }
      out=$work/out-$profile
      [[ -f $out/.config ]] || { echo "no config at $out: run resolve --profile $profile first" >&2; exit 1; }
    fi
    # The rebuild runs at another time (scripts/faketime.sh) and with another
    # job count. The tarball was fetched and unpacked at real time.
    if [[ -n ${NL_FAKETIME_LIB:-} ]]; then
      # shellcheck source=/dev/null
      . "$repo/scripts/faketime.sh"
      faketime_on "$NL_FAKETIME_LIB" "${NL_FAKETIME_DAYS:?}"
    fi
    make -C "$src" O="$out" -j"${KERNEL_JOBS:-$(nproc)}" KCFLAGS="-ffile-prefix-map=$src/=" "$image" 2>&1 | tee "$work/build.log"
    # modpost's section mismatches must be exactly the listed ones, offsets
    # dropped, so a new one fails even where the config only warns.
    # A profile with options of its own may have a list of its own,
    # kernel/section-mismatches/<arch>-<profile>.txt; otherwise the arch's.
    expected=$repo/kernel/section-mismatches/$arch.txt
    if [[ -n $profile && -f $repo/kernel/section-mismatches/$arch-$profile.txt ]]; then
      expected=$repo/kernel/section-mismatches/$arch-$profile.txt
    fi
    sed -n 's/^WARNING: modpost: vmlinux: section mismatch in reference: //p' "$work/build.log" \
      | sed -E 's/\+0x[0-9a-f]+//' | LC_ALL=C sort -u > "$work/mismatches"
    if [[ -f $expected ]]; then
      grep -v -e '^#' -e '^$' "$expected" | LC_ALL=C sort -u > "$work/mismatches.expected" || true
    else
      : > "$work/mismatches.expected"
    fi
    diff -u "$work/mismatches.expected" "$work/mismatches"
    ;;
  *)
    echo "unknown command $cmd" >&2
    exit 2
    ;;
esac
