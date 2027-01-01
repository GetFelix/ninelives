#!/usr/bin/env bash
# Build the qemu image for NL_ARCH, x86_64 or aarch64 (docs/components/image.md).
#
# tools/image.sh runs it twice in the pinned bootstrap container
# (images/tools.toml), CI through the same script. The fetch phase's own tools
# are installed first by scripts/bootstrap.sh, each .deb checked against
# images/debian.lock.
# Fetch (NL_IMAGE_PHASE unset): root, in a container with the engine's default
# seccomp and /proc masking. It downloads and verifies every input, has the
# network, installs the locked build tools and prepares the build user.
# Build (NL_IMAGE_PHASE=build): started by tools/image.sh as that user, never
# root, in the committed result of the first phase, inside a user namespace
# and a network namespace holding only loopback. mkosi, the staging, the
# sealing and every check run there and read nothing but the verified store.
#
#   image-build.sh --kernel DIR --init FILE --out DIR [--work DIR]
#
# DIR for --kernel is the kernel-qemu-ARCH artifact (bzImage or Image, .config).
# NL_ARCH picks the architecture (x86_64 if unset); the machine running this must be of it.
# NL_VARIANT picks the variant, production (if unset), test, development or
# issuer (image.md, "Variants"); the test variant needs the test image's init
# (init-build.sh build --test-image), the development and issuer variants the
# production one, and the issuer variant also --issuer FILE, nl-issuer
# (init-build.sh build --issuer). Every variant's build phase needs --join
# DIR, the directory with nl-join, nl-tpm, nl-renew and nl-form
# (init-build.sh build --join) and nl-network (init-build.sh build --network).
# NL_PROFILE picks the deployment profile, base (if unset) or one in
# images/profiles/ (docs/plugins.md, "Deployment profiles"); --kernel must
# then be the kernel built with the profile's kernel profile. A profile with
# volumes gets the volumes partition's templates, made here on a tmpfs of
# its own (scripts/volumes_templates.py).
# NL_LAN_GUESTS is an optional comma-separated list of IPv4 CIDRs for
# [lan].guests (volumes-and-networks.md, "LAN: how"; #583). Unset/off by default.
# COMMIT and SOURCE_DATE_EPOCH come from the environment (the container has no git).
# NL_FAKETIME_DAYS=N runs the build phase N days ahead of the real clock.
# NL_BUILD_UID=N is the unprivileged user's id (default 1000).
set -euo pipefail

# The caller's umask must not reach the build: apt reads the keyring and the store
# as its own user, and a mode left by umask 077 locks it out.
umask 022
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
export PYTHONDONTWRITEBYTECODE=1
# shellcheck source=scripts/arch.sh
. "$repo/scripts/arch.sh"
kernel_dir="" init_bin="" out="" work=/work felixd_args=() issuer_args=() join_args=()
variant=${NL_VARIANT:-production}
[[ $variant == production || $variant == test || $variant == development || $variant == issuer ]] || { echo "NL_VARIANT must be production, test, development or issuer, not $variant" >&2; exit 2; }
profile=${NL_PROFILE:-base}
[[ $profile =~ ^[a-z][a-z0-9-]{0,30}$ ]] || { echo "NL_PROFILE must be a profile's name, not $profile" >&2; exit 2; }
export NL_PROFILE=$profile
while [[ $# -gt 0 ]]; do
  case $1 in
    --kernel) kernel_dir=$2; shift 2 ;;
    --init) init_bin=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    --work) work=$2; shift 2 ;;
    # felixd from its main branch for the nightly test (#51; tools/image.sh).
    --felixd) felixd_args+=(--felixd "$2"); shift 2 ;;
    --felixd-commit) felixd_args+=(--felixd-commit "$2"); shift 2 ;;
    # nl-issuer, for the issuer variant (tools/image.sh).
    --issuer) issuer_args=(--issuer "$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"); shift 2 ;;
    # nl-join, nl-tpm, nl-renew and nl-form, for every variant (tools/image.sh).
    --join) join_args=(--join "$(cd "$2" && pwd)"); shift 2 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ -n $kernel_dir && -n $init_bin && -n $out ]] || { echo "usage: image-build.sh --kernel DIR --init FILE --out DIR [--join DIR] [--issuer FILE]" >&2; exit 2; }
if [[ $variant == issuer ]]; then
  [[ ${#issuer_args[@]} -gt 0 ]] || { echo "the issuer variant needs --issuer FILE" >&2; exit 2; }
elif [[ ${#issuer_args[@]} -gt 0 ]]; then
  echo "--issuer FILE is for the issuer variant" >&2; exit 2
fi
kernel_dir=$(cd "$kernel_dir" && pwd)
init_bin=$(cd "$(dirname "$init_bin")" && pwd)/$(basename "$init_bin")
mkdir -p "$out" "$work"
out=$(cd "$out" && pwd)
work=$(cd "$work" && pwd)
store=$work/store
bootstrap_base=/var/lib/ninelives-bootstrap-base
meta=$work/meta

installed_list() { # name=version of every installed package, sorted the same way everywhere
  dpkg-query -W -f '${db:Status-Abbrev}${Package}=${Version}\n' | sed -n 's/^ii //p' | LC_ALL=C sort
}

toml() { # toml FILE KEY...: one value from a TOML file
  python3 -I -c 'import sys,tomllib; d=tomllib.load(open(sys.argv[1],"rb"))
for k in sys.argv[2:]: d=d[k]
print(d)' "$@"
}

write_apt_config() { # write_apt_config ETC_APT_DIR
  mkdir -p "$1/sources.list.d" "$1/apt.conf.d"
  cat > "$1/apt.conf.d/99ninelives" <<'CONF'
Acquire::By-Hash "no";
Acquire::Languages "none";
Acquire::CompressionTypes::Order { "xz"; };
Acquire::Retries "0";
Acquire::Check-Valid-Until "false";
CONF
}
sources() { # sources RELEASE
  cat <<SRC
Types: deb
URIs: file://$mirror/archive/debian/$snapshot
Suites: $1 $1-updates
Components: main
Architectures: $deb_arch
Signed-By: $keyring

Types: deb
URIs: file://$mirror/archive/debian-security/$snapshot
Suites: $1-security
Components: main
Architectures: $deb_arch
Signed-By: $keyring
SRC
}

profile_key() { # profile_key KEY: one setting of NL_PROFILE's profile; needs python3
  python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import image_common as ic; print(ic.target_profile()[sys.argv[2]])' "$repo/scripts" "$1"
}

load_pins() { # needs python3, so after the bootstrap
  snapshot=$(toml "$repo/images/tools.toml" debian snapshot)
  release_root=$(toml "$repo/images/tools.toml" root release)
  mirror=$store/mirror
  keyring=/usr/share/keyrings/ninelives-debian.gpg
}

if [[ ${NL_IMAGE_PHASE:-fetch} == fetch ]]; then
  # The container has no git, so these come from the caller. Both end up in the image.
  [[ ${COMMIT:-} =~ ^[0-9a-f]{40}$ ]] || { echo "COMMIT must be a 40-digit lowercase hex commit id (the container has no git)" >&2; exit 2; }
  [[ ${SOURCE_DATE_EPOCH:-} =~ ^[0-9]+$ ]] || { echo "SOURCE_DATE_EPOCH must be a number of seconds (the container has no git)" >&2; exit 2; }
  if ! command -v python3 >/dev/null; then
    # What the container holds before the bootstrap touches it, so the build
    # phase can tell what the bootstrap added or changed.
    installed_list > "$bootstrap_base"
    # python3, gpgv, xz-utils and ca-certificates, each .deb checked against
    # debian.lock before dpkg unpacks it. No apt resolution, no keyring.
    # The .debs are kept in the store, so a kept store (#102) needs no download.
    NL_BOOTSTRAP_DIR=$store/bootstrap "$repo/scripts/bootstrap.sh" "$lock"
  fi

  python3 -I "$repo/scripts/image_lock.py" check
  # The lock must be what resolution gives for the pins, so a hand edit cannot add a package.
  # Through the store's mirror, so a store kept from an earlier build (#102)
  # answers this without the network; anything read there is verified as a
  # download would be.
  python3 -I "$repo/scripts/image_lock.py" generate "$work/debian.lock.regenerated" --mirror "$store/mirror"
  diff -u "$lock" "$work/debian.lock.regenerated"
  python3 -I "$repo/scripts/fetch_image.py" --out "$store"

  load_pins
  python3 -I "$repo/scripts/image_lock.py" keyring "$keyring"

  # The bootstrap step installs only what the lock names, but it runs before the
  # lock is verified against the signed archive. Fail if it upgraded a package
  # the container had, purge what it added beyond the locked tools, then install
  # the tools from the verified store.
  [[ -s $bootstrap_base ]] || { echo "the bootstrap step did not record the container's packages" >&2; exit 1; }
  mapfile -t tool_pkgs < <(python3 -I "$repo/scripts/image_lock.py" tools)
  tool_names=()
  for p in "${tool_pkgs[@]}"; do tool_names+=("${p%%=*}"); done
  export LC_ALL=C
  installed_list > "$work/installed-after-bootstrap"
  upgraded=$(awk -F= 'NR==FNR {v[$1]=$2; next} ($1 in v) && v[$1] != $2 {print $1}' "$bootstrap_base" "$work/installed-after-bootstrap")
  if [[ -n $upgraded ]]; then
    echo "the bootstrap step upgraded packages that were in the container: $upgraded" >&2
    exit 1
  fi
  added=$(comm -13 <(cut -d= -f1 "$bootstrap_base" | sort) <(cut -d= -f1 "$work/installed-after-bootstrap" | sort) \
    | comm -23 - <(printf '%s\n' "${tool_names[@]}" | sort))
  if [[ -n $added ]]; then
    echo "purging what the bootstrap step added and the tools lock does not name: $added"
    # shellcheck disable=SC2086  # one word per package
    apt-get purge -y $added
  fi

  # The build tools, from the verified store, at exactly the locked versions.
  rm -f /etc/apt/sources.list.d/*.sources /etc/apt/sources.list
  write_apt_config /etc/apt
  sources "$(toml "$repo/images/tools.toml" tools release)" > /etc/apt/sources.list.d/ninelives.sources
  apt-get update
  # --reinstall, because the bootstrap already put some of these on the machine
  # and a plain install of the same version would leave them as they are. The
  # verified store, not the bootstrap download, is what the image build uses.
  apt-get install -y --no-install-recommends --allow-downgrades --reinstall "${tool_pkgs[@]}"
  diff <(printf '%s\n' "${tool_pkgs[@]}" | sort) \
    <(installed_list | awk -F= 'NR==FNR {t[$1]=1; next} $1 in t' <(printf '%s\n' "${tool_names[@]}") -) \
    || { echo "an installed tool is not the locked version" >&2; exit 1; }
  # Nothing else is on the machine: the container's own packages, unchanged, and the locked tools.
  expected=$( { awk -F= 'NR==FNR {t[$1]=1; next} !($1 in t)' <(printf '%s\n' "${tool_names[@]}") "$bootstrap_base"; printf '%s\n' "${tool_pkgs[@]}"; } | sort)
  installed=$(installed_list)
  if [[ $expected != "$installed" ]]; then
    echo "the installed packages are not the container's plus the locked tools:" >&2
    diff <(echo "$expected") <(echo "$installed") >&2 || true
    exit 1
  fi

  # The build runs as this user, in the phase tools/image.sh starts next
  # in another container, with no root in it. The user owns the work directory,
  # the output directory and its home; nothing else.
  build_uid=${NL_BUILD_UID:-1000}
  [[ $build_uid =~ ^[1-9][0-9]{3,8}$ ]] || { echo "NL_BUILD_UID must be a number of 1000 or more" >&2; exit 2; }
  getent passwd "$build_uid" >/dev/null || { groupadd --gid "$build_uid" nlbuild && useradd --uid "$build_uid" --gid "$build_uid" --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin nlbuild; }
  # The caller's HOME is kept when it is not root's (the rebuild varies it).
  child_home=${HOME:-}
  if [[ -z $child_home || $child_home == / || $child_home == /root ]]; then child_home=$work/home; fi
  mkdir -p "$child_home" "$out"
  chown "$build_uid:$build_uid" "$work" "$out" "$child_home"
  exit 0
fi

# ---- build phase: an unprivileged user, no network from here on -----------
# A build step that reaches the network means the namespace is not doing its job (I2).
if python3 -I -c 'import socket,sys; socket.create_connection(("1.1.1.1", 53), timeout=3)' 2>/dev/null; then
  echo "the network is reachable in the build phase" >&2
  exit 1
fi
load_pins
profile_key profile >/dev/null
# The outputs are read by whoever copies them out, a user other than this one
# (veritysetup writes its hash tree 0600).
trap 'chmod -R a+rX "$out"' EXIT
# mkosi, from the verified archive.
mkosi_ver=$(toml "$repo/images/tools.toml" mkosi version)
mkdir -p "$work/mkosi"
tar -xzf "$store/mkosi/mkosi-$mkosi_ver.tar.gz" -C "$work/mkosi"
mkosi_dir=$work/mkosi/mkosi-$mkosi_ver

sandbox=$work/sandbox
# A sealed tree has no write bits, and an owner cannot remove files from it as root could.
chmod -R u+w "$sandbox" "$work/mkosi-out" 2>/dev/null || true
rm -rf "$sandbox" "$work/mkosi-out"
write_apt_config "$sandbox/etc/apt"
sources "$release_root" > "$sandbox/etc/apt/sources.list.d/mkosi.sources"

mapfile -t root_pkgs < <(python3 -I -c '
import sys
sys.path.insert(0, sys.argv[1])
import image_common as ic
for p in ic.variant_packages(sys.argv[2]): print(p["name"])' "$repo/scripts" "$variant")
pkg_args=()
for p in "${root_pkgs[@]}"; do pkg_args+=(--package "$p"); done

export SOURCE_DATE_EPOCH
# The rebuild runs the rest of the build at another time. The fetch phase has
# already happened: TLS certificates and signatures are checked at real time.
# mkosi rebuilds the environment of what it starts, so the clock reaches apt,
# dpkg and the maintainer scripts only through Environment=, and only if the
# library is at that path in the sandbox and in the root. image_stage.py takes
# it out of the root again, and rootfs/probe-clock.chroot fails the build if a
# process in the root does not see the offset.
mkosi_clock=(--environment "NL_FAKETIME_DAYS=${NL_FAKETIME_DAYS:-0}")
faketime_path=/usr/lib/ninelives-faketime/libfaketime.so.1
if [[ -n ${NL_FAKETIME_DAYS:-} ]]; then
  # shellcheck source=/dev/null
  . "$repo/scripts/faketime.sh"
  lib=$(python3 -I "$repo/scripts/faketime_lib.py" --store "$store" --out "$work/faketime")
  faketime_on "$lib" "$NL_FAKETIME_DAYS"
  rm -rf "$work/skeleton"
  for t in "$work/skeleton" "$sandbox"; do
    mkdir -p "$t${faketime_path%/*}"
    cp "$lib" "$t$faketime_path"
  done
  mkosi_clock+=(--skeleton-tree "$work/skeleton"
    --environment "LD_PRELOAD=$faketime_path" --environment "FAKETIME=+${NL_FAKETIME_DAYS}d"
    --environment FAKETIME_DONT_FAKE_MONOTONIC=1 --environment FAKETIME_NO_CACHE=1)
fi
PYTHONPATH=$mkosi_dir python3 -B -m mkosi \
  --directory "$repo/images/qemu-$NL_ARCH" --force \
  --release "$release_root" \
  --output-directory "$work/mkosi-out" \
  --workspace-directory "$work/mkosi-ws" \
  --cache-directory "$work/mkosi-cache" \
  --package-cache-directory "$work/mkosi-pkgcache" \
  --local-mirror "file://$mirror" \
  --sandbox-tree "$sandbox" \
  "${mkosi_clock[@]}" \
  "${pkg_args[@]}" \
  build
root=$work/mkosi-out/ninelives

# The volumes partition's templates (docs/components/volumes-partition.md):
# mkfs.xfs on a sparse file, which has to be on a tmpfs, mounted in a mount
# namespace of this step's own, as its root (mount needs that). The UUID
# comes from the target's disk seed.
volumes_args=()
if [[ $(profile_key volumes) == True ]]; then
  templates=$work/volumes-templates
  rm -rf "$templates" "$work/volumes-tmpfs"
  mkdir -p "$work/volumes-tmpfs"
  vol_uuid=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import image_assemble as a, image_common as ic
t = ic.load_toml(ic.target_path()); print(a.derived_uuid(t["disk_seed"], t["architecture"], "volumes"))' "$repo/scripts")
  # shellcheck disable=SC2016 # the inner shell expands it
  unshare --user --map-root-user --mount -- sh -c 'mount -t tmpfs -o size=1g,mode=0700 tmpfs "$1" && shift && exec "$@"' \
    volumes "$work/volumes-tmpfs" python3 -I "$repo/scripts/volumes_templates.py" --out "$templates" --work "$work/volumes-tmpfs" \
    --source-date-epoch "$SOURCE_DATE_EPOCH" --uuid "$vol_uuid"
  rmdir "$work/volumes-tmpfs"
  volumes_args=(--volumes-templates "$templates")
fi

python3 -I "$repo/scripts/image_stage.py" --root "$root" --store "$store" --init "$init_bin" \
  --commit "$COMMIT" --source-date-epoch "$SOURCE_DATE_EPOCH" --meta "$meta" --variant "$variant" "${felixd_args[@]}" "${issuer_args[@]}" "${join_args[@]}" "${volumes_args[@]}"

# The base image's name is as it always was; a profile's carries it.
name=ninelives-dev-${COMMIT:0:12}-$variant-$NL_ARCH
[[ $profile == base ]] || name=ninelives-dev-${COMMIT:0:12}-$profile-$variant-$NL_ARCH
kernel_version=$(toml "$repo/kernel/VERSION" version)
python3 -I "$repo/scripts/image_assemble.py" --root "$root" --kernel "$kernel_dir/$(toml "$repo/images/qemu-$NL_ARCH/target.toml" kernel_file)" --kernel-version "$kernel_version" \
  --commit "$COMMIT" --source-date-epoch "$SOURCE_DATE_EPOCH" --out "$out" --name "$name" --variant "$variant"

python3 -I "$repo/scripts/image_inventory.py" --meta "$meta" --store "$store" --kernel-dir "$kernel_dir" --variant "$variant" \
  --commit "$COMMIT" --source-date-epoch "$SOURCE_DATE_EPOCH" --init "$init_bin" "${issuer_args[@]}" "${join_args[@]}" --output "$out/$name.inventory.json"
cp "$meta/origins.json" "$out/$name.origins.json"
if ! python3 -I "$repo/scripts/check_image.py" --image "$out/$name.raw" --meta "$meta" --commit "$COMMIT" --kernel "$kernel_dir" --source-date-epoch "$SOURCE_DATE_EPOCH" --variant "$variant"; then
  # A starting point for images/executables.toml, to review by hand.
  python3 -I "$repo/scripts/check_image.py" --image "$out/$name.raw" --meta "$meta" --commit "$COMMIT" --kernel "$kernel_dir" --source-date-epoch "$SOURCE_DATE_EPOCH" \
    --propose-executables > "$out/executables.proposed.toml" || true
  exit 1
fi

python3 -I "$repo/scripts/image_sbom.py" --inventory "$out/$name.inventory.json" --image "$out/$name.raw" --name "$name" \
  --output "$out/$name.spdx.json"

(cd "$out" && sha256sum -- "$name".* > SHA256SUMS)
echo "image: $out/$name.raw"
