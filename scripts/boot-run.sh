#!/usr/bin/env bash
# Boot a built image in qemu (docs/components/image.md, "Boot test").
#
# Runs as root inside the pinned bootstrap container (images/tools.toml): CI's
# boot job and tools/boot.sh both start it there. qemu and the UEFI firmware
# are the boot set of the architecture's lock (images/debian.lock, NL_ARCH), fetched and verified the way the
# image's tools are, so the machine that boots the image is pinned too.
#
#   boot-run.sh prepare --work DIR
#   boot-run.sh run --work DIR --image FILE.raw --out DIR [--corrupt root|hash | --powerdown]
#   boot-run.sh all --work DIR --image FILE.raw --out DIR
#   boot-run.sh services --work DIR --image FILE.raw --out DIR
#   boot-run.sh shell --work DIR --image FILE.raw --out DIR
#   boot-run.sh issuer --work DIR --image FILE.raw --out DIR
#   boot-run.sh faults --work DIR --image FILE.raw --out DIR
#   boot-run.sh console --work DIR --image FILE.raw --out DIR
#   boot-run.sh cluster --work DIR --disks DIR --out DIR
#   boot-run.sh formation --work DIR --disks DIR --out DIR
#
# prepare needs the network. run writes serial-<case>.log and boot-<case>.txt
# into --out and exits non-zero
# if the boot did not end as expected. all runs the clean boot, both
# corrupted ones (the second must panic at another kernel offset than the
# first, K12) and the power-button boot, and on x86_64 one boot with a
# display that takes a screendump of the boot splash (splash-screendump.png in
# --out), and reports every outcome. services is for the test image
# (images/test/): prepare, then one power-down boot that watches its probe
# services, with a lying NTP server on its network (boot_image.py --services
# --rogue-ntp). shell is for the development image
# (images/development/): prepare, then one boot that powers off from its
# shell through the init's request FIFO (boot_image.py --shell). issuer is
# for the issuer image (images/issuer/): prepare, then two power-down boots
# that watch provisioning wait and retry with serving never started
# (boot_image.py --issuer), the second with the host vouching for its clock. console
# boots an image with its serial console on this terminal, for a person to
# use the development image's shell (boot_image.py --console), and checks
# nothing; the console is also kept as serial-console.log in --out. faults
# is for the test image too: prepare, then each fault of fault_image.py, two
# boots on one writable copy of the image (#50); NL_CUT_AFTER is its
# --cut-after, seconds or random. Its output is faults.txt in --out.
# cluster is the multi-machine smoke test's (scripts/smoke_cluster.py run,
# #265): prepare, then boot the three test-image copies disk-1.raw to
# disk-3.raw in --disks, each on its tap, until the host asks for them to
# stop; the container needs the host's network, /dev/net/tun and NET_ADMIN.
# formation is the formation test's (scripts/formation_test.py run, #6):
# prepare, then boot, power off and stop the issuer and production disks in
# --disks as the host asks in its ctl/ directory, with the same needs.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
export PYTHONDONTWRITEBYTECODE=1
# shellcheck source=scripts/arch.sh
. "$repo/scripts/arch.sh"
cmd=${1:-}
[[ -n $cmd ]] && shift
work="" image="" out="" disks="" corrupt="" powerdown=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --work) work=$2; shift 2 ;;
    --image) image=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    --disks) disks=$2; shift 2 ;;
    --corrupt)
      case ${2:-} in
        root|hash) corrupt=$2; shift 2 ;;
        *) echo "--corrupt takes root or hash" >&2; exit 2 ;;
      esac ;;
    --powerdown) powerdown=1; shift ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ -n $work ]] || { echo "usage: boot-run.sh prepare|run|all|services|shell|issuer|faults|console|cluster|formation --work DIR ..." >&2; exit 2; }
mkdir -p "$work"
work=$(cd "$work" && pwd)
store=$work/store

toml() { # toml FILE KEY...: one value from a TOML file
  python3 -I -c 'import sys,tomllib; d=tomllib.load(open(sys.argv[1],"rb"))
for k in sys.argv[2:]: d=d[k]
print(d)' "$@"
}

boot_pin() { # boot_pin KEY: one of the boot test's pins for this architecture (tools.toml)
  python3 -I "$repo/scripts/image_lock.py" boot-pin "$1"
}

prepare() {
  if ! command -v python3 >/dev/null; then
    # python3, gpgv, xz-utils and ca-certificates, each .deb checked against
    # debian.lock before dpkg unpacks it.
    "$repo/scripts/bootstrap.sh" "$lock"
  fi
  python3 -I "$repo/scripts/image_lock.py" check
  # The lock must be what resolution gives for the pins, so a hand edit cannot add a package.
  python3 -I "$repo/scripts/image_lock.py" generate "$work/debian.lock.regenerated"
  diff -u "$lock" "$work/debian.lock.regenerated"
  python3 -I "$repo/scripts/fetch_image.py" --out "$store" --boot

  # qemu and the firmware, from the verified store, at exactly the locked versions.
  local snapshot release keyring=/usr/share/keyrings/ninelives-debian.gpg mirror=$store/mirror
  snapshot=$(toml "$repo/images/tools.toml" debian snapshot)
  release=$(toml "$repo/images/tools.toml" boot release)
  python3 -I "$repo/scripts/image_lock.py" keyring "$keyring"
  rm -f /etc/apt/sources.list.d/*.sources /etc/apt/sources.list
  cat > /etc/apt/apt.conf.d/99ninelives <<'CONF'
Acquire::By-Hash "no";
Acquire::Languages "none";
Acquire::CompressionTypes::Order { "xz"; };
Acquire::Retries "0";
Acquire::Check-Valid-Until "false";
CONF
  cat > /etc/apt/sources.list.d/ninelives.sources <<SRC
Types: deb
URIs: file://$mirror/archive/debian/$snapshot
Suites: $release $release-updates
Components: main
Architectures: $deb_arch
Signed-By: $keyring

Types: deb
URIs: file://$mirror/archive/debian-security/$snapshot
Suites: $release-security
Components: main
Architectures: $deb_arch
Signed-By: $keyring
SRC
  apt-get update
  local pkgs
  mapfile -t pkgs < <(python3 -I "$repo/scripts/image_lock.py" boot)
  # --reinstall: the bootstrap may have put some of these on the machine, and
  # the same version would otherwise stay as it is.
  apt-get install -y --no-install-recommends --allow-downgrades --reinstall "${pkgs[@]}"
  local installed
  installed=$(dpkg-query -W -f '${db:Status-Abbrev}${Package}=${Version}\n' | sed -n 's/^ii //p' | LC_ALL=C sort)
  comm -23 <(printf '%s\n' "${pkgs[@]}" | LC_ALL=C sort) <(echo "$installed") | grep . \
    && { echo "the packages above are not installed at the locked version" >&2; exit 1; }
  "$(boot_pin qemu)" --version | head -n1
  test -s "$(boot_pin firmware_code)"
  test -s "$(boot_pin firmware_vars)"
  return 0
}

run_case() { # run_case NAME [root|hash|powerdown|services|shell|issuer|splash] [boot_image.py ARGS...]
  local name=$1 args=()
  case ${2:-} in
    "") ;;
    powerdown) args=(--powerdown) ;;
    services) args=(--services) ;;
    shell) args=(--shell) ;;
    issuer) args=(--issuer) ;;
    splash) args=(--splash "$out/splash-screendump.png") ;;
    root|hash) args=(--corrupt "$2") ;;
    *) echo "run_case: unknown case $2" >&2; return 2 ;;
  esac
  if (($# > 2)); then args+=("${@:3}"); fi
  mkdir -p "$out"
  trap 'chmod -R a+rX "$out"' RETURN  # the container runs as root; the host reads the logs
  python3 -I "$repo/scripts/boot_image.py" --image "$image" \
    --arch "$NL_ARCH" --qemu "$(boot_pin qemu)" \
    --ovmf-code "$(boot_pin firmware_code)" --ovmf-vars "$(boot_pin firmware_vars)" \
    --log "$out/serial-$name.log" "${args[@]}" 2>&1 | tee "$out/boot-$name.txt"
}

case $cmd in
  prepare) prepare ;;
  run)
    [[ -f $image && -n $out ]] || { echo "run needs --image and --out" >&2; exit 2; }
    if [[ -n $powerdown ]]; then
      [[ -z $corrupt ]] || { echo "--powerdown and --corrupt are separate boots" >&2; exit 2; }
      run_case powerdown powerdown
    else
      run_case "${corrupt:-clean}" "$corrupt"
    fi
    ;;
  all)
    [[ -f $image && -n $out ]] || { echo "all needs --image and --out" >&2; exit 2; }
    prepare
    status=0
    run_case clean || status=1
    run_case corrupt-root root || status=1
    # Both corrupted boots end in a panic that prints the kernel's offset; the
    # second must print another one (K12). x86_64 has about 480 places for the
    # kernel, so one pair in 480 is the same by chance. When that is all that
    # was wrong, a third boot decides.
    if ! run_case corrupt-hash hash --offset-differs-from "$out/serial-corrupt-root.log"; then
      if grep -q '^boot-result: .*"errors": \["two panicking boots printed the same [^"]*"\]' "$out/boot-corrupt-hash.txt"; then
        run_case corrupt-hash-again hash --offset-differs-from "$out/serial-corrupt-root.log" || status=1
      else
        status=1
      fi
    fi
    run_case powerdown powerdown || status=1
    # qemu's display device and OVMF's GOP driver are x86_64 here; the stub's
    # splash code is the same on aarch64.
    if [[ $NL_ARCH == x86_64 ]]; then
      run_case splash splash || status=1
    fi
    exit $status
    ;;
  services)
    [[ -f $image && -n $out ]] || { echo "services needs --image and --out" >&2; exit 2; }
    prepare
    # The same boot checks that an NTP server on its network, an hour off,
    # cannot move its clock (#59): one boot, not another.
    run_case services services --rogue-ntp
    ;;
  shell)
    [[ -f $image && -n $out ]] || { echo "shell needs --image and --out" >&2; exit 2; }
    prepare
    run_case shell shell
    ;;
  issuer)
    [[ -f $image && -n $out ]] || { echo "issuer needs --image and --out" >&2; exit 2; }
    prepare
    status=0
    run_case issuer issuer || status=1
    # The same with the host's word for its RTC, which is all the clock there
    # is under TCG, as on macOS (init.md, "Programs it starts").
    run_case issuer-host-clock issuer --host-clock || status=1
    exit $status
    ;;
  faults)
    [[ -f $image && -n $out ]] || { echo "faults needs --image and --out" >&2; exit 2; }
    prepare
    mkdir -p "$out"
    trap 'chmod -R a+rX "$out"' EXIT
    python3 -I "$repo/scripts/fault_image.py" --image "$image" \
      --arch "$NL_ARCH" --qemu "$(boot_pin qemu)" \
      --ovmf-code "$(boot_pin firmware_code)" --ovmf-vars "$(boot_pin firmware_vars)" \
      --cut-after "${NL_CUT_AFTER:-1}" --out "$out" 2>&1 | tee "$out/faults.txt"
    ;;
  console)
    [[ -f $image && -n $out ]] || { echo "console needs --image and --out" >&2; exit 2; }
    prepare
    mkdir -p "$out"
    trap 'chmod -R a+rX "$out"' EXIT
    # No tee: qemu needs the terminal itself.
    python3 -I "$repo/scripts/boot_image.py" --image "$image" \
      --arch "$NL_ARCH" --qemu "$(boot_pin qemu)" \
      --ovmf-code "$(boot_pin firmware_code)" --ovmf-vars "$(boot_pin firmware_vars)" \
      --log "$out/serial-console.log" --console
    ;;
  cluster)
    [[ -d $disks && -n $out ]] || { echo "cluster needs --disks and --out" >&2; exit 2; }
    prepare
    mkdir -p "$out"
    trap 'chmod -R a+rX "$out"' EXIT
    python3 -I "$repo/scripts/smoke_cluster.py" vms --work "$disks" --out "$out" \
      --arch "$NL_ARCH" --qemu "$(boot_pin qemu)" \
      --ovmf-code "$(boot_pin firmware_code)" --ovmf-vars "$(boot_pin firmware_vars)"
    ;;
  formation)
    [[ -d $disks && -n $out ]] || { echo "formation needs --disks and --out" >&2; exit 2; }
    prepare
    mkdir -p "$out"
    trap 'chmod -R a+rX "$out"' EXIT
    python3 -I "$repo/scripts/formation_test.py" vms --work "$disks" --out "$out" \
      --arch "$NL_ARCH" --qemu "$(boot_pin qemu)" \
      --ovmf-code "$(boot_pin firmware_code)" --ovmf-vars "$(boot_pin firmware_vars)"
    ;;
  *) echo "usage: boot-run.sh prepare|run|all|services|shell|issuer|faults|console|cluster|formation --work DIR ..." >&2; exit 2 ;;
esac
