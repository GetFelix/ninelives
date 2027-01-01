#!/usr/bin/env bash
# Boot a built qemu image on a Linux host, the way CI's boot job does:
# the clean boot, then one byte flipped in the root and one in the hash tree.
#
#   NL_ARCH=x86_64|aarch64 tools/boot.sh --image FILE.raw --out DIR [--services | --faults [--cut-after S|random] | --shell | --issuer | --console] [--vtpm [--ek-ca DIR]]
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
# nothing is checked: on the development image, that is its shell. With --vtpm
# (#268), a software TPM 2.0 (`swtpm`) runs beside qemu, initialized with a
# CI/test-only EK CA (--ek-ca DIR or a throwaway CA created for this run), and
# its control socket and EK CA are mounted into the container at /vtpm. DIR gets one serial log per boot. Needs
# docker or podman and network: python3 and gpgv come from the lock's bootstrap
# set (scripts/bootstrap.sh), qemu and the UEFI firmware from its boot set,
# inside the pinned container (images/tools.toml), not from this host. KVM is used if /dev/kvm exists, otherwise qemu emulates and
# a boot takes minutes. Exits non-zero if any boot is not what it should be.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
engine=$(command -v docker || command -v podman) || { echo "needs docker or podman" >&2; exit 1; }
image="" out="" cmd=all cut_after=1 vtpm=0 ek_ca_dir=""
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
    --vtpm) vtpm=1; shift ;;
    --ek-ca) ek_ca_dir=$(cd "$2" && pwd); shift 2 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ -f $image && -n $out ]] || { echo "usage: tools/boot.sh --image FILE.raw --out DIR [--services | --faults [--cut-after S|random] | --shell | --issuer | --console] [--vtpm [--ek-ca DIR]]" >&2; exit 2; }
container=$(sed -n 's/^image = "\(.*\)"/\1/p' "$repo/images/tools.toml")
opts=()
[[ -e /dev/kvm ]] && opts=(--device /dev/kvm)
# The console boot needs this terminal inside the container.
if [[ $cmd == console ]]; then
  [[ -t 0 && -t 1 ]] || { echo "--console needs a terminal" >&2; exit 2; }
  opts+=(-it)
fi

swtpm_pid=""
vtpm_dir=""
cleanup_vtpm() {
  if [[ -n $swtpm_pid ]]; then
    kill "$swtpm_pid" 2>/dev/null || true
    wait "$swtpm_pid" 2>/dev/null || true
  fi
}

if [[ $vtpm -eq 1 ]]; then
  command -v swtpm >/dev/null || { echo "--vtpm needs swtpm" >&2; exit 1; }
  vtpm_dir=$out/vtpm
  vtpm_state=$vtpm_dir/state
  mkdir -p "$vtpm_state"
  chmod 700 "$vtpm_dir" "$vtpm_state"
  if [[ -n $ek_ca_dir && -f $ek_ca_dir/ek-ca.pem ]]; then
    cp "$ek_ca_dir/ek-ca.pem" "$vtpm_dir/ek-ca.pem"
    [[ -f $ek_ca_dir/ek-ca.key ]] && cp "$ek_ca_dir/ek-ca.key" "$vtpm_dir/ek-ca.key" && chmod 600 "$vtpm_dir/ek-ca.key"
  elif command -v openssl >/dev/null; then
    openssl ecparam -name prime256v1 -genkey -noout -out "$vtpm_dir/ek-ca.key" 2>/dev/null
    chmod 600 "$vtpm_dir/ek-ca.key"
    openssl req -new -x509 -key "$vtpm_dir/ek-ca.key" -out "$vtpm_dir/ek-ca.pem" \
      -days 30 -subj "/CN=ninelives ci test ek ca" \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  fi
  setup_opts=()
  if [[ -f $vtpm_dir/ek-ca.pem && -f $vtpm_dir/ek-ca.key ]]; then
    mkdir -p "$vtpm_dir/localca-state"
    cat >"$vtpm_dir/swtpm-localca.conf" <<EOF
statedir = $vtpm_dir/localca-state
signingkey = $vtpm_dir/ek-ca.key
issuercert = $vtpm_dir/ek-ca.pem
certserial = $vtpm_dir/localca-state/certserial
EOF
    cat >"$vtpm_dir/swtpm-localca.options" <<EOF
--platform-manufacturer NineLives-CI
--platform-version 1.0
--platform-model vTPM
EOF
    cat >"$vtpm_dir/swtpm_setup.conf" <<EOF
create_certs_tool = /usr/share/swtpm/swtpm-localca
create_certs_tool_config = $vtpm_dir/swtpm-localca.conf
create_certs_tool_options = $vtpm_dir/swtpm-localca.options
EOF
    setup_opts=(--config "$vtpm_dir/swtpm_setup.conf")
  fi
  if command -v swtpm_setup >/dev/null && [[ ! -f $vtpm_state/tpm2-00.permall ]]; then
    swtpm_setup --tpm2 --tpmstate "$vtpm_state" --create-ek-cert --create-platform-cert --lock-nvram \
      "${setup_opts[@]}" >"$out/swtpm-setup.log" 2>&1 || true
  fi
  rm -f "$vtpm_dir/swtpm-sock"
  trap cleanup_vtpm EXIT
  swtpm socket --tpm2 --tpmstate "dir=$vtpm_state" \
    --ctrl "type=unixio,path=$vtpm_dir/swtpm-sock" \
    --flags not-need-init --log "file=$out/swtpm.log" &
  swtpm_pid=$!
  for _ in $(seq 1 50); do
    [[ -S $vtpm_dir/swtpm-sock ]] && break
    sleep 0.1
  done
  [[ -S $vtpm_dir/swtpm-sock ]] || { echo "swtpm did not create $vtpm_dir/swtpm-sock" >&2; exit 1; }
  opts+=(-v "$vtpm_dir":/vtpm -e NL_VTPM=1 -e NL_VTPM_SOCK=/vtpm/swtpm-sock)
  [[ -f $vtpm_dir/ek-ca.pem ]] && opts+=(-e NL_VTPM_EK_CA=/vtpm/ek-ca.pem)
  "$engine" run --rm "${opts[@]}" -e NL_ARCH="${NL_ARCH:-x86_64}" -e NL_PROFILE="${NL_PROFILE:-base}" -e NL_CUT_AFTER="$cut_after" \
    -v "$repo":/src:ro -v "$image":/in/image.raw:ro -v "$out":/out \
    "$container" /src/scripts/boot-run.sh "$cmd" --work /tmp/work --image /in/image.raw --out /out
  exit $?
fi

# NL_PROFILE names the image's profile (images/profiles/), whose kernel
# options may add words to the command line the boot checks; base if unset.
exec "$engine" run --rm "${opts[@]}" -e NL_ARCH="${NL_ARCH:-x86_64}" -e NL_PROFILE="${NL_PROFILE:-base}" -e NL_CUT_AFTER="$cut_after" \
  -v "$repo":/src:ro -v "$image":/in/image.raw:ro -v "$out":/out \
  "$container" /src/scripts/boot-run.sh "$cmd" --work /tmp/work --image /in/image.raw --out /out
