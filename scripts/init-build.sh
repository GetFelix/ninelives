#!/usr/bin/env bash
# Build the init inside the pinned bootstrap container (docs/components/image.md,
# "Inputs"): the Rust toolchain and the crates come from pins, not from rustup.
#
#   init-build.sh prepare --work DIR   as root, with network: install the build
#                                      tools from the lock, then fetch and check
#                                      the toolchain archives and the crates
#   init-build.sh build --work DIR     no network needed: build with --locked
#                                      --offline, leaving DIR/out/init
#   init-build.sh build --work DIR --test-image
#                                      the same with the test-image feature,
#                                      the test image's init (`init probe`),
#                                      leaving DIR/out/init-test
#   init-build.sh build --work DIR --issuer
#                                      nl-issuer and nl-people from issuer/,
#                                      with the same toolchain and the crates
#                                      of its own Cargo.lock, for the issuer
#                                      image, leaving DIR/out/nl-issuer and
#                                      DIR/out/nl-people; it builds
#                                      from a copy of issuer/ and join/ at
#                                      /build, so as root, as in the container
#   init-build.sh build --work DIR --join
#                                      nl-join, nl-tpm, nl-renew and nl-form from
#                                      join/, with the same toolchain and
#                                      the crates of its own Cargo.lock, for
#                                      every image, leaving each in DIR/out
#   init-build.sh build --work DIR --network
#                                      nl-network, the network service, from
#                                      network/, with the same toolchain and
#                                      the crates of its own Cargo.lock, for
#                                      every image, leaving DIR/out/nl-network
#   init-build.sh prepare --work DIR --plugins
#                                      prepare, then, with network, the crates of
#                                      the plugins' programs (init_toolchain.py
#                                      vendor) with the pinned cargo
#   init-build.sh build --work DIR --plugins [NAME...]
#                                      the programs that aren't in every image
#                                      (image_common.PROGRAMS), or those named:
#                                      nl-credentials, nl-links and nl-figures, for
#                                      every profile's production image, and a profile's
#                                      nl-net-bridge, nl-guest-dhcp,
#                                      nl-vm-driver, nl-storage-local,
#                                      nl-storage-replicated, nl-disk-relay,
#                                      nl-storage-box,
#                                      nl-backup, nl-tunnel and nl-guest, each from its own crate with the same
#                                      toolchain and the crates prepare
#                                      --plugins vendored, leaving each in
#                                      DIR/out; it builds from a copy of
#                                      system/ and plugins/ at /build, so as
#                                      root, as in the container
#
# NL_ARCH picks the architecture (x86_64 if unset). The rebuild job runs
# `build` with libfaketime loaded and RUSTC set to a rustc that drops it, as in
# ci.yml.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=scripts/arch.sh
. "$repo/scripts/arch.sh"

cmd=${1:-}
[[ $cmd == prepare || $cmd == build ]] || { echo "usage: init-build.sh prepare|build --work DIR" >&2; exit 2; }
[[ ${2:-} == --work && -n ${3:-} ]] || { echo "usage: init-build.sh $cmd --work DIR" >&2; exit 2; }
work=$3
features=() out_name=init crate=init bins=(init) bin_args=() plugins=0
case ${4:-} in
  "") ;;
  --test-image)
    [[ $cmd == build ]] || { echo "usage: --test-image is for build" >&2; exit 2; }
    features=(--features test-image) out_name=init-test ;;
  --issuer)
    [[ $cmd == build ]] || { echo "usage: --issuer is for build" >&2; exit 2; }
    crate=issuer bins=(nl-issuer nl-people) out_name="" bin_args=(--bin nl-issuer --bin nl-people) ;;
  --join)
    [[ $cmd == build ]] || { echo "usage: --join is for build" >&2; exit 2; }
    crate=join bins=(nl-join nl-tpm nl-renew nl-form) out_name="" bin_args=(--bin nl-join --bin nl-tpm --bin nl-renew --bin nl-form) ;;
  --network)
    [[ $cmd == build ]] || { echo "usage: --network is for build" >&2; exit 2; }
    crate=network bins=(nl-network) out_name="" bin_args=(--bin nl-network) ;;
  # Both phases: prepare vendors the plugins' crates, build builds them.
  --plugins)
    plugins=1 out_name=""
    named=("${@:5}")
    [[ $cmd == build || ${#named[@]} == 0 ]] || { echo "usage: --plugins takes names for build" >&2; exit 2; } ;;
  *) echo "usage: init-build.sh $cmd --work DIR [--test-image|--issuer|--join|--network|--plugins [NAME...]]" >&2; exit 2 ;;
esac
mkdir -p "$work"
work=$(cd "$work" && pwd)
store=$work/store

umask 022
export LC_ALL=C

case $cmd in
  prepare)
    "$repo/scripts/bootstrap.sh" "$lock"
    NL_BOOTSTRAP_UPGRADE=1 "$repo/scripts/bootstrap.sh" "$lock" build
    python3 -I "$repo/scripts/image_lock.py" check
    python3 -I "$repo/scripts/init_toolchain.py" fetch --out "$store"
    rm -rf "$work/rust"
    python3 -I "$repo/scripts/init_toolchain.py" install --store "$store" --prefix "$work/rust"
    if [[ $plugins == 1 ]]; then
      # The pinned cargo, just installed from the checked archives, lays out
      # the crates of the plugins' locks, each checked against its checksum
      # or its pinned commit; build then needs no network.
      PATH=$work/rust/bin:$PATH CARGO_HOME=$work/cargo-home-vendor \
        python3 -I "$repo/scripts/init_toolchain.py" vendor --store "$store"
    fi
    ;;
  build)
    version=$(python3 -I -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb"))["toolchain"]["channel"])' "$repo/$crate/rust-toolchain.toml")
    export PATH=$work/rust/bin:$PATH
    export CARGO_HOME=$work/cargo-home
    # Not rustup's: a rustc that is not exactly the pinned one stops the build.
    # rustc hangs under libfaketime, so it is asked with the preload removed.
    [[ $(command -v rustc) == "$work/rust/bin/rustc" && $(env -u LD_PRELOAD -u FAKETIME rustc -V) == "rustc $version "* ]] \
      || { echo "init-build: rustc is not the pinned $version at $work/rust" >&2; exit 1; }
    # RUSTC, when set, replaces that rustc for cargo and its build scripts.
    [[ -z ${RUSTC:-} || $("$RUSTC" -V) == "rustc $version "* ]] \
      || { echo "init-build: RUSTC=$RUSTC is not the pinned $version" >&2; exit 1; }
    if [[ $plugins == 1 ]]; then
      [[ -s $store/vendor-plugins.toml ]] || { echo "init-build: run prepare --plugins first" >&2; exit 1; }
      # aws-lc's C files are compiled by its build script, out of the
      # vendored crates: the same remap for the paths they keep.
      export CFLAGS="-ffile-prefix-map=$store/vendor-plugins=/vendor"
      export RUSTFLAGS="--remap-path-prefix=$store/vendor-plugins=/vendor --remap-path-prefix=$work/rust=/rust"
      mkdir -p "$work/out"
      # Each crate is a workspace of its own with its own lock and has path
      # dependencies outside it, so they build from a copy at one fixed path,
      # as the issuer below does and for its reason. The programs and their
      # crates are image_common.PROGRAMS'.
      programs=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import image_common as ic
names = sys.argv[2:] or list(ic.PROGRAMS)
for n in names: print(n, ic.PROGRAMS[n], ic.PROGRAM_FEATURES.get(n, ""))' "$repo/scripts" "${named[@]}")
      rm -rf /build/system /build/plugins /build/issuer /build/join /build/security-relay
      mkdir -p /build
      tar -C "$repo" -cf - --exclude=target --exclude=join/fuzz system plugins issuer join security-relay | tar -C /build -xf -
      while read -r bin dir features; do
        (cd "/build/$dir" && cargo build --release --locked --offline --bin "$bin" --features "$features" \
          --config "$store/vendor-plugins.toml" < /dev/null)
        cp "/build/$dir/target/release/$bin" "$work/out/$bin"
        sha256sum "$work/out/$bin"
      done <<< "$programs"
      exit 0
    fi
    src=$repo
    if [[ $crate == issuer ]]; then
      # ninelives-join is a path dependency outside issuer/'s workspace, and
      # cargo hashes such a dependency's absolute path into its crate hash and
      # every crate's after it, so the same commit at two checkout paths gave
      # two nl-issuer binaries (image-compare). It builds from a copy at one
      # fixed path, /build, the path the remap below writes for the checkout.
      rm -rf /build/issuer /build/join
      mkdir -p /build
      tar -C "$repo" -cf - --exclude=issuer/target --exclude=join/target --exclude=join/fuzz issuer join | tar -C /build -xf -
      src=/build
    fi
    export RUSTFLAGS="--remap-path-prefix=$src=/build --remap-path-prefix=$store/vendor=/vendor --remap-path-prefix=$work/rust=/rust"
    cd "$src/$crate"
    cargo build --release --locked --offline "${bin_args[@]}" "${features[@]}" \
      --config 'source.crates-io.replace-with="pinned-crates"' \
      --config "source.pinned-crates.directory=\"$store/vendor\""
    mkdir -p "$work/out"
    # One binary keeps the name it is installed under (init-test is the
    # init with the test-image feature); the join's three and nl-network
    # keep their own.
    for bin in "${bins[@]}"; do
      dest=${out_name:-$bin}
      cp "target/release/$bin" "$work/out/$dest"
      sha256sum "$work/out/$dest"
    done
    ;;
esac
