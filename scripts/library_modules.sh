#!/usr/bin/env bash
# The modules of the workload library that are built from this repository
# (library/programs/), reproducibly.
#
#   library_modules.sh          build each, and check that it is byte for byte
#                               the one in library/modules/, whose SHA-256 its
#                               entry in library/entries/ names
#   library_modules.sh --keep   build each and put it in library/modules/, and
#                               print its SHA-256 for the entry
#
# The bytes are those of an x86_64 Linux build: cargo names a crate's symbols
# by the computer it builds on, and their order follows. So the modules are
# kept in the repository, where every computer has the same ones, and CI
# rebuilds them.
#
# Needs rustup and the wasm-tools of images/tools.toml's version, on PATH or
# named by WASM_TOOLS.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
keep=""
case ${1:-} in
  "") ;;
  --keep) keep=yes ;;
  *) sed -n '2,12p' "$0" | cut -c3- >&2; exit 2 ;;
esac
[[ $(uname -sm) == "Linux x86_64" ]] || { echo "the modules are built on x86_64 Linux" >&2; exit 1; }
tools=${WASM_TOOLS:-wasm-tools}
want=$(sed -n 's/^wasm_tools = "\(.*\)"/\1/p' "$repo/images/tools.toml")
[[ $("$tools" --version) == "wasm-tools $want"* ]] || { echo "wasm-tools $want is needed" >&2; exit 1; }

# Resolved, so the remapped prefix matches what rustc sees behind a symlink.
work=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf "${work:?}"' EXIT
cargo_home=${CARGO_HOME:-$HOME/.cargo} rustup_home=${RUSTUP_HOME:-$HOME/.rustup}
export CARGO_INCREMENTAL=0
status=0
for manifest in "$repo"/library/programs/*/Cargo.toml; do
  name=$(basename "$(dirname "$manifest")")
  # A copy at one path, without a build's leftovers, so the bytes do not
  # depend on where the repository is.
  mkdir -p "$work/src/$name"
  (cd "$(dirname "$manifest")" && tar -c --exclude=./target .) | tar -x -C "$work/src/$name"
  (cd "$work/src/$name" && rustup toolchain install >/dev/null 2>&1 &&
    RUSTFLAGS="--remap-path-prefix=$work=/build --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$rustup_home=/rustup" \
    CARGO_TARGET_DIR="$work/target" \
    cargo build --quiet --release --locked --lib --target wasm32-unknown-unknown)
  core="$work/target/wasm32-unknown-unknown/release/nl_${name//-/_}.wasm"
  "$tools" component new "$core" -o "$work/$name.wasm"
  sha=$(sha256sum "$work/$name.wasm" | cut -d' ' -f1)
  kept=$repo/library/modules/$name.wasm
  if [[ -n $keep ]]; then
    install -D -m 644 "$work/$name.wasm" "$kept"
    echo "$name sha256:$sha"
  elif ! cmp -s "$work/$name.wasm" "$kept"; then
    echo "$name builds as $sha, and library/modules/$name.wasm is another module." >&2
    echo "Run scripts/library_modules.sh --keep, and put the hash in library/entries/." >&2
    status=1
  elif ! grep -qr "^module = \"sha256:$sha\"" "$repo/library/entries"; then
    echo "no entry in library/entries/ names $name's $sha" >&2
    status=1
  else
    echo "$name is library/modules/$name.wasm, sha256:$sha"
  fi
done
exit $status
