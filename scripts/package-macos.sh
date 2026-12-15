#!/bin/bash
# Run from a clean release checkout with both Darwin Rust targets installed.
set -euo pipefail
cd "$(dirname "$0")/.."
target_dir="${CARGO_TARGET_DIR:-$PWD/target}"
mkdir -p "$target_dir"
target_dir="$(cd "$target_dir" && pwd -P)"
version="$(cargo pkgid | sed 's/.*[@#]//')"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

# Keep the builder's local checkout and dependency paths out of panic messages.
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=/build/home"$'\x1f'"--remap-path-prefix=$PWD=/build/wicket"
cargo build --locked --release --target-dir "$target_dir" \
  --target aarch64-apple-darwin --target x86_64-apple-darwin
/usr/bin/lipo -create "$target_dir"/{aarch64,x86_64}-apple-darwin/release/wicket -output "$stage/wicket"
/usr/bin/strip -S -x "$stage/wicket"
/usr/bin/codesign --force --sign - --timestamp=none "$stage/wicket"
/usr/bin/codesign --verify --strict --all-architectures "$stage/wicket"
cp LICENSE "$stage/"
archive="$target_dir/wicket-$version-macos-universal.tar.gz"
COPYFILE_DISABLE=1 /usr/bin/tar -czf "$archive" -C "$stage" wicket LICENSE
/usr/bin/shasum -a 256 "$archive"
