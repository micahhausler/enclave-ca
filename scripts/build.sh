#!/usr/bin/env bash
# Build the reproducible release binary and print its path.
set -euo pipefail

cd "$(dirname "$0")/.."
src=$(pwd -P)
scratch=$src/.build/reproducible
rm -rf "$scratch"

# Keep the build directory out of the binary.
swift build -c release --package-path "$src" --scratch-path "$scratch" --force-resolved-versions \
  -debug-info-format none \
  -Xcc "-ffile-prefix-map=$src=/src" -Xcxx "-ffile-prefix-map=$src=/src" >&2
echo "$scratch/release/enclave-ca"
