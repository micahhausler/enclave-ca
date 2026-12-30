#!/usr/bin/env bash
# Tag and publish a signed enclave-ca release from a Mac.
#
#   scripts/release.sh --dry-run 0.2.0   # test and package into dist/0.2.0; publish nothing, sign only if set up
#   scripts/release.sh 0.2.0             # also push tag v0.2.0, create the GitHub release, and open the cask PR
#
# ENCLAVE_CA_CODESIGN names a command that signs and notarizes the macOS binary it is given.
# Sources/EnclaveCA/Version.swift must already say the version, merged to main.
set -Eeuo pipefail

die() { echo "release: $*" >&2; exit 1; }
log() { echo "release: $*" >&2; }
trap 'echo "release: failed at line $LINENO: $BASH_COMMAND" >&2' ERR

dry=false
if [[ ${1:-} == --dry-run ]]; then dry=true; shift; fi
[[ $# -eq 1 ]] || die "usage: scripts/release.sh [--dry-run] VERSION"
version=$1
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "VERSION must look like 1.2.3, got \"$version\""

tag=v$version
repo=micahhausler/enclave-ca
src_name=enclave-ca-$version
out=dist/$version
src_url=https://github.com/$repo/releases/download/$tag/$src_name.tar.gz
bin_name=$src_name-darwin-arm64
src_sha=
bin_sha=
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

# A dry run warns where a release would stop, so it can run from a branch.
check() { if $dry; then log "warning: $*"; else die "$*"; fi; }

tag_exists() {
  git rev-parse -q --verify "refs/tags/$tag" >/dev/null ||
    [[ -n $(git ls-remote --tags origin "refs/tags/$tag") ]]
}

preflight() {
  for c in swift git gh gh-bot shasum codesign xcodebuild; do
    command -v "$c" >/dev/null || die "$c isn't on PATH"
  done
  [[ $(uname -sm) == "Darwin arm64" ]] || die "run this on an Apple silicon Mac"
  if [[ -z ${ENCLAVE_CA_CODESIGN:-} ]]; then
    check "ENCLAVE_CA_CODESIGN must name the command that signs and notarizes a macOS binary"
  else
    command -v "$ENCLAVE_CA_CODESIGN" >/dev/null || die "$ENCLAVE_CA_CODESIGN isn't a command"
  fi

  git fetch -q origin main --tags
  [[ $(git rev-parse --abbrev-ref HEAD) == main ]] || check "HEAD isn't main"
  git diff --quiet HEAD || check "tracked files have uncommitted changes"
  [[ $(git rev-parse HEAD) == $(git rev-parse origin/main) ]] || check "HEAD isn't origin/main"
  if tag_exists; then check "tag $tag already exists"; fi
  grep -qx "public let enclaveCAVersion = \"$version\"" Sources/EnclaveCA/Version.swift ||
    die "Sources/EnclaveCA/Version.swift doesn't say $version; bump it in a PR first"
}

package() {
  log "testing"
  swift test

  rm -rf "$out"
  mkdir -p "$out"
  # Pin what local git config could change.
  git -c tar.umask=0002 -c tar.tar.gz.command="git archive gzip" \
    archive --format=tar.gz --prefix="$src_name/" -o "$out/$src_name.tar.gz" HEAD
  src_sha=$(shasum -a 256 "$out/$src_name.tar.gz" | cut -d' ' -f1)
  echo "$src_sha  $src_name.tar.gz" >"$out/SHA256SUMS"

  log "building from the source tarball"
  tar -C "$stage" -xzf "$out/$src_name.tar.gz"
  local bin unsigned built
  bin=$("$stage/$src_name/scripts/build.sh")
  unsigned=$(unsigned_sha "$bin")
  if [[ -n ${ENCLAVE_CA_CODESIGN:-} ]]; then
    log "signing and notarizing"
    "$ENCLAVE_CA_CODESIGN" "$bin"
    codesign --verify --strict --check-notarization -R=notarized -v "$bin"
  fi
  built=$("$bin" --version)
  [[ $built == "enclave-ca $version" ]] || die "the source tarball builds \"$built\", not enclave-ca $version"

  mkdir "$stage/$bin_name"
  cp "$bin" "$stage/$src_name/LICENSE" "$stage/$bin_name/"
  tar -C "$stage/$bin_name" -czf "$out/$bin_name.tar.gz" enclave-ca LICENSE
  bin_sha=$(shasum -a 256 "$out/$bin_name.tar.gz" | cut -d' ' -f1)
  echo "$bin_sha  $bin_name.tar.gz" >>"$out/SHA256SUMS"

  build_info "$unsigned" >"$out/BUILD-INFO.txt"
  (cd "$out" && shasum -a 256 BUILD-INFO.txt >>SHA256SUMS)

  cat "$out/BUILD-INFO.txt" "$out/SHA256SUMS"
}

# The hash of a binary without its signature, the same before and after signing.
unsigned_sha() {
  cp "$1" "$stage/unsigned"
  codesign -f -s - -i enclave-ca "$stage/unsigned" 2>/dev/null
  codesign --remove-signature "$stage/unsigned"
  shasum -a 256 "$stage/unsigned" | cut -d' ' -f1
}

build_info() {
  cat <<EOF
version: $version
commit: $(git rev-parse HEAD)
source sha256: $src_sha
build command: scripts/build.sh
unsigned binary sha256: $1
macOS: $(sw_vers -productVersion) ($(sw_vers -buildVersion))
Xcode: $(xcodebuild -version | awk 'NR == 1 { v = $2 } NR == 2 { print v " (" $3 ")" }')
Swift: $(swift --version 2>/dev/null | sed -n 1p)
SDK: macOS $(xcrun --sdk macosx --show-sdk-version) ($(xcrun --sdk macosx --show-sdk-build-version))
EOF
}

publish() {
  log "tagging and publishing $tag"
  git tag -a "$tag" -m "enclave-ca $version"
  git push origin "$tag"
  gh release create "$tag" --repo "$repo" --verify-tag --title "enclave-ca $version" --generate-notes \
    "$out/$src_name.tar.gz" "$out/$bin_name.tar.gz" "$out/BUILD-INFO.txt" "$out/SHA256SUMS"

  verify_asset "$src_name.tar.gz" "$src_sha"
  verify_asset "$bin_name.tar.gz" "$bin_sha"
}

verify_asset() {
  local got
  got=$(gh release download "$tag" --repo "$repo" --pattern "$1" --output - | shasum -a 256 | cut -d' ' -f1)
  [[ $got == "$2" ]] || die "the uploaded $1 has sha256 $got, expected $2"
}

write_cask() {
  cat <<CASK
# frozen_string_literal: true

cask "enclave-ca" do
  version "$version"
  sha256 "$bin_sha"

  url "https://github.com/$repo/releases/download/v#{version}/enclave-ca-#{version}-darwin-arm64.tar.gz"
  name "enclave-ca"
  desc "Offline IAM Roles Anywhere CA with its root key in the Secure Enclave"
  homepage "https://github.com/$repo"

  depends_on arch: :arm64
  depends_on macos: :tahoe

  binary "enclave-ca"
end
CASK
}

open_cask_pr() {
  log "opening the cask PR"
  local branch=cask-$tag
  local wt=.worktree/$branch
  local title="enclave-ca: Homebrew cask installs $version"

  git worktree add -q -b "$branch" "$wt" origin/main
  mkdir -p "$wt/Casks"
  write_cask >"$wt/Casks/enclave-ca.rb"
  # Moves installs of the old formula to the cask.
  git -C "$wt" rm -q --ignore-unmatch Formula/enclave-ca.rb
  printf '{\n  "enclave-ca": "enclave-ca"\n}\n' >"$wt/tap_migrations.json"
  git -C "$wt" add Casks/enclave-ca.rb tap_migrations.json
  git -C "$wt" commit -q -m "$title"
  git -C "$wt" push -q -u origin "$branch"
  (cd "$wt" && gh-bot pr create --reviewer micahhausler --base main --head "$branch" --title "$title" \
    --body "\`Casks/enclave-ca.rb\` installs the signed binary from $tag.")
  (cd "$wt" && gh pr merge "$branch" --auto --squash)
  git worktree remove "$wt"
}

cd "$(git rev-parse --show-toplevel)"
preflight
package
if $dry; then
  log "dry run: packaged $out; nothing tagged or published"
  exit 0
fi
publish
open_cask_pr
log "released $tag: https://github.com/$repo/releases/tag/$tag"
