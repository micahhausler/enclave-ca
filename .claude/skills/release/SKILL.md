---
name: release
description: Cut an enclave-ca release - bump Version.swift, tag, publish a signed GitHub release, and update the Homebrew cask. Use when I say "release", "cut a release", "ship vX.Y.Z", or "tag vX.Y.Z".
---

# Release enclave-ca

A release is a `vX.Y.Z` tag on `main`, a GitHub release, and a Homebrew cask that installs its signed binary.
`scripts/release.sh` does the tag, signing, release, and cask PR; this skill wraps it with the version bump and the checks around it.

The release carries `enclave-ca-X.Y.Z.tar.gz` (`git archive` of the tagged commit), `enclave-ca-X.Y.Z-darwin-arm64.tar.gz` (built from that tarball, signed and notarized), `BUILD-INFO.txt` (commit, toolchain versions, and the unsigned binary's sha256), and `SHA256SUMS`.
`ENCLAVE_CA_CODESIGN` names the command that signs and notarizes the macOS binary it is given.
Releases are cut from a Mac and published as me, never from CI.

## Steps

1. **Pick the version.**
   Use the version I gave; otherwise show the latest tag (`git tag --sort=-v:refname | head -1`) and the commits since it, propose the next semver, and wait for my answer.

2. **Bump `Sources/EnclaveCA/Version.swift`.**
   Skip this when `main` already says the version.
   Otherwise, on `main` in the main checkout, matching `origin/main` with a clean tree, set `enclaveCAVersion` to the version, run `swift build` and `swift test`, and commit `enclave-ca: version X.Y.Z`.
   Version bumps go straight to `main`, not through a PR.
   Show me the commit's `git show --stat`, push `main` after my yes, and wait for the `test` run on that commit to pass.

3. **Dry run.**
   In the main checkout, `git checkout main` and `git pull --ff-only`, then run `scripts/release.sh --dry-run X.Y.Z`.
   It must finish with no warnings.
   Show me the `BUILD-INFO.txt` and `SHA256SUMS` it printed and the last lines of its output.

4. **Release.**
   After my yes, open a pane for signing and wait until I've signed in to whatever the signing command needs.
   In that pane, set `ENCLAVE_CA_CODESIGN` to my signing command and run `scripts/release.sh X.Y.Z`.
   It signs, pushes the tag as me, creates the release, checks the uploaded tarballs' sha256, and opens the cask PR through gh-bot, which asks 1Password for approval.
   Report the release URL and the cask PR URL.
   Ask me to approve the cask PR; it merges itself once `unit` passes.
   If it fails after pushing the tag, stop and report what exists (tag, release, assets, cask branch); don't delete a pushed tag or release without my say-so.

5. **Verify what was published.**
   Watch the `verify-release` run for the release.
   After I say the cask PR is merged, run these and show the output:

   ```
   brew update
   brew upgrade --cask enclave-ca
   enclave-ca --version
   codesign --verify --strict --check-notarization -R=notarized -v "$(command -v enclave-ca)"
   ```

   On a Mac without the tap, `brew tap micahhausler/enclave-ca https://github.com/micahhausler/enclave-ca`, `brew trust micahhausler/enclave-ca`, and `brew install --cask enclave-ca` replace `brew upgrade`.
   Then remove the local branches this release made.
