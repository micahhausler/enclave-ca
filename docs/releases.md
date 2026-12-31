# Releases

Each [release](https://github.com/micahhausler/enclave-ca/releases) has an Apple silicon binary, a source tarball, their build info, and sha256 sums.
The binary is signed with the Developer ID of team `B4522H6493` and notarized.
A build from source is ad-hoc signed, and needs no entitlements or Developer ID.

## Upgrade from 0.1

Version 0.1 made P-256 keys, which later versions can't use.
Keep 0.1 installed until every client has a certificate from a new root.

## Reproducible build

`scripts/build.sh` builds a release binary that doesn't depend on the directory it is built in.
A release's `BUILD-INFO.txt` names the source commit, the macOS, Xcode, Swift, and SDK versions, and the sha256 of the binary without its signature.
With the same versions, these commands rebuild that binary and remove its signature:

```sh
tar -xzf enclave-ca-X.Y.Z.tar.gz
cp "$(enclave-ca-X.Y.Z/scripts/build.sh)" rebuilt
codesign -f -s - -i enclave-ca rebuilt
codesign --remove-signature rebuilt
shasum -a 256 rebuilt
```

The printed sha256 matches `unsigned binary sha256` in `BUILD-INFO.txt`.
The same two `codesign` commands on a copy of the released binary give that sha256 too.
A different Xcode or Swift version can produce a different binary from the same source.

The source tarball is `git archive` of the tagged commit, so these two commands print the same sha256 in a checkout that has the tag:

```sh
gzip -dc enclave-ca-X.Y.Z.tar.gz | shasum -a 256
git -c tar.umask=0002 archive --prefix=enclave-ca-X.Y.Z/ vX.Y.Z | shasum -a 256
```
