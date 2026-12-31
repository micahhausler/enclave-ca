# Design and threat model

This doc covers how `enclave-ca` holds each key, what TPM attestation proves, why it exists instead of an existing tool, and what each failure costs.

## Goal

A personal root CA whose key can't be copied, where every signature needs a person present, built from as little code as possible that you have to trust.

## How the key is held

`init` creates an ML-DSA-65 key with CryptoKit's [`SecureEnclave.MLDSA65.PrivateKey`](https://developer.apple.com/documentation/cryptokit/secureenclave).
Its access control is `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` with `[.privateKeyUsage, .userPresence]`.

- The key is generated inside the enclave and never leaves it.
- `ca.key` holds `dataRepresentation`, a blob wrapped by this device's enclave. No other device can use it.
- No keychain item is created, so the binary needs no entitlements and no Developer ID signature; an ad-hoc signed build works.
- Each `sign` loads the key with a fresh `LAContext`, so each signature prompts. One approval never covers a second signature.
- The Touch ID prompt text names the CN and validity being signed.

### `.userPresence` vs biometry

`.userPresence` accepts Touch ID or the login password.
It survives adding or removing fingerprints and works with the lid closed.
In exchange, someone holding the unlocked Mac and your login password can sign.

`.biometryAny` would require a finger, with no password fallback.
`.biometryCurrentSet` additionally destroys the key whenever the set of enrolled fingers changes.

The access control is fixed when the key is created.

## Key algorithms

| Key | Algorithm |
| --- | --- |
| Root, and Mac client keys | ML-DSA-65, in the Secure Enclave |
| Other client keys | ML-DSA-65 or ML-DSA-87 (recommended), P-384, or P-521 |
| TPM endorsement, attestation, and attested client keys | P-384 |

ML-DSA is the post-quantum signature algorithm in FIPS 204.
P-384 and P-521 are for hardware without ML-DSA, and are discouraged elsewhere because they aren't post-quantum.

A leaf can use a different algorithm from the root.
The root's algorithm decides how hard it is to forge any certificate, and a leaf's decides how hard it is to impersonate that one client.

CryptoKit's enclave ML-DSA returns an empty signature and no error when its input isn't `Data` (seen on macOS 27.2).
`enclave-ca` always passes `Data`, and verifies each signature before using it.

## Mac client keys

`client-key` creates a second kind of enclave key, for a Mac's own Roles Anywhere credentials.
Like the CA key, it is non-exportable and bound to this Mac.
Never use a client key as a CA key.

### Access modes

`client-key --access MODE` picks what each use of the key needs, and the choice is fixed when the key is created.

- `none` (the default) needs nothing.
- `user-presence` needs Touch ID or the login password.
- `passcode` needs the login password.

A `none` key is the macOS equivalent of a password-less TPM key.
Any process running as you can use it without a prompt, including launchd jobs while the screen is locked, once the Mac has been unlocked after boot.

`user-presence` uses the same access control as the CA key, and `passcode` drops Touch ID.
With either, every CreateSession signature needs a person, so malware running as you can't get credentials silently, and nothing unattended can use the key.
The prompt names the role, and it appears on the screen of your logged-in, unlocked session, wherever the command started.

In code, every mode uses `[.privateKeyUsage]`, and `user-presence` and `passcode` add `.userPresence` and `.devicePasscode`.
`none` uses `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, and the other two modes use `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.

### Credential cache

`credential-process --cache` stores the returned credentials as a generic password in the login keychain.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="img/credential-cache-dark@2x.png">
  <img alt="On the Mac, the AWS CLI runs credential_process, which starts enclave-ca credential-process --cache. It looks up the login keychain. If the entry is fresh, with more than 10 minutes left, the cached credentials go to the AWS CLI with no prompt. On a miss or a stale entry, the Secure Enclave signs CreateSession with the client key, prompting unless the key's access is none; IAM Roles Anywhere, outside the Mac, receives rolesanywhere:CreateSession and returns temporary AWS credentials; enclave-ca writes the entry to the keychain, reused until 10 minutes before Expiration, and returns the fresh credentials to the AWS CLI." src="img/credential-cache@2x.png" width="1110">
</picture>

- **Key:** service `enclave-ca credential-process`, and an account that is the SHA-256 of every input: the key blob, the certificate, the trust anchor, Roles Anywhere profile, and role ARNs, the duration, and the session name.
- **Lifetime:** reused until 10 minutes before `Expiration`, botocore's mandatory refresh window.
- **Protection:** the login keychain is encrypted with the login password and never synced. Its access list names the binary that wrote the entry, so another program reading it gets a keychain prompt.
- **Failures:** a cache read or write failure is reported on stderr and falls back to a fresh CreateSession.

The cache uses the login keychain because the data-protection keychain, which would allow `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, needs a `keychain-access-groups` entitlement and fails with `-34018` for an ad-hoc signed build.

For the life of a fresh entry, any process running as you can get the same credentials by running `enclave-ca credential-process --cache`.
The cache trades a prompt per command for a prompt per session.
Caching is off by default, because an unattended key gains nothing from it and the cache adds stored secrets.

### CreateSession signing

`credential-process` replaces `aws_signing_helper` on the Mac, which can't use CryptoKit enclave keys.
It builds the [CreateSession](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/authentication-create-session.html) request exactly as the helper's [`signer.go`](https://github.com/aws/rolesanywhere-credential-helper/blob/main/aws_signing_helper/signer.go) does:

- signed headers `content-type;host;x-amz-date;x-amz-x509`
- scope `<date>/<region>/rolesanywhere/aws4_request`, with the region from the trust anchor ARN
- the leaf's serial in decimal as the credential
- algorithm `AWS4-X509-MLDSA`, with a hex ML-DSA signature over the string to sign

It accepts trust anchor ARNs in the `aws` and `aws-us-gov` partitions, with a region of lowercase letters, digits, and hyphens.
It refuses to run if the certificate's public key doesn't match the key blob.
It refuses to sign, and doesn't prompt, when the certificate has expired or isn't valid yet.
With `--cache`, credentials that are still fresh are returned even if the certificate has expired since.

This works against the live AWS endpoint with ML-DSA-65 root and client keys, and the AWS CLI can use the credentials through `credential_process`.
A role that isn't on the Roles Anywhere profile gets HTTP 403 and exit status 1.

## TPM attestation

`sign --tpm-enrollment --tpm-attestation` refuses to sign unless the host's TPM attests that the CSR's key was generated inside it and can never leave it, and then adds `OU=tpm-ek-pinned` to the leaf.
It proves the key is non-exportable and lives in the TPM whose EK you enrolled.
It does not prove the TPM is genuine hardware, because the EK certificate's chain to the manufacturer isn't checked.
Enrollment requires a secure channel, because the EK certificate it copies off the host is the one thing it takes on trust.
[TPM attestation](tpm-attestation.md) covers the TPM mechanics, every check, and those limits.

## Why not other tools

Checked on 2026-11-14:

| Tool | Problem |
|---|---|
| bash + `openssl` / `security` / `sc_auth` | None can sign an X.509 certificate with a Secure Enclave key. `sc_auth create-ctk-identity` makes an enclave key with a self-signed cert, but you can't set extensions or sign CSRs. |
| `cfssl` | Signs with a key file; no Secure Enclave or PKCS#11. |
| 1Password | No X.509 signing (its agent only produces SSH signatures, and it has no PKCS#11). Using it means exporting the key into `openssl` on every signature. |
| `step` + `step-kms-plugin` (`mackms:`) | `mackms` keeps enclave keys in the data-protection keychain, which needs a `keychain-access-groups` entitlement. The released binaries are ad-hoc signed and fail with `-34018` (`errSecMissingEntitlement`); the README says enclave support is for "signed binaries" only. Its options are no user check at all (`se=true`) or `BiometryCurrentSet` (`bio=true`). The plugin release ships only a checksum file, with no signature or attestation. |

What you have to trust here: Apple's CryptoKit and Security frameworks, Apple's `swift-certificates`/`swift-asn1`/`swift-crypto`, and about 1,500 lines in `Sources/`.
Independent checks: `openssl verify` (OpenSSL 3.5 or later) on every issued cert, and AWS itself on first use.

## Failure modes

| Event | Effect | Response |
|---|---|---|
| Mac erased, restored, replaced, or enclave reset | Key gone; no new signatures. Existing leaves keep working until they expire. | Add a new root to the trust anchor, re-sign the existing CSRs, remove the old root. |
| Mac stolen, locked | Key unusable without unlocking and passing user presence. | Disable the trust anchor anyway. |
| Mac stolen with login password known | Attacker can sign (`.userPresence` accepts the password). | Disable the trust anchor; rotate the root. |
| Malware running as you | Can ask for signatures, each needing your approval; can't extract the key. An unexpected prompt for `enclave-ca` is the warning sign. | Deny, investigate, rotate if in doubt. |
| `ca.key` blob copied off the Mac | Useless without this Mac's enclave. | None needed. |
| Malware running as you, with a prompting client key and `--cache` | Can read fresh cached credentials through `enclave-ca` without a prompt, until they expire. | Keep `--duration-seconds` short; drop `--cache` where a prompt per command is acceptable. |

There is deliberately no backup.
With one root and few leaves, losing the key means a new root and a short recovery, and the remaining validity of existing leaves is the time you have to do it.
Renew leaves early so that time stays long.

## Issued certificates

Root: ML-DSA-65, `CA:TRUE, pathlen:0` (critical), `keyCertSign, cRLSign` (critical), SKI, random 160-bit serial.

Leaf: signed with ML-DSA-65, for the CSR's public key, with every other field set by the CA (subject `CN=<name>`, or `OU=tpm-ek-pinned, CN=<name>` when TPM-attested):
`CA:FALSE` (critical), `digitalSignature` (critical), `clientAuth`, SKI, AKI, random serial.
Requested extensions in the CSR are ignored.
The CSR's key is ML-DSA-65 or ML-DSA-87 (recommended), or P-384 or P-521 for hardware without ML-DSA, such as a TPM.
`sign` refuses a CSR with any other key, whose self-signature doesn't verify, whose subject isn't exactly `CN=<name>`, or that would outlive the root.
It also refuses a `--ca-cert` that isn't a CA certificate.

These meet the [Roles Anywhere certificate requirements](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/trust-model.html).

## CSR compatibility

tpm2-openssl 1.3.0 writes the CSR's outer signature algorithm as `ecdsa-with-SHA256` followed by an explicit `NULL`, which RFC 5758 §3.2 forbids and swift-certificates rejects.
`parseCSR` drops that one `NULL` and changes nothing else.
That field is outside the signed `certificationRequestInfo`, so the CSR's self-signature is still verified exactly as before.

## Not implemented

CRLs: with one leaf, replacing the root in the trust anchor revokes everything at once.
Intermediates: the root is `pathlen:0`.
