# enclave-ca

*A personal certificate authority for AWS IAM Roles Anywhere, with its root key in a Mac's Secure Enclave.*

A server or laptop outside AWS usually calls AWS with a static access key, which works for anyone who copies the credential until someone revokes it.
[IAM Roles Anywhere](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/introduction.html) replaces static AWS credentials with a certificate, which a machine can use to get temporary credentials.
This only improves the security posture if the private keys are protected and not exportable.
If a client's key is an ordinary file on disk, anyone who copies it can use it until the certificate expires.
If the certificate authority's (CA's) root key is a file on disk too, anyone who copies that can issue a certificate for any identity.

`enclave-ca` creates a root certificate authority key inside a macOS machine's [Secure Enclave](https://support.apple.com/guide/security/the-secure-enclave-sec59b0b31ff/web), a separate processor in a Mac that can sign with a key but cannot export the key.
Every certificate the CA signs needs your approval, with Touch ID or the login password.
It can also create a client certificate's key in a Mac's Secure Enclave, and for Linux clients can require proof that the key resides in the host's TPM.

Features include:

- **A macOS prompt for every certificate.** The prompt names the machine and how long the certificate lasts, and one approval never covers a second signature.
- **Optional proof of where a Linux key lives.** The CA can check that a host's key can't leave its TPM, and an AWS role can require that check.
- **Post-quantum signatures.** The root and Mac client keys use ML-DSA-65.
- **Small trust footprint.** It is one Swift binary that adds only Apple's certificate libraries, and releases are signed, notarized, and [reproducible from source](docs/releases.md#reproducible-build).

## How it works

One Mac, the CA Mac, holds the root key and signs client certificates, or leaf certificates, for each Mac or Linux host that needs AWS access.
AWS needs only the public root certificate, registered as a [trust anchor](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/introduction.html), which tells IAM Roles Anywhere to accept leaf certificates signed by the root.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/overview-dark@2x.png">
  <img alt="The CA Mac holds the root key in its Secure Enclave and registers ca.crt in the AWS account once, as a trust anchor. A Linux host, server01, with its key in its TPM, and a Mac client, with its key in its Secure Enclave, each send a CSR to the CA Mac and get a leaf certificate back. Each client then signs a CreateSession request to IAM Roles Anywhere, which checks that the leaf chains to the trust anchor, checks the role's trust policy, and returns temporary AWS credentials." src="docs/img/overview@2x.png" width="920">
</picture>

The CA Mac is needed only to issue and renew leaves.
Day to day, each client gets its own credentials through the AWS CLI and SDKs' [`credential_process`](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sourcing-external.html) setting.
A client can be a Mac, which runs `enclave-ca credential-process`, or a Linux host, where it runs AWS's `aws_signing_helper`.

## Requirements

- An Apple silicon Mac with macOS 26 or later, for the CA and for each Mac client
- [Homebrew](https://brew.sh) for installation
- For AWS access, the AWS CLI or SDK and credentials that can manage IAM roles and Roles Anywhere
- For a Linux client, a TPM 2.0 and SSH access to the host

## Install

On the CA Mac and each Mac client:

```sh
brew tap micahhausler/enclave-ca https://github.com/micahhausler/enclave-ca
brew trust micahhausler/enclave-ca
brew install --cask enclave-ca
```

## Quick start

These steps create a CA and issue a certificate to the same Mac.
They don't need an AWS account.

1. Create the root key and certificate:

   ```sh
   mkdir -p ~/.aws/rolesanywhere && cd ~/.aws/rolesanywhere
   enclave-ca init --key ca.key --cert ca.crt --cn "Home Root CA"
   ```

2. Create a client key and its certificate signing request (CSR):

   ```sh
   enclave-ca client-key --key my-mac.key --csr my-mac.csr --cn my-mac --access user-presence
   ```

3. Sign the certificate:

   ```sh
   enclave-ca sign --key ca.key --ca-cert ca.crt --csr my-mac.csr --cn my-mac --out my-mac.crt
   ```

In each step, macOS asks once for Touch ID or the login password.
The private keys never leave the Secure Enclave.
Each `.key` file is an encrypted blob that only this Mac's enclave can use, so a copy is useless on another machine.
Keep the CSR for renewal.

## AWS setup

The [Roles Anywhere walkthrough](docs/roles-anywhere.md) has the AWS commands.
From the quick start, with `CLIENT=my-mac`:

1. [Register `ca.crt` as a trust anchor](docs/roles-anywhere.md#1-root-ca-and-trust-anchor-one-time-on-the-ca-mac), once, skipping `init`.
2. [Create a role and a Roles Anywhere profile](docs/roles-anywhere.md#3-role-and-roles-anywhere-profile-per-client-on-the-ca-mac) for the client.
3. Add a profile to `~/.aws/config`, with absolute paths and the three ARNs from the steps above:

   ```ini
   [profile my-mac]
   region = us-west-2
   credential_process = /opt/homebrew/bin/enclave-ca credential-process --key /Users/YOU/.aws/rolesanywhere/my-mac.key --certificate /Users/YOU/.aws/rolesanywhere/my-mac.crt --trust-anchor-arn TRUST_ANCHOR_ARN --profile-arn PROFILE_ARN --role-arn ROLE_ARN --cache
   ```

4. Check it:

   ```sh
   aws sts get-caller-identity --profile my-mac
   ```

## Common tasks

### Linux clients

A Linux host makes its key in its TPM, where `aws_signing_helper` can use it directly, and the CA Mac signs its CSR the same way.
The walkthrough documentation covers [the host's key and certificate](docs/roles-anywhere.md#linux-host) and [its AWS config](docs/roles-anywhere.md#linux-host-1).

With the optional [TPM attestation](docs/tpm-attestation.md), `sign` refuses a host whose TPM can't vouch for the key.

### Mac client prompts

`enclave-ca client-key --access` sets what each use of a Mac's client key needs, and it can't be changed later.

| `--access` | Each use needs |
| --- | --- |
| `none` (default) | Nothing, for unattended jobs |
| `user-presence` | Touch ID or the login password |
| `passcode` | The login password |

The AWS CLI asks for credentials on every command, so a key that needs approval prompts every time.
With `--cache`, `credential-process` keeps the temporary AWS credentials in the login keychain, which cuts that to about one prompt per IAM role session.

### Renewal

A leaf lasts one year by default, and the root ten years.
Running `sign` again on the same leaf CSR [renews a leaf](docs/roles-anywhere.md#renewal-yearly), with no AWS changes.

### Cutting off a client

This CA does not create an issuance log or support creating a revocation list.
[Disabling the client's Roles Anywhere profile](docs/roles-anywhere.md#emergency-stop-client-stolen-or-compromised), or denying its name in a role's trust policy, revokes access for a client.

### Recovery

By design the root key has no backup.
If the CA Mac is lost, existing leaves work until they expire, and [recovery](docs/roles-anywhere.md#recovery-ca-key-lost-or-root-rotation-or-revoking-a-leaf) means adding a new root to the trust anchor and re-signing each client's CSR.

## Commands

| Command | What it does |
| --- | --- |
| `init` | Creates the root key and certificate |
| `sign` | Signs a client certificate from a CSR |
| `client-key` | Creates a Mac client key and its CSR |
| `credential-process` | Prints AWS credentials for a Mac client key |
| `tpm-challenge`, `tpm-enroll` | Enroll a Linux host's TPM for attestation |

`enclave-ca --help` lists every flag.

## Security

- **The login password can approve a signature.** Someone with your unlocked Mac and its password can sign certificates.
- **A `none` key works for any process running as you**, and so do cached credentials until they expire.
- **TPM attestation depends on a trusted enrollment.** Enrollment decides which TPM the CA accepts, so it runs over a secure channel, such as SSH with a verified host key.
- **The only network request is to AWS.** `credential-process` calls Roles Anywhere, and every other command works offline.

[docs/design.md](docs/design.md) covers the threat model, what each failure costs, and other tools.
Report a vulnerability privately through the repository's Security tab.

## Comparison with AWS Private CA

[AWS Private CA](https://aws.amazon.com/private-ca/pricing/) can also hold a root key with IAM Roles Anywhere.
A general-purpose CA costs $400 a month plus up to $0.75 per certificate.
A short-lived CA costs $50 a month plus $0.058 per certificate, and its certificates last at most 7 days, so every client needs automated renewal.
`enclave-ca` works best for a few personal machines, with certificates that last a year and are renewed by hand.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) covers building, testing, and sending changes.

## License

enclave-ca is licensed under the [Apache License 2.0](LICENSE).
