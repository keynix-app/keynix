# Security Policy

## Supported Versions

Keynix is currently in active pre-release development. Security fixes are applied on the default branch and shipped in tagged `v2.x` releases.

| Version | Supported |
|---|---|
| Latest tagged release (`v2.x`) | Yes |
| Older pre-release tags | Upgrade to latest |

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Please report suspected cryptographic, vault, FIDO2, OAuth, or file-handling vulnerabilities privately through **GitHub Security Advisories** on `keynix-app/keynix` (Security -> Advisories -> New draft security advisory).

Please include:
- A clear description of the affected component (Vault, OpenPGP, FIDO2, Cloud/OAuth, Workspace UI, or CLI)
- Steps to reproduce or a minimal proof of concept
- Affected version/commit (`keynix version`) and operating system

We aim to acknowledge reports within **72 hours** and provide an initial triage assessment within **7 days**.

## Security Architecture & Scope

Keynix protects:
- **Vault at rest (`~/.keynix/vault.enc`)**: AES-256-GCM authenticated encryption with envelope AAD binding (`version`, `kdf`, key slots), Argon2id (`t=3`, `m=64 MiB`, `p=4`) KEK derivation, optional FIDO2 `hmac-secret` two-factor wrapping (`HKDF-SHA256`), and one-time Recovery Key unlock that rotates the DEK.
- **Filesystem & Archive Safety**: Filename sanitization, `O_EXCL` collision-free outputs, `0600`/`0700` permissions, atomic `fsync` + rename writes, symlink rejection (`Lstat`), Zip-Slip path sanitization, and a 512 MB payload/decompression cap.
- **Network & OAuth**: Loopback PKCE (RFC 8252) on ephemeral `127.0.0.1` ports, optional narrow Google Drive `drive.file` scope, automatic `RefreshToken` rotation persisted in the encrypted vault, and SSRF IP/redirect validation for `fetch-link`.

Out of scope / residual risks (documented in [docs/SPEC.md](docs/SPEC.md)):
- Malware, root/admin attackers, or keyloggers running on the host while the vault is unlocked
- Physical memory forensics capturing transient plaintext or Go GC-retained copies before lock/exit
- Secrets passed directly on the command line (`--pass`) or via environment variables

## Verifying Releases

Every GitHub Release publishes:
- Binary installers and archives for Linux, macOS, and Windows
- A CycloneDX JSON Software Bill of Materials (`*-sbom.cdx.json`)
- A SHA-256 manifest (`checksums.txt`) signed keyless via Sigstore Cosign (`checksums.txt.sig`, `checksums.txt.pem`)

Verify downloads before installing:

```bash
cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature checksums.txt.sig \
  --certificate-identity-regexp "^https://github\.com/keynix-app/keynix/\.github/workflows/release\.yml@refs/tags/v.*$" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  checksums.txt
sha256sum -c checksums.txt --ignore-missing
```

All releases are gated in CI by `go vet`, `go test -race`, fuzz smoke tests, `staticcheck`, and `govulncheck`. No independent third-party security audit has been completed yet.
