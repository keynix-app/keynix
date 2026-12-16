# Keynix — Operations & Troubleshooting Runbook

## 1. Vault Storage, Backup & Restore

Keynix stores all sensitive state (OpenPGP keyring, OAuth tokens, monitored items, history, settings) in a single encrypted file:

- **Vault path:** `~/.keynix/vault.enc` (Linux/macOS) or `%USERPROFILE%\.keynix\vault.enc` (Windows)
- **Single-instance lock:** `~/.keynix/keynix.lock` prevents two Keynix windows from overwriting each other's in-memory state.
- **Atomic writes:** Every save writes a temporary file in `~/.keynix/`, fsyncs it, atomically renames over `vault.enc`, and fsyncs the directory.

### Backing up the Vault
1. Close or lock Keynix so no write is in progress.
2. Copy `~/.keynix/vault.enc` to offline/redundant backup media (e.g., encrypted USB or secondary storage).
3. If FIDO2 2FA is enabled, also store your one-time Recovery Key (`KNX-XXXX-...`) separately in a physical safe or password manager.

### Restoring the Vault
1. Close Keynix (`ps` / Task Manager check that no `keynix` process holds `keynix.lock`).
2. Restore `vault.enc` into `~/.keynix/vault.enc` and verify permissions (`chmod 700 ~/.keynix && chmod 600 ~/.keynix/vault.enc` on Linux/macOS).
3. Launch Keynix and unlock with your Master Password (and FIDO2 key if enabled).

---

## 2. FIDO2 Hardware 2FA & Recovery

### Forgotten Master Password or Lost FIDO2 Security Key
Use your one-time Recovery Key via GUI (**Forgot password / Recover?** on the unlock gate) or CLI:

```bash
keynix recover --code KNX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX
```

To create, rotate, or remove a Recovery Key in advance (supported on both password-only vaults and FIDO2 vaults):
- **GUI:** **Settings → Security → Vault Recovery Key** (or opt in during Vault Creation)
- **CLI:** `keynix recovery-key` (or `keynix recovery-key --disable` on password-only vaults)

> Never store the plaintext `KNX-...` recovery key inside `~/.keynix/` alongside `vault.enc` or upload it unencrypted to cloud storage.

This operation:
1. Unlocks the vault using the `recoverySlot`,
2. Rotates the Data Encryption Key (DEK) to a fresh random 256-bit key,
3. Removes the old `hardwareSlot` and invalidates the used `recoverySlot` permanently,
4. Sets a new Master Password (`>= 16` characters).

You can then enroll a new FIDO2 security key under **Settings → FIDO2 2FA** (which issues a new Recovery Key).

### Linux USB HID Permissions (FIDO2 Key Not Detected)
The Debian/RPM packages install `packaging/linux/70-keynix-fido.rules` into `/lib/udev/rules.d/`. If running from a standalone binary (`bin/keynix` or `.tar.gz`):

```bash
sudo cp packaging/linux/70-keynix-fido.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules && sudo udevadm trigger
```

Unplug and re-plug your FIDO2 security key.

---

## 3. Air-Gapped & CLI Operations

Core OpenPGP and vault operations require **zero network access**:
- Turn off automatic update checks under **Settings → General → Check for updates automatically** (or ignore `check-update` in CLI).
- Use interactive TTY prompts instead of `--pass` or `KEYNIX_VAULT_PASS` whenever possible so secrets do not appear in shell history or process listings.

### Air-Gapped Shared Mounts (NFS / SMB Read-Only)
- Add external shared folders under **Settings → Sharing & NFS → Mount Shared Folder...** (or `+ Mount Shared Folder...` in the sidebar).
- When decrypting a file on a read-only mount (`READ-ONLY (RO)`), Keynix automatically writes the decrypted output into **Local Decrypt Inbox** (default `~/Downloads/Keynix-Inbox`, configurable under **Settings → Sharing & NFS**).
- If the sender drops `.pub.asc` keys (or `_TEAM_KEYS/*.asc`), Keynix detects them automatically and displays formatted fingerprints for out-of-band verification.
- The active Explorer folder is monitored every 2.5 seconds using metadata fingerprinting (compatible with NFS/SMB mounts where kernel `inotify` events do not fire for remote writes).

Common CLI workflows:
```bash
keynix keygen --name "Alice" --email alice@example.com
keynix encrypt --in report.pdf --to alice@example.com
keynix decrypt --in report.pdf.pgp
keynix sign --in release.tar.gz --key <KEY_ID>
keynix verify --in release.tar.gz --sig release.tar.gz.sig.asc
```

---

## 4. Release Verification

Every tagged GitHub release ships SHA-256 checksums (`checksums.txt`), keyless Sigstore Cosign signature files (`checksums.txt.sig`, `checksums.txt.pem`), and a CycloneDX SBOM (`*-sbom.cdx.json`):

```bash
cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature checksums.txt.sig \
  --certificate-identity-regexp "^https://github\.com/keynix-app/keynix/\.github/workflows/release\.yml@refs/tags/v.*$" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  checksums.txt
sha256sum -c checksums.txt --ignore-missing
```
