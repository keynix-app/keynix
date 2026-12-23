<p align="center">
  <img src="internal/fyneui/assets/icon.png" width="96" alt="Keynix logo">
</p>

<h1 align="center">Keynix</h1>

<p align="center">
  <b>Secure Key &amp; Encryption Manager</b><br>
  Pure-Go desktop app + CLI for OpenPGP files, keyrings and an encrypted local vault.<br>
  <sub>Copyright © 2026 CanhDX · <a href="LICENSE">GPL-3.0</a></sub>
</p>

<p align="center">
  <b>English</b> · <a href="README.vi.md">Tiếng Việt</a>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: GPL-3.0" src="https://img.shields.io/badge/license-GPL--3.0-blue"></a>
  <img alt="Go" src="https://img.shields.io/badge/go-1.26-00ADD8">
  <img alt="Version" src="https://img.shields.io/github/v/release/keynix-app/keynix?label=version&color=informational">
  <img alt="Platforms" src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey">
</p>

---

Keynix is written in Go with a [Fyne v2](https://fyne.io) UI. It keeps your OpenPGP keys, cloud tokens and working files inside a
single encrypted vault (`~/.keynix/vault.enc`) and can optionally require a FIDO2 security key
(YubiKey, SoloKey, …) to open it.

- **Website / docs:** https://keynix-app.github.io/keynix/
- **Technical spec & Operations:** [`docs/SPEC.md`](docs/SPEC.md) · [`docs/OPERATIONS.md`](docs/OPERATIONS.md) · [`SECURITY.md`](SECURITY.md)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/keyring-vi-dark.png">
    <img src="docs/assets/screens/keyring-en-light.png" width="860" alt="Keynix keyring">
  </picture>
</p>

<details>
<summary>More screenshots (Unlock, FIDO2 2FA, Shared NFS &amp; Stealth, Notepad, Settings)</summary>
<br>
<table>
  <tr>
    <td><img src="docs/assets/screens/shared-nfs-en-light.png" alt="Shared NFS Read-Only &amp; Stealth Share"><br><sub><b>Shared NFS (RO) &amp; Stealth Share</b></sub></td>
    <td><img src="docs/assets/screens/settings-recovery-vi-light.png" alt="Settings &amp; Recovery Key"><br><sub><b>Security &amp; Vault Recovery Key</b></sub></td>
  </tr>
  <tr>
    <td><img src="docs/assets/screens/gate-unlock-vi-light.png" alt="Unlock screen"><br><sub><b>Unlock / New Vault</b></sub></td>
    <td><img src="docs/assets/screens/gate-fido2-vi-light.png" alt="FIDO2 2FA unlock"><br><sub><b>FIDO2 Hardware 2FA</b></sub></td>
  </tr>
  <tr>
    <td><img src="docs/assets/screens/notepad-en-light.png" alt="Encrypted Notepad"><br><sub><b>Encrypted Notepad</b></sub></td>
    <td><img src="docs/assets/screens/settings-en-light.png" alt="Settings &amp; Security"><br><sub><b>Settings</b></sub></td>
  </tr>
</table>
</details>

## Zero-Server Two-Sided Sharing Architecture

<p align="center">
  <img src="docs/assets/zero-server-star.svg" width="880" alt="Keynix Zero-Server Star Network across Google Drive, OneDrive and Read-Only NFS">
</p>

## Features

| Area | What you get |
|---|---|
| **OpenPGP** | Generate Ed25519/Curve25519 (default), RSA-2048 or RSA-4096 keys; import/export armored keys; streaming encrypt, decrypt, and detached sign/verify; cleartext signatures; passphrase encryption; rejects revoked, expired, or `never`-trust keys by default. Built on [`ProtonMail/go-crypto`](https://github.com/ProtonMail/go-crypto). |
| **Encrypted vault** | Keyring, audit history, settings and cloud tokens in one file, encrypted with AES-256-GCM (header-bound AAD) + Argon2id (t=3, m=64 MiB, p=4). Writes are atomic (`0600`). Locks after 10 idle minutes by default. |
| **Hardware 2FA & Recovery** | Optional FIDO2 `hmac-secret` second factor mixed via HKDF-SHA256, plus opt-in one-time 160-bit **Recovery Key** (`KNX-XXXX-…`) for both FIDO2 and password-only vaults (DEK-rotated on recovery, can be rotated/disabled in Settings). |
| **Cloud (Google Drive, OneDrive, Dropbox)** | Loopback OAuth2 + PKCE across Google Drive (`drive.file` / `drive.readonly` / `drive`), OneDrive / SharePoint (MS Graph chunked upload & `Shared with me`), and Dropbox. Supports subfolder browsing, `Shared with me`, targeted email sharing & permission revocation, and SHA-256 **Conflict Detection** before `Encrypt Back`. |
| **Shared NFS / SMB (RO) & Stealth Mode** | Mount allowlisted external shared directories outside `$HOME` while preserving `Lstat` / `EvalSymlinks` safety; auto-detects `READ-ONLY (RO)` mounts, auto-refreshes incoming files via an NFS-safe folder watcher, and redirects decryption cleanly to `LocalInboxDir`; auto-discovers partner `.pub.asc` / `_TEAM_KEYS` with fingerprint review; optional **Stealth Share** (`<uuid>.knx` + `_keynix_index.pgp`) conceals real filenames & verifies SHA-256 across Drive, OneDrive, and NFS. |
| **Share links** | Fetch encrypted files from Google Drive, OneDrive / SharePoint (`1drv.ms`, `sharepoint.com`), Dropbox, GitHub, or HTTPS URLs (private networks blocked); when OAuth-connected, streams Drive/OneDrive links up to 512 MB and opens shared folders directly. |
| **Safe output** | File names embedded by the sender or a server are reduced to a bare name, and decrypted output never overwrites an existing file. Decompression is capped at 512 MB. |
| **Workspace** | File explorer, inspector panel, monitored (decrypted-in-memory) items with dirty tracking, encrypted notepad, passphrase cache (default 15 min) and clipboard auto-clear (default 45 s). |
| **Key discovery** | After unlock, Keynix looks for keys already on the computer (GnuPG keyrings and `.asc/.gpg/.pgp/.key/.pub` files in your home folder) on Linux, macOS and Windows, and asks before importing. GnuPG secret keys are exported only after you confirm, through gpg's own passphrase prompt. |
| **Updates** | Shows the version and checks GitHub Releases once a day (can be turned off in Settings). It never downloads or installs anything by itself. |
| **Languages** | The desktop app, CLI, website and docs are in English and Vietnamese. The language follows the system locale and can be changed in Settings (app) or with `KEYNIX_LANG` (CLI). |
| **UI** | Light/dark/system theme, embedded fonts and icon. |
| **CLI** | Every core operation is scriptable — see below. |

## Install

### Debian / Ubuntu

```bash
make deb
sudo dpkg -i dist/keynix_*_amd64.deb
```

The package installs `/usr/bin/keynix`, a `.desktop` entry, the icon, and udev rules
(`70-keynix-fido.rules`) so FIDO2 keys work without root.

### From source

Requirements: Go 1.26+, a C compiler (cgo, for Fyne) and the usual Fyne system packages
(`libgl1-mesa-dev`, `xorg-dev` or `libwayland-dev libxkbcommon-dev`). See the
[Fyne prerequisites](https://docs.fyne.io/started/).

```bash
git clone https://github.com/keynix-app/keynix.git
cd keynix
make test             # go vet + unit tests
make build            # bin/keynix (Wayland build tag)
make linux-x11        # bin/keynix for X11
make install-desktop  # icon + .desktop under ~/.local/share
```

### Cross-platform

```bash
make windows          # needs mingw-w64 or fyne-cross
make darwin-amd64     # on macOS, or osxcross / fyne-cross
make darwin-arm64
make fyne-cross-all   # Linux, Windows, macOS via Docker
```

Run `make help` for every target.

## Usage

### Desktop

```bash
keynix          # or: keynix gui
```

On first launch you set a Master Password (min. 16 characters; a long passphrase is strongly
recommended). To protect the vault with a FIDO2 security key from the start, tick **Add a Security
Key (FIDO2)** on that screen; you can also enable it later under **Settings → FIDO2 2FA**. Write the
Recovery Key down when it is shown, it is displayed only once.

### CLI

```text
keynix keys                            List keys in encrypted vault
keynix keygen --name N --email E       Generate new OpenPGP key pair
keynix import <file.asc>               Import public/private key file
keynix encrypt --in F --to email/id    Encrypt file (or --symmetric --pass P)
keynix decrypt --in F [--pass P]       Decrypt file
keynix sign --in F --key ID [--pass P] Create detached signature (.sig.asc)
keynix verify --in F --sig S           Verify detached signature
keynix fetch-link --url URL [--out F]  Fetch file from Google Drive / Dropbox / URL
keynix recover --code C                Recover vault if FIDO2 key or password is lost
keynix recovery-key [--disable]        Create/rotate or disable Vault Recovery Key
keynix version                         Show version
keynix check-update                    Check GitHub for a newer release
```

`--to` must match a Key ID, fingerprint or e-mail exactly; an unknown or ambiguous recipient is an
error. Without `--out`, output files are never overwritten: an existing name gets a ` (1)` suffix.

| Variable | Purpose |
|---|---|
| `KEYNIX_VAULT_PASS` | Master password for non-interactive scripts |
| `KEYNIX_FIDO2_PIN` | FIDO2 PIN for non-interactive scripts |
| `KEYNIX_LANG` | `vi` or `en`; defaults to `LANG` |

> Passing secrets through environment variables or `--pass` exposes them to other processes and
> to shell history. Prefer the interactive prompt on shared machines.

## Project layout

```text
cmd/keynix/          CLI entry point; launches the GUI when no subcommand is given
internal/app/        Shared application use-cases (streaming encrypt/decrypt, stealth share, conflict guard)
internal/pgp/        OpenPGP operations (keygen, streaming encrypt/decrypt, sign/verify, trust evaluation)
internal/vault/      Encrypted vault: Argon2id, AES-256-GCM, key/recovery slots, passphrase cache
internal/hwkey/      FIDO2 hmac-secret enrollment/derivation, recovery keys
internal/cloud/      Storage backend registry (Google Drive, OneDrive, Dropbox), OAuth, NFS/link fetcher
internal/fsutil/     Safe file names, non-overwriting and atomic writes
internal/i18n/       Language detection and translated error messages
internal/keyscan/    Finds keys already on the computer (GnuPG, key files)
internal/update/     GitHub release check
internal/version/    Build version
internal/fyneui/     Fyne desktop UI (explorer, inspector, keyring, notepad, theme)
packaging/linux/     .desktop entry and udev rules
docs/                GitHub Pages site, SPEC.md and OPERATIONS.md
SECURITY.md          Vulnerability disclosure and Cosign/SHA-256 release verification
```

## Security

Keynix has **not** been independently audited. Releases are verified in CI (`go vet`, `-race`, fuzzing, `govulncheck`, `staticcheck`, `gitleaks`, `CodeQL`) and signed with Sigstore Cosign (`checksums.txt.sig`). Keep offline backups of your private keys and the Recovery Key. See [`docs/SPEC.md`](docs/SPEC.md#7-security-model), [`docs/OPERATIONS.md`](docs/OPERATIONS.md), and [`SECURITY.md`](SECURITY.md).

## License

Copyright © 2026 CanhDX.

Keynix is free software under the [GNU GPL v3](LICENSE): you may use, study, modify and share it, as long as derivatives stay open under the same license. It comes with no warranty.
