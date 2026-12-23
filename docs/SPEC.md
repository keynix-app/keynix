# Keynix — Technical Specification

| | |
|---|---|
| Version | 2.4.x ([Releases](https://github.com/keynix-app/keynix/releases)) |
| App ID | `org.keynix.desktop` |
| Module | `github.com/keynix-app/keynix` |
| Language / UI | Go 1.26, Fyne v2.8 |
| License | GPL-3.0 |
| Status | Pre-release, not independently audited |

## 1. Purpose and scope

Keynix is a desktop OpenPGP manager for people who exchange encrypted files, often through cloud
storage. It ships as a single Go binary that:

1. manages an OpenPGP keyring,
2. encrypts, decrypts, signs and verifies files and text,
3. keeps all sensitive state (keys, tokens, history, settings) in one encrypted vault,
4. optionally requires a FIDO2 security key to open that vault,
5. works with files on the local disk, allowlisted read-only/RW shared mounts (NFS/SMB), Google Drive, OneDrive / SharePoint, Dropbox, or behind a share link, including optional **Stealth Share** (`<uuid>.knx` + `_keynix_index.pgp`) zero-knowledge filename packaging.

Out of scope: email client integration, smart-card (OpenPGP card) private-key operations, key
server synchronisation beyond `keys.openpgp.org`, multi-user or networked vaults.

## 2. Architecture

```text
            ┌──────────────────────────────┐
            │ cmd/keynix  (CLI dispatcher) │
            └──────┬─────────────┬─────────┘
          no args  │             │ subcommand
                   ▼             ▼
         ┌───────────────┐   ┌───────────────┐
         │ internal/     │   │ CLI handlers  │
         │ fyneui        │   │ (main.go)     │
         └──────┬────────┘   └──────┬────────┘
                └────────┬──────────┘
                         ▼
               ┌───────────────────┐
               │ internal/app      │  Shared file/folder use cases
               │ (Service)         │
               └─────────┬─────────┘
                         ▼
               ┌───────────────────┐       ┌────────────────┐
               │ internal/vault    │──────▶│ internal/hwkey │  FIDO2 hmac-secret
               │ (Store)           │       └────────────────┘
               └───┬──────────┬────┘
                   ▼          ▼
         ┌──────────────┐  ┌────────────────┐
         │ internal/pgp │  │ internal/cloud │  Drive, Dropbox, links, VKS
         │ (Provider)   │  └────────────────┘
         └──────────────┘
```

| Package | Responsibility |
|---|---|
| `cmd/keynix` | Entry point. No argument or `gui` starts the Fyne app; otherwise runs a CLI subcommand. |
| `internal/app` | Shared application use cases for both GUI and CLI: recipient resolution, safe key import, streaming file & zipped-folder encryption, streaming decryption with read-only inbox redirect, Stealth Share (`<uuid>.knx` + `_keynix_index.pgp`), and `Encrypt Back` SHA-256 conflict detection. |
| `internal/pgp` | `Provider` abstraction (`OpenPGPProvider`) over `ProtonMail/go-crypto/openpgp`: key generation, revocation certificates, parsing, inspection, certification, streaming encrypt/decrypt (`EncryptStream`, `DecryptStream`), sign/verify, signature trust evaluation, recipient discovery, armor detection. |
| `internal/vault` | `Store`: vault file format, password/hardware/opt-in recovery slots, unlock/lock, atomic persistence, history, settings (`TrustedSharedDirs`, `LocalInboxDir`, `RequireTrustedSigner`), passphrase cache. |
| `internal/hwkey` | FIDO2 device enumeration, `hmac-secret` enrollment and derivation, HKDF combination, recovery-key generation. |
| `internal/cloud` | `StorageBackend` registry (Google Drive, OneDrive/SharePoint via MS Graph, Dropbox), loopback OAuth + PKCE, targeted permission invite/revoke, allowlisted shared mount browsing (`BrowseLocalWithRoots`), share-link normalisation and fetch, `keys.openpgp.org` lookup/upload. |
| `internal/fsutil` | Safe file names for untrusted input, non-overwriting writes (`O_EXCL`), atomic fsync+rename writes. |
| `internal/i18n` | Language detection (vi/en) and translation of backend error messages. |
| `internal/keyscan` | Finds existing keys (GnuPG, key files) on Linux, macOS and Windows. |
| `internal/update` | Checks GitHub Releases for a newer version. |
| `internal/version` | Build version, set by ldflags. |
| `internal/fyneui` | Workspace UI: sidebar, explorer, inspector, keyring tabs, monitored items, notepad, settings, theme, i18n (vi/en). |

## 3. Functional requirements

### 3.1 Vault lifecycle

| ID | Requirement |
|---|---|
| V-1 | On first run, the user sets a Master Password (≥ 16 characters, counted as Unicode characters, rejecting repetitive `< 4` unique-rune / trivial patterns) with a live entropy/strength meter shown across Vault Creation, Recovery, and Password Change dialogs, and an empty vault is created at `~/.keynix/vault.enc`. |
| V-2 | The vault directory is created with mode `0700`, the vault file with `0600`. |
| V-3 | Unlock with the Master Password; if a hardware slot exists, also require a FIDO2 touch (and PIN if set). |
| V-4 | Lock zeroes the in-memory data-encryption key, clears and zeroes the passphrase cache, wipes decrypted vault data and UI view/inspector state, and returns to the unlock gate. |
| V-5 | Change Master Password verifies the current password, then re-wraps the DEK; vault data is not re-encrypted. Not allowed while 2FA is on. |
| V-6 | Every write goes to a temp file in the same directory, is fsynced, renamed over `vault.enc`, and the directory is fsynced. |
| V-7 | Auto-lock: the vault locks after `AutoLockMinutes` without activity (default 10; `-1` = off). Activity = keyboard input, editing, or any vault read/write. Locking also clears clipboard content that Keynix copied. |

### 3.2 Hardware 2FA and recovery

| ID | Requirement |
|---|---|
| H-1 | Enumerate USB HID FIDO2 devices and enroll a credential with the `hmac-secret` extension, RP ID scoped to Keynix. |
| H-1b | 2FA can be chosen when the vault is created. The key is enrolled (touch) before the vault file is written, so a missing key or a cancelled touch creates nothing; the Recovery Key is then shown before the workspace opens. |
| H-2 | Enabling 2FA returns a one-time Recovery Key: 160 random bits, Base32, formatted `KNX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`. |
| H-3 | The Recovery Key is one-time: it unlocks the vault, forces a new Master Password, removes the hardware binding, clears the used `recoverySlot` and rotates the DEK (`keynix recover`). |
| H-4 | Enabling 2FA always re-verifies the current Master Password and is refused if a key is already bound (disable first). |
| H-4b | Disabling 2FA requires the current Master Password **and** a touch on the bound key; it returns to password-only mode and invalidates the old Recovery Key. |
| H-5 | Recovery-key input is case-insensitive; hyphens and spaces are ignored. |

### 3.3 Keyring

| ID | Requirement |
|---|---|
| K-1 | Generate key pairs: Ed25519/Curve25519 (default), RSA-2048, RSA-4096; optional expiry in days; optional passphrase protecting primary and subkeys. Preferred hash SHA-256, cipher AES-256. |
| K-2 | Import armored or binary public/private keys from file, clipboard or `keys.openpgp.org`. Re-importing a key updates it (upsert by key ID) while preserving custom alias, tags, trust, favorite and notes. |
| K-3 | Inspect: fingerprint, algorithm, creation/expiry, subkeys with usage flags, user IDs and certifications, armored export. |
| K-4 | Certify (sign) another public key with a local private key. |
| K-4b | Generate standalone OpenPGP revocation certificates (`.rev.asc`, without leaking unencrypted private keys), apply revocation certificates to public keys, and propagate `Revoked` status across keyring upserts. |
| K-5 | Change a private key's passphrase (preserving alias, tags and ownertrust). |
| K-6 | Export all public keys as a single armored block. |
| K-7 | Match e-mail addresses in pasted text against the keyring to pre-select recipients and list unknown addresses. |
| K-8 | Custom organization: assign a user-defined display name (`alias`) and classification `tags` to any key (displayed across Keyring, Inspector, selectors and search), filter by tag, and sort by default, display name, tag or trust. |
| K-9 | Ownertrust (`ultimate`, `full`, `marginal`, `unknown`, `never`) is displayed as color-coded badges with explanatory descriptions in the Keyring table, Inspector and Key Details dialog. |

### 3.4 Crypto operations

| ID | Requirement |
|---|---|
| C-1 | Encrypt to one or more recipients, optionally "encrypt for me" too; or symmetric with a passphrase. Optional ASCII armor (`.asc`) and Zlib compression (default on). |
| C-2 | Decrypt by reading recipient key IDs from the message and selecting matching private keys; prompt for passphrase when needed. |
| C-3 | Create and verify detached signatures (`.sig.asc`) and cleartext signatures. Verification reports signer, key ID and validity. |
| C-4 | Detect PGP artifact type (message, signature, public key, private key) from content and file name. |
| C-5 | Record the SHA-256 of ciphertext and plaintext for monitored items. |
| C-6 | Output safety: the literal-data file name chosen by the sender, and names from HTTP headers or URLs, are reduced to a bare file name (no directories, `.`/`..`, control or reserved characters). Decrypted, encrypted, signature and fetched files in both GUI and CLI are written with `O_EXCL` (requiring explicit `--force` in CLI `--out` to overwrite atomically); an auto-named existing file gets a ` (n)` suffix. Plaintext and encrypted outputs are written with mode `0600`. Zip packing strips `../` and leading `/` segments to prevent Zip Slip. |
| C-7 | Decompression, plaintext, and folder/batch/CLI encryption inputs are capped at 512 MB per operation (key import at 10 MB); non-regular files (symlinks, FIFOs, devices) are skipped/rejected during encryption, CLI reads and shredding (`Lstat`). |
| C-8 | The literal-data file name embedded when encrypting is the base name only, so local directory paths never reach recipients. |
| C-9 | CLI `--to` matches a key ID, fingerprint or e-mail exactly; unknown or ambiguous entries are errors. |

### 3.5 Workspace (desktop)

| ID | Requirement |
|---|---|
| W-1 | Sidebar: **New Encrypt** CTA; My Files, Recents & Link, one entry per registered cloud backend; Synced Items, Notepad, Keyring. Toolbar: quick search (file, alias, tag, e-mail, key ID), import from clipboard, Inspector, Lock. Switching sidebar tabs automatically closes mismatched Inspector context. |
| W-2 | Explorer lists local or cloud files in List or Grid mode (icon toggle), with clickable path breadcrumbs, permanent per-item checkboxes + Select All (with partial state), double-click folder opening, padlock badges on encrypted files (`.pgp`/`.gpg`/`.asc`), category filter, same-folder default or custom output directory selection, and live in-folder encryption progress. Files dropped on the window are queued; dropped keys are auto-imported. |
| W-3 | Decrypted files become *monitored items* held in the vault (content base64-encoded). Editing marks them dirty; **Encrypt Back to Source** shows the recipient list (and any recipients missing from the keyring) and asks for confirmation, then re-encrypts and writes atomically / uploads to the original location. |
| W-4 | Notepad: write text, encrypt/sign to recipients, decrypt/verify pasted blocks, copy results. |
| W-5 | Clipboard contents copied by Keynix are cleared after `ClipboardClearSeconds` (default 45). |
| W-6 | Key passphrases may be cached in memory as zeroable byte slices for `PassphraseCacheMinutes` (default 15) and are wiped on expiry, manual clear, or lock. |
| W-7 | History log of operations with status; can be cleared. |
| W-8 | Theme: system, light, dark. Language: see §3.7. |

### 3.6 Cloud and links

| ID | Requirement |
|---|---|
| L-1 | Connect Google Drive (`drive.file`, `drive.readonly`, `drive`), OneDrive / SharePoint (`Files.ReadWrite`, `Files.Read.All`, `Files.ReadWrite.All`), and Dropbox with OAuth 2.0 authorization-code + PKCE (S256), using a loopback redirect on an ephemeral `127.0.0.1` port closed after exchange (RFC 8252). Supports subfolder browsing, `Shared with me`, targeted email sharing, and permission revocation. |
| L-2 | Tokens (and refresh tokens) are stored only inside the encrypted vault, under `cloudAuth.accounts[<backend id>]`, and expired access tokens are automatically refreshed via `RefreshToken` and persisted back to the vault. |
| L-3 | Backends implement `List`, `Download`, `Upload`, `Share`; new backends register through `cloud.RegisterBackend`. |
| L-4 | `fetch-link` accepts Google Drive, OneDrive/SharePoint (`1drv.ms`, `onedrive.live.com`, `*.sharepoint.com`), Dropbox, GitHub and plain URLs, allows only `http`/`https`, blocks private/CGNAT/loopback/local IPs across up to 5 HTTP redirects (stripping `Authorization`/`Cookie`), and caps unauthenticated HTTP fetches at 50 MB (or streams via Drive/OneDrive API up to 512 MB when authenticated). |
| L-5 | Public-key lookup by e-mail, fingerprint or key ID, and upload, via `keys.openpgp.org` VKS API (responses capped at 2 MB for lookup, 1 MB for upload). |

### 3.6b Key discovery and updates

| ID | Requirement |
|----|-------------|
| D-1 | After unlock (once per session, unless "Don't ask on startup" is set) Keynix scans in the background: every GnuPG install found (PATH, Homebrew/GPG Suite/MacPorts on macOS, Gpg4win/Git on Windows) and key files (`.asc .gpg .pgp .key .pub .sec`, ≤ 1 MiB) up to 3 folders deep in the home folder, skipping hidden and app-data folders. Budget: 8 s, 60 000 entries. |
| D-2 | Only keys not already in the vault (or known only as public while a secret exists) are offered, in a checklist. Nothing is imported without confirmation. |
| D-3 | GnuPG secret keys are exported only after confirmation, with `gpg --export-secret-keys <fingerprint>`; gpg's pinentry asks for the passphrase and the key keeps it. If export fails, only the public key is imported and the reason is shown. |
| U-1 | The version is set at build time (`-X internal/version.Version`) from the git tag, and shown in Settings, on the unlock screen and by `keynix version`. |
| U-2 | Once a day (configurable) the app asks `api.github.com/repos/keynix-app/keynix/releases/latest`. A newer, non-prerelease version shows an "Update" button. Keynix opens the matching asset page in the browser; it never downloads or runs code itself. A version can be skipped. |

### 3.7 Languages (i18n)

| ID | Requirement |
|---|---|
| I-1 | Keynix ships English (`en`) and Vietnamese (`vi`) for the desktop app, the CLI, the website and the README. |
| I-2 | Default language: `KEYNIX_LANG`, then `LC_ALL`, `LC_MESSAGES`, `LANG` (`vi*` → Vietnamese, anything else → English). |
| I-3 | Desktop: the unlock screen has a language toggle; the choice made when the vault is created is saved in settings and can be changed under **Settings → Language**. |
| I-4 | Every user-visible string goes through `ui.tr(vi, en)` (GUI) or `tr(vi, en)` (CLI). Errors from backend packages are translated by `i18n.LocalizeError`; unknown errors are shown unchanged. |
| I-5 | Website: English is the HTML default; Vietnamese is chosen by `?lang=vi`, a saved preference, or the browser language, and can be toggled in the header. |

### 3.8 CLI

| Command | Behaviour |
|---|---|
| `keynix [gui]` | Start the desktop app. |
| `keynix keys` | List keyring entries. |
| `keynix keygen --name N --email E` | Generate a key pair. |
| `keynix import <file>` | Import keys. |
| `keynix encrypt --in F --to R` / `--symmetric --pass P [--force]` | Encrypt a regular file (≤ 512 MB, mode `0600`). |
| `keynix decrypt --in F [--pass P] [--force]` | Decrypt a regular file (≤ 512 MB, mode `0600`). |
| `keynix sign --in F --key ID [--pass P]` | Detached signature. |
| `keynix verify --in F --sig S` | Verify detached signature. |
| `keynix fetch-link --url U [--out F]` | Download from a share link (no vault needed). |
| `keynix recover --code C [--new-pass P]` | Recovery-key unlock; prompts for the new password when `--new-pass` is omitted. |
| `keynix recovery-key [--disable]` | Generate, rotate, or disable the one-time Vault Recovery Key (`KNX-…`). |
| `keynix version` / `help` | Info. |

Commands that touch the vault prompt for the Master Password (no echo) unless
`KEYNIX_VAULT_PASS` is set; with hardware 2FA they also prompt for the PIN unless `KEYNIX_FIDO2_PIN`
is set, then wait for a touch. When creating a vault interactively the password is asked twice.

## 4. Vault file format (v2)

`~/.keynix/vault.enc` is JSON:

```json
{
  "version": 2,
  "kdf": "argon2id",
  "passwordSlot": { "salt": "b64", "nonce": "b64", "wrappedDek": "b64" },
  "hardwareSlot": { "rpid": "…", "label": "…", "credentialId": "b64", "hwSalt": "b64" },
  "recoverySlot": { "salt": "b64", "nonce": "b64", "wrappedDek": "b64" },
  "nonce": "b64",
  "data": "b64(AES-256-GCM(DEK, JSON(VaultData)))"
}
```

`hardwareSlot` is present when FIDO2 2FA is on; `recoverySlot` is present when a one-time Recovery Key is enabled (automatically during FIDO2 enrollment, or opt-in for password-only vaults). Any other `version` is rejected.

`VaultData` holds `keyring`, `monitored`, `history`, `cloudAuth` and `settings`.

## 5. Key derivation

```text
DEK         = 32 random bytes (generated once per vault)
pwKey       = Argon2id(password, salt16, t=3, m=64 MiB, p=4, len=32)

password-only:   KEK = pwKey
with FIDO2:      hw  = hmac-secret(credentialId, hwSalt)          # 32 bytes, from the token
                 KEK = HKDF-SHA256(ikm = pwKey ‖ hw,
                                   salt = "keynix-vault-2fa-v2",
                                   info = "aes256gcm-dek-wrap")
recovery slot:   KEK = Argon2id(normalisedRecoveryKey, salt16, same params)

wrappedDek  = AES-256-GCM(KEK, DEK)                     # random 96-bit nonce
data        = AES-256-GCM(DEK, VaultData, aad=Header)   # fresh nonce on every save; binds slots/version/kdf
```

Intermediate keys are zeroed after use where Go allows it.

## 6. Packaging

| Target | Output |
|---|---|
| `make build` | `bin/keynix`, Linux, `-tags wayland`, `-s -w` |
| `make linux-x11` | `bin/keynix` for X11 |
| `make deb` | `dist/keynix_<ver>_<arch>.deb`: binary, `.desktop`, icon, udev rules; `postinst` reloads udev and desktop caches |
| `make windows` | `dist/keynix-<ver>-windows-amd64.exe` (mingw-w64 or fyne-cross) |
| `make darwin-amd64` / `darwin-arm64` | macOS binaries (native, osxcross or fyne-cross) |
| `make fyne-cross-all` | All platforms via Docker |

Debian runtime dependencies: `libc6, libwayland-client0, libgl1, libxkbcommon0`.

## 7. Security model

**Protects against:** theft of the vault file or a disk image while Keynix is locked; offline
password guessing (memory-hard KDF); loss of the password alone when 2FA is on (the token is also
needed); tampering with the vault file (GCM authentication).

**Does not protect against:** malware or another user running as you while the vault is
unlocked; keyloggers; a compromised OS or Go toolchain; secrets passed through `--pass` or
environment variables (visible in process listings and shell history).

**Known limitations, tracked for future releases:**

- Auto-lock cannot see mouse movement; only keyboard input, editing and vault access count as activity.
- Decrypted monitored items live inside the vault and in process memory; Go's GC cannot
  guarantee every copy of a secret is wiped (because Go strings/slices may be copied by the runtime).
- No independent security audit has been performed.

## 8. Testing & Assurance

`make test` runs `go vet` and `go test -count=1 ./...` with the Wayland tag. Unit, mock-HTTP, and fuzz tests cover:
- OpenPGP buffered & streaming round-trips (`EncryptStream`, `DecryptStream`), `Provider` interface, revocation certificates, decompression bomb limits, and zip-path sanitization (`FuzzParseKeysAndInspect`, `FuzzDecryptStreamBounded`, `FuzzSanitizeZipEntryPath`)
- Vault setup/unlock/recovery, DEK rotation, GCM envelope AAD verification, malformed nonce rejection (`FuzzVaultEnvelopeJSONAndOpen`), password strength evaluation, and passphrase-cache locking
- Shared application workflows (`internal/app`) for single-file and folder zip+encrypt streaming and key import guards
- FIDO2 key combination and recovery-key format
- Cloud registry, OAuth `drive.file` scope & `RefreshToken` persistence, mock HTTP tests for Google Drive / Dropbox / `keys.openpgp.org`, link normalisation (`FuzzNormalizeShareLink`), SSRF/redirect guards and symlink-safe shredding
- UI theme/workspace/explorer/key-trust/alias-tag/tab-switch behaviour, password strength meter, and security fixes (collision-free `O_EXCL` & atomic writes, non-regular file rejection, re-authentication, auto-lock timing, and error translation)

CI (`.github/workflows/release.yml`, `.github/workflows/ci.yml`) additionally enforces `go test -race`, fuzz smoke runs, `govulncheck`, `staticcheck`, `gitleaks`, `CodeQL`, CycloneDX JSON SBOM generation, Sigstore Cosign keyless signing, and SHA-256 release manifests (`checksums.txt`). Vulnerability disclosure and release verification policies live in [SECURITY.md](../SECURITY.md); backup/recovery and FIDO2 operational guides live in [OPERATIONS.md](OPERATIONS.md).
Run `go test -short ./...` to skip the 512 MB decompression-bomb test.
