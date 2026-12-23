<p align="center">
  <img src="internal/fyneui/assets/icon.png" width="96" alt="Logo Keynix">
</p>

<h1 align="center">Keynix</h1>

<p align="center">
  <b>Trình quản lý khóa &amp; mã hóa</b><br>
  Ứng dụng desktop + CLI viết bằng Go để quản lý tệp OpenPGP, kho khóa và vault mã hóa cục bộ.<br>
  <sub>Copyright © 2026 CanhDX · <a href="LICENSE">GPL-3.0</a></sub>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>Tiếng Việt</b>
</p>

<p align="center">
  <a href="LICENSE"><img alt="Giấy phép: GPL-3.0" src="https://img.shields.io/badge/license-GPL--3.0-blue"></a>
  <img alt="Go" src="https://img.shields.io/badge/go-1.26-00ADD8">
  <img alt="Phiên bản" src="https://img.shields.io/github/v/release/keynix-app/keynix?label=version&color=informational">
  <img alt="Nền tảng" src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey">
</p>

---

Keynix được viết bằng Go với giao diện [Fyne v2](https://fyne.io). Toàn bộ khóa OpenPGP, token
cloud và tệp đang làm việc được giữ trong một vault mã hóa duy nhất (`~/.keynix/vault.enc`). Bạn có
thể bắt buộc dùng thêm khóa bảo mật FIDO2 (YubiKey, SoloKey, …) để mở vault.

- **Website / tài liệu:** https://keynix-app.github.io/keynix/?lang=vi
- **Đặc tả & Vận hành:** [`docs/SPEC.md`](docs/SPEC.md) · [`docs/OPERATIONS.md`](docs/OPERATIONS.md) · [`SECURITY.md`](SECURITY.md)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screens/keyring-vi-dark.png">
    <img src="docs/assets/screens/keyring-en-light.png" width="860" alt="Kho khóa Keynix">
  </picture>
</p>

<details>
<summary>Xem thêm ảnh chụp (NFS Read-Only &amp; Stealth, Khôi phục Vault, Mở khóa, FIDO2 2FA, Notepad)</summary>
<br>
<table>
  <tr>
    <td><img src="docs/assets/screens/shared-nfs-en-light.png" alt="Thư mục chia sẻ NFS RO &amp; Stealth Share"><br><sub><b>NFS Chỉ Đọc (RO) &amp; Stealth Share</b></sub></td>
    <td><img src="docs/assets/screens/settings-recovery-vi-light.png" alt="Cài đặt Bảo mật &amp; Mã khôi phục"><br><sub><b>Bảo mật &amp; Mã khôi phục Vault</b></sub></td>
  </tr>
  <tr>
    <td><img src="docs/assets/screens/gate-unlock-vi-light.png" alt="Màn hình mở khóa"><br><sub><b>Mở khóa / Tạo Vault</b></sub></td>
    <td><img src="docs/assets/screens/gate-fido2-vi-light.png" alt="Mở khóa FIDO2 2FA"><br><sub><b>2FA Phần cứng FIDO2</b></sub></td>
  </tr>
  <tr>
    <td><img src="docs/assets/screens/notepad-en-light.png" alt="Notepad mã hóa"><br><sub><b>Notepad Mã hóa</b></sub></td>
    <td><img src="docs/assets/screens/settings-en-light.png" alt="Cài đặt &amp; Bảo mật"><br><sub><b>Cài đặt</b></sub></td>
  </tr>
</table>
</details>

## Kiến trúc Zero-Server 2 phía (Drive · OneDrive · NFS RO)

<p align="center">
  <img src="docs/assets/zero-server-star.svg" width="880" alt="Mạng hình sao Zero-Server của Keynix qua Google Drive, OneDrive và NFS Read-Only">
</p>

## Tính năng

| Mảng | Nội dung |
|---|---|
| **OpenPGP** | Tạo khóa Ed25519/Curve25519 (mặc định), RSA-2048 hoặc RSA-4096; nhập/xuất khóa armored; mã hóa, giải mã và ký/xác minh tách rời dạng streaming; cleartext và passphrase; tự chặn khóa đã thu hồi, hết hạn hoặc không tin cậy (`never`). Dựa trên [`ProtonMail/go-crypto`](https://github.com/ProtonMail/go-crypto). |
| **Vault mã hóa** | Kho khóa, nhật ký kiểm toán, cài đặt và token cloud nằm trong một tệp: AES-256-GCM (gắn kết AAD) + Argon2id (t=3, m=64 MiB, p=4). Ghi nguyên tử an toàn (`0600`), tự khóa sau 10 phút không dùng. |
| **2FA phần cứng & Khôi phục** | Yếu tố thứ hai FIDO2 `hmac-secret` trộn qua HKDF-SHA256, kèm **Mã khôi phục** dùng 1 lần (`KNX-XXXX-…`) tùy chọn cho cả Vault FIDO2 lẫn Vault chỉ dùng mật khẩu (tự xoay DEK khi khôi phục, bật/tắt/xoay được trong Cài đặt). |
| **Cloud (Google Drive, OneDrive, Dropbox)** | OAuth2 PKCE loopback trên Google Drive (`drive.file` / `drive.readonly` / `drive`), OneDrive / SharePoint (MS Graph chunked upload & `Shared with me`) và Dropbox. Hỗ trợ duyệt thư mục con, tab `Được chia sẻ với tôi`, chia sẻ đích danh theo email & thu hồi quyền, và cảnh báo **Xung đột SHA-256** trước khi `Encrypt Back`. |
| **Thư mục NFS/SMB (RO) & Chế độ Stealth** | Cho phép gắn thư mục chia sẻ ngoài `$HOME` trong allowlist (vẫn chặn symlink `Lstat` / `EvalSymlinks`), tự nhận diện quyền `CHỈ ĐỌC (RO)`, tự làm mới file mới trên NFS qua watcher định kỳ và tự chuyển đích giải mã sang `LocalInboxDir`; tự phát hiện `.pub.asc` / `_TEAM_KEYS` đối tác kèm kiểm tra Fingerprint; tùy chọn **Stealth Share** (`<uuid>.knx` + `_keynix_index.pgp`) ẩn tên tệp thật & kiểm tra SHA-256 trên Drive, OneDrive và NFS. |
| **Link chia sẻ** | Tải tệp mã hóa từ link Google Drive, OneDrive / SharePoint (`1drv.ms`, `sharepoint.com`), Dropbox, GitHub hoặc HTTPS (chặn mạng nội bộ); khi đã OAuth Drive/OneDrive hỗ trợ stream tới 512 MB và mở thẳng thư mục chia sẻ. |
| **Ghi tệp an toàn** | Tên tệp do người gửi hoặc máy chủ đặt chỉ được giữ phần tên trần; tệp giải mã không bao giờ ghi đè tệp có sẵn. Giới hạn giải nén 512 MB. |
| **Không gian làm việc** | Trình duyệt tệp, bảng chi tiết, mục đồng bộ (giải mã trong vault) có theo dõi chỉnh sửa, notepad mã hóa, lưu tạm passphrase (mặc định 15 phút), tự xóa clipboard (mặc định 45 giây). |
| **Tìm khóa có sẵn** | Sau khi mở khóa, Keynix tìm các khóa đã có trên máy (keyring GnuPG và file `.asc/.gpg/.pgp/.key/.pub` trong thư mục home) trên Linux, macOS và Windows, rồi hỏi trước khi nhập. Khóa bí mật trong GnuPG chỉ được xuất sau khi bạn xác nhận, qua hộp thoại passphrase của chính gpg. |
| **Cập nhật** | Hiện phiên bản và kiểm tra GitHub Releases mỗi ngày một lần (tắt được trong Cài đặt). Không tự tải hay cài gì. |
| **Ngôn ngữ** | Ứng dụng desktop, CLI, website và tài liệu có tiếng Việt và tiếng Anh. Ngôn ngữ theo locale hệ thống, đổi được trong Cài đặt (ứng dụng) hoặc bằng `KEYNIX_LANG` (CLI). |
| **Giao diện** | Theme sáng/tối/theo hệ thống, font và icon nhúng sẵn. |
| **CLI** | Mọi thao tác chính đều chạy được bằng dòng lệnh — xem bên dưới. |

## Cài đặt

### Debian / Ubuntu

```bash
make deb
sudo dpkg -i dist/keynix_*_amd64.deb
```

Gói cài `/usr/bin/keynix`, mục `.desktop`, icon và udev rules (`70-keynix-fido.rules`) để dùng khóa
FIDO2 không cần root.

### Từ mã nguồn

Cần Go 1.26+, trình biên dịch C (cgo, cho Fyne) và các gói hệ thống của Fyne
(`libgl1-mesa-dev`, `xorg-dev` hoặc `libwayland-dev libxkbcommon-dev`). Xem
[yêu cầu của Fyne](https://docs.fyne.io/started/).

```bash
git clone https://github.com/keynix-app/keynix.git
cd keynix
make test             # go vet + unit test
make build            # bin/keynix (build tag Wayland)
make linux-x11        # bin/keynix cho X11
make install-desktop  # icon + .desktop vào ~/.local/share
```

### Đa nền tảng

```bash
make windows          # cần mingw-w64 hoặc fyne-cross
make darwin-amd64     # trên macOS, hoặc osxcross / fyne-cross
make darwin-arm64
make fyne-cross-all   # Linux, Windows, macOS qua Docker
```

Chạy `make help` để xem mọi target.

## Sử dụng

### Desktop

```bash
keynix          # hoặc: keynix gui
```

Lần đầu chạy, bạn đặt mật khẩu chính (tối thiểu 16 ký tự; nên dùng một cụm mật khẩu dài). Có thể
tích **Thêm Security Key (FIDO2)** ngay trên màn đó để bảo vệ vault bằng khóa FIDO2 từ đầu, hoặc bật
sau trong **Cài đặt → FIDO2 2FA**. Hãy ghi lại Mã khôi phục khi nó hiện ra, mã chỉ hiện một lần.

### CLI

```text
keynix keys                            Liệt kê khóa trong vault
keynix keygen --name N --email E       Tạo cặp khóa OpenPGP mới
keynix import <file.asc>               Nhập khóa public/private
keynix encrypt --in F --to email/id    Mã hóa tệp (hoặc --symmetric --pass P)
keynix decrypt --in F [--pass P]       Giải mã tệp
keynix sign --in F --key ID [--pass P] Tạo chữ ký tách rời (.sig.asc)
keynix verify --in F --sig S           Xác minh chữ ký tách rời
keynix fetch-link --url URL [--out F]  Tải tệp từ Google Drive / Dropbox / URL
keynix recover --code C                Khôi phục vault khi mất khóa FIDO2 hoặc quên mật khẩu
keynix recovery-key [--disable]        Tạo/xoay hoặc hủy Mã khôi phục vault
keynix version                         Hiện phiên bản
keynix check-update                    Kiểm tra bản mới trên GitHub
```

`--to` phải khớp chính xác Key ID, fingerprint hoặc e-mail; người nhận không tồn tại hoặc trùng
nhiều khóa sẽ báo lỗi. Khi không có `--out`, tệp đầu ra không bao giờ ghi đè: tên đã tồn tại sẽ
được thêm hậu tố ` (1)`.

| Biến | Công dụng |
|---|---|
| `KEYNIX_VAULT_PASS` | Mật khẩu chính cho script không tương tác |
| `KEYNIX_FIDO2_PIN` | PIN FIDO2 cho script không tương tác |
| `KEYNIX_LANG` | `vi` hoặc `en`; mặc định theo `LANG` |

> Truyền bí mật qua biến môi trường hoặc `--pass` khiến tiến trình khác và lịch sử shell có thể
> đọc được. Trên máy dùng chung, hãy nhập mật khẩu khi được hỏi.

## Cấu trúc dự án

```text
cmd/keynix/          Điểm vào CLI; mở GUI khi không có lệnh con
internal/app/        Use-case dùng chung (streaming encrypt/decrypt, Stealth share, kiểm tra xung đột)
internal/pgp/        Thao tác OpenPGP (tạo khóa, streaming mã hóa/giải mã, đánh giá tin cậy chữ ký)
internal/vault/      Vault mã hóa: Argon2id, AES-256-GCM, password/hardware/recovery slot, passphrase cache
internal/hwkey/      Đăng ký/dẫn xuất FIDO2 hmac-secret, mã khôi phục
internal/cloud/      Registry kho lưu trữ (Google Drive, OneDrive, Dropbox), OAuth, NFS/tải link
internal/fsutil/     Tên tệp an toàn, ghi không ghi đè và ghi nguyên tử
internal/i18n/       Chọn ngôn ngữ và dịch thông báo lỗi
internal/keyscan/    Tìm khóa có sẵn trên máy (GnuPG, file khóa)
internal/update/     Kiểm tra bản mới trên GitHub
internal/version/    Phiên bản build
internal/fyneui/     Giao diện desktop Fyne (duyệt tệp, chi tiết, kho khóa, notepad, theme)
packaging/linux/     Mục .desktop và udev rules
docs/                Website GitHub Pages, SPEC.md và OPERATIONS.md
SECURITY.md          Quy trình báo lỗi bảo mật và xác minh chữ ký Cosign/SHA-256
```

## Bảo mật

Keynix **chưa** được kiểm định độc lập. Các bản phát hành được kiểm tra tự động qua CI (`go vet`, `-race`, fuzzing, `govulncheck`, `staticcheck`, `gitleaks`, `CodeQL`) và ký số Sigstore Cosign (`checksums.txt.sig`). Hãy sao lưu private key và Mã khôi phục ở nơi ngoại tuyến. Xem thêm [`docs/SPEC.md`](docs/SPEC.md#7-security-model), [`docs/OPERATIONS.md`](docs/OPERATIONS.md) và [`SECURITY.md`](SECURITY.md).

## Giấy phép

Copyright © 2026 CanhDX.

Keynix là phần mềm tự do theo [GNU GPL v3](LICENSE): bạn được dùng, nghiên cứu, sửa và chia sẻ, với điều kiện các bản phái sinh cũng mở mã nguồn theo cùng giấy phép. Phần mềm không kèm bảo hành.
