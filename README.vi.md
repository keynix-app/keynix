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
  <img alt="Phiên bản" src="https://img.shields.io/badge/version-2.2.0-informational">
  <img alt="Nền tảng" src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey">
</p>

---

Keynix được viết bằng Go với giao diện [Fyne v2](https://fyne.io). Toàn bộ khóa OpenPGP, token
cloud và tệp đang làm việc được giữ trong một vault mã hóa duy nhất (`~/.keynix/vault.enc`). Bạn có
thể bắt buộc dùng thêm khóa bảo mật FIDO2 (YubiKey, SoloKey, …) để mở vault.

- **Website / tài liệu:** https://keynix-app.github.io/keynix/?lang=vi
- **Đặc tả kỹ thuật (tiếng Anh):** [`docs/SPEC.md`](docs/SPEC.md)

<p align="center"><img src="docs/assets/screens/keyring-en-light.png" width="860" alt="Kho khóa Keynix"></p>

## Tính năng

| Mảng | Nội dung |
|---|---|
| **OpenPGP** | Tạo khóa Ed25519/Curve25519 (mặc định), RSA-2048 hoặc RSA-4096; nhập/xuất khóa armored; mã hóa, giải mã, ký, xác minh (tách rời và cleartext); mã hóa đối xứng bằng passphrase; chứng thực khóa; xem khóa con và UID. Dựa trên [`ProtonMail/go-crypto`](https://github.com/ProtonMail/go-crypto). |
| **Vault mã hóa** | Kho khóa, lịch sử, cài đặt và token cloud nằm trong một tệp, mã hóa AES-256-GCM. Khóa dẫn xuất bằng Argon2id (t=3, m=64 MiB, p=4). Ghi an toàn khi mất điện (fsync + rename, quyền `0600`). Mặc định tự khóa sau 10 phút không dùng. |
| **2FA phần cứng** | Yếu tố thứ hai FIDO2 `hmac-secret` (tùy chọn), trộn với khóa từ mật khẩu bằng HKDF-SHA256. Kèm **Mã khôi phục** 160 bit (`KNX-XXXX-…`) phòng khi mất khóa. Muốn tắt 2FA phải nhập mật khẩu *và* chạm khóa. |
| **Cloud** | Google Drive và Dropbox qua OAuth loopback RFC 8252 + PKCE (cổng `127.0.0.1` tạm thời). Duyệt, giải mã, sửa rồi *Encrypt Back về nguồn* sau khi xác nhận người nhận. |
| **Link chia sẻ** | Tải tệp mã hóa từ link Google Drive / Dropbox / GitHub / HTTPS (chỉ http/https, chặn mạng nội bộ, tối đa 50 MB). Tra cứu và đăng public key lên `keys.openpgp.org`. |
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
sudo dpkg -i dist/keynix_2.2.0_amd64.deb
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
keynix recover --code C                Khôi phục vault khi mất khóa FIDO2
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
internal/pgp/        Thao tác OpenPGP (tạo khóa, mã hóa/giải mã, ký/xác minh, xem khóa)
internal/vault/      Vault mã hóa: Argon2id, AES-256-GCM, key slot, lưu tạm passphrase, tự khóa
internal/hwkey/      Đăng ký/dẫn xuất FIDO2 hmac-secret, mã khôi phục
internal/cloud/      Registry kho lưu trữ, Google Drive/Dropbox, OAuth, tải link
internal/fsutil/     Tên tệp an toàn, ghi không ghi đè và ghi nguyên tử
internal/i18n/       Chọn ngôn ngữ và dịch thông báo lỗi
internal/keyscan/    Tìm khóa có sẵn trên máy (GnuPG, file khóa)
internal/update/     Kiểm tra bản mới trên GitHub
internal/version/    Phiên bản build
internal/fyneui/     Giao diện desktop Fyne (duyệt tệp, chi tiết, kho khóa, notepad, theme)
packaging/linux/     Mục .desktop và udev rules
docs/                Website GitHub Pages và SPEC.md
```

## Bảo mật

Keynix **chưa** được kiểm định độc lập. Hãy sao lưu private key và Mã khôi phục ở nơi ngoại tuyến.
Mô hình đe dọa, tham số mật mã và các giới hạn đã biết nằm trong
[`docs/SPEC.md`](docs/SPEC.md#7-security-model). Vui lòng báo lỗ hổng riêng tư qua GitHub Security
Advisories thay vì mở issue công khai.

## Giấy phép

Copyright © 2026 CanhDX.

Keynix là phần mềm tự do theo [GNU GPL v3](LICENSE): bạn được dùng, nghiên cứu, sửa và chia sẻ, với điều kiện các bản phái sinh cũng mở mã nguồn theo cùng giấy phép. Phần mềm không kèm bảo hành.
