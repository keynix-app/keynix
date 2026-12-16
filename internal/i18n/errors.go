package i18n

import (
	"regexp"
	"strings"
)

// viErrors maps English backend error texts (matched as substrings, so wrapped
// errors still translate) to Vietnamese. Keep keys in sync with errors.New calls.
var viErrors = []struct{ en, vi string }{
	// vault
	{"incorrect master password or hardware key mismatch", "Sai mật khẩu chính hoặc Security Key không khớp"},
	{"incorrect recovery key", "Sai Mã khôi phục"},
	{"this vault does not have a recovery key slot", "Vault này không có Mã khôi phục"},
	{"vault is locked", "Vault đang khóa"},
	{"vault is already initialized", "Vault đã được khởi tạo"},
	{"unsupported vault format", "Định dạng vault không được hỗ trợ"},
	{"failed to decrypt vault payload", "Không giải mã được dữ liệu vault"},
	{"hardware 2FA is already enabled: disable it first", "FIDO2 2FA đang bật: hãy tắt trước khi đăng ký khóa mới"},
	{"hardware 2FA is not enabled", "FIDO2 2FA chưa được bật"},
	{"hardware 2FA is active: disable FIDO2 before changing the password", "Đang bật FIDO2 2FA: hãy tắt FIDO2 trước khi đổi mật khẩu"},
	{"invalid FIDO2 enrollment data", "Dữ liệu đăng ký FIDO2 không hợp lệ"},
	{"FIDO2 hardware security key touch required", "Cần chạm Security Key FIDO2"},
	// hwkey
	{"no FIDO2 USB security key detected — plug in your YubiKey/Nitrokey", "Không thấy Security Key FIDO2 — hãy cắm YubiKey/Nitrokey"},
	{"no FIDO2 USB security key detected", "Không thấy Security Key FIDO2 qua USB"},
	{"matching FIDO2 security key not found", "Không tìm thấy Security Key FIDO2 đã đăng ký"},
	{"FIDO2 PIN required by this device", "Thiết bị này yêu cầu PIN FIDO2"},
	{"authenticator does not have a PIN configured", "Security Key chưa đặt PIN"},
	{"FIDO2 device refused hmac-secret extension", "Security Key từ chối tiện ích hmac-secret"},
	{"FIDO2 device did not return hmac-secret output", "Security Key không trả về hmac-secret"},
	{"FIDO2 device did not return attested credential ID", "Security Key không trả về credential ID"},
	{"invalid Keynix recovery key format (expected KNX-XXXX-...)", "Mã khôi phục sai định dạng (dạng KNX-XXXX-...)"},
	// pgp
	{"decrypted message exceeds the 512 MB limit", "Dữ liệu giải mã vượt giới hạn 512 MB"},
	{"total input exceeds the 512 MB limit", "Tổng dữ liệu đầu vào vượt giới hạn 512 MB"},
	{"passphrase required for private key", "Cần passphrase của private key"},
	{"incorrect passphrase for private key", "Sai passphrase của private key"},
	{"incorrect passphrase for subkey", "Sai passphrase của khóa con"},
	{"symmetric passphrase required", "Cần passphrase đối xứng"},
	{"select at least one recipient or symmetric passphrase", "Chọn ít nhất một người nhận hoặc nhập passphrase đối xứng"},
	{"no PGP keys found in input", "Không tìm thấy khóa PGP trong dữ liệu"},
	{"no valid revocation certificate matching this key", "Không tìm thấy chứng chỉ thu hồi hợp lệ cho khóa này"},
	{"private key is required to create a revocation certificate", "Cần khóa riêng (Private Key) để tạo chứng chỉ thu hồi"},
	{"OAuth access token expired — please reconnect", "Token OAuth đã hết hạn — vui lòng kết nối lại"},
	{"invalid PGP clearsigned message", "Văn bản ký cleartext không hợp lệ"},
	{"name is required", "Cần nhập họ tên"},
	// cloud
	{"received an HTML page from Google Drive instead of the file — ensure link sharing is set to 'Anyone with the link'", "Google Drive trả về trang HTML thay vì file. Hãy đặt chia sẻ là 'Bất kỳ ai có đường liên kết'"},
	{"not connected to Google Drive", "Chưa kết nối Google Drive"},
	{"missing Google Drive access token", "Thiếu access token Google Drive"},
	{"not connected to Dropbox", "Chưa kết nối Dropbox"},
	{"missing Dropbox access token", "Thiếu access token Dropbox"},
	{"could not create Dropbox share link", "Không tạo được link chia sẻ Dropbox"},
	{"OAuth Client ID / App Key is required", "Cần OAuth Client ID / App Key"},
	{"unsupported OAuth provider", "Nhà cung cấp OAuth không được hỗ trợ"},
	{"no key found on keys.openpgp.org for this query", "Không tìm thấy khóa trên keys.openpgp.org"},
	{"enter a valid email, 16-char Key ID, or 40-char Fingerprint", "Nhập email, Key ID 16 ký tự hoặc Fingerprint 40 ký tự"},
	{"localhost URLs are blocked for security", "URL localhost bị chặn vì lý do bảo mật"},
	{"private network IP addresses are blocked", "Địa chỉ IP mạng nội bộ bị chặn"},
	{"host resolves to a blocked private IP address", "Tên miền trỏ tới IP nội bộ nên bị chặn"},
	{"only http and https protocols are allowed", "Chỉ hỗ trợ http và https"},
	{"only http and https URLs are supported", "Chỉ hỗ trợ URL http và https"},
	{"could not resolve host", "Không phân giải được tên miền"},
	{"DNS lookup failed", "Tra cứu DNS thất bại"},
	{"invalid URL format", "URL không hợp lệ"},
	{"invalid URL", "URL không hợp lệ"},
	{"for safety, local companion access is restricted to your home directory", "Để an toàn, chỉ được truy cập trong thư mục home"},
	{"symbolic links cannot be shredded", "Không thể hủy liên kết tượng trưng (symlink)"},
	{"target is not a regular file", "Đích không phải là file thường"},
	{"folder contains no regular files to encrypt", "Thư mục không có tệp thường nào để mã hóa"},
	{"no input paths specified", "Chưa chọn tệp đầu vào"},
	{"too many redirects", "Quá nhiều chuyển hướng HTTP"},
	{"too many files with the same name", "Quá nhiều file trùng tên"},
	{"master password is too repetitive or weak", "Mật khẩu chính quá yếu hoặc lặp ký tự quá nhiều"},
}

var minLenRe = regexp.MustCompile(`master password must be at least (\d+) characters`)
var maxLimitRe = regexp.MustCompile(`file exceeds maximum size limit \((\d+) MB\)`)
var recRevokedRe = regexp.MustCompile(`recipient key ([0-9A-Fa-f]+) is revoked`)
var recExpiredRe = regexp.MustCompile(`recipient key ([0-9A-Fa-f]+) is expired`)
var recUntrustedRe = regexp.MustCompile(`recipient key ([0-9A-Fa-f]+) is marked as untrusted \(never\)`)

// LocalizeError returns err's message in the given language. Unknown errors are
// returned unchanged so no detail is lost.
func LocalizeError(err error, lang string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if lang != "vi" {
		return msg
	}
	if m := minLenRe.FindStringSubmatch(msg); m != nil {
		return "Mật khẩu chính phải có ít nhất " + m[1] + " ký tự"
	}
	if m := maxLimitRe.FindStringSubmatch(msg); m != nil {
		return "Kích thước tệp vượt quá giới hạn " + m[1] + " MB"
	}
	if m := recRevokedRe.FindStringSubmatch(msg); m != nil {
		return "Khóa người nhận " + m[1] + " đã bị thu hồi — không thể mã hóa"
	}
	if m := recExpiredRe.FindStringSubmatch(msg); m != nil {
		return "Khóa người nhận " + m[1] + " đã hết hạn — không thể mã hóa"
	}
	if m := recUntrustedRe.FindStringSubmatch(msg); m != nil {
		return "Khóa người nhận " + m[1] + " bị đánh dấu Không tin cậy (never)"
	}
	for _, e := range viErrors {
		if strings.Contains(msg, e.en) {
			return strings.Replace(msg, e.en, e.vi, 1)
		}
	}
	return msg
}
