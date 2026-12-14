// Package i18n holds the language selection shared by the CLI and the desktop app.
// Keynix ships two languages: Vietnamese ("vi") and English ("en").
package i18n

import (
	"os"
	"strings"
)

// Supported lists the language codes Keynix ships, in display order.
var Supported = []string{"vi", "en"}

// DisplayName returns the native name of a language code.
func DisplayName(code string) string {
	if code == "vi" {
		return "Tiếng Việt"
	}
	return "English"
}

// Normalize maps any locale string ("vi_VN.UTF-8", "en-US") to "vi" or "en".
func Normalize(locale string) string {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(locale)), "vi") {
		return "vi"
	}
	return "en"
}

// Detect picks the language from KEYNIX_LANG, then the POSIX locale variables.
// It falls back to English.
func Detect() string {
	for _, v := range []string{"KEYNIX_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		if val := strings.TrimSpace(os.Getenv(v)); val != "" && val != "C" && val != "POSIX" {
			return Normalize(val)
		}
	}
	return "en"
}
