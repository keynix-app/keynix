package main

import "github.com/keynix-app/keynix/internal/i18n"

var lang = i18n.Detect()

// tr returns the Vietnamese or English text for the active CLI language.
func tr(vi, en string) string {
	if lang == "vi" {
		return vi
	}
	return en
}

// localizeErr translates well-known errors; anything else is shown as-is.
func localizeErr(err error) string {
	return i18n.LocalizeError(err, lang)
}
