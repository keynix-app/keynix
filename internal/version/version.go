// Package version holds the build's version. Release builds set it with
//
//	go build -ldflags "-X github.com/keynix-app/keynix/internal/version.Version=2.3.0"
//
// (the Makefile and the release workflow do this from the git tag).
package version

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var embeddedVersion string

// Version is the semantic version of this build, without a leading "v".
// Declared without a value so link-time -ldflags "-X ...Version=..." overrides it cleanly.
var Version string

func init() {
	if Version == "" {
		Version = strings.TrimSpace(embeddedVersion)
	}
}

// Commit is the short git commit of this build, when known.
var Commit = ""

// Repo is the GitHub repository releases are published to.
const Repo = "keynix-app/keynix"

// String returns "2.4.1" or "2.4.1 (abc1234)".
func String() string {
	if Commit != "" {
		return Version + " (" + Commit + ")"
	}
	return Version
}
