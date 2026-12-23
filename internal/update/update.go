// Package update checks GitHub Releases for a newer Keynix version.
//
// It only reads public release metadata (no account, no identifiers are sent besides
// a "Keynix/<version>" User-Agent). It never downloads or runs anything itself: the UI
// offers the release page or the matching asset URL to open in the browser.
package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Asset is one downloadable file of a release.
type Asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}

// Release is the subset of the GitHub release object Keynix uses.
type Release struct {
	Tag        string  `json:"tag_name"`
	Name       string  `json:"name"`
	HTMLURL    string  `json:"html_url"`
	Draft      bool    `json:"draft"`
	Prerelease bool    `json:"prerelease"`
	Published  string  `json:"published_at"`
	Assets     []Asset `json:"assets"`
}

// Version returns the release's version without a leading "v".
func (r Release) Version() string { return strings.TrimPrefix(strings.TrimSpace(r.Tag), "v") }

// Info is the result of a check.
type Info struct {
	Current   string
	Latest    Release
	Available bool   // Latest is newer than Current
	Download  string // best asset for this OS/arch, or the release page
}

// APIBase and WebBase are the GitHub roots; tests point them at a local server.
var (
	APIBase = "https://api.github.com"
	WebBase = "https://github.com"
)

// errRateLimited marks an API answer that says "try later" (403/429). Unauthenticated
// clients get only 60 API calls an hour per IP, shared by everything on the network.
var errRateLimited = errors.New("GitHub API rate limit reached")

// Check asks GitHub for the latest stable release of repo ("owner/name"). It uses the
// REST API (which lists download assets) and, when that is rate-limited, falls back to
// the github.com/<repo>/releases/latest redirect, which has no such limit.
func Check(ctx context.Context, repo, current string) (Info, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	info, err := checkAPI(ctx, repo, current)
	if errors.Is(err, errRateLimited) {
		return checkRedirect(ctx, repo, current)
	}
	return info, err
}

// checkRedirect reads the tag from the "latest release" redirect. It knows no assets,
// so Download is the release page.
func checkRedirect(ctx context.Context, repo, current string) (Info, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, WebBase+"/"+repo+"/releases/latest", nil)
	if err != nil {
		return Info{}, err
	}
	req.Header.Set("User-Agent", "Keynix/"+current)
	client := &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return Info{}, err
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	const marker = "/releases/tag/"
	i := strings.Index(loc, marker)
	if resp.StatusCode/100 != 3 || i < 0 {
		return Info{Current: current}, nil // no release yet
	}
	tag := loc[i+len(marker):]
	if j := strings.IndexAny(tag, "/?#"); j >= 0 {
		tag = tag[:j]
	}
	page := WebBase + "/" + repo + marker + tag
	rel := Release{Tag: tag, HTMLURL: page}
	if rel.Version() == "" {
		return Info{Current: current}, nil
	}
	return Info{Current: current, Latest: rel, Download: page, Available: Compare(rel.Version(), current) > 0}, nil
}

func checkAPI(ctx context.Context, repo, current string) (Info, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, APIBase+"/repos/"+repo+"/releases/latest", nil)
	if err != nil {
		return Info{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Keynix/"+current)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return Info{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return Info{Current: current}, nil // no published release yet
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return Info{}, errRateLimited
	}
	if resp.StatusCode != http.StatusOK {
		return Info{}, fmt.Errorf("GitHub returned HTTP %d", resp.StatusCode)
	}
	var rel Release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&rel); err != nil {
		return Info{}, err
	}
	if rel.Draft || rel.Prerelease || rel.Version() == "" {
		return Info{Current: current}, nil
	}
	if !strings.HasPrefix(rel.HTMLURL, WebBase+"/") {
		return Info{}, errors.New("unexpected release URL")
	}
	info := Info{Current: current, Latest: rel, Download: rel.HTMLURL}
	info.Available = Compare(rel.Version(), current) > 0
	if a, ok := PickAsset(rel.Assets, runtime.GOOS, runtime.GOARCH); ok {
		info.Download = a.URL
	}
	return info, nil
}

// PickAsset chooses the download that fits goos/goarch, preferring native
// installers (.deb on Ubuntu/Debian, .rpm on Fedora/RHEL, .msi/.exe on Windows,
// .dmg on macOS) before generic archives (.tar.gz / .zip).
func PickAsset(assets []Asset, goos, goarch string) (Asset, bool) {
	return PickAssetWithPref(assets, goos, goarch, detectLinuxPkgPref())
}

// PickAssetWithPref picks the best matching release asset for the target OS/arch
// and preferred Linux package format ("deb", "rpm", or "tar").
func PickAssetWithPref(assets []Asset, goos, goarch, linuxPkg string) (Asset, bool) {
	archNames := map[string][]string{
		"amd64": {"amd64", "x86_64", "x64"},
		"arm64": {"arm64", "aarch64"},
	}[goarch]
	if archNames == nil {
		archNames = []string{goarch}
	}
	best, bestScore := Asset{}, 0
	for _, a := range assets {
		if !strings.HasPrefix(a.URL, "https://github.com/") {
			continue
		}
		n := strings.ToLower(a.Name)
		if strings.HasSuffix(n, ".sha256") || strings.HasSuffix(n, ".sig") ||
			strings.HasSuffix(n, ".asc") || strings.HasSuffix(n, ".pem") ||
			strings.HasSuffix(n, ".json") || strings.Contains(n, "checksums") {
			continue
		}
		archOK := false
		for _, ar := range archNames {
			if strings.Contains(n, ar) {
				archOK = true
				break
			}
		}
		if !archOK {
			continue
		}
		score := scoreAssetForOS(n, goos, linuxPkg)
		if score > bestScore {
			best, bestScore = a, score
		}
	}
	return best, bestScore > 0
}

func scoreAssetForOS(lowerName, goos, linuxPkg string) int {
	switch goos {
	case "linux":
		isDeb := strings.HasSuffix(lowerName, ".deb")
		isRPM := strings.HasSuffix(lowerName, ".rpm")
		isTar := strings.HasSuffix(lowerName, ".tar.gz") || strings.HasSuffix(lowerName, ".tgz")
		if !strings.Contains(lowerName, "linux") && !isDeb && !isRPM {
			return 0
		}
		switch linuxPkg {
		case "rpm":
			if isRPM {
				return 12
			}
			if isTar {
				return 6
			}
			if isDeb {
				return 4
			}
		case "tar":
			if isTar {
				return 12
			}
			if isDeb {
				return 6
			}
			if isRPM {
				return 4
			}
		default: // "deb" (Ubuntu/Debian and default native Linux package)
			if isDeb {
				return 12
			}
			if isTar {
				return 6
			}
			if isRPM {
				return 4
			}
		}
		return 3
	case "windows":
		if !strings.Contains(lowerName, "windows") && !strings.HasSuffix(lowerName, ".exe") && !strings.HasSuffix(lowerName, ".msi") {
			return 0
		}
		switch {
		case strings.HasSuffix(lowerName, ".msi"):
			return 12
		case strings.HasSuffix(lowerName, ".exe"):
			return 10
		case strings.HasSuffix(lowerName, ".zip"):
			return 6
		}
		return 4
	case "darwin":
		if !strings.Contains(lowerName, "darwin") && !strings.Contains(lowerName, "macos") && !strings.HasSuffix(lowerName, ".dmg") {
			return 0
		}
		switch {
		case strings.HasSuffix(lowerName, ".dmg"):
			return 12
		case strings.HasSuffix(lowerName, ".zip"):
			return 6
		}
		return 4
	default:
		return 0
	}
}

func detectLinuxPkgPref() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		if pref := parseOSReleasePkgPref(string(raw)); pref != "" {
			return pref
		}
	}
	if _, err := exec.LookPath("dpkg"); err == nil {
		return "deb"
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		return "rpm"
	}
	return "tar"
}

func parseOSReleasePkgPref(osRelease string) string {
	var id, idLike string
	for _, line := range strings.Split(osRelease, "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.ToLower(strings.Trim(v, `"'`))
		switch k {
		case "ID":
			id = v
		case "ID_LIKE":
			idLike = v
		}
	}
	combined := " " + id + " " + idLike + " "
	for _, debToken := range []string{" debian ", " ubuntu ", " linuxmint ", " pop ", " elementary ", " kali ", " raspbian "} {
		if strings.Contains(combined, debToken) {
			return "deb"
		}
	}
	for _, rpmToken := range []string{" fedora ", " rhel ", " centos ", " rocky ", " almalinux ", " suse ", " opensuse ", " opensuse-tumbleweed ", " opensuse-leap "} {
		if strings.Contains(combined, rpmToken) {
			return "rpm"
		}
	}
	return ""
}

// Compare compares two versions like "2.10.0" and "2.9.1" (a leading "v" and a
// "-suffix" are ignored for ordering, except that a pre-release sorts before its release).
func Compare(a, b string) int {
	pa, preA := parse(a)
	pb, preB := parse(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] > pb[i] {
				return 1
			}
			return -1
		}
	}
	switch {
	case preA == preB:
		return 0
	case preA == "":
		return 1
	case preB == "":
		return -1
	case preA > preB:
		return 1
	default:
		return -1
	}
}

func parse(v string) ([3]int, string) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	pre := ""
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		pre, v = v[i+1:], v[:i]
	}
	var out [3]int
	for i, p := range strings.SplitN(v, ".", 3) {
		n, _ := strconv.Atoi(p)
		out[i] = n
	}
	return out, pre
}
