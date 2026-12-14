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

// PickAsset chooses the download that fits goos/goarch, by file-name convention:
// keynix_<ver>_<arch>.deb, keynix-<ver>-windows-amd64.exe / .zip, keynix-<ver>-darwin-arm64.zip …
func PickAsset(assets []Asset, goos, goarch string) (Asset, bool) {
	archNames := map[string][]string{
		"amd64": {"amd64", "x86_64", "x64"},
		"arm64": {"arm64", "aarch64"},
	}[goarch]
	if archNames == nil {
		archNames = []string{goarch}
	}
	osNames := map[string][]string{
		"linux":   {"linux", ".deb"},
		"windows": {"windows", ".exe"},
		"darwin":  {"darwin", "macos", ".dmg"},
	}[goos]
	best, bestScore := Asset{}, 0
	for _, a := range assets {
		if !strings.HasPrefix(a.URL, "https://github.com/") {
			continue
		}
		n := strings.ToLower(a.Name)
		if strings.HasSuffix(n, ".sha256") || strings.HasSuffix(n, ".sig") || strings.HasSuffix(n, ".asc") || strings.Contains(n, "checksums") {
			continue
		}
		score := 0
		for _, o := range osNames {
			if strings.Contains(n, o) {
				score += 2
			}
		}
		for _, ar := range archNames {
			if strings.Contains(n, ar) {
				score++
				break
			}
		}
		if score >= 3 && score > bestScore {
			best, bestScore = a, score
		}
	}
	return best, bestScore > 0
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
