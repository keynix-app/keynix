package update

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.3.0", "2.2.0", 1}, {"v2.10.0", "2.9.9", 1}, {"2.2.0", "2.2.0", 0},
		{"2.2.0", "v2.2.1", -1}, {"3.0.0-rc1", "3.0.0", -1}, {"3.0.0", "3.0.0-rc1", 1}, {"2.2", "2.2.0", 0},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%s,%s)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestPickAsset(t *testing.T) {
	assets := []Asset{
		{Name: "keynix_2.3.0_amd64.deb", URL: "https://github.com/x/deb"},
		{Name: "keynix-2.3.0-linux-amd64.tar.gz", URL: "https://github.com/x/linux"},
		{Name: "keynix-2.3.0-windows-amd64.zip", URL: "https://github.com/x/win"},
		{Name: "keynix-2.3.0-darwin-arm64.zip", URL: "https://github.com/x/mac-arm"},
		{Name: "keynix-2.3.0-darwin-amd64.zip", URL: "https://github.com/x/mac-intel"},
		{Name: "checksums.txt", URL: "https://github.com/x/sums"},
		{Name: "keynix-2.3.0-windows-amd64.exe", URL: "https://evil.example/x"},
	}
	for _, c := range []struct{ os, arch, want string }{
		{"windows", "amd64", "https://github.com/x/win"},
		{"darwin", "arm64", "https://github.com/x/mac-arm"},
		{"darwin", "amd64", "https://github.com/x/mac-intel"},
	} {
		a, ok := PickAsset(assets, c.os, c.arch)
		if !ok || a.URL != c.want {
			t.Errorf("%s/%s: got %q", c.os, c.arch, a.URL)
		}
	}
	if a, ok := PickAssetWithPref(assets, "linux", "amd64", "deb"); !ok || a.URL != "https://github.com/x/deb" {
		t.Errorf("linux/amd64 deb pref: got %q", a.URL)
	}
	if a, ok := PickAssetWithPref(assets, "linux", "amd64", "tar"); !ok || a.URL != "https://github.com/x/linux" {
		t.Errorf("linux/amd64 tar pref: got %q", a.URL)
	}
	rpmAssets := append([]Asset{{Name: "keynix-2.4.0-1.x86_64.rpm", URL: "https://github.com/x/rpm"}}, assets...)
	if a, ok := PickAssetWithPref(rpmAssets, "linux", "amd64", "rpm"); !ok || a.URL != "https://github.com/x/rpm" {
		t.Errorf("linux/amd64 rpm pref: got %q", a.URL)
	}
	// Full 14-asset release matrix (alphabetical order as returned by GitHub API).
	releaseSorted := []Asset{
		{Name: "checksums.txt", URL: "https://github.com/x/sums"},
		{Name: "checksums.txt.pem", URL: "https://github.com/x/pem"},
		{Name: "checksums.txt.sig", URL: "https://github.com/x/sig"},
		{Name: "keynix-2.4.0-1.x86_64.rpm", URL: "https://github.com/x/rpm"},
		{Name: "keynix-2.4.0-darwin-amd64.dmg", URL: "https://github.com/x/mac-intel-dmg"},
		{Name: "keynix-2.4.0-darwin-amd64.zip", URL: "https://github.com/x/mac-intel-zip"},
		{Name: "keynix-2.4.0-darwin-arm64.dmg", URL: "https://github.com/x/mac-arm-dmg"},
		{Name: "keynix-2.4.0-darwin-arm64.zip", URL: "https://github.com/x/mac-arm-zip"},
		{Name: "keynix-2.4.0-linux-amd64.tar.gz", URL: "https://github.com/x/tar"},
		{Name: "keynix-2.4.0-sbom.cdx.json", URL: "https://github.com/x/sbom"},
		{Name: "keynix-2.4.0-windows-amd64.exe", URL: "https://github.com/x/win-exe"},
		{Name: "keynix-2.4.0-windows-amd64.msi", URL: "https://github.com/x/win-msi"},
		{Name: "keynix-2.4.0-windows-amd64.zip", URL: "https://github.com/x/win-zip"},
		{Name: "keynix_2.4.0_amd64.deb", URL: "https://github.com/x/deb"},
	}
	matrixCases := []struct{ os, arch, pref, want string }{
		{"linux", "amd64", "deb", "https://github.com/x/deb"},
		{"linux", "amd64", "rpm", "https://github.com/x/rpm"},
		{"linux", "amd64", "tar", "https://github.com/x/tar"},
		{"windows", "amd64", "", "https://github.com/x/win-msi"},
		{"darwin", "arm64", "", "https://github.com/x/mac-arm-dmg"},
		{"darwin", "amd64", "", "https://github.com/x/mac-intel-dmg"},
	}
	for _, mc := range matrixCases {
		a, ok := PickAssetWithPref(releaseSorted, mc.os, mc.arch, mc.pref)
		if !ok || a.URL != mc.want {
			t.Errorf("matrix %s/%s (%s): got %q want %q", mc.os, mc.arch, mc.pref, a.URL, mc.want)
		}
	}
	if got := parseOSReleasePkgPref("ID=ubuntu\nID_LIKE=debian\n"); got != "deb" {
		t.Errorf("expected deb for ubuntu, got %q", got)
	}
	if got := parseOSReleasePkgPref("ID=fedora\n"); got != "rpm" {
		t.Errorf("expected rpm for fedora, got %q", got)
	}
	if got := parseOSReleasePkgPref("ID=arch\n"); got != "" {
		t.Errorf("expected empty pref for arch (fallback tar), got %q", got)
	}
	if _, ok := PickAsset(assets, "linux", "riscv64"); ok {
		t.Error("no asset should match riscv64")
	}
}

func TestCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/keynix-app/keynix/releases/latest" {
			http.NotFound(w, r)
			return
		}
		if !strings.HasPrefix(r.Header.Get("User-Agent"), "Keynix/") {
			t.Errorf("unexpected UA %q", r.Header.Get("User-Agent"))
		}
		_, _ = w.Write([]byte(`{"tag_name":"v2.3.0","html_url":"https://github.com/keynix-app/keynix/releases/tag/v2.3.0","assets":[]}`))
	}))
	defer srv.Close()
	old := APIBase
	APIBase = srv.URL
	defer func() { APIBase = old }()

	info, err := Check(context.Background(), "keynix-app/keynix", "2.2.0")
	if err != nil {
		t.Fatal(err)
	}
	if !info.Available || info.Latest.Version() != "2.3.0" || info.Download != info.Latest.HTMLURL {
		t.Fatalf("unexpected info %+v", info)
	}
	info, _ = Check(context.Background(), "keynix-app/keynix", "2.3.0")
	if info.Available {
		t.Fatal("same version must not be reported as an update")
	}
	info, err = Check(context.Background(), "keynix-app/missing", "2.2.0")
	if err != nil || info.Available {
		t.Fatalf("404 (no release yet) should be a quiet no-update, got %+v %v", info, err)
	}
}

func TestCheckFallsBackWhenRateLimited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/keynix-app/keynix/releases/latest":
			w.WriteHeader(http.StatusForbidden) // API rate limit
		case "/keynix-app/keynix/releases/latest":
			http.Redirect(w, r, "/keynix-app/keynix/releases/tag/v2.4.0", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	oldAPI, oldWeb := APIBase, WebBase
	APIBase, WebBase = srv.URL, srv.URL
	defer func() { APIBase, WebBase = oldAPI, oldWeb }()

	info, err := Check(context.Background(), "keynix-app/keynix", "2.3.1")
	if err != nil {
		t.Fatalf("rate limit must not be an error: %v", err)
	}
	if !info.Available || info.Latest.Version() != "2.4.0" || info.Download != srv.URL+"/keynix-app/keynix/releases/tag/v2.4.0" {
		t.Fatalf("unexpected info %+v", info)
	}
}
