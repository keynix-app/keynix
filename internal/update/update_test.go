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
	if a, ok := PickAsset(assets, "linux", "amd64"); !ok || (a.URL != "https://github.com/x/deb" && a.URL != "https://github.com/x/linux") {
		t.Errorf("linux/amd64: got %q", a.URL)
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
