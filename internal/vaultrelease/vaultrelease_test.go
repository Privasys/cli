// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package vaultrelease

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func build(c string) string { return strings.Repeat(c, 64) }

// fixture serves a release list (api) and the release assets (dl) from two
// TLS servers, like api.github.com and github.com, and counts what each got.
type fixture struct {
	api, dl         *httptest.Server
	apiHits, dlHits int32
	apiAuth, dlAuth atomic.Value
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{}
	f.apiAuth.Store("")
	f.dlAuth.Store("")
	assets := map[string]string{ // path -> body
		"vault-v0.63.0/mrenclave.txt":     build("a"),
		"vault-v0.63.0/mrenclave.dev.txt": build("b") + "\n",
		"vault-v0.64.0/mrenclave.txt":     build("d"), // draft
		"vault-v0.62.1/mrenclave.txt":     build("c"), // prerelease
		"vault-v0.61.0/mrenclave.txt":     build("9"), // published, below the floor
		"evil-v1/mrenclave.txt":           build("e"),
	}
	f.dl = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&f.dlHits, 1)
		if a := r.Header.Get("Authorization"); a != "" {
			f.dlAuth.Store(a)
		}
		body, ok := assets[strings.TrimPrefix(r.URL.Path, "/download/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(f.dl.Close)
	asset := func(tag string, names ...string) []map[string]string {
		var out []map[string]string
		for _, n := range names {
			out = append(out, map[string]string{"name": n, "browser_download_url": f.dl.URL + "/download/" + tag + "/" + n})
		}
		return out
	}
	f.api = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&f.apiHits, 1)
		f.apiAuth.Store(r.Header.Get("Authorization"))
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"tag_name": "vault-v0.64.0", "draft": true, "assets": asset("vault-v0.64.0", "mrenclave.txt")},
			{"tag_name": "vault-v0.63.0", "assets": asset("vault-v0.63.0", "mrenclave.txt", "mrenclave.dev.txt")},
			{"tag_name": "vault-v0.62.1", "prerelease": true, "assets": asset("vault-v0.62.1", "mrenclave.txt")},
			{"tag_name": "vault-v0.62.0", "assets": []map[string]string{{"name": "mrenclave.txt", "browser_download_url": "https://elsewhere.example/x"}}},
			{"tag_name": "vault-v0.61.0", "assets": asset("vault-v0.61.0", "mrenclave.txt")},
			{"tag_name": "evil-v1", "assets": asset("evil-v1", "mrenclave.txt")},
		})
	}))
	t.Cleanup(f.api.Close)

	savedAPI, savedAsset, savedHost, savedHTTP := vaultReleasesAPI, vaultReleaseAsset, githubAPIHost, releaseHTTP
	t.Cleanup(func() {
		vaultReleasesAPI, vaultReleaseAsset, githubAPIHost, releaseHTTP = savedAPI, savedAsset, savedHost, savedHTTP
		UseNone()
	})
	vaultReleasesAPI, vaultReleaseAsset = f.api.URL+"/releases", f.dl.URL+"/download/"
	u, _ := url.Parse(f.api.URL)
	githubAPIHost = u.Host
	// Both test servers' certificates.
	pool := f.api.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	pool.AddCert(f.dl.Certificate())
	releaseHTTP = f.api.Client()
	return f
}

// No platform source, no vault build: a private deployment trusts none.
func TestNoSourceTrustsNothing(t *testing.T) {
	f := newFixture(t)
	UseNone()
	if _, err := Check(context.Background(), build("a")); !errors.Is(err, ErrNoSource) {
		t.Fatalf("got %v", err)
	}
	if f.apiHits != 0 {
		t.Fatal("GitHub was asked with no source")
	}
}

// Each platform trusts its own asset of a published release at or above the
// floor, and nothing else.
func TestEachPlatformTrustsItsOwnPublishedBuilds(t *testing.T) {
	newFixture(t)
	ctx := context.Background()

	UseProduction()
	if tag, err := Check(ctx, strings.ToUpper(build("a"))); err != nil || tag != "vault-v0.63.0" {
		t.Fatalf("production build: %q %v", tag, err)
	}
	for name, b := range map[string]string{
		"the test build": build("b"), "a draft": build("d"), "a prerelease": build("c"),
		"below the floor": build("9"), "another tag": build("e"), "unknown": build("f"), "not hex": "xyz",
	} {
		if _, err := Check(ctx, b); !errors.Is(err, ErrUnpublished) {
			t.Errorf("production, %s: %v", name, err)
		}
	}

	UseTest()
	if tag, err := Check(ctx, build("b")); err != nil || tag != "vault-v0.63.0" {
		t.Fatalf("test build: %q %v", tag, err)
	}
	if _, err := Check(ctx, build("a")); !errors.Is(err, ErrUnpublished) {
		t.Errorf("the production build was trusted on the test platform: %v", err)
	}
}

// An answer is kept for the process, and a new platform starts afresh.
func TestAnswersAreKeptForTheRun(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	UseProduction()
	for i := 0; i < 3; i++ {
		if _, err := Check(ctx, build("a")); err != nil {
			t.Fatal(err)
		}
		_, _ = Check(ctx, build("f"))
	}
	if n := atomic.LoadInt32(&f.apiHits); n != 2 {
		t.Fatalf("%d release-list reads for two builds, want 2", n)
	}
	UseProduction()
	_, _ = Check(ctx, build("a"))
	if n := atomic.LoadInt32(&f.apiHits); n != 3 {
		t.Fatalf("a new source reused old answers (%d reads)", n)
	}
}

// GITHUB_TOKEN goes to the API host only, never with an asset download.
func TestTheTokenGoesToTheAPIOnly(t *testing.T) {
	f := newFixture(t)
	t.Setenv("GITHUB_TOKEN", "ghp_test")
	UseProduction()
	if _, err := Check(context.Background(), build("a")); err != nil {
		t.Fatal(err)
	}
	if got := f.apiAuth.Load().(string); got != "Bearer ghp_test" {
		t.Fatalf("API request: %q", got)
	}
	if f.dlHits == 0 {
		t.Fatal("no asset was downloaded")
	}
	if got := f.dlAuth.Load().(string); got != "" {
		t.Fatalf("the token went with an asset download: %q", got)
	}
	// And not to the API over plain http.
	if isAPIHost(&url.URL{Scheme: "http", Host: githubAPIHost}) {
		t.Fatal("plain http counted as the API host")
	}
}

func TestTheFloor(t *testing.T) {
	for tag, ok := range map[string]bool{
		"vault-v0.62.0": true, "vault-v0.62.1": true, "vault-v0.63.0": true, "vault-v1.0.0": true,
		"vault-v0.61.9": false, "vault-v0.19.0": false, "vault-v0.6.200": false,
		"vault-v0.62": false, "v0.62.0": false, "vault-v0.62.0-rc1": false,
	} {
		if got := atOrAboveFloor(tag); got != ok {
			t.Errorf("%s: %v", tag, got)
		}
	}
}
