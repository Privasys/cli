// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package vaultrelease

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func build(c string) string { return strings.Repeat(c, 64) }

// rel is one release the fixture serves: its assets by name.
type rel struct {
	tag        string
	draft, pre bool
	assets     map[string]string
	elsewhere  bool // the assets' URLs point off the release
}

// fixture serves a repository's release list (api) and its assets (dl) from
// two TLS servers, like api.github.com and github.com, and counts what each
// got.
type fixture struct {
	api, dl         *httptest.Server
	apiHits, dlHits int32
	apiAuth, dlAuth atomic.Value
	notModified     int32        // the list answered 304
	ifNoneMatch     atomic.Value // the last If-None-Match the list got
	limited         atomic.Bool  // the list answers GitHub's rate-limit refusal
	mu              sync.Mutex
	rels            []rel
}

func (f *fixture) list() []rel {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rels
}

func (f *fixture) setList(rels ...rel) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rels = rels
}

func newFixture(t *testing.T, repo string, rels ...rel) *fixture {
	t.Helper()
	f := &fixture{rels: rels}
	f.apiAuth.Store("")
	f.dlAuth.Store("")
	f.ifNoneMatch.Store("")
	prefix := "/" + repo + "/releases/download/"
	f.dl = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&f.dlHits, 1)
		if a := r.Header.Get("Authorization"); a != "" {
			f.dlAuth.Store(a)
		}
		tag, name, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, prefix), "/")
		for _, rl := range f.list() {
			if body, ok := rl.assets[name]; ok && rl.tag == tag && strings.HasPrefix(r.URL.Path, prefix) {
				_, _ = w.Write([]byte(body))
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(f.dl.Close)
	f.api = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&f.apiHits, 1)
		f.apiAuth.Store(r.Header.Get("Authorization"))
		f.ifNoneMatch.Store(r.Header.Get("If-None-Match"))
		if f.limited.Load() {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path != "/repos/"+repo+"/releases" {
			http.NotFound(w, r)
			return
		}
		var out []map[string]any
		for _, rl := range f.list() {
			var as []map[string]string
			names := make([]string, 0, len(rl.assets))
			for n := range rl.assets {
				names = append(names, n)
			}
			sort.Strings(names) // a stable list, so its ETag is
			for _, n := range names {
				u := f.dl.URL + prefix + rl.tag + "/" + n
				if rl.elsewhere {
					u = "https://elsewhere.example/" + n
				}
				as = append(as, map[string]string{"name": n, "browser_download_url": u})
			}
			out = append(out, map[string]any{"tag_name": rl.tag, "draft": rl.draft, "prerelease": rl.pre, "assets": as})
		}
		body, _ := json.Marshal(out)
		sum := sha256.Sum256(body)
		etag := `W/"` + hex.EncodeToString(sum[:]) + `"`
		if r.Header.Get("If-None-Match") == etag {
			atomic.AddInt32(&f.notModified, 1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		_, _ = w.Write(body)
	}))
	t.Cleanup(f.api.Close)

	savedAPI, savedDL, savedHost, savedHTTP, savedCache := githubAPIBase, githubDownloadBase, githubAPIHost, releaseHTTP, listCacheDir
	t.Cleanup(func() {
		githubAPIBase, githubDownloadBase, githubAPIHost, releaseHTTP, listCacheDir = savedAPI, savedDL, savedHost, savedHTTP, savedCache
		UseNone()
	})
	cache := t.TempDir()
	listCacheDir = func() (string, error) { return cache, nil }
	githubAPIBase, githubDownloadBase = f.api.URL+"/repos/", f.dl.URL+"/"
	u, _ := url.Parse(f.api.URL)
	githubAPIHost = u.Host
	pool := f.api.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	pool.AddCert(f.dl.Certificate())
	releaseHTTP = f.api.Client()
	return f
}

// privasysReleases is a release history of Privasys's vaults.
func privasysReleases() []rel {
	return []rel{
		{tag: "vault-v0.64.0", draft: true, assets: map[string]string{"mrenclave.txt": build("d")}},
		{tag: "vault-v0.63.0", assets: map[string]string{"mrenclave.txt": build("a"), "mrenclave.dev.txt": build("b") + "\n"}},
		{tag: "vault-v0.62.1", pre: true, assets: map[string]string{"mrenclave.txt": build("c")}},
		{tag: "vault-v0.62.0", elsewhere: true, assets: map[string]string{"mrenclave.txt": build("8")}},
		{tag: "vault-v0.61.0", assets: map[string]string{"mrenclave.txt": build("9")}},
		{tag: "evil-v1", assets: map[string]string{"mrenclave.txt": build("e")}},
	}
}

// No platform source, no vault build: a private deployment trusts none.
func TestNoSourceTrustsNothing(t *testing.T) {
	f := newFixture(t, PrivasysRepo, privasysReleases()...)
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
	newFixture(t, PrivasysRepo, privasysReleases()...)
	ctx := context.Background()

	UseProduction()
	if tag, err := Check(ctx, strings.ToUpper(build("a"))); err != nil || tag != "vault-v0.63.0" {
		t.Fatalf("production build: %q %v", tag, err)
	}
	for name, b := range map[string]string{
		"the test build": build("b"), "a draft": build("d"), "a prerelease": build("c"), "an asset elsewhere": build("8"),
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
	f := newFixture(t, PrivasysRepo, privasysReleases()...)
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
	f := newFixture(t, PrivasysRepo, privasysReleases()...)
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

// A release named by its tag states its build for this platform, held to
// Check's rules: no draft, prerelease, other tag form, asset elsewhere, or
// release below the floor, and no other platform's asset.
func TestBuildByTag(t *testing.T) {
	newFixture(t, PrivasysRepo, privasysReleases()...)
	ctx := context.Background()

	UseProduction()
	if b, err := Build(ctx, " vault-v0.63.0 "); err != nil || b != build("a") {
		t.Fatalf("production: %q %v", b, err)
	}
	for _, tag := range []string{"vault-v0.64.0", "vault-v0.62.1", "vault-v0.62.0", "vault-v0.61.0", "evil-v1", "vault-v9.9.9", ""} {
		if b, err := Build(ctx, tag); !errors.Is(err, ErrUnpublished) {
			t.Errorf("%q: %q %v", tag, b, err)
		}
	}

	UseTest()
	if b, err := Build(ctx, "vault-v0.63.0"); err != nil || b != build("b") {
		t.Fatalf("test: %q %v", b, err)
	}

	UseNone()
	if _, err := Build(ctx, "vault-v0.63.0"); !errors.Is(err, ErrNoSource) {
		t.Fatalf("no source: %v", err)
	}
}

// The release list is asked for on every run, with the kept copy's ETag: an
// unchanged list (304) costs none of the rate limit and the copy answers; a
// changed one (a release withdrawn) replaces it at once; a refusal refuses,
// copy or not.
func TestReleaseListKeptByETag(t *testing.T) {
	f := newFixture(t, PrivasysRepo, privasysReleases()...)
	ctx := context.Background()
	run := func() (string, error) {
		UseProduction() // a new run: nothing kept in the process
		return Check(ctx, build("a"))
	}
	if tag, err := run(); err != nil || tag != "vault-v0.63.0" || f.ifNoneMatch.Load() != "" {
		t.Fatalf("first run: %q %v, asked with %q", tag, err, f.ifNoneMatch.Load())
	}
	path, _ := listCacheFile(privasysListURL())
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("kept copy: %v %v", st, err)
	}
	if tag, err := run(); err != nil || tag != "vault-v0.63.0" || atomic.LoadInt32(&f.notModified) != 1 || f.ifNoneMatch.Load() == "" {
		t.Fatalf("second run: %q %v, %d unchanged", tag, err, f.notModified)
	}

	// Withdrawn: the list changes, comes back whole, and is refused at once.
	rels := privasysReleases()
	rels[1].pre = true
	f.setList(rels...)
	if _, err := run(); !errors.Is(err, ErrUnpublished) {
		t.Fatalf("a withdrawn release was trusted: %v", err)
	}
	if _, err := run(); !errors.Is(err, ErrUnpublished) || atomic.LoadInt32(&f.notModified) != 2 {
		t.Fatalf("after the withdrawal: %v, %d unchanged", err, f.notModified)
	}

	// Rate-limited: refused, though a copy is kept.
	f.setList(privasysReleases()...)
	f.limited.Store(true)
	if _, err := run(); err == nil || !strings.Contains(err.Error(), "no permissions") {
		t.Fatalf("rate-limited: %v", err)
	}
	f.limited.Store(false)

	// A copy that does not parse, or whose ETag line is malformed, is dropped
	// and the list is read whole.
	for _, bad := range []string{"W/\"x\"\nnot json", "no etag here\n[]", "\"a b\"\n[]", ""} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if tag, err := run(); err != nil || tag != "vault-v0.63.0" || f.ifNoneMatch.Load() != "" {
			t.Fatalf("copy %q: %q %v, asked with %q", bad, tag, err, f.ifNoneMatch.Load())
		}
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Errorf("%d files kept, want 1 (no temporary files left)", len(entries))
	}
}

// privasysListURL is the production source's list URL.
func privasysListURL() string {
	return (&Source{Repo: PrivasysRepo}).releasesURL()
}
