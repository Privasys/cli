// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package vaultrelease says whether a vault build is a published vault
// release, read from GitHub, without the control plane. Every vault the CLI
// dials is checked here first (internal/secrets/vaultdial.go).
package vaultrelease

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/cli/internal/envelope"
)

// The vault builds the CLI trusts on its own, without the control plane: the
// published releases of Privasys's Enclave Vault, each stating its build in a
// mrenclave.txt asset (the production platform's) and, from vault-v0.62.0, a
// mrenclave.dev.txt asset (the test platform's), as the Wallet reads them. A
// private deployment's come from the repository its configuration names.
var (
	githubAPIBase      = "https://api.github.com/repos/"
	githubDownloadBase = "https://github.com/"
	// githubAPIHost is the only host the optional GITHUB_TOKEN is sent to.
	githubAPIHost = "api.github.com"
)

// PrivasysRepo is where Privasys's vault releases are published.
const PrivasysRepo = "Privasys/enclave-vaults"

// The asset each Privasys platform's vaults state their build in.
const (
	ProductionAsset = "mrenclave.txt"
	TestAsset       = "mrenclave.dev.txt"
)

// floor is the oldest vault release trusted on a Privasys platform, whatever
// the flags: every build before it predates the OIDC fix and is retired.
var floor = [3]int{0, 62, 0}

const vaultReleaseMaxRead = 4096

var (
	vaultReleaseTag = regexp.MustCompile(`^vault-v(\d+)\.(\d+)\.(\d+)$`)
	// A private deployment's tags are its own; they must still be one plain
	// path segment.
	privateTag = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
)

// releaseHTTP reads the release list and assets.
var releaseHTTP = &http.Client{Timeout: 30 * time.Second}

// ErrUnpublished: the vaults' build is not a published vault release.
var ErrUnpublished = errors.New("the vaults' build is not a published vault release")

// ErrNoSource: this run's platform names no vault release source, so no vault
// build can be trusted.
var ErrNoSource = errors.New("no vault release source for this platform")

// Source is where a platform's vault builds are published.
type Source struct {
	// Platform names the platform in messages.
	Platform string
	// Repo is the GitHub repository, owner/name.
	Repo string
	// Asset is the release asset stating the build.
	Asset string
	// Floor applies the Privasys tag form and floor.
	Floor bool
	// Pin, when set, requires a release statement every pinned key signed
	// (statement.go). A private deployment's source always has one.
	Pin *envelope.Pin
}

func (s *Source) releasesURL() string { return githubAPIBase + s.Repo + "/releases?per_page=100" }
func (s *Source) assetURL(tag, name string) string {
	return githubDownloadBase + s.Repo + "/releases/download/" + tag + "/" + name
}

var (
	mu        sync.Mutex
	active    *Source
	activeErr error
	memo      = map[string]result{}
)

type result struct {
	tag string
	err error
}

// UseProduction makes this run trust the production platform's vault builds.
func UseProduction() {
	use(&Source{Platform: "production", Repo: PrivasysRepo, Asset: ProductionAsset, Floor: true}, nil)
}

// UseTest makes this run trust the test platform's vault builds.
func UseTest() {
	use(&Source{Platform: "test", Repo: PrivasysRepo, Asset: TestAsset, Floor: true}, nil)
}

// TestPlatform reports whether this run is for the test platform (UseTest).
func TestPlatform() bool {
	mu.Lock()
	defer mu.Unlock()
	return active != nil && active.Platform == "test"
}

// UseNone makes this run trust no vault build.
func UseNone() { use(nil, nil) }

// UsePrivate makes this run trust a private deployment's vault builds: the
// signed releases of the repository its configuration names (Private). A
// configuration that cannot be used leaves the run trusting nothing, and the
// error says why.
func UsePrivate(p Private) error {
	if p.IsZero() {
		UseNone()
		return nil
	}
	s, err := p.Build()
	if err != nil {
		use(nil, err)
		return err
	}
	use(s, nil)
	return nil
}

func use(s *Source, why error) {
	mu.Lock()
	defer mu.Unlock()
	active, activeErr = s, why
	memo = map[string]result{}
}

// source is this run's vault release source, or why there is none.
func source() (*Source, error) {
	mu.Lock()
	s, why := active, activeErr
	mu.Unlock()
	if s != nil {
		return s, nil
	}
	if why != nil {
		return nil, fmt.Errorf("%w: the configured vault release source cannot be used: %v", ErrNoSource, why)
	}
	return nil, fmt.Errorf("%w: a private deployment's vaults are trusted only from a signed release source of its own: set vault-release-source, vault-release-asset and vault-release-keys with `privasys config set`", ErrNoSource)
}

// Check names the published release built as mrenclave, for this run's
// platform, or refuses. Answers are kept for this process only, so a release
// withdrawn (marked a prerelease) is refused from the next run on.
func Check(ctx context.Context, mrenclave string) (string, error) {
	s, err := source()
	if err != nil {
		return "", err
	}
	want := strings.ToLower(strings.TrimSpace(mrenclave))
	key := s.Asset + "|" + want
	mu.Lock()
	r, ok := memo[key]
	mu.Unlock()
	if ok {
		return r.tag, r.err
	}
	tag, err := published(ctx, s, want)
	if err != nil {
		err = fmt.Errorf("the vaults' build %s is not trusted on the %s platform: %w", want, s.Platform, err)
	}
	mu.Lock()
	if active == s {
		memo[key] = result{tag, err}
	}
	mu.Unlock()
	return tag, err
}

// Published names the published vault release of this run's platform whose
// build is mrenclave, or refuses: Check, kept for the BYOK re-home, which
// names the release it trusts.
func Published(ctx context.Context, mrenclave string) (string, error) {
	return Check(ctx, mrenclave)
}

// Build is the build the published vault release tag states for this run's
// platform, or a refusal: how an owner names a build to approve ahead of a
// vault roll, by its release and never as a raw measurement. The release is
// held to Check's rules.
func Build(ctx context.Context, tag string) (string, error) {
	s, err := source()
	if err != nil {
		return "", err
	}
	tag = strings.TrimSpace(tag)
	rels, err := readReleases(ctx, s)
	if err != nil {
		return "", err
	}
	for _, r := range rels {
		if r.Tag != tag {
			continue
		}
		build, ok, refused, err := releaseBuild(ctx, s, r, "")
		switch {
		case err != nil:
			return "", err
		case refused != nil:
			return "", fmt.Errorf("%w: %v", ErrUnpublished, refused)
		case !ok:
			return "", fmt.Errorf("%w: %s is not a vault release trusted on the %s platform", ErrUnpublished, tag, s.Platform)
		}
		return build, nil
	}
	return "", fmt.Errorf("%w: no release %s for the %s platform", ErrUnpublished, tag, s.Platform)
}

// release is one GitHub release, as the list gives it.
type release struct {
	Tag        string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
	Assets     []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

// readReleases reads s's release list from GitHub on every run. The last list
// is kept on disk with its ETag and asked for with If-None-Match: GitHub
// answers 304 when it is unchanged, which costs none of the rate limit, and
// only then is the kept copy used. A changed list (a release withdrawn, say)
// comes back whole and replaces it; any other answer refuses, as without the
// cache.
func readReleases(ctx context.Context, s *Source) ([]release, error) {
	u := s.releasesURL()
	etag, kept := loadList(u)
	body, newTag, unchanged, err := releaseGetIf(ctx, u, etag, 4<<20)
	if err != nil {
		return nil, fmt.Errorf("read the published vault releases: %w", err)
	}
	if unchanged {
		if kept == nil {
			return nil, fmt.Errorf("read the published vault releases: %s answered 304 to a request that named no copy", u)
		}
		body = kept
	}
	var rels []release
	if err := json.Unmarshal(body, &rels); err != nil {
		return nil, fmt.Errorf("read the published vault releases: %w", err)
	}
	if !unchanged {
		storeList(u, newTag, body)
	}
	return rels, nil
}

// listCacheDir is where release lists are kept, one file per list; a test
// points it elsewhere.
var listCacheDir = func() (string, error) {
	d, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "privasys", "vault-releases"), nil
}

// etagForm is the ETag a kept list may carry: a quoted, printable, bounded
// value, weak or strong.
var etagForm = regexp.MustCompile(`^(W/)?"[\x21\x23-\x7e]{0,200}"$`)

func listCacheFile(u string) (string, error) {
	dir, err := listCacheDir()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(u))
	return filepath.Join(dir, hex.EncodeToString(sum[:16])+".json"), nil
}

// loadList is the kept copy of the list at u and its ETag: its first line is
// the ETag, the rest the list as GitHub sent it. A copy that is unreadable,
// carries a malformed ETag or does not parse as a release list is removed,
// and the list is fetched whole.
func loadList(u string) (string, []byte) {
	path, err := listCacheFile(u)
	if err != nil {
		return "", nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", nil
	}
	line, body, ok := bytes.Cut(raw, []byte("\n"))
	var rels []release
	if !ok || !etagForm.Match(line) || json.Unmarshal(body, &rels) != nil {
		_ = os.Remove(path)
		return "", nil
	}
	return string(line), body
}

// storeList keeps the list at u with its ETag, written whole or not at all
// (a temporary file renamed over the old one), readable by this user only.
// A list without a usable ETag removes the kept copy. Failing to keep it costs
// only the next run's quota.
func storeList(u, etag string, body []byte) {
	path, err := listCacheFile(u)
	if err != nil {
		return
	}
	if !etagForm.MatchString(etag) {
		_ = os.Remove(path)
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".list-*")
	if err != nil {
		return
	}
	tmp := f.Name()
	_, werr := f.Write(append([]byte(etag+"\n"), body...))
	cerr := f.Close()
	if werr != nil || cerr != nil || os.Chmod(tmp, 0o600) != nil || os.Rename(tmp, path) != nil {
		_ = os.Remove(tmp)
	}
}

// published reads the releases for the one built as want.
func published(ctx context.Context, s *Source, want string) (string, error) {
	if !hex64.MatchString(want) {
		return "", fmt.Errorf("%w: %q is not a build", ErrUnpublished, want)
	}
	rels, err := readReleases(ctx, s)
	if err != nil {
		return "", err
	}
	var refused error
	for _, r := range rels {
		_, ok, why, err := releaseBuild(ctx, s, r, want)
		if err != nil {
			return "", err
		}
		if why != nil {
			refused = why
			continue
		}
		if ok {
			return r.Tag, nil
		}
	}
	if refused != nil {
		return "", fmt.Errorf("%w: %v", ErrUnpublished, refused)
	}
	if s.Floor {
		return "", fmt.Errorf("%w (vault-v%d.%d.%d or later, %s)", ErrUnpublished, floor[0], floor[1], floor[2], s.Asset)
	}
	return "", fmt.Errorf("%w (%s, %s)", ErrUnpublished, s.Repo, s.Asset)
}

// releaseBuild reads the build r states, when r is a release s trusts. A
// draft, a prerelease, a tag of another form (or below the floor, for
// Privasys), or an asset anywhere but the release's own is never one (ok
// false); with want, neither is a release stating another build. With a pin,
// a release whose statement does not open under it or does not list the
// asset's exact bytes is refused (refused set). err is a failed read.
func releaseBuild(ctx context.Context, s *Source, r release, want string) (build string, ok bool, refused, err error) {
	if r.Draft || r.Prerelease {
		return "", false, nil, nil
	}
	if s.Floor && !atOrAboveFloor(r.Tag) || !s.Floor && !privateTag.MatchString(r.Tag) {
		return "", false, nil, nil
	}
	var assetURL, statementURL string
	for _, a := range r.Assets {
		switch {
		case a.Name == s.Asset && a.URL == s.assetURL(r.Tag, s.Asset):
			assetURL = a.URL
		case a.Name == StatementAsset && a.URL == s.assetURL(r.Tag, StatementAsset):
			statementURL = a.URL
		}
	}
	if assetURL == "" {
		return "", false, nil, nil
	}
	got, err := releaseGet(ctx, assetURL, vaultReleaseMaxRead)
	if err != nil {
		return "", false, nil, fmt.Errorf("read %s's build: %w", r.Tag, err)
	}
	build = strings.ToLower(strings.TrimSpace(string(got)))
	if want != "" && build != want {
		return "", false, nil, nil
	}
	if !hex64.MatchString(build) {
		return "", false, fmt.Errorf("%s's %s states no build", r.Tag, s.Asset), nil
	}
	if s.Pin == nil {
		return build, true, nil, nil
	}
	if statementURL == "" {
		return "", false, fmt.Errorf("%s has no %s", r.Tag, StatementAsset), nil
	}
	raw, err := releaseGet(ctx, statementURL, statementMaxRead)
	if err != nil {
		return "", false, nil, fmt.Errorf("read %s's %s: %w", r.Tag, StatementAsset, err)
	}
	if err := verifyStatement(s, r.Tag, got, raw); err != nil {
		return "", false, fmt.Errorf("%s: %w", r.Tag, err), nil
	}
	return build, true, nil, nil
}

// atOrAboveFloor: the tag is vault-vX.Y.Z and not older than the floor.
func atOrAboveFloor(tag string) bool {
	m := vaultReleaseTag.FindStringSubmatch(tag)
	if m == nil {
		return false
	}
	for i := 0; i < 3; i++ {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return false
		}
		if n != floor[i] {
			return n > floor[i]
		}
	}
	return true
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// releaseGet reads u. GITHUB_TOKEN, when set, raises GitHub's rate limit: it
// goes to api.github.com only, never on an asset download (github.com and the
// hosts it redirects to), and is never printed.
func releaseGet(ctx context.Context, u string, max int64) ([]byte, error) {
	body, _, _, err := releaseGetIf(ctx, u, "", max)
	return body, err
}

// releaseGetIf is releaseGet asking with If-None-Match when etag is set: it
// gives the body and ETag of a 200, or unchanged on a 304, and refuses any
// other answer.
func releaseGetIf(ctx context.Context, u, etag string, max int64) (body []byte, newTag string, unchanged bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, "", false, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" && isAPIHost(req.URL) {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := releaseHTTP.Do(req)
	if err != nil {
		return nil, "", false, redact(err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified && etag != "":
		return nil, "", true, nil
	case resp.StatusCode == http.StatusOK:
		body, err = io.ReadAll(io.LimitReader(resp.Body, max))
		return body, resp.Header.Get("ETag"), false, err
	case isAPIHost(req.URL) && (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests) && resp.Header.Get("X-RateLimit-Remaining") == "0":
		return nil, "", false, fmt.Errorf("%s answered %s: GitHub's rate limit for this network is spent; retry later, or set GITHUB_TOKEN to a fine-grained token with no permissions (public read only), never a gh login token", u, resp.Status)
	}
	return nil, "", false, fmt.Errorf("%s answered %s", u, resp.Status)
}

func isAPIHost(u *url.URL) bool {
	return u.Scheme == "https" && strings.EqualFold(u.Host, githubAPIHost)
}

// redact keeps a transport error from carrying anything but the URL.
func redact(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s %s: %v", ue.Op, ue.URL, ue.Err)
	}
	return err
}
