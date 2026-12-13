// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package vaultrelease says whether a vault build is a published vault
// release, read from GitHub, without the control plane. Every vault the CLI
// dials is checked here first (internal/secrets/vaultdial.go).
package vaultrelease

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The vault builds the CLI trusts on its own, without the control plane: the
// published releases of Privasys's Enclave Vault, each stating its build in a
// mrenclave.txt asset (the production platform's) and, from vault-v0.62.0, a
// mrenclave.dev.txt asset (the test platform's), as the Wallet reads them.
var (
	vaultReleasesAPI  = "https://api.github.com/repos/Privasys/enclave-vaults/releases?per_page=100"
	vaultReleaseAsset = "https://github.com/Privasys/enclave-vaults/releases/download/"
	// githubAPIHost is the only host the optional GITHUB_TOKEN is sent to.
	githubAPIHost = "api.github.com"
)

// The asset each Privasys platform's vaults state their build in.
const (
	ProductionAsset = "mrenclave.txt"
	TestAsset       = "mrenclave.dev.txt"
)

// floor is the oldest vault release trusted on a Privasys platform, whatever
// the flags: every build before it predates the OIDC fix and is retired.
var floor = [3]int{0, 62, 0}

const vaultReleaseMaxRead = 4096

var vaultReleaseTag = regexp.MustCompile(`^vault-v(\d+)\.(\d+)\.(\d+)$`)

// releaseHTTP reads the release list and assets.
var releaseHTTP = &http.Client{Timeout: 30 * time.Second}

// ErrUnpublished: the vaults' build is not a published vault release.
var ErrUnpublished = errors.New("the vaults' build is not a published vault release")

// ErrNoSource: this run's platform names no vault release source, so no vault
// build can be trusted.
var ErrNoSource = errors.New("no vault release source for this platform")

// Source is where a platform's vault builds are published.
type Source struct {
	// Platform names the platform in messages ("production", "test").
	Platform string
	// Asset is the release asset stating the build.
	Asset string
}

var (
	mu     sync.Mutex
	active *Source
	memo   = map[string]result{}
)

type result struct {
	tag string
	err error
}

// UseProduction makes this run trust the production platform's vault builds.
func UseProduction() { use(&Source{Platform: "production", Asset: ProductionAsset}) }

// UseTest makes this run trust the test platform's vault builds.
func UseTest() { use(&Source{Platform: "test", Asset: TestAsset}) }

// UseNone makes this run trust no vault build: a private deployment's vaults
// need a signed release source of their own.
func UseNone() { use(nil) }

func use(s *Source) {
	mu.Lock()
	defer mu.Unlock()
	active = s
	memo = map[string]result{}
}

// Check names the published release built as mrenclave, for this run's
// platform, or refuses. Answers are kept for this process only, so a release
// withdrawn (marked a prerelease) is refused from the next run on.
func Check(ctx context.Context, mrenclave string) (string, error) {
	mu.Lock()
	s := active
	mu.Unlock()
	if s == nil {
		return "", fmt.Errorf("%w: a private deployment's vaults are trusted only from a signed release source of their own, and none is configured", ErrNoSource)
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

// published reads the releases: a draft, a prerelease, a tag of another form
// or below the floor, or an asset anywhere but the release's own is never a
// match.
func published(ctx context.Context, s *Source, want string) (string, error) {
	if !hex64.MatchString(want) {
		return "", fmt.Errorf("%w: %q is not a build", ErrUnpublished, want)
	}
	var releases []struct {
		Tag        string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
		Assets     []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	body, err := releaseGet(ctx, vaultReleasesAPI, 4<<20)
	if err != nil {
		return "", fmt.Errorf("read the published vault releases: %w", err)
	}
	if err := json.Unmarshal(body, &releases); err != nil {
		return "", fmt.Errorf("read the published vault releases: %w", err)
	}
	for _, r := range releases {
		if r.Draft || r.Prerelease || !atOrAboveFloor(r.Tag) {
			continue
		}
		for _, a := range r.Assets {
			if a.Name != s.Asset || a.URL != vaultReleaseAsset+r.Tag+"/"+s.Asset {
				continue
			}
			got, err := releaseGet(ctx, a.URL, vaultReleaseMaxRead)
			if err != nil {
				return "", fmt.Errorf("read %s's build: %w", r.Tag, err)
			}
			if strings.ToLower(strings.TrimSpace(string(got))) == want {
				return r.Tag, nil
			}
		}
	}
	return "", fmt.Errorf("%w (vault-v%d.%d.%d or later, %s)", ErrUnpublished, floor[0], floor[1], floor[2], s.Asset)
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" && isAPIHost(req.URL) {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := releaseHTTP.Do(req)
	if err != nil {
		return nil, redact(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", u, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, max))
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
