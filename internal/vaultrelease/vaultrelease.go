// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package vaultrelease says whether a vault build is a published Privasys
// vault release, read from GitHub, without the control plane.
package vaultrelease

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// The vault builds the CLI trusts on its own, without the control plane: the
// published releases of Privasys's Enclave Vault, each stating its build in a
// mrenclave.txt asset, as the Wallet reads them.
var (
	vaultReleasesAPI  = "https://api.github.com/repos/Privasys/enclave-vaults/releases?per_page=100"
	vaultReleaseAsset = "https://github.com/Privasys/enclave-vaults/releases/download/"
)

const vaultReleaseMaxRead = 4096

var vaultReleaseTag = regexp.MustCompile(`^vault-v\d+\.\d+\.\d+$`)

// releaseHTTP reads the release list and assets. It carries no token.
var releaseHTTP = &http.Client{Timeout: 30 * time.Second}

// ErrUnpublished: the vaults' build is not a published Privasys vault release.
var ErrUnpublished = errors.New("the vaults' build is not a published Privasys vault release")

// Published names the published Privasys vault release built as
// mrenclave, or ErrUnpublished. A draft, a prerelease, a tag of another
// form or an asset anywhere but the release's own is never a match.
func Published(ctx context.Context, mrenclave string) (string, error) {
	want := strings.ToLower(strings.TrimSpace(mrenclave))
	if !hex64.MatchString(want) {
		return "", fmt.Errorf("%w: %q is not a build", ErrUnpublished, mrenclave)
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
		if r.Draft || r.Prerelease || !vaultReleaseTag.MatchString(r.Tag) {
			continue
		}
		for _, a := range r.Assets {
			if a.Name != "mrenclave.txt" || a.URL != vaultReleaseAsset+r.Tag+"/mrenclave.txt" {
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
	return "", fmt.Errorf("%w: %s", ErrUnpublished, want)
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func releaseGet(ctx context.Context, u string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := releaseHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", u, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, max))
}
