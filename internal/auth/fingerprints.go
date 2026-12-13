// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/Privasys/cli/internal/idphttp"
)

// maxFingerprintBatch is the identity provider's limit per request.
const maxFingerprintBatch = 200

// shortForm is the shape of the identity provider's short fingerprint:
// eight characters, an ellipsis, eight characters, from a-z and 2-7. The CLI
// shows the value as the identity provider gives it and never makes one; a
// value of any other shape is not shown.
var shortForm = regexp.MustCompile(`^[a-z2-7]{8}…[a-z2-7]{8}$`)

var appIDForm = regexp.MustCompile(`^[0-9a-f]{32}$`)

// TeamFingerprints asks the issuer for the short fingerprint of each account
// in ids, within app's team: the value people compare accounts by, as the
// Wallet's cards show it. An account the issuer leaves out (not on the team)
// has none. tok is the person's platform token.
func TeamFingerprints(ctx context.Context, issuer, tok, app string, ids []string) (map[string]string, error) {
	appID := strings.ToLower(strings.ReplaceAll(app, "-", ""))
	if !appIDForm.MatchString(appID) {
		return nil, fmt.Errorf("app id %q is not a UUID", app)
	}
	out := map[string]string{}
	var want []string
	seen := map[string]bool{}
	for _, id := range ids {
		if id != "" && !seen[id] {
			seen[id] = true
			want = append(want, id)
		}
	}
	for len(want) > 0 {
		n := len(want)
		if n > maxFingerprintBatch {
			n = maxFingerprintBatch
		}
		if err := fingerprintBatch(ctx, issuer, tok, appID, want[:n], out); err != nil {
			return nil, err
		}
		want = want[n:]
	}
	return out, nil
}

func fingerprintBatch(ctx context.Context, issuer, tok, appID string, ids []string, out map[string]string) error {
	body, err := json.Marshal(map[string][]string{"user_ids": ids})
	if err != nil {
		return err
	}
	u := strings.TrimRight(issuer, "/") + "/app-roles/" + url.PathEscape(appID) + "/fingerprints"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := idphttp.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the identity provider answered %d", resp.StatusCode)
	}
	var res struct {
		Fingerprints map[string]struct {
			Short string `json:"short"`
		} `json:"fingerprints"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return fmt.Errorf("the identity provider's fingerprints: %v", err)
	}
	asked := map[string]bool{}
	for _, id := range ids {
		asked[id] = true
	}
	for id, f := range res.Fingerprints {
		if asked[id] && shortForm.MatchString(f.Short) {
			out[id] = f.Short
		}
	}
	return nil
}
