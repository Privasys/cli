// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/Privasys/cli/internal/config"
)

const (
	moveApp  = "11111111-1111-1111-1111-111111111111"
	adminAcc = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	twinAcc  = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	memberAc = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
)

// movePlatform lists the caller's accounts and records the moves it is sent.
func movePlatform(t *testing.T, billing string) (moves *[]string) {
	t.Helper()
	keyring.MockInit()
	moves = &[]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/accounts":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"accounts": []map[string]string{
				{"id": adminAcc, "name": "Acme", "slug": "acme", "role": "admin"},
				{"id": twinAcc, "name": "Twin", "role": "admin"},
				{"id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd", "name": "Twin", "role": "admin"},
				{"id": memberAc, "name": "Other", "slug": "other", "role": "member"},
			}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/apps/"+moveApp+"/account":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			*moves = append(*moves, body["account_id"])
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"app": moveApp, "from": twinAcc,
				"account": map[string]string{"id": body["account_id"]}, "billing_config": billing})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("PRIVASYS_CONFIG_DIR", t.TempDir())
	t.Setenv("PRIVASYS_ENDPOINT", srv.URL)
	t.Setenv("PRIVASYS_AUDIENCE", config.DefaultAudience)
	t.Setenv("PRIVASYS_ISSUER", srv.URL)
	t.Setenv("PRIVASYS_ACCESS_TOKEN", "e30."+base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u1"}`))+".s")
	return moves
}

func runMove(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errb bytes.Buffer
	root := NewRoot()
	root.SetArgs(append([]string{"apps", "move", moveApp}, args...))
	root.SetOut(&out)
	root.SetErr(&errb)
	err = root.Execute()
	return out.String(), errb.String(), err
}

func TestAppsMoveFindsTheAccount(t *testing.T) {
	moves := movePlatform(t, "not needed")
	for _, to := range []string{adminAcc, "acme", "ACME", "Acme"} {
		*moves = nil
		out, _, err := runMove(t, "--to", to, "--yes", "--format", "table")
		if err != nil || len(*moves) != 1 || (*moves)[0] != adminAcc || !strings.Contains(out, `"Acme" (`+adminAcc+`)`) {
			t.Errorf("--to %s: %v, moves %v, %q", to, err, *moves, out)
		}
	}
	*moves = nil
	for to, want := range map[string]struct{ code, lists string }{
		"Twin":  {"usage", twinAcc},      // two accounts share it: the id says which
		"other": {"not_found", adminAcc}, // a member, not an admin
		"none":  {"not_found", adminAcc},
	} {
		_, _, err := runMove(t, "--to", to, "--yes")
		if got, _ := classify(err); got != want.code || !strings.Contains(err.Error(), want.lists) || strings.Contains(err.Error(), memberAc) {
			t.Errorf("--to %s: %s, %v", to, got, err)
		}
	}
	// Never without a confirmation: --no-input without --yes is refused.
	if _, _, err := runMove(t, "--to", "acme", "--no-input"); err == nil {
		t.Error("moved without --yes")
	}
	if len(*moves) != 0 {
		t.Errorf("sent %v", *moves)
	}
}

func TestAppsMoveShowsTheBillingSettings(t *testing.T) {
	movePlatform(t, "failed: the enclave did not answer")
	_, stderr, err := runMove(t, "--to", "acme", "--yes", "--format", "table")
	if err != nil || !strings.Contains(stderr, "billing settings of the running app: failed: the enclave did not answer") {
		t.Errorf("%v: %q", err, stderr)
	}
}
