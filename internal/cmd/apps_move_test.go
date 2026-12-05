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
	moveID   = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
)

const waitingMove = `{"id":"` + moveID + `","app_id":"` + moveApp + `","from_account":"` + twinAcc + `","to_account":"` + adminAcc + `",` +
	`"requested_by":"u2","status":"pending","created_at":"2026-12-05T10:00:00Z","expires_at":"2026-12-12T10:00:00Z",` +
	`"from_name":"Twin\u001b[2J","to_name":"Acme","requester_name":"Ann"}`

type movePlatform struct {
	sent    []string // what changed: "move <account>", "confirm <id>", "cancel <id>"
	answer  int      // the answer to a move: 200 or 202
	waiting bool     // a move waits on the app
}

func newMovePlatform(t *testing.T) *movePlatform {
	t.Helper()
	keyring.MockInit()
	p := &movePlatform{answer: http.StatusOK}
	base := "/api/v1/apps/" + moveApp + "/account"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/accounts":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"accounts": []map[string]string{
				{"id": adminAcc, "name": "Acme", "slug": "acme", "role": "admin"},
				{"id": twinAcc, "name": "Twin", "role": "admin"},
				{"id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd", "name": "Twin", "role": "admin"},
				{"id": memberAc, "name": "Other", "slug": "other", "role": "member"},
			}})
		case r.Method == http.MethodGet && r.URL.Path == base+"/move":
			if p.waiting {
				_, _ = w.Write([]byte(`{"move":` + waitingMove + `}`))
			} else {
				_, _ = w.Write([]byte(`{"move":null}`))
			}
		case r.Method == http.MethodPost && r.URL.Path == base:
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			p.sent = append(p.sent, "move "+body["account_id"])
			if p.waiting {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":"a move of this app already waits for confirmation: cancel it first","move":` + waitingMove + `}`))
				return
			}
			if p.answer == http.StatusAccepted {
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"status":"pending","move":` + waitingMove + `}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": "moved", "app": moveApp, "from": twinAcc,
				"account": map[string]string{"id": body["account_id"]}, "billing_config": "failed: the enclave did not answer"})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, base+"/move/"):
			rest := strings.Split(strings.TrimPrefix(r.URL.Path, base+"/move/"), "/")
			p.sent = append(p.sent, rest[1]+" "+rest[0])
			if rest[1] == "cancel" {
				_, _ = w.Write([]byte(`{"status":"cancelled"}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"moved","app":"` + moveApp + `","billing_config":"not needed"}`))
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
	return p
}

func runMove(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errb bytes.Buffer
	root := NewRoot()
	root.SetArgs(append([]string{"apps", "move", moveApp, "--format", "table"}, args...))
	root.SetOut(&out)
	root.SetErr(&errb)
	err = root.Execute()
	return out.String(), errb.String(), err
}

func TestAppsMoveFindsTheAccount(t *testing.T) {
	p := newMovePlatform(t)
	for _, to := range []string{adminAcc, "acme", "ACME", "Acme"} {
		p.sent = nil
		out, stderr, err := runMove(t, "--to", to, "--yes")
		if err != nil || strings.Join(p.sent, ",") != "move "+adminAcc || !strings.Contains(out, `"Acme" (`+adminAcc+`)`) {
			t.Errorf("--to %s: %v, sent %v, %q", to, err, p.sent, out)
		}
		if !strings.Contains(stderr, "billing settings of the running app: failed: the enclave did not answer") {
			t.Errorf("--to %s: the billing settings were not shown: %q", to, stderr)
		}
	}
	p.sent = nil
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
	for _, args := range [][]string{{"--to", "acme", "--no-input"}, {"--to", "acme", "--status"}, {}} {
		if _, _, err := runMove(t, args...); err == nil {
			t.Errorf("%v was run", args)
		}
	}
	if len(p.sent) != 0 {
		t.Errorf("sent %v", p.sent)
	}
}

// A move that waits for another admin is said so, and is neither a success nor
// an error.
func TestAppsMoveThatWaits(t *testing.T) {
	p := newMovePlatform(t)
	p.answer = http.StatusAccepted
	out, _, err := runMove(t, "--to", "acme", "--yes")
	if err != nil || !strings.Contains(out, "Not moved yet: the move waits for another admin of \"Twin[2J\" ("+twinAcc+")") ||
		!strings.Contains(out, "2026-12-12 10:00 UTC") || strings.Contains(out, "Moved") {
		t.Errorf("%v: %q", err, out)
	}

	// A second request says where the waiting one is.
	p.waiting = true
	if _, _, err := runMove(t, "--to", "acme", "--yes"); err == nil || !strings.Contains(err.Error(), "--status") {
		t.Errorf("a second move: %v", err)
	}
	out, _, err = runMove(t, "--status")
	if err != nil || !strings.Contains(out, `asked by "Ann"`) || !strings.Contains(out, `"Acme" (`+adminAcc+`)`) {
		t.Errorf("--status: %v, %q", err, out)
	}

	// A confirmation is a person's at a terminal: never --yes, --no-input or a
	// pipe (the tests have no terminal). A cancel may be scripted, and acts on
	// the move shown, by its id.
	p.sent = nil
	for _, args := range [][]string{{"--confirm", "--yes"}, {"--confirm", "--no-input"}, {"--confirm"}} {
		if _, _, err := runMove(t, args...); err == nil || !strings.Contains(err.Error(), "portal") {
			t.Errorf("%v: %v", args, err)
		}
	}
	_, stderr, err := runMove(t, "--cancel", "--yes")
	if err != nil || !strings.Contains(stderr, `asked by "Ann"`) {
		t.Errorf("--cancel: %v, %q", err, stderr)
	}
	if got := strings.Join(p.sent, ","); got != "cancel "+moveID {
		t.Errorf("sent %s", got)
	}

	p.waiting = false
	if _, _, err := runMove(t, "--confirm", "--yes"); err == nil {
		t.Error("confirmed a move that does not wait")
	}
}
