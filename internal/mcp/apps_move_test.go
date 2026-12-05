// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package mcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/Privasys/cli/internal/api"
)

// apps_move finds the account among the caller's admin accounts, by name too,
// and sends only its id. An account they only belong to is refused, and the
// account names that reach the agent are clean.
func TestMCPAppsMove(t *testing.T) {
	keyring.MockInit()
	t.Setenv("PRIVASYS_CONFIG_DIR", t.TempDir())
	var bodies []string
	pending := false
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"accounts":[{"id":"acc-1","name":"Acme","slug":"acme","role":"admin"},{"id":"acc-2","name":"Other\u001b[2J","role":"member"}]}`))
			return
		}
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, r.URL.Path+" "+string(b))
		if strings.Contains(string(b), "acc-1") && pending {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"pending","move":{"id":"m-1"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"moved","app":"app-1","billing_config":"not needed"}`))
	}))
	defer platform.Close()
	srv := NewServer(func(ctx context.Context) (Deps, error) {
		return Deps{Issuer: "https://privasys.id", Endpoint: platform.URL,
			Token: "h.e30.s", Client: api.New(platform.URL, "t"), Authed: true}, nil
	}, "test")
	call := func(account string) string {
		resps := run(t, srv, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"apps_move","arguments":{"app_id":"app-1","account":"`+account+`"}}}`)
		text, err := json.Marshal(resps)
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
	if got := call("Acme"); !strings.Contains(got, "not needed") {
		t.Errorf("by name: %s", got)
	}
	if strings.Join(bodies, "|") != `/api/v1/apps/app-1/account {"account_id":"acc-1"}` {
		t.Errorf("sent %q", bodies)
	}
	// Waiting for another admin: the agent is told it has not moved.
	pending = true
	if got := call("acme"); !strings.Contains(got, "Not moved yet") || !strings.Contains(got, "cannot confirm") {
		t.Errorf("pending: %s", got)
	}
	bodies = nil
	got := call("Other")
	if !strings.Contains(got, "no account you administer") || strings.Contains(got, `\u001b`) || len(bodies) != 0 {
		t.Errorf("a member's account: %s, sent %q", got, bodies)
	}
}
