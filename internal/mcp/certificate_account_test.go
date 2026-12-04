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

// No tool argument accepts a new certificate account: the agent is told the
// domains and that the owner has to decide, and nothing is accepted for them.
func TestMCPNeverAcceptsACertificateAccount(t *testing.T) {
	keyring.MockInit()
	t.Setenv("PRIVASYS_CONFIG_DIR", t.TempDir())
	var bodies []string
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"code":"new_certificate_account","domains":["a.example.com"],"error":"send accept_new_certificate_account: true"}`))
	}))
	defer platform.Close()
	srv := NewServer(func(ctx context.Context) (Deps, error) {
		return Deps{Issuer: "https://privasys.id", Endpoint: platform.URL,
			Token: "h.e30.s", Client: api.New(platform.URL, "t"), Authed: true}, nil
	}, "test")
	for _, call := range []string{
		`"name":"apps_migrate_constellation","arguments":{"app_id":"app-1","target":"con-2","accept_new_certificate_account":true}`,
		`"name":"apps_rotate_key","arguments":{"app_id":"app-1","version":"v-1","enclave":"e-1","accept_new_certificate_account":true}`,
	} {
		bodies = nil
		resps := run(t, srv, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{`+call+`}}`)
		text, err := json.Marshal(resps)
		if err != nil {
			t.Fatal(err)
		}
		if s := string(text); !strings.Contains(s, "a.example.com") || !strings.Contains(s, "ask the owner") || strings.Contains(s, "send accept_") {
			t.Errorf("answer: %s", s)
		}
		if len(bodies) != 1 || strings.Contains(bodies[0], "accept") {
			t.Errorf("sent %q", bodies)
		}
	}
}
