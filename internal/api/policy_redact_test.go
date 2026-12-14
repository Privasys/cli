// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fakeJWT(claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"ES256"}`)) + "." + enc([]byte(claims)) + ".c2ln"
}

func TestPolicyReadNeverReturnsTheApprovalToken(t *testing.T) {
	tok := fakeJWT(`{"operation":"app_policy","vault_op":"abc","exp":1765756800,"aud":"privasys-platform"}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"seq": 3, "document": map[string]any{"v": 1}, "approval_token": tok})
	}))
	defer srv.Close()
	out, err := New(srv.URL, "owner").GetAppPolicy(context.Background(), "app")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), tok) || strings.Contains(string(raw), strings.Split(tok, ".")[1]) {
		t.Fatalf("the token is in the read: %s", raw)
	}
	if got := out["approval_token"]; got != "[redacted: approval token, app_policy, exp 2025-12-15T00:00:00Z]" {
		t.Fatalf("label %q", got)
	}
}

func TestApprovalTokenLabel(t *testing.T) {
	for tok, want := range map[string]string{
		fakeJWT(`{"vault_op":"abc","exp":1765756800}`):          "[redacted: approval token, vault op, exp 2025-12-15T00:00:00Z]",
		fakeJWT(`{"operation":"x\u001b[31m","exp":1765756800}`): "[redacted: approval token, unknown operation, exp 2025-12-15T00:00:00Z]",
		"not-a-token": "[redacted: approval token, unknown operation, exp unknown]",
	} {
		if got := approvalTokenLabel(tok); got != want {
			t.Errorf("%q: %q", tok, got)
		}
	}
}
