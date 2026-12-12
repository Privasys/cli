// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func tokenWith(claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(claims)) + ".sig"
}

// The session the token names is revoked at the issuer, with the token as
// the bearer; a session the issuer no longer knows counts as ended.
func TestRevokeEndsTheTokensSession(t *testing.T) {
	for _, c := range []struct {
		status int
		ok     bool
	}{{http.StatusOK, true}, {http.StatusNotFound, true}, {http.StatusInternalServerError, false}, {http.StatusUnauthorized, false}} {
		var path, bearer string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				t.Errorf("method %s", r.Method)
			}
			path, bearer = r.URL.EscapedPath(), r.Header.Get("Authorization")
			w.WriteHeader(c.status)
		}))
		tok := tokenWith(`{"sub":"u1","sid":"s-1/x"}`)
		sid, err := revokeWith(context.Background(), srv.URL+"/", tok)
		srv.Close()
		if path != "/sessions/s-1%2Fx/revoke" || bearer != "Bearer "+tok {
			t.Fatalf("%d: path %q bearer %q", c.status, path, bearer)
		}
		if c.ok && (err != nil || sid != "s-1/x") || !c.ok && err == nil {
			t.Fatalf("%d: sid %q err %v", c.status, sid, err)
		}
	}
}

// A token without a session id has nothing to end, and nothing is sent.
func TestRevokeWithoutASessionSendsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("a request was sent")
	}))
	defer srv.Close()
	if _, err := revokeWith(context.Background(), srv.URL, tokenWith(`{"sub":"u1"}`)); !errors.Is(err, ErrNoSession) {
		t.Fatalf("want ErrNoSession, got %v", err)
	}
}

// A credential from the environment is not a session this CLI can end.
func TestRevokeRefusesAnEnvironmentCredential(t *testing.T) {
	t.Setenv("PRIVASYS_ACCESS_TOKEN", tokenWith(`{"sub":"u1","sid":"s1"}`))
	if _, err := RevokeSession(context.Background(), "https://issuer.invalid"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("want ErrNoSession, got %v", err)
	}
}
