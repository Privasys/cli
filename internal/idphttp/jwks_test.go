// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package idphttp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signES256(t *testing.T, k *ecdsa.PrivateKey, header, claims map[string]interface{}) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	in := b64(h) + "." + b64(c)
	sum := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + b64(sig)
}

// The key set is read from the issuer's own discovery, on its own server, and
// a token verifies only with the key its kid names, in ES256.
func TestKeySet(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwksPath := "/jwks"
	issuer := ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "jwks_uri": strings.Replace(jwksPath, "$", issuer, 1)})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"keys": []map[string]string{
				{"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig", "x": b64(k.X.FillBytes(make([]byte, 32))), "y": b64(k.Y.FillBytes(make([]byte, 32)))},
				{"kty": "RSA", "kid": "r1", "n": "AQAB", "e": "AQAB"},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	issuer = srv.URL
	saved := Client
	defer func() { Client = saved }()
	Client = srv.Client()
	ctx := context.Background()

	jwksPath = "$/jwks"
	ks, err := FetchKeySet(ctx, issuer)
	if err != nil || len(ks.keys) != 1 {
		t.Fatalf("%v %+v", err, ks)
	}
	good := signES256(t, k, map[string]interface{}{"alg": "ES256", "kid": "k1"}, map[string]interface{}{"sub": "s"})
	if c, err := ks.VerifySigned(good); err != nil || c["sub"] != "s" {
		t.Fatalf("a good token: %v", err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, tok := range map[string]string{
		"another key":  signES256(t, other, map[string]interface{}{"alg": "ES256", "kid": "k1"}, map[string]interface{}{"sub": "s"}),
		"unknown kid":  signES256(t, k, map[string]interface{}{"alg": "ES256", "kid": "k9"}, map[string]interface{}{"sub": "s"}),
		"alg none":     b64([]byte(`{"alg":"none","kid":"k1"}`)) + "." + b64([]byte(`{"sub":"s"}`)) + ".",
		"alg HS256":    signES256(t, k, map[string]interface{}{"alg": "HS256", "kid": "k1"}, map[string]interface{}{"sub": "s"}),
		"not a JWT":    "abc",
		"claims moved": strings.Replace(good, strings.Split(good, ".")[1], b64([]byte(`{"sub":"t"}`)), 1),
	} {
		if _, err := ks.VerifySigned(tok); err == nil {
			t.Errorf("%s: verified", name)
		}
	}

	// A key set on another server, or an issuer that is not the one asked.
	jwksPath = "https://elsewhere.example/jwks"
	if _, err := FetchKeySet(ctx, issuer); err == nil {
		t.Error("a key set on another server was read")
	}
	jwksPath = "$/jwks"
	if _, err := FetchKeySet(ctx, "http://"+strings.TrimPrefix(issuer, "https://")); err == nil {
		t.Error("an http issuer was read")
	}
	real := issuer
	issuer = "https://privasys.id"
	if _, err := FetchKeySet(ctx, real); err == nil {
		t.Error("a discovery naming another issuer was read")
	}
}
