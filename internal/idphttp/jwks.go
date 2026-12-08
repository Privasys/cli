// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package idphttp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
)

// KeySet is an issuer's token signing keys, by kid.
type KeySet struct {
	Issuer string
	keys   map[string]*ecdsa.PublicKey
}

// FetchKeySet reads an issuer's signing keys: its discovery document, then
// the key set it names, which must be on the issuer's own server. Only P-256
// keys are kept, the only kind the identity provider signs with (ES256).
func FetchKeySet(ctx context.Context, issuer string) (*KeySet, error) {
	iu, err := url.Parse(issuer)
	if err != nil || iu.Scheme != "https" || iu.Host == "" {
		return nil, fmt.Errorf("the issuer %q is not an https address", issuer)
	}
	var disc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := getJSON(ctx, strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration", &disc); err != nil {
		return nil, fmt.Errorf("read the issuer's discovery: %w", err)
	}
	if strings.TrimRight(disc.Issuer, "/") != strings.TrimRight(issuer, "/") {
		return nil, fmt.Errorf("the discovery document names the issuer %q, not %q", disc.Issuer, issuer)
	}
	ju, err := url.Parse(disc.JWKSURI)
	if err != nil || ju.Scheme != "https" || !strings.EqualFold(ju.Host, iu.Host) {
		return nil, fmt.Errorf("the issuer's key set %q is not on its own server", disc.JWKSURI)
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			Kid string `json:"kid"`
			Alg string `json:"alg"`
			Use string `json:"use"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := getJSON(ctx, disc.JWKSURI, &set); err != nil {
		return nil, fmt.Errorf("read the issuer's key set: %w", err)
	}
	ks := &KeySet{Issuer: disc.Issuer, keys: map[string]*ecdsa.PublicKey{}}
	for _, k := range set.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" || k.Kid == "" || (k.Alg != "" && k.Alg != "ES256") || (k.Use != "" && k.Use != "sig") {
			continue
		}
		x, xerr := base64.RawURLEncoding.DecodeString(k.X)
		y, yerr := base64.RawURLEncoding.DecodeString(k.Y)
		if xerr != nil || yerr != nil || len(x) != 32 || len(y) != 32 {
			continue
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
			continue
		}
		ks.keys[k.Kid] = pub
	}
	if len(ks.keys) == 0 {
		return nil, errors.New("the issuer's key set has no ES256 key")
	}
	return ks, nil
}

// VerifySigned checks a token's ES256 signature with the key its kid names,
// and returns its claims. Nothing else is checked: not the issuer, the
// audience nor any time.
func (ks *KeySet) VerifySigned(token string) (map[string]interface{}, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("the token is not a signed JWT")
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("the token's header does not decode")
	}
	var h struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, errors.New("the token's header does not parse")
	}
	if h.Alg != "ES256" {
		return nil, fmt.Errorf("the token is signed with %q, not ES256", h.Alg)
	}
	pub, ok := ks.keys[h.Kid]
	if !ok {
		return nil, fmt.Errorf("the issuer has no key %q", h.Kid)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, errors.New("the token's signature is not an ES256 signature")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, errors.New("the token's signature does not verify")
	}
	cb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("the token's claims do not decode")
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(cb, &claims); err != nil {
		return nil, errors.New("the token's claims do not parse")
	}
	return claims, nil
}

// NewKeySet is a key set from given keys, for tests.
func NewKeySet(issuer string, keys map[string]*ecdsa.PublicKey) *KeySet {
	return &KeySet{Issuer: issuer, keys: keys}
}

func getJSON(ctx context.Context, u string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}
