// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package vaultrelease

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Privasys/cli/internal/envelope"
)

// The signature profile's release-statement vector (section 6a), as PQC made
// it with Go 1.27.4 and the envelope package.
type releaseVector struct {
	AssetHex   string            `json:"asset_hex"`
	AssetName  string            `json:"asset_name"`
	Body       string            `json:"body"`
	EdPubHex   string            `json:"ed25519_public_hex"`
	EdSeedHex  string            `json:"ed25519_seed_hex"`
	Envelope   envelope.Envelope `json:"envelope"`
	MLSeedHex  string            `json:"mldsa65_seed_hex"`
	MLPubSHA   string            `json:"mldsa65_public_sha256"`
	Label      string            `json:"label"`
	Tree       string            `json:"tree"`
	MessageHex string            `json:"message_hex"`
}

func loadVector(t *testing.T) releaseVector {
	t.Helper()
	b, err := os.ReadFile("testdata/release-statement-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v releaseVector
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// vectorKeys are the vector's two keys, as configured.
func vectorKeys(t *testing.T, v releaseVector) (edPriv ed25519.PrivateKey, mlPriv *mldsa.PrivateKey, keys []string) {
	t.Helper()
	edPriv = ed25519.NewKeyFromSeed(mustHex(t, v.EdSeedHex))
	if hex.EncodeToString(edPriv.Public().(ed25519.PublicKey)) != v.EdPubHex {
		t.Fatal("the Ed25519 seed does not give the vector's key")
	}
	var err error
	mlPriv, err = mldsa.NewPrivateKey(mldsa.MLDSA65(), mustHex(t, v.MLSeedHex))
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(mlPriv.PublicKey().Bytes()); hex.EncodeToString(sum[:]) != v.MLPubSHA {
		t.Fatal("the ML-DSA-65 seed does not give the vector's key")
	}
	keys = []string{
		"ed25519:" + base64.StdEncoding.EncodeToString(edPriv.Public().(ed25519.PublicKey)),
		"ml-dsa-65:" + base64.StdEncoding.EncodeToString(mlPriv.PublicKey().Bytes()),
	}
	return edPriv, mlPriv, keys
}

func envJSON(t *testing.T, e envelope.Envelope) string {
	t.Helper()
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The vector opens: the vault build in its mrenclave.txt is trusted for a
// private deployment pinned to its source and both keys.
func TestTheVectorIsTrusted(t *testing.T) {
	v := loadVector(t)
	_, _, keys := vectorKeys(t, v)
	asset := string(mustHex(t, v.AssetHex))
	want := strings.TrimSpace(asset)
	newFixture(t, "Privasys/enclave-vaults", rel{tag: "vault-v0.58.0", assets: map[string]string{
		v.AssetName: asset, StatementAsset: envJSON(t, v.Envelope),
	}})
	if err := UsePrivate(Private{Source: "github.com/Privasys/enclave-vaults", Asset: v.AssetName, Keys: keys}); err != nil {
		t.Fatal(err)
	}
	if tag, err := Check(context.Background(), want); err != nil || tag != "vault-v0.58.0" {
		t.Fatalf("got %q %v", tag, err)
	}
}

// Section 6a's refusals, each with a fresh run: the ML-DSA signature removed,
// another label, a listed file whose bytes differ, no statement, the
// statement of another source or tag, and a key that is not pinned.
func TestTheVectorsRefusals(t *testing.T) {
	v := loadVector(t)
	_, _, keys := vectorKeys(t, v)
	asset := string(mustHex(t, v.AssetHex))
	want := strings.TrimSpace(asset)

	stripped := v.Envelope
	stripped.Signatures = stripped.Signatures[:1]
	relabelled := v.Envelope
	relabelled.Label = "privasys-monitor-checkpoint-sig-v2"
	other := ed25519.NewKeyFromSeed(make([]byte, 32))
	otherKeys := []string{"ed25519:" + base64.StdEncoding.EncodeToString(other.Public().(ed25519.PublicKey)), keys[1]}

	cases := []struct {
		name   string
		why    string
		repo   string
		tag    string
		assets map[string]string
		keys   []string
	}{
		{"ML-DSA signature removed", "did not sign", "Privasys/enclave-vaults", "vault-v0.58.0", map[string]string{v.AssetName: asset, StatementAsset: envJSON(t, stripped)}, keys},
		{"another label", "label", "Privasys/enclave-vaults", "vault-v0.58.0", map[string]string{v.AssetName: asset, StatementAsset: envJSON(t, relabelled)}, keys},
		{"the file's bytes differ", "does not match the release statement", "Privasys/enclave-vaults", "vault-v0.58.0", map[string]string{v.AssetName: want, StatementAsset: envJSON(t, v.Envelope)}, keys},
		{"no statement", "has no release-statement.json", "Privasys/enclave-vaults", "vault-v0.58.0", map[string]string{v.AssetName: asset}, keys},
		{"another source", "is for \"github.com/Privasys", "acme/vaults", "vault-v0.58.0", map[string]string{v.AssetName: asset, StatementAsset: envJSON(t, v.Envelope)}, keys},
		{"another tag", "is for tag", "Privasys/enclave-vaults", "vault-v0.59.0", map[string]string{v.AssetName: asset, StatementAsset: envJSON(t, v.Envelope)}, keys},
		{"another key pinned", "is not pinned", "Privasys/enclave-vaults", "vault-v0.58.0", map[string]string{v.AssetName: asset, StatementAsset: envJSON(t, v.Envelope)}, otherKeys},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			newFixture(t, c.repo, rel{tag: c.tag, assets: c.assets})
			if err := UsePrivate(Private{Source: "github.com/" + c.repo, Asset: v.AssetName, Keys: c.keys}); err != nil {
				t.Fatal(err)
			}
			if _, err := Check(context.Background(), want); !errors.Is(err, ErrUnpublished) || !strings.Contains(err.Error(), c.why) {
				t.Fatalf("want %q, got %v", c.why, err)
			}
		})
	}
}

// The body is decoded strictly, and only after both signatures: each of these
// is signed by both pinned keys and still refused.
func TestTheStatementBodyIsStrict(t *testing.T) {
	v := loadVector(t)
	edPriv, mlPriv, keys := vectorKeys(t, v)
	pin, err := ParseKeys(keys)
	if err != nil {
		t.Fatal(err)
	}
	s := &Source{Platform: "test", Repo: "acme/vaults", Asset: "mrenclave.txt", Pin: &pin}
	asset := []byte(build("a") + "\n")
	sum := sha256.Sum256(asset)
	digest := hex.EncodeToString(sum[:])
	seal := func(body string) []byte {
		e, err := envelope.Seal(LabelRelease, TreeRelease, []byte(body),
			envelope.Ed25519Signer{Key: edPriv}, envelope.MLDSA65Signer{Key: mlPriv})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(e)
		return b
	}
	good := fmt.Sprintf(`{"source":"github.com/acme/vaults","tag":"v1","assets":[{"name":"mrenclave.txt","sha256":"%s"}]}`, digest)
	if err := verifyStatement(s, "v1", asset, seal(good)); err != nil {
		t.Fatalf("a good statement: %v", err)
	}
	for name, body := range map[string]string{
		"an unknown field":     fmt.Sprintf(`{"source":"github.com/acme/vaults","tag":"v1","kind":"vault","assets":[{"name":"mrenclave.txt","sha256":"%s"}]}`, digest),
		"a field spelt Source": fmt.Sprintf(`{"Source":"github.com/acme/vaults","tag":"v1","assets":[{"name":"mrenclave.txt","sha256":"%s"}]}`, digest),
		"a repeated key":       fmt.Sprintf(`{"source":"github.com/evil/x","source":"github.com/acme/vaults","tag":"v1","assets":[{"name":"mrenclave.txt","sha256":"%s"}]}`, digest),
		"no assets":            `{"source":"github.com/acme/vaults","tag":"v1"}`,
		"no tag":               fmt.Sprintf(`{"source":"github.com/acme/vaults","assets":[{"name":"mrenclave.txt","sha256":"%s"}]}`, digest),
		"a repeated name":      fmt.Sprintf(`{"source":"github.com/acme/vaults","tag":"v1","assets":[{"name":"mrenclave.txt","sha256":"%s"},{"name":"mrenclave.txt","sha256":"%s"}]}`, digest, digest),
		"a slash in a name":    fmt.Sprintf(`{"source":"github.com/acme/vaults","tag":"v1","assets":[{"name":"x/mrenclave.txt","sha256":"%s"}]}`, digest),
		"a backslash":          fmt.Sprintf(`{"source":"github.com/acme/vaults","tag":"v1","assets":[{"name":"x\\mrenclave.txt","sha256":"%s"}]}`, digest),
		"an upper-case digest": fmt.Sprintf(`{"source":"github.com/acme/vaults","tag":"v1","assets":[{"name":"mrenclave.txt","sha256":"%s"}]}`, strings.ToUpper(digest)),
		"trailing data":        good + `{}`,
		"not listed":           fmt.Sprintf(`{"source":"github.com/acme/vaults","tag":"v1","assets":[{"name":"other.txt","sha256":"%s"}]}`, digest),
		"another source":       fmt.Sprintf(`{"source":"github.com/acme/other","tag":"v1","assets":[{"name":"mrenclave.txt","sha256":"%s"}]}`, digest),
	} {
		if err := verifyStatement(s, "v1", asset, seal(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// An envelope with a field of its own is refused before anything else.
	if err := verifyStatement(s, "v1", asset, []byte(strings.Replace(string(seal(good)), `{"body"`, `{"extra":1,"body"`, 1))); err == nil {
		t.Error("an envelope with an unknown field was accepted")
	}
}

// What a private deployment configures is checked: a GitHub source, a plain
// file name, and exactly one key of each kind.
func TestPrivateConfiguration(t *testing.T) {
	v := loadVector(t)
	_, _, keys := vectorKeys(t, v)
	for _, s := range []string{"github.com/acme/vaults", "github.com/a-b/c.d_e"} {
		if err := CheckSource(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{"", "acme/vaults", "https://github.com/acme/vaults", "github.com/acme", "github.com/acme/vaults/x", "github.com/acme/..", "gitlab.com/acme/vaults", "github.com/-acme/vaults"} {
		if err := CheckSource(s); err == nil {
			t.Errorf("%q accepted as a source", s)
		}
	}
	for _, a := range []string{"", "release-statement.json", "../mrenclave.txt", "a/b", ".hidden"} {
		if err := CheckAsset(a); err == nil {
			t.Errorf("%q accepted as an asset", a)
		}
	}
	if _, err := ParseKeys(keys); err != nil {
		t.Fatalf("the dual pair: %v", err)
	}
	for name, ks := range map[string][]string{
		"Ed25519 only": keys[:1],
		"ML-DSA only":  keys[1:],
		"a key twice":  {keys[0], keys[0], keys[1]},
		"another alg":  {keys[0], keys[1], "es256:AAAA"},
		"not base64":   {"ed25519:!!", keys[1]},
		"a short key":  {"ed25519:" + base64.StdEncoding.EncodeToString(make([]byte, 31)), keys[1]},
		"no algorithm": {base64.StdEncoding.EncodeToString(make([]byte, 32)), keys[1]},
	} {
		if _, err := ParseKeys(ks); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A configuration that cannot be used trusts nothing, and says why.
	if err := UsePrivate(Private{Source: "github.com/acme/vaults", Asset: "mrenclave.txt", Keys: keys[:1]}); err == nil {
		t.Fatal("an Ed25519-only configuration was used")
	}
	t.Cleanup(UseNone)
	if _, err := Check(context.Background(), build("a")); !errors.Is(err, ErrNoSource) || !strings.Contains(err.Error(), "cannot be used") {
		t.Fatalf("got %v", err)
	}
}
