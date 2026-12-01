// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

type testKey struct {
	k  *ecdsa.PrivateKey
	cp vault.CredentialPrincipal
}

func newTestKey(t *testing.T, id string) testKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	b = append(b, k.X.FillBytes(make([]byte, 32))...)
	b = append(b, 0x22, 0x58, 0x20)
	b = append(b, k.Y.FillBytes(make([]byte, 32))...)
	return testKey{k: k, cp: vault.CredentialPrincipal{CredentialID: base64.RawURLEncoding.EncodeToString([]byte(id)),
		PublicKey: base64.RawURLEncoding.EncodeToString(b), Label: "test key"}}
}

// sign is what a security key returns for text.
func (k testKey) sign(t *testing.T, text string) vault.CredentialAssertion {
	rp := sha256.Sum256([]byte(vault.ApprovalRPID))
	ad := append(rp[:], 0x05, 0, 0, 0, 1)
	h := sha256.Sum256([]byte(text))
	d := sha256.Sum256(append(append([]byte(nil), ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.k, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return vault.CredentialAssertion{AuthenticatorData: base64.RawURLEncoding.EncodeToString(ad), Signature: base64.RawURLEncoding.EncodeToString(sig)}
}

func credPolicy(t *testing.T, k testKey) json.RawMessage {
	p := map[string]any{
		"version": 1,
		"principals": map[string]any{
			"owner":    map[string]any{"Oidc": map[string]any{"issuer": "i", "sub": "s", "required_roles": []any{}}},
			"managers": []any{map[string]any{"Holder": map[string]any{"holder_id": strings.Repeat("a", 64)}}, map[string]any{"Credential": k.cp}},
			"auditors": []any{}, "tees": []any{},
		},
		"operations": []any{
			map[string]any{"ops": []any{"DeleteKey", "UpdatePolicy"}, "principals": []any{"Owner"}, "requires": []any{
				map[string]any{"OidcStepUp": map[string]any{"required_amr": []any{"webauthn"}, "binding": 2}},
				map[string]any{"Approvals": map[string]any{"from": []any{map[string]any{"Manager": 1}}, "min_distinct": 1, "distinct_from_proposer": false}},
			}},
		},
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCredentialsForAndHoldersFor(t *testing.T) {
	k := newTestKey(t, "cred-1")
	pol := credPolicy(t, k)
	got, err := CredentialsFor(pol, "DeleteKey")
	if err != nil || len(got) != 1 || got[0].Slot != 1 || got[0].Credential.CredentialID != k.cp.CredentialID {
		t.Fatalf("%+v %v", got, err)
	}
	if got, _ := CredentialsFor(pol, "ExportKey"); len(got) != 0 {
		t.Fatal("no rule grants ExportKey")
	}
	// A holder rule that names a credential slot is not a holder's.
	h, err := HoldersFor(pol, "DeleteKey")
	if err != nil || len(h) != 0 {
		t.Fatalf("holders %+v %v", h, err)
	}
}

func TestCredentialEntriesTakeAValidProofOrWriteARequest(t *testing.T) {
	k := newTestKey(t, "cred-1")
	pol := credPolicy(t, k)
	members := []string{strings.Repeat("1", 64), strings.Repeat("2", 64)}
	ids := []PinnedIdentity{{id: vault.VaultIdentity{MemberID: members[0]}}, {id: vault.VaultIdentity{MemberID: members[1]}}}
	base := ApprovalV2{Operation: vault.BindDelete, Handle: "users/s/k", PolicyVersion: 4, Identities: ids}
	target := KeyTarget{Handle: "users/s/k", Endpoints: []string{"a:1", "b:2"}, MRENCLAVE: strings.Repeat("e", 64), AttServer: "https://as"}

	// No proof: a request, and nothing asked.
	var out bytes.Buffer
	_, err := credentialEntries(context.Background(), target, pol, vault.OpDeleteKey, base, &out)
	if !errors.Is(err, ErrCredentialApprovalNeeded) {
		t.Fatalf("want a request, got %v", err)
	}
	js := out.String()[strings.Index(out.String(), "{"):]
	var req ApprovalRequest
	if err := json.Unmarshal([]byte(js), &req); err != nil {
		t.Fatalf("request: %v\n%s", err, out.String())
	}
	if req.Version != ApprovalRequestVersion || req.Slot != 1 || req.CredentialID != k.cp.CredentialID || req.Op != vault.BindDelete ||
		req.Exp <= time.Now().Unix() || req.Exp > time.Now().Unix()+600 || len(req.Endpoints) != 2 {
		t.Fatalf("request %+v", req)
	}

	// The approver signs the text rebuilt from the vaults: accepted.
	text, err := CredentialText(members, vault.BindDelete, "users/s/k", "", 4, k.cp.CredentialID, req.Nonce, req.Exp)
	if err != nil {
		t.Fatal(err)
	}
	a := k.sign(t, text)
	proof := func(a vault.CredentialAssertion, nonce string, exp int64) vault.ApprovalEntry {
		return vault.ApprovalEntry{Approver: vault.RefManager(1), Proof: vault.ApprovalProof{Credential: &vault.CredentialProof{
			CredentialID: k.cp.CredentialID, Nonce: nonce, Exp: exp, AuthenticatorData: a.AuthenticatorData, Signature: a.Signature}}}
	}
	ctx := WithCredentialProofs(context.Background(), []vault.ApprovalEntry{proof(a, req.Nonce, req.Exp)})
	entries, err := credentialEntries(ctx, target, pol, vault.OpDeleteKey, base, &bytes.Buffer{})
	if err != nil || len(entries) != 1 || entries[0].Proof.Credential == nil {
		t.Fatalf("%+v %v", entries, err)
	}

	// A proof for another policy version, or signed by another key: refused,
	// with a fresh request.
	other := base
	other.PolicyVersion = 5
	out.Reset()
	if _, err := credentialEntries(ctx, target, pol, vault.OpDeleteKey, other, &out); !errors.Is(err, ErrCredentialApprovalNeeded) ||
		!strings.Contains(out.String(), "does not fit") {
		t.Fatalf("stale proof: %v\n%s", err, out.String())
	}
	k2 := newTestKey(t, "cred-1")
	ctx2 := WithCredentialProofs(context.Background(), []vault.ApprovalEntry{proof(k2.sign(t, text), req.Nonce, req.Exp)})
	if _, err := credentialEntries(ctx2, target, pol, vault.OpDeleteKey, base, &bytes.Buffer{}); !errors.Is(err, ErrCredentialApprovalNeeded) {
		t.Fatalf("forged proof: %v", err)
	}
	// An expired proof.
	old := time.Now().Unix() - 1
	otext, _ := CredentialText(members, vault.BindDelete, "users/s/k", "", 4, k.cp.CredentialID, req.Nonce, old)
	ctx3 := WithCredentialProofs(context.Background(), []vault.ApprovalEntry{proof(k.sign(t, otext), req.Nonce, old)})
	if _, err := credentialEntries(ctx3, target, pol, vault.OpDeleteKey, base, &bytes.Buffer{}); !errors.Is(err, ErrCredentialApprovalNeeded) {
		t.Fatalf("expired proof: %v", err)
	}
}

func TestExpectCredentialApprovals(t *testing.T) {
	k := newTestKey(t, "cred-2")
	cur := json.RawMessage(`{"version":1,"principals":{"owner":{"Oidc":{"issuer":"i","sub":"s","required_roles":[]}},"managers":[],"auditors":[],"tees":[]},` +
		`"operations":[{"ops":["DeleteKey","UpdatePolicy"],"principals":["Owner"],"requires":[]},{"ops":["ExportKey"],"principals":["AnyTee"],"requires":[]}]}`)
	got, err := ExpectCredentialApprovals(cur, k.cp, []string{"DeleteKey"})
	if err != nil {
		t.Fatal(err)
	}
	slot, err := func() (uint32, error) {
		var p struct {
			Principals struct {
				Managers []map[string]vault.CredentialPrincipal `json:"managers"`
			} `json:"principals"`
		}
		if err := json.Unmarshal(got, &p); err != nil {
			return 0, err
		}
		for i, m := range p.Principals.Managers {
			if m["Credential"].CredentialID == k.cp.CredentialID {
				return uint32(i), nil
			}
		}
		return 0, errors.New("not pinned")
	}()
	if err != nil || slot != 0 {
		t.Fatalf("slot %d %v\n%s", slot, err, got)
	}
	s, _ := CredentialsFor(got, "UpdatePolicy")
	if len(s) != 1 {
		t.Fatalf("the key does not guard rule changes: %s", got)
	}
	if s, _ := CredentialsFor(got, "ExportKey"); len(s) != 0 {
		t.Fatal("an enclave's rule gained a credential approval")
	}
	// Adding it again changes nothing.
	again, err := ExpectCredentialApprovals(got, k.cp, []string{"DeleteKey"})
	if err != nil || !bytes.Equal(again, got) {
		t.Fatalf("not idempotent: %v\n%s\n%s", err, got, again)
	}
	bad := k.cp
	bad.PublicKey = "AAAA"
	if _, err := ExpectCredentialApprovals(cur, bad, []string{"DeleteKey"}); err == nil {
		t.Fatal("a bad key was pinned")
	}
}
