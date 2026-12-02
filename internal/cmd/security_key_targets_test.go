// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/secrets"
)

type fakeReads struct {
	pending    []vault.AttestationProfile
	pendingErr error
	successor  []json.RawMessage
}

func (f fakeReads) Pending(uint32) ([]vault.AttestationProfile, error) {
	return f.pending, f.pendingErr
}
func (f fakeReads) Successor(string) ([]json.RawMessage, error) { return f.successor, nil }
func (f fakeReads) StoredForm(p json.RawMessage) (json.RawMessage, error) {
	return p, nil
}

func ownedBy(sub string) json.RawMessage {
	return json.RawMessage(`{"principals":{"owner":{"Oidc":{"issuer":"","sub":"` + sub + `","required_roles":[]}},"tees":[{"Tee":{"name":"app","measurements":[{"Mrenclave":"ab"}],"attestation_servers":[]}}]}}`)
}

func TestApproverComputesThePromoteTarget(t *testing.T) {
	staged := vault.AttestationProfile{Name: "app", Measurements: []vault.Measurement{{Mrenclave: "CD"}},
		AllowedPlatformIDs: []string{"00112233445566778899aabbccddeeff"}}
	cur := secrets.MemberPolicy{Raw: ownedBy("s"), PD: "pd", Version: 4}
	id := uint32(3)
	req := secrets.ApprovalRequest{Op: vault.BindPromote, Handle: "h", PendingID: &id}
	target, change, err := credentialApprovalTarget(req, cur, fakeReads{pending: []vault.AttestationProfile{staged, staged}})
	if err != nil {
		t.Fatal(err)
	}
	if target != vault.ProfileBindingDigest(staged) {
		t.Fatalf("target %s", target)
	}
	if !strings.Contains(change, "SGX MRENCLAVE CD") || !strings.Contains(change, "only on machines 00112233") || !strings.Contains(change, "Today:       SGX MRENCLAVE ab") {
		t.Fatalf("the change does not say what is promoted:\n%s", change)
	}
	// Vaults that disagree, a missing build, a request naming more.
	other := staged
	other.AllowedPlatformIDs = nil
	for name, c := range map[string]struct {
		req   secrets.ApprovalRequest
		reads fakeReads
		want  string
	}{
		"vaults disagree":      {req, fakeReads{pending: []vault.AttestationProfile{staged, other}}, "different builds"},
		"a vault lacks it":     {req, fakeReads{pendingErr: errors.New("e:1 holds no staged build #3")}, "no staged build"},
		"no staged build":      {secrets.ApprovalRequest{Op: vault.BindPromote, Handle: "h"}, fakeReads{}, "names no staged build"},
		"a policy beside it":   {secrets.ApprovalRequest{Op: vault.BindPromote, Handle: "h", PendingID: &id, NewPolicy: json.RawMessage(`{}`)}, fakeReads{pending: []vault.AttestationProfile{staged}}, "only its staged build"},
		"nothing on any vault": {req, fakeReads{}, "no vault holds"},
	} {
		if _, _, err := credentialApprovalTarget(c.req, cur, c.reads); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", name, c.want, err)
		}
	}
}

func TestApproverComputesTheDeleteAfterTarget(t *testing.T) {
	cur := secrets.MemberPolicy{Raw: ownedBy("s"), PD: "pd", Version: 2}
	req := secrets.ApprovalRequest{Op: vault.BindDeleteAfter, Handle: "apps/old", SuccessorHandle: "apps/new"}
	target, change, err := credentialApprovalTarget(req, cur, fakeReads{successor: []json.RawMessage{ownedBy("s"), nil}})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := vault.DeleteAfterTarget("apps/new", "-")
	if target != want || !strings.Contains(change, "held by 1 of 2 vaults") {
		t.Fatalf("target %s, change %s", target, change)
	}
	for name, c := range map[string]struct {
		req   secrets.ApprovalRequest
		reads fakeReads
		want  string
	}{
		"another owner":     {req, fakeReads{successor: []json.RawMessage{ownedBy("s"), ownedBy("t")}}, "another owner"},
		"no vault holds it": {req, fakeReads{successor: []json.RawMessage{nil, nil}}, "no vault holds"},
		"itself":            {secrets.ApprovalRequest{Op: vault.BindDeleteAfter, Handle: "h", SuccessorHandle: "h"}, fakeReads{}, "no successor other"},
		"no successor":      {secrets.ApprovalRequest{Op: vault.BindDeleteAfter, Handle: "h"}, fakeReads{}, "no successor other"},
		"an unsupported op": {secrets.ApprovalRequest{Op: vault.BindReshare, Handle: "h"}, fakeReads{}, "not supported"},
	} {
		if _, _, err := credentialApprovalTarget(c.req, cur, c.reads); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", name, c.want, err)
		}
	}
	if op, ok := bindingOpRule(vault.BindDeleteAfter); !ok || op != vault.OpDeleteKey {
		t.Fatal("delete_after is approved under the DeleteKey rule")
	}
	if op, ok := bindingOpRule(vault.BindPromote); !ok || op != vault.OpPromoteProfile {
		t.Fatal("promote is approved under the PromoteProfile rule")
	}
}

func TestSamePendingDigest(t *testing.T) {
	p := vault.AttestationProfile{Measurements: []vault.Measurement{{Mrenclave: "ab"}}}
	d := vault.ProfileBindingDigest(p)
	if err := samePendingDigest([]vault.AttestationProfile{p, p}, d, 1); err != nil {
		t.Fatal(err)
	}
	q := p
	q.AllowedPlatformIDs = []string{"ff"}
	if err := samePendingDigest([]vault.AttestationProfile{p, q}, d, 1); err == nil {
		t.Fatal("a vault holding another build was accepted")
	}
	if err := samePendingDigest(nil, d, 1); err == nil {
		t.Fatal("no build was accepted")
	}
}

// The release flow's digest writes the platform lines of pinned hardware.
func TestReleaseDigestWritesPlatformLines(t *testing.T) {
	plain := map[string]interface{}{"measurements": []interface{}{map[string]interface{}{"Mrenclave": "AB"}}}
	pinned := map[string]interface{}{"measurements": plain["measurements"], "allowed_platform_ids": []interface{}{"ff"}}
	if profileBindingDigest(plain) == profileBindingDigest(pinned) {
		t.Fatal("the platform list is not in the digest")
	}
	want := vault.ProfileBindingDigest(vault.AttestationProfile{Measurements: []vault.Measurement{{Mrenclave: "ab"}}, AllowedPlatformIDs: []string{"FF"}})
	if profileBindingDigest(pinned) != want {
		t.Fatal("the release digest is not the vault's")
	}
}

// Proofs go to the control plane only when there are some.
func TestPromoteAndDeleteOldSendApprovalsOnlyWhenGiven(t *testing.T) {
	var bodies []map[string]json.RawMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]json.RawMessage
		_ = json.Unmarshal(b, &m)
		bodies = append(bodies, m)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c := api.New(srv.URL, "t")
	ctx := context.Background()
	proofs := json.RawMessage(`[{"approver":"Owner","proof":{"Relayed":{"token":"x"}}}]`)
	da := &api.DeleteApproval{Handle: "o", SuccessorHandle: "n", ConstellationID: "c"}
	_, _ = c.PromoteProfile(ctx, "a", "v", 1, nil)
	_, _ = c.PromoteProfile(ctx, "a", "v", 1, proofs)
	_, _ = c.DeleteOldKey(ctx, "a", da, nil)
	_, _ = c.DeleteOldKey(ctx, "a", da, proofs)
	if len(bodies) != 4 {
		t.Fatalf("%d calls", len(bodies))
	}
	for i, b := range bodies {
		_, has := b["approvals"]
		if has != (i%2 == 1) {
			t.Errorf("call %d: approvals sent %v", i, has)
		}
	}
	if string(bodies[1]["approvals"]) != string(proofs) {
		t.Fatalf("approvals %s", bodies[1]["approvals"])
	}
}
