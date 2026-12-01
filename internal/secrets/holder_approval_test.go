// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

func TestHoldersForReadsTheRuleForTheOperation(t *testing.T) {
	h := strings.Repeat("a", 64)
	policy := `{"principals":{"owner":{"Oidc":{"issuer":"i","sub":"s"}},"managers":[{"Oidc":{"issuer":"i","sub":""}},{"Holder":{"holder_id":"` + h + `"}}]},
	  "operations":[
	    {"ops":["ExportKey"],"principals":["AnyTee"],"requires":[]},
	    {"ops":["DeleteKey","UpdatePolicy"],"principals":["Owner"],"requires":[{"OidcStepUp":{"required_amr":["webauthn"]}},{"Approvals":{"from":[{"Manager":1}],"min_distinct":1,"distinct_from_proposer":false}}]}
	  ]}`
	got, err := HoldersFor(json.RawMessage(policy), "DeleteKey")
	if err != nil || len(got) != 1 || got[0].Slot != 1 || got[0].HolderID != h {
		t.Fatalf("DeleteKey: %+v %v", got, err)
	}
	if got, err := HoldersFor(json.RawMessage(policy), "ExportKey"); err != nil || len(got) != 0 {
		t.Fatalf("ExportKey needs no holder: %+v %v", got, err)
	}
	// A rule naming a slot that holds no holder is an error, not a guess.
	bad := strings.Replace(policy, `{"Manager":1}`, `{"Manager":0}`, 1)
	if _, err := HoldersFor(json.RawMessage(bad), "DeleteKey"); err == nil {
		t.Fatal("a non-holder slot was taken for a holder")
	}
}

func TestAHolderBindingNamesTheHolderAtTheHead(t *testing.T) {
	members := []string{strings.Repeat("1", 64)}
	h, head := strings.Repeat("a", 64), strings.Repeat("b", 64)
	a := ApprovalV2{Operation: vault.BindDelete, Handle: "users/s/k", PolicyVersion: 3,
		Identities: []PinnedIdentity{{id: vault.VaultIdentity{MemberID: members[0]}}}, HolderID: h, HolderHead: head}
	now := time.Unix(1_800_000_000, 0)
	b := vault.BindingV2{Members: members, Op: vault.BindDelete, Handle: "users/s/k", Target: "-", PolicyVersion: 3,
		Approver: h, HolderHead: head, Nonce: "AAECAwQFBgcICQoLDA0ODw", Exp: now.Unix() + 300}
	op, err := b.VaultOp()
	if err != nil {
		t.Fatal(err)
	}
	got := bindingAnswer{Members: members, Op: "delete", Handle: "users/s/k", Target: "-", PolicyVersion: 3,
		Approver: h, HolderHead: head, Nonce: b.Nonce, Exp: b.Exp}
	if _, _, err := verifyBindingV2(a, got, op, now); err != nil {
		t.Fatalf("the holder's binding was refused: %v", err)
	}
	// Another head, or an issuer approver, is refused.
	other := got
	other.HolderHead = strings.Repeat("c", 64)
	if _, _, err := verifyBindingV2(a, other, op, now); err == nil {
		t.Fatal("a binding at another head was accepted")
	}
	issuer := got
	issuer.Approver, issuer.HolderHead = "oidc:0:s", "-"
	if _, _, err := verifyBindingV2(a, issuer, op, now); err == nil {
		t.Fatal("an issuer binding was accepted for a holder approval")
	}
}

func TestTheTokenPollHandsBackAHolderProof(t *testing.T) {
	proof := `{"device_id":"` + strings.Repeat("d", 64) + `","holder_head":"` + strings.Repeat("b", 64) + `","nonce":"AAECAwQFBgcICQoLDA0ODw","exp":1800000300,"signature":"sig"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"holder_proof":` + proof + `}`))
	}))
	defer srv.Close()
	got, pending, err := getStepUpToken(context.Background(), srv.URL, "bearer")
	if err != nil || pending {
		t.Fatalf("%v %v", pending, err)
	}
	var p vault.HolderProof
	if err := json.Unmarshal([]byte(got), &p); err != nil || p.DeviceID != strings.Repeat("d", 64) {
		t.Fatalf("proof %q: %v", got, err)
	}
}
