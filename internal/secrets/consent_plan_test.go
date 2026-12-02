// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

const legacyOwner = `"owner":{"Oidc":{"issuer":"i","sub":"s"}}`

func policyWith(owner, providers, requires string) json.RawMessage {
	return json.RawMessage(`{"principals":{` + owner + `,"managers":[{"Credential":{"credential_id":"aWQ","public_key":"x"}},{"Holder":{"holder_id":"` + strings.Repeat("a", 64) + `"}}]},` +
		providers + `"operations":[{"ops":["ExportKey"],"principals":["AnyTee"],"requires":[]},` +
		`{"ops":["DeleteKey","PromoteProfile","UpdatePolicy"],"principals":["Owner"],"requires":[` + requires + `]}]}`)
}

func TestPlanConsent(t *testing.T) {
	stepUp := `{"OidcStepUp":{"required_amr":["webauthn"],"operation_bound":true,"fresh_for_seconds":300,"binding":2}}`
	ownerAndKey := `{"Approvals":{"from":["Owner",{"Manager":0}],"min_distinct":2,"distinct_from_proposer":false}}`
	keyOnly := `{"Approvals":{"from":[{"Manager":0}],"min_distinct":1,"distinct_from_proposer":false}}`
	atProvider := `"owner":{"Oidc":{"issuer":"","sub":"s","provider":1}}`
	providers := func(binds bool) string {
		b := "false"
		if binds {
			b = "true"
		}
		return `"providers":[{"iss":"https://login.example","aud":"a"},{"iss":"https://privasys.id","aud":"privasys-platform","binds":` + b + `}],`
	}
	for _, c := range []struct {
		name    string
		policy  json.RawMessage
		op      vault.Operation
		want    ConsentPlan
		wantErr string
	}{
		{"a step-up", policyWith(legacyOwner, "", stepUp), vault.OpDeleteKey, ConsentPlan{StepUp: true}, ""},
		{"a step-up and a security key", policyWith(legacyOwner, "", stepUp+","+keyOnly), vault.OpDeleteKey, ConsentPlan{StepUp: true, Approvals: true}, ""},
		{"approvals naming the owner, default provider", policyWith(legacyOwner, "", ownerAndKey), vault.OpPromoteProfile, ConsentPlan{Approvals: true, OwnerRelayed: true}, ""},
		{"approvals naming the owner at a binding provider", policyWith(atProvider, providers(true), ownerAndKey), vault.OpUpdatePolicy, ConsentPlan{Approvals: true, OwnerRelayed: true, OwnerIndex: 1}, ""},
		{"the owner at a provider that cannot bind", policyWith(atProvider, providers(false), ownerAndKey), vault.OpDeleteKey, ConsentPlan{}, "cannot bind"},
		{"approvals without the owner", policyWith(atProvider, providers(false), keyOnly), vault.OpDeleteKey, ConsentPlan{Approvals: true}, ""},
		{"no rule for the owner", policyWith(legacyOwner, "", stepUp), vault.OpExportKey, ConsentPlan{}, ""},
		{"an unknown binding", policyWith(legacyOwner, "", `{"OidcStepUp":{"binding":3}}`), vault.OpDeleteKey, ConsentPlan{}, "binding 3"},
	} {
		got, err := PlanConsent(c.policy, c.op)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: want %q, got %+v %v", c.name, c.wantErr, got, err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s: %+v %v, want %+v", c.name, got, err, c.want)
		}
		if got.Needed() != (c.want.StepUp || c.want.Approvals) {
			t.Errorf("%s: Needed", c.name)
		}
	}
	// An owner that is not a person cannot be asked.
	if _, err := PlanConsent(policyWith(`"owner":{"Holder":{"holder_id":"h"}}`, "", ownerAndKey), vault.OpDeleteKey); err == nil {
		t.Error("an owner that is not at a provider was asked for a relayed approval")
	}
}

func TestAnApprovalsRuleIsBindingV2(t *testing.T) {
	var p vault.KeyPolicy
	keyOnly := `{"Approvals":{"from":["Owner",{"Manager":0}],"min_distinct":1,"distinct_from_proposer":false}}`
	if err := json.Unmarshal(policyWith(legacyOwner, "", keyOnly), &p); err != nil {
		t.Fatal(err)
	}
	if v, err := BindingVersion(p, vault.OpDeleteKey); err != nil || v != 2 {
		t.Fatalf("binding %d %v", v, err)
	}
	if v, _ := BindingVersion(p, vault.OpExportKey); v != 0 {
		t.Fatalf("export binding %d", v)
	}
}

// A from list naming the owner reads, and the owner is not taken for a
// holder or a security key.
func TestFromListsNamingTheOwner(t *testing.T) {
	policy := policyWith(legacyOwner, "", `{"Approvals":{"from":["Owner",{"Manager":0},{"Manager":1}],"min_distinct":3,"distinct_from_proposer":false}}`)
	creds, err := CredentialsFor(policy, "DeleteKey")
	if err != nil || len(creds) != 1 || creds[0].Slot != 0 {
		t.Fatalf("credentials %+v %v", creds, err)
	}
	holders, err := HoldersFor(policy, "DeleteKey")
	if err != nil || len(holders) != 1 || holders[0].Slot != 1 {
		t.Fatalf("holders %+v %v", holders, err)
	}
	// Another person at a provider cannot be asked from here: an error.
	other := json.RawMessage(strings.Replace(string(policy), `{"Credential":{"credential_id":"aWQ","public_key":"x"}}`, `{"Oidc":{"issuer":"","sub":"t"}}`, 1))
	if _, err := HoldersFor(other, "DeleteKey"); err == nil || !strings.Contains(err.Error(), "cannot ask") {
		t.Fatalf("want a refusal, got %v", err)
	}
}

func TestOwnerRelayedEntry(t *testing.T) {
	b, _ := json.Marshal(OwnerRelayedEntry("tok"))
	if string(b) != `{"approver":"Owner","proof":{"Relayed":{"token":"tok"}}}` {
		t.Fatalf("%s", b)
	}
}

func TestRequestsForPromoteAndDeleteAfter(t *testing.T) {
	s := CredentialSlot{Slot: 0, Credential: vault.CredentialPrincipal{CredentialID: "aWQ"}}
	now := time.Unix(1_800_000_000, 0)
	tg := KeyTarget{Endpoints: []string{"e:1"}, MRENCLAVE: "m"}
	r, err := newApprovalRequest(tg, ApprovalV2{Operation: vault.BindPromote, Handle: "h", Target: "d", PendingID: 7}, s, now)
	if err != nil || r.PendingID == nil || *r.PendingID != 7 || r.SuccessorHandle != "" || r.NewPolicy != nil {
		t.Fatalf("promote request %+v %v", r, err)
	}
	if _, err := newApprovalRequest(tg, ApprovalV2{Operation: vault.BindPromote, Handle: "h"}, s, now); err == nil {
		t.Fatal("a promote request without its staged build")
	}
	r, err = newApprovalRequest(tg, ApprovalV2{Operation: vault.BindDeleteAfter, Handle: "h", SuccessorHandle: "n"}, s, now)
	if err != nil || r.SuccessorHandle != "n" || r.PendingID != nil {
		t.Fatalf("delete_after request %+v %v", r, err)
	}
	if _, err := newApprovalRequest(tg, ApprovalV2{Operation: vault.BindDeleteAfter, Handle: "h"}, s, now); err == nil {
		t.Fatal("a delete_after request without its successor")
	}
	if _, err := newApprovalRequest(tg, ApprovalV2{Operation: vault.BindReshare, Handle: "h"}, s, now); err == nil {
		t.Fatal("a reshare request was written")
	}
}
