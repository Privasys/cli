// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const holderTestPolicy = `{"version":1,"principals":{"owner":{"Oidc":{"issuer":"i","sub":"s","required_roles":[]}},"managers":[],"auditors":[],"tees":[{"Tee":{"name":"app"}}]},` +
	`"operations":[{"ops":["ExportKey"],"principals":["AnyTee"],"requires":[]},` +
	`{"ops":["DeleteKey","UpdatePolicy"],"principals":["Owner"],"requires":[{"OidcStepUp":{"required_amr":["webauthn"],"binding":2}}]}],"lifecycle":{"ttl_seconds":7776000}}`

func TestExpectHolderApprovals(t *testing.T) {
	id := strings.Repeat("a", 64)
	out, err := ExpectHolderApprovals(json.RawMessage(holderTestPolicy), id, []string{"DeleteKey"})
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Principals struct {
			Managers []map[string]map[string]string `json:"managers"`
		} `json:"principals"`
		Operations []struct {
			Principals []any             `json:"principals"`
			Requires   []json.RawMessage `json:"requires"`
		} `json:"operations"`
		Lifecycle struct {
			TTL json.Number `json:"ttl_seconds"`
		} `json:"lifecycle"`
	}
	if err := json.Unmarshal(out, &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Principals.Managers) != 1 || p.Principals.Managers[0]["Holder"]["holder_id"] != id {
		t.Fatalf("managers: %+v", p.Principals.Managers)
	}
	// The TEE rule is untouched; the person rule keeps its step-up and gains Approvals.
	if len(p.Operations[0].Requires) != 0 || len(p.Operations[1].Requires) != 2 {
		t.Fatalf("rules: %s", out)
	}
	if string(p.Operations[1].Requires[1]) != `{"Approvals":{"distinct_from_proposer":false,"from":[{"Manager":0}],"min_distinct":1}}` {
		t.Fatalf("condition: %s", p.Operations[1].Requires[1])
	}
	if p.Lifecycle.TTL != "7776000" {
		t.Fatalf("a number was rewritten: %s", p.Lifecycle.TTL)
	}
	// Again: nothing more is added.
	again, err := ExpectHolderApprovals(out, id, []string{"DeleteKey"})
	if err != nil || string(again) != string(out) {
		t.Fatalf("not idempotent: %s\n%s (%v)", out, again, err)
	}
	// Refusals.
	if _, err := ExpectHolderApprovals(json.RawMessage(holderTestPolicy), "abc", []string{"DeleteKey"}); err == nil {
		t.Fatal("a short holder id was accepted")
	}
	if _, err := ExpectHolderApprovals(json.RawMessage(holderTestPolicy), id, []string{"Sign"}); err == nil {
		t.Fatal("an operation no person rule grants was accepted")
	}
}

func TestExpectHolderApprovalsAlwaysGuardsRuleChanges(t *testing.T) {
	id := strings.Repeat("a", 64)
	// Delete and rule changes in separate rules: both gain the holder.
	split := strings.Replace(holderTestPolicy,
		`{"ops":["DeleteKey","UpdatePolicy"],"principals":["Owner"],"requires":[{"OidcStepUp":{"required_amr":["webauthn"],"binding":2}}]}`,
		`{"ops":["DeleteKey"],"principals":["Owner"],"requires":[]},{"ops":["UpdatePolicy"],"principals":["Owner"],"requires":[]}`, 1)
	out, err := ExpectHolderApprovals(json.RawMessage(split), id, []string{"DeleteKey"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(out), `"Approvals"`) != 2 {
		t.Fatalf("rule changes not guarded: %s", out)
	}
}

func TestExpectHolderRemoval(t *testing.T) {
	id := strings.Repeat("a", 64)
	with, err := ExpectHolderApprovals(json.RawMessage(holderTestPolicy), id, []string{"DeleteKey"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := ExpectHolderRemoval(with, id)
	if err != nil {
		t.Fatal(err)
	}
	// Back to the policy it started from, nothing else changed.
	if strings.Contains(string(out), "Approvals") || strings.Contains(string(out), "Holder") {
		t.Fatalf("not removed: %s", out)
	}
	var a, b any
	_ = json.Unmarshal(out, &a)
	_ = json.Unmarshal([]byte(holderTestPolicy), &b)
	if !reflect.DeepEqual(normaliseNumbers(a), normaliseNumbers(b)) {
		t.Fatalf("removal changed more than the holder:\n%s\n%s", out, holderTestPolicy)
	}
	if _, err := ExpectHolderRemoval(json.RawMessage(holderTestPolicy), id); err == nil {
		t.Fatal("a holder the policy does not name was removed")
	}
}
