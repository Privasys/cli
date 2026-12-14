// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

func rmember(ep string, v uint32, raw json.RawMessage) MemberPolicy {
	return MemberPolicy{Endpoint: ep, Version: v, Raw: raw}
}

func TestPlanRetireTee(t *testing.T) {
	any := vault.RefAnyTee()
	three := func() json.RawMessage { return retirePolicy(t, any, "old", "mid", "new") }
	two := retirePolicy(t, any, "mid", "new")

	// By index, every member alike: each retires its own index 0.
	p, err := PlanRetireTee([]MemberPolicy{rmember("a", 5, three()), rmember("b", 5, three())}, "0")
	if err != nil || p.Release.Digest != digestOf("old") || p.Release.Image != "old" || len(p.ToRetire) != 2 || p.Version != 5 {
		t.Fatalf("index plan = %+v, %v", p, err)
	}

	// By digest after a partial retire: "a" is done, "b" still holds it.
	p, err = PlanRetireTee([]MemberPolicy{rmember("a", 6, two), rmember("b", 5, three())}, digestOf("old"))
	if err != nil || len(p.Done) != 1 || p.Done[0] != "a" || len(p.ToRetire) != 1 || p.ToRetire[0] != (RetireMember{"b", 0}) || p.Version != 5 {
		t.Fatalf("partial plan = %+v, %v", p, err)
	}

	// The index is per member, found by digest: "mid" sits at 1 on one and 0 on another.
	p, err = PlanRetireTee([]MemberPolicy{rmember("a", 6, retirePolicy(t, any, "mid", "new")), rmember("b", 6, retirePolicy(t, any, "mid", "new"))}, digestOf("mid"))
	if err != nil || p.ToRetire[0].Index != 0 {
		t.Fatalf("per-member index = %+v, %v", p, err)
	}

	// Retired everywhere: nothing to do, not an error.
	p, err = PlanRetireTee([]MemberPolicy{rmember("a", 6, two), rmember("b", 6, two)}, digestOf("old"))
	if err != nil || len(p.ToRetire) != 0 {
		t.Fatalf("done plan = %+v, %v", p, err)
	}

	refused := []struct {
		name    string
		members []MemberPolicy
		sel     string
		want    string
	}{
		{"index while members differ", []MemberPolicy{rmember("a", 6, two), rmember("b", 5, three())}, "0", "ambiguous"},
		{"index out of range", []MemberPolicy{rmember("a", 5, three())}, "3", "no enclave 3"},
		{"bad selector", []MemberPolicy{rmember("a", 5, three())}, "old", "neither"},
		{"upper-case digest is accepted, short one is not", []MemberPolicy{rmember("a", 5, three())}, digestOf("old")[:40], "neither"},
		{"left members at different versions", []MemberPolicy{rmember("a", 5, three()), rmember("b", 7, three())}, "0", "disagree"},
		{"left members hold different enclaves", []MemberPolicy{rmember("a", 5, three()), rmember("b", 5, retirePolicy(t, any, "old", "new", "mid"))}, digestOf("old"), "disagree"},
		{"done member holds something else", []MemberPolicy{rmember("a", 6, retirePolicy(t, any, "new")), rmember("b", 5, three())}, digestOf("old"), "neither this key"},
		{"last enclave", []MemberPolicy{rmember("a", 5, retirePolicy(t, any, "only"))}, "0", "last enclave"},
		{"rule names an enclave by index", []MemberPolicy{rmember("a", 5, retirePolicy(t, vault.PrincipalRef{Tee: new(uint32)}, "old", "new"))}, "0", "by index"},
		{"release held twice", []MemberPolicy{rmember("a", 5, retirePolicy(t, any, "old", "old", "new"))}, digestOf("old"), "twice"},
		{"no members", nil, "0", "no vault"},
	}
	for _, c := range refused {
		if _, err := PlanRetireTee(c.members, c.sel); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}

	// A digest given in upper case is the same digest.
	if p, err := PlanRetireTee([]MemberPolicy{rmember("a", 5, three())}, strings.ToUpper(digestOf("old"))); err != nil || p.Release.Image != "old" {
		t.Errorf("upper-case digest: %+v, %v", p, err)
	}
}

// The approval binds op retire_tee, the release's digest and the shared
// policy version, and nothing else.
func TestRetireApproval(t *testing.T) {
	p, err := PlanRetireTee([]MemberPolicy{rmember("a", 9, retirePolicy(t, vault.RefAnyTee(), "old", "new"))}, "0")
	if err != nil {
		t.Fatal(err)
	}
	a, err := RetireApproval("apps.privasys.org/"+strings.Repeat("0", 32)+"/f5/derive", p,
		[]PinnedIdentity{fakeIdentity(t, 1)}, "aud", nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Operation != vault.BindRetireTee || a.Target != digestOf("old") || a.PolicyVersion != 9 || len(a.NewPolicy) != 0 {
		t.Errorf("approval = %+v", a)
	}
}

// A vault release that predates RetireTee echoes the request back, which the
// client reads as an unexpected response: named plainly. Other errors pass.
func TestRetireErrorOnAnOldVault(t *testing.T) {
	if got := retireError(fmt.Errorf("send: %w", vault.ErrUnexpectedResponse)); got != ErrRetireUnsupported {
		t.Errorf("old vault: %v", got)
	}
	other := errors.New("a key whose rules name an enclave by index cannot retire one")
	if got := retireError(other); got != other {
		t.Errorf("other error: %v", got)
	}
	if retireError(nil) != nil {
		t.Error("nil became an error")
	}
}
