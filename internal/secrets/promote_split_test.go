// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"errors"
	"strings"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// The dev split this was written for: two vaults promoted staged build #3 to
// v13, one is still at v12 holding #3 staged.
func TestPlanSplitPromote(t *testing.T) {
	anyTee := vault.RefAnyTee()
	before := retirePolicy(t, anyTee, "old")
	after := retirePolicy(t, anyTee, "old", "new")
	staged := retireProfile("new")
	other := retireProfile("other")
	st := func(ep string, v uint32, raw []byte, pd string, pending *vault.AttestationProfile) PromoteState {
		return PromoteState{Endpoint: ep, Version: v, Raw: raw, PD: pd, Pending: pending}
	}

	p, err := PlanSplitPromote([]PromoteState{
		st("a", 13, after, "pd13", nil), st("b", 13, after, "pd13", nil), st("c", 12, before, "pd12", &staged),
	}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if p.Lagging != "c" || p.Version != 12 || p.Digest != digestOf("new") || len(p.Ahead) != 2 {
		t.Errorf("plan = %+v", p)
	}

	if _, err := PlanSplitPromote([]PromoteState{st("a", 12, before, "pd12", &staged), st("b", 12, before, "pd12", &staged)}, 3); !errors.Is(err, ErrNotSplit) {
		t.Errorf("agreeing vaults: err = %v, want ErrNotSplit", err)
	}

	refused := []struct {
		name   string
		states []PromoteState
		want   string
	}{
		{"two still staged (another build is being promoted)", []PromoteState{
			st("a", 13, after, "pd13", &other), st("b", 13, after, "pd13", &other), st("c", 12, before, "pd12", &other)}, "finish that one first"},
		{"none staged", []PromoteState{st("a", 13, after, "pd13", nil), st("c", 12, before, "pd12", nil)}, "no vault still holds"},
		{"ahead vaults differ", []PromoteState{
			st("a", 13, after, "pd13", nil), st("b", 13, after, "pd13x", nil), st("c", 12, before, "pd12", &staged)}, "different policies"},
		{"ahead more than one version on", []PromoteState{
			st("a", 14, after, "pd14", nil), st("b", 14, after, "pd14", nil), st("c", 12, before, "pd12", &staged)}, "not one version on"},
		{"ahead do not hold the build", []PromoteState{
			st("a", 13, retirePolicy(t, anyTee, "old", "else"), "pd13", nil), st("c", 12, before, "pd12", &staged)}, "do not hold the staged build"},
		{"lagging already holds it", []PromoteState{
			st("a", 13, after, "pd13", nil), st("c", 12, after, "pd12", &staged)}, "already holds"},
		{"the lagging vault is ahead", []PromoteState{
			st("a", 11, after, "pd11", nil), st("c", 12, before, "pd12", &staged)}, "not one version on"},
	}
	for _, c := range refused {
		_, err := PlanSplitPromote(c.states, 3)
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "nothing was changed") {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
}

// The approval binds promote, the staged build's digest, the lagging vault's
// version and the pending id.
func TestSplitPromoteApproval(t *testing.T) {
	p := SplitPromote{Lagging: "c", Version: 12, Digest: digestOf("new")}
	a, err := SplitPromoteApproval("h", p, 3, []PinnedIdentity{fakeIdentity(t, 1)}, "aud", nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Operation != vault.BindPromote || a.Target != p.Digest || a.PolicyVersion != 12 || a.PendingID != 3 {
		t.Errorf("approval = %+v", a)
	}
}
