// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"encoding/json"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// The approval carries the staged profile whose digest it signs and the key's
// live enclaves, each as a JSON string, next to what the card already shows.
func TestWithPromoteProfiles(t *testing.T) {
	policy := retirePolicy(t, vault.RefAnyTee(), "old", "mid")
	got, err := WithPromoteProfiles(map[string]string{"app_name": "a"}, retireProfile("new"), policy)
	if err != nil {
		t.Fatal(err)
	}
	if got["app_name"] != "a" {
		t.Error("display lost")
	}
	var target vault.AttestationProfile
	if err := json.Unmarshal([]byte(got[ContextTargetProfile]), &target); err != nil || vault.ProfileBindingDigest(target) != digestOf("new") {
		t.Errorf("target_profile %s: %v", got[ContextTargetProfile], err)
	}
	var current []vault.AttestationProfile
	if err := json.Unmarshal([]byte(got[ContextCurrentProfiles]), &current); err != nil || len(current) != 2 || imageOf(current[1]) != "mid" {
		t.Errorf("current_profiles %s: %v", got[ContextCurrentProfiles], err)
	}
}

// The target is the staged profile of the signed digest, the same on every
// member that has it staged; the policy is the first member's.
func TestPromoteProfilesOf(t *testing.T) {
	old := retirePolicy(t, vault.RefAnyTee(), "old")
	both := retirePolicy(t, vault.RefAnyTee(), "old", "new")
	v := func(ep string, raw json.RawMessage, p ...vault.PendingProfile) memberPromoteView {
		return memberPromoteView{Endpoint: ep, Pending: p, Policy: raw}
	}
	p, raw, err := promoteProfilesOf("h", digestOf("new"), []memberPromoteView{
		v("a", old, pending(3, "new"), pending(4, "other")), v("b", old, pending(7, "new")), v("c", both)})
	if err != nil || imageOf(p) != "new" || string(raw) != string(old) {
		t.Fatalf("%v %v", imageOf(p), err)
	}
	near := retireProfile("new")
	near.Name = "renamed" // same digest, other profile
	for name, views := range map[string][]memberPromoteView{
		"none read":      nil,
		"not staged":     {v("a", old, pending(4, "other"))},
		"members differ": {v("a", old, pending(3, "new")), v("b", old, vault.PendingProfile{ID: 3, Profile: near})},
	} {
		if _, _, err := promoteProfilesOf("h", digestOf("new"), views); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
