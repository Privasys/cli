// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"strings"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

func TestTeeKeyHandle(t *testing.T) {
	app := "304e0fe6-2f80-473a-a8c7-68916de8db65"
	scope := "apps.privasys.org/304e0fe62f80473aa8c768916de8db65"
	for h, want := range map[string]bool{
		scope + "/f5/derive":                  true,
		scope + "/anchors/issuance-0011":      true,
		scope + "/anchors/":                   false,
		scope + "/anchors/a/b":                false,
		scope + "/storage-kek/v19":            false,
		scope + "/f5/derive/v2":               false,
		"apps.privasys.org/other/f5/derive":   false,
		strings.ToUpper(scope) + "/f5/derive": false,
	} {
		if TeeKeyHandle(app, h) != want {
			t.Errorf("%s: want %v", h, want)
		}
	}
}

func pending(id uint32, image string) vault.PendingProfile {
	return vault.PendingProfile{ID: id, Profile: retireProfile(image)}
}

// A TEE key is promoted where the release is staged, left alone where it is
// held, and refused where it is neither, staged twice, or the members to
// change disagree.
func TestPlanTeeKeyPromote(t *testing.T) {
	anyTee := vault.RefAnyTee()
	old := retirePolicy(t, anyTee, "old")
	both := retirePolicy(t, anyTee, "old", "new")
	st := func(ep string, v uint32, raw []byte, p ...vault.PendingProfile) TeeKeyState {
		return TeeKeyState{Endpoint: ep, Version: v, Raw: raw, Pending: p}
	}

	p, err := PlanTeeKeyPromote("h", retireProfile("new"), []TeeKeyState{st("a", 4, old, pending(7, "new")), st("b", 4, old, pending(9, "new"), pending(1, "other"))})
	if err != nil || p.Admitted() || p.Pending["a"] != 7 || p.Pending["b"] != 9 || p.Version != 4 || p.Digest != digestOf("new") {
		t.Fatalf("%+v %v", p, err)
	}
	// A partial run: "a" holds it, "b" still has it staged.
	p, err = PlanTeeKeyPromote("h", retireProfile("new"), []TeeKeyState{st("a", 5, both), st("b", 4, old, pending(9, "new"))})
	if err != nil || len(p.Pending) != 1 || p.Version != 4 || len(p.Done) != 1 {
		t.Fatalf("partial: %+v %v", p, err)
	}
	// Held everywhere: nothing to do.
	if p, err := PlanTeeKeyPromote("h", retireProfile("new"), []TeeKeyState{st("a", 5, both), st("b", 5, both)}); err != nil || !p.Admitted() {
		t.Fatalf("admitted: %+v %v", p, err)
	}
	refused := map[string][]TeeKeyState{
		"not staged":      {st("a", 4, old)},
		"staged twice":    {st("a", 4, old, pending(1, "new"), pending(2, "new"))},
		"versions differ": {st("a", 4, old, pending(1, "new")), st("b", 6, old, pending(1, "new"))},
		"no members":      nil,
	}
	for name, s := range refused {
		if _, err := PlanTeeKeyPromote("h", retireProfile("new"), s); err == nil {
			t.Errorf("%s: planned", name)
		}
	}
	// Two different profiles of the same image are refused.
	other := retireProfile("new")
	other.Measurements = []vault.Measurement{{Tdx: &vault.TdxMeasurement{Mrtd: strings.Repeat("d", 96), Rtmr1: strings.Repeat("b", 96), Rtmr2: strings.Repeat("c", 96)}}}
	if _, err := PlanTeeKeyPromote("h", retireProfile("new"), []TeeKeyState{st("a", 4, old, pending(1, "new")), st("b", 4, old, vault.PendingProfile{ID: 1, Profile: other})}); err == nil {
		t.Error("two profiles of one image were planned")
	}
}

func TestTeeKeyHeld(t *testing.T) {
	anyTee := vault.RefAnyTee()
	both := retirePolicy(t, anyTee, "old", "new")
	old := retirePolicy(t, anyTee, "old")
	if err := TeeKeyHeld("h", digestOf("new"), []MemberPolicy{rmember("a", 5, both), rmember("b", 5, both)}); err != nil {
		t.Error(err)
	}
	err := TeeKeyHeld("h", digestOf("new"), []MemberPolicy{rmember("a", 5, both), rmember("b", 4, old)})
	if err == nil || !strings.Contains(err.Error(), "INCOMPLETE") || !strings.Contains(err.Error(), "b") {
		t.Errorf("partial: %v", err)
	}
	if TeeKeyHeld("h", digestOf("new"), nil) == nil {
		t.Error("nothing read back counted as done")
	}
}

// A TEE key's staged profile must be the data key's byte for byte: one of
// the same image but otherwise different refuses the whole promote.
func TestPlanTeeKeyPromoteNeedsTheDataKeysProfile(t *testing.T) {
	old := retirePolicy(t, vault.RefAnyTee(), "old")
	near := retireProfile("new")
	near.Name = "renamed"
	if _, err := PlanTeeKeyPromote("h", retireProfile("new"), []TeeKeyState{{Endpoint: "a", Version: 4, Raw: old, Pending: []vault.PendingProfile{{ID: 1, Profile: near}}}}); err == nil {
		t.Error("a staged profile differing from the data key's was promoted")
	}
}

func TestSameStagedProfile(t *testing.T) {
	a, b := retireProfile("new"), retireProfile("new")
	if p, err := SameStagedProfile([]vault.AttestationProfile{a, b}, 3); err != nil || imageOf(p) != "new" {
		t.Errorf("%v", err)
	}
	b.Name = "x"
	if _, err := SameStagedProfile([]vault.AttestationProfile{a, b}, 3); err == nil {
		t.Error("different staged builds accepted")
	}
	if _, err := SameStagedProfile(nil, 3); err == nil {
		t.Error("no staged build accepted")
	}
}
