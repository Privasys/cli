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

// With the data key's release already promoted, a TEE key's staged profile is
// promoted only when every member of the data key holds it live, byte for
// byte; anything else staged on the TEE key refuses.
func TestLiveTeeKeyTarget(t *testing.T) {
	anyTee := vault.RefAnyTee()
	both := retirePolicy(t, anyTee, "old", "new")
	old := retirePolicy(t, anyTee, "old")
	data := []MemberPolicy{rmember("a", 9, both), rmember("b", 9, both)}
	st := func(ep string, p ...vault.PendingProfile) TeeKeyState {
		return TeeKeyState{Endpoint: ep, Version: 4, Raw: old, Pending: p}
	}

	want, ok, err := LiveTeeKeyTarget("h", data, []TeeKeyState{st("a", pending(3, "new")), st("b", pending(5, "new"))})
	if err != nil || !ok || imageOf(want) != "new" {
		t.Fatalf("live: %v %v %v", imageOf(want), ok, err)
	}
	// The plan then promotes each member's own staged id.
	if p, err := PlanTeeKeyPromote("h", want, []TeeKeyState{st("a", pending(3, "new")), st("b", pending(5, "new"))}); err != nil || p.Pending["a"] != 3 || p.Pending["b"] != 5 {
		t.Fatalf("plan: %+v %v", p, err)
	}
	// Nothing staged: nothing to do.
	if _, ok, err := LiveTeeKeyTarget("h", data, []TeeKeyState{st("a"), st("b")}); ok || err != nil {
		t.Fatalf("nothing staged: %v %v", ok, err)
	}
	near := retireProfile("new")
	near.Name = "renamed"
	refused := map[string]struct {
		data   []MemberPolicy
		states []TeeKeyState
	}{
		"not live on the data key":  {data, []TeeKeyState{st("a", pending(3, "next"))}},
		"live on one member only":   {[]MemberPolicy{rmember("a", 9, both), rmember("b", 8, old)}, []TeeKeyState{st("a", pending(3, "new"))}},
		"same image, other profile": {data, []TeeKeyState{st("a", vault.PendingProfile{ID: 3, Profile: near})}},
		"one live, one not":         {data, []TeeKeyState{st("a", pending(3, "new"), pending(4, "next"))}},
		"two live builds":           {data, []TeeKeyState{st("a", pending(3, "new"), pending(4, "old"))}},
		"no data key":               {nil, []TeeKeyState{st("a", pending(3, "new"))}},
	}
	for name, c := range refused {
		if _, _, err := LiveTeeKeyTarget("h", c.data, c.states); err == nil {
			t.Errorf("%s: accepted", name)
		}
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
