// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

func retireProfile(image string) vault.AttestationProfile {
	return vault.AttestationProfile{Name: "app",
		Measurements: []vault.Measurement{{Tdx: &vault.TdxMeasurement{Mrtd: strings.Repeat("a", 96), Rtmr1: strings.Repeat("b", 96), Rtmr2: strings.Repeat("c", 96)}}},
		RequiredOIDs: []vault.OidRequirement{{OID: OidImageDigest, Value: image}},
	}
}

func retirePolicy(t *testing.T, ref vault.PrincipalRef, images ...string) json.RawMessage {
	t.Helper()
	kp := vault.KeyPolicy{Operations: []vault.OperationRule{{Ops: []vault.Operation{vault.OpPromoteProfile}, Principals: []vault.PrincipalRef{ref}}}}
	for _, im := range images {
		p := retireProfile(im)
		kp.Principals.Tees = append(kp.Principals.Tees, vault.Principal{Tee: &p})
	}
	b, err := json.Marshal(kp)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func digestOf(image string) string { return vault.ProfileBindingDigest(retireProfile(image)) }

// Releases lists a key's enclaves in order with each one's digest and OID 4.2
// image; HoldsRelease finds one by digest.
func TestReleases(t *testing.T) {
	raw := retirePolicy(t, vault.RefAnyTee(), "old", "new")
	rs, err := Releases(raw)
	if err != nil || len(rs) != 2 || rs[1].Index != 1 || rs[1].Image != "new" || rs[1].Digest != digestOf("new") {
		t.Fatalf("releases = %+v, %v", rs, err)
	}
	if ok, err := HoldsRelease(raw, digestOf("old")); !ok || err != nil {
		t.Errorf("holds old: %v %v", ok, err)
	}
	if ok, err := HoldsRelease(raw, digestOf("gone")); ok || err != nil {
		t.Errorf("holds gone: %v %v", ok, err)
	}
	if _, err := Releases(json.RawMessage(`{"principals":{"tees":[{"Oidc":{}}]}}`)); err == nil {
		t.Error("a non-profile enclave was accepted")
	}
}
