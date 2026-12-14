// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/secrets"
)

func policyWithImages(t *testing.T, images ...string) json.RawMessage {
	t.Helper()
	kp := vault.KeyPolicy{}
	for _, im := range images {
		p := vault.AttestationProfile{Name: "app", RequiredOIDs: []vault.OidRequirement{{OID: secrets.OidImageDigest, Value: im}}}
		kp.Principals.Tees = append(kp.Principals.Tees, vault.Principal{Tee: &p})
	}
	b, err := json.Marshal(kp)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A retire runs only once every member holds the release the app runs.
func TestHoldsRunning(t *testing.T) {
	both := policyWithImages(t, "old", "new")
	old := policyWithImages(t, "old")
	if err := holdsRunning("h", "new", []secrets.MemberPolicy{{Endpoint: "a", Raw: both}, {Endpoint: "b", Raw: both}}); err != nil {
		t.Error(err)
	}
	err := holdsRunning("h", "new", []secrets.MemberPolicy{{Endpoint: "a", Raw: both}, {Endpoint: "b", Raw: old}})
	if err == nil || !strings.Contains(err.Error(), "b does not hold") {
		t.Errorf("a member without the running release: %v", err)
	}
}

func TestTeeKeyKind(t *testing.T) {
	app := "304e0fe6-2f80-473a-a8c7-68916de8db65"
	if teeKeyKind(app, "apps.privasys.org/304e0fe62f80473aa8c768916de8db65/f5/derive") != "F5 key" ||
		teeKeyKind(app, "apps.privasys.org/304e0fe62f80473aa8c768916de8db65/anchors/a") != "anchor" {
		t.Error("kind")
	}
}
