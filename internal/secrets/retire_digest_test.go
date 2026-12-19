// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// tdxTeeEgress is tdxTee with the network rules (OID 5.3, hex of the UTF-8
// fact) as well.
func tdxTeeEgress(digest, mrtd, r1, r2, egress string) string {
	return `{"Tee":{"name":"v","measurements":[{"Tdx":{"mrtd":"` + mrtd + `","rtmr1":"` + r1 + `","rtmr2":"` + r2 + `"}}],"attestation_servers":[],` +
		`"required_oids":[{"oid":"` + OIDWorkloadImageDigest + `","value":"` + digest + `"},{"oid":"1.3.6.1.4.1.65230.5.3","value":"` +
		hex.EncodeToString([]byte(egress)) + `"}],"acceptable_tcb_statuses":null}}`
}

func bindingDigestOf(t *testing.T, tee string) string {
	t.Helper()
	var p struct{ Tee vault.AttestationProfile }
	if err := json.Unmarshal([]byte(tee), &p); err != nil {
		t.Fatal(err)
	}
	return vault.ProfileBindingDigest(p.Tee)
}

// Two profiles of one build and runtime that differ only by their network
// rules: the profile digest removes exactly the one it names.
func TestExpectRetireProfileDigestTellsTwinsApart(t *testing.T) {
	cur := strings.Repeat("b", 64)
	bare := tdxTee(cur, "aa", "bb", "cc")
	ruled := tdxTeeEgress(cur, "aa", "bb", "cc", "proxy-only sha256:"+strings.Repeat("e", 64))
	current := pol([]string{bare, ruled}, `{"ops":["Unwrap"],"principals":[{"Tee":0},{"Tee":1}]}`)
	pd := bindingDigestOf(t, bare)
	if pd == bindingDigestOf(t, ruled) {
		t.Fatal("the twins have one digest")
	}
	got, err := ExpectRetireProfileDigest(current, strings.ToUpper(pd), RetiredProfile{})
	if err != nil {
		t.Fatal(err)
	}
	want := pol([]string{ruled}, `{"ops":["Unwrap"],"principals":[{"Tee":0}]}`)
	if same, _ := SameStoredPolicy(bg, identityCanon, got, want); !same {
		t.Fatalf("got %s\nwant %s", got, want)
	}
	// The fields given with it must agree.
	if _, err := ExpectRetireProfileDigest(current, pd, RetiredProfile{WorkloadDigest: cur, MRTD: "AA", RTMR1: "bb", RTMR2: "cc"}); err != nil {
		t.Fatalf("agreeing fields refused: %v", err)
	}
	for name, also := range map[string]RetiredProfile{
		"another build":   {WorkloadDigest: strings.Repeat("c", 64)},
		"another runtime": {MRTD: "aa", RTMR1: "bb", RTMR2: "zz"},
	} {
		if _, err := ExpectRetireProfileDigest(current, pd, also); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// No such profile, a malformed digest, and the last profile are refused.
	if _, err := ExpectRetireProfileDigest(current, strings.Repeat("0", 64), RetiredProfile{}); err == nil {
		t.Fatal("an unknown digest was accepted")
	}
	if _, err := ExpectRetireProfileDigest(current, "abc", RetiredProfile{}); err == nil {
		t.Fatal("a short digest was accepted")
	}
	if _, err := ExpectRetireProfileDigest(pol([]string{bare}, ""), pd, RetiredProfile{}); err == nil {
		t.Fatal("the last profile was retired")
	}
	// Two identical profiles share a digest: refused, as the control plane
	// refuses it.
	if _, err := ExpectRetireProfileDigest(pol([]string{bare, bare, ruled}, ""), pd, RetiredProfile{}); err == nil {
		t.Fatal("an ambiguous digest was accepted")
	}
}
