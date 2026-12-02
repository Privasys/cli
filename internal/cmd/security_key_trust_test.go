// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"strings"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

func TestTrustChangeWarnsOnAnotherAttestationServer(t *testing.T) {
	policy := []byte(`{"principals":{"tees":[{"Tee":{"name":"a","measurements":[],"attestation_servers":[{"url":"https://as.privasys.org"}],"acceptable_tcb_statuses":[]}}]}}`)
	same := vault.AttestationProfile{AttestationServers: []vault.AttestationServer{{URL: "https://as.privasys.org"}}, AcceptableTCBStatuses: []string{}}
	if w := trustChange(policy, same); w != "" {
		t.Fatalf("a warning for the same servers: %s", w)
	}
	other := vault.AttestationProfile{AttestationServers: []vault.AttestationServer{{URL: "https://as.example.com"}}, AcceptableTCBStatuses: []string{}}
	if w := trustChange(policy, other); !strings.Contains(w, "WARNING") {
		t.Fatal("no warning for another attestation server")
	}
	looser := vault.AttestationProfile{AttestationServers: same.AttestationServers}
	if w := trustChange(policy, looser); !strings.Contains(w, "WARNING") {
		t.Fatal("no warning for a dropped TCB check")
	}
	if !strings.Contains(describeProfile(other), "attested by https://as.example.com") {
		t.Fatal("the servers are not shown")
	}
	if !strings.Contains(describeProfile(vault.AttestationProfile{RequiredOIDs: []vault.OidRequirement{{OID: "1.3.6.1.4.1.65230.4.2", Value: "x"}}}), "container image digest") {
		t.Fatal("OID 4.2 is not named")
	}
}
