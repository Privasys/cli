// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

func TestVaultBuilds(t *testing.T) {
	id := func(m string) PinnedIdentity { return PinnedIdentity{id: vault.VaultIdentity{MRENCLAVE: m}} }
	a := ApprovalV2{Identities: []PinnedIdentity{id("BB"), id("aa"), id("bb")}}
	if got := a.VaultBuilds(); got != "aa,bb" {
		t.Fatalf("%q", got)
	}
	if got := (ApprovalV2{Identities: []PinnedIdentity{id("aa"), id("AA")}}).VaultBuilds(); got != "aa" {
		t.Fatalf("%q", got)
	}
}
