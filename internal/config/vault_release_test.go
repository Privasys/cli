// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package config

import "testing"

// A private deployment's vault release source goes with the endpoint it was
// saved for, like the audience.
func TestTheVaultReleaseSourceFollowsTheEndpoint(t *testing.T) {
	const saved = "https://api.example.com"
	for e, kept := range map[string]bool{saved: true, saved + "/": true, "https://api.example.com:8443": false,
		"https://evil.example": false, DefaultEndpoint: false} {
		c := &Configuration{Endpoint: saved, VaultReleaseSource: "github.com/acme/vaults", VaultReleaseAsset: "mrenclave.txt", VaultReleaseKeys: []string{"ed25519:x"}}
		c.UseEndpoint(e)
		got := c.VaultReleaseSource != "" || c.VaultReleaseAsset != "" || len(c.VaultReleaseKeys) > 0
		if got != kept || (!kept && (c.VaultReleaseSource != "" || c.VaultReleaseAsset != "" || c.VaultReleaseKeys != nil)) {
			t.Errorf("%q: %+v", e, c)
		}
	}
}
