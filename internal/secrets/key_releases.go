// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"encoding/json"
	"fmt"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// OidImageDigest is OID 4.2, the workload image digest a release profile
// requires: what tells one release of an app from another.
const OidImageDigest = "1.3.6.1.4.1.65230.4.2"

// KeyRelease is one enclave (a release) of a key, as a member holds it.
type KeyRelease struct {
	Index   int
	Digest  string // ProfileBindingDigest: what the approval binds
	Image   string // its OID 4.2 value, "" when it requires none
	Profile vault.AttestationProfile
}

// Releases lists a policy's enclaves in order, with each one's digest and
// image.
func Releases(raw json.RawMessage) ([]KeyRelease, error) {
	var kp vault.KeyPolicy
	if err := json.Unmarshal(raw, &kp); err != nil {
		return nil, fmt.Errorf("the key's policy: %w", err)
	}
	out := make([]KeyRelease, 0, len(kp.Principals.Tees))
	for i, p := range kp.Principals.Tees {
		if p.Tee == nil {
			return nil, fmt.Errorf("enclave %d of the key is not an attestation profile", i)
		}
		r := KeyRelease{Index: i, Digest: vault.ProfileBindingDigest(*p.Tee), Profile: *p.Tee}
		for _, o := range p.Tee.RequiredOIDs {
			if o.OID == OidImageDigest {
				r.Image = o.Value
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// HoldsRelease reports whether a member's policy still holds the release.
func HoldsRelease(raw json.RawMessage, digest string) (bool, error) {
	rs, err := Releases(raw)
	if err != nil {
		return false, err
	}
	for _, r := range rs {
		if r.Digest == digest {
			return true, nil
		}
	}
	return false, nil
}
