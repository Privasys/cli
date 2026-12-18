// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// A promote's approval carries, for the approver's wallet, the profile it
// promotes and the key's live enclaves, both read from the vaults over RA-TLS:
// the wallet recomputes the digest it signs from target_profile and refuses a
// mismatch, and warns from current_profiles. Display only: nothing signed
// changes. Each goes as a JSON string, the approval context being strings.
const (
	ContextTargetProfile   = "target_profile"
	ContextCurrentProfiles = "current_profiles"
)

// WithPromoteProfiles is a copy of display with target_profile (target as
// JSON) and current_profiles (the enclaves of the key policy raw, a JSON
// array).
func WithPromoteProfiles(display map[string]string, target vault.AttestationProfile, policy json.RawMessage) (map[string]string, error) {
	rs, err := Releases(policy)
	if err != nil {
		return nil, err
	}
	current := make([]vault.AttestationProfile, 0, len(rs))
	for _, r := range rs {
		current = append(current, r.Profile)
	}
	tb, err := json.Marshal(target)
	if err != nil {
		return nil, err
	}
	cb, err := json.Marshal(current)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(display)+2)
	for k, v := range display {
		out[k] = v
	}
	out[ContextTargetProfile] = string(tb)
	out[ContextCurrentProfiles] = string(cb)
	return out, nil
}

// memberPromoteView is one member's staged profiles and policy of a key.
type memberPromoteView struct {
	Endpoint string
	Pending  []vault.PendingProfile
	Policy   json.RawMessage
}

// ReadPromoteProfiles reads, from the members of t that answer, the staged
// profile of t.Handle whose binding digest is digest, and the key's policy on
// the first of them, for WithPromoteProfiles. Members that have the profile
// staged must hold it alike, byte for byte; one that holds it no more staged
// (promoted already) is passed over.
func ReadPromoteProfiles(ctx context.Context, t KeyTarget, digest string) (vault.AttestationProfile, json.RawMessage, error) {
	verify, err := verifyPolicy(t.MRENCLAVE, t.AttServer, t.AttToken)
	if err != nil {
		return vault.AttestationProfile{}, nil, err
	}
	var views []memberPromoteView
	for _, ep := range t.Endpoints {
		c, err := dialVault(ctx, vaultReg(ep), vault.DialOptions{VaultPolicy: verify, AuthToken: staticToken(t.Bearer)})
		if err != nil {
			continue
		}
		list, lerr := c.ListPendingProfiles(ctx, t.Handle)
		raw, _, perr := c.GetPolicyRaw(ctx, t.Handle)
		c.Close()
		if lerr != nil || perr != nil {
			continue
		}
		views = append(views, memberPromoteView{Endpoint: ep, Pending: list, Policy: raw})
	}
	return promoteProfilesOf(t.Handle, digest, views)
}

func promoteProfilesOf(handle, digest string, views []memberPromoteView) (vault.AttestationProfile, json.RawMessage, error) {
	if len(views) == 0 {
		return vault.AttestationProfile{}, nil, fmt.Errorf("no vault of %s could be read for the profile to approve", handle)
	}
	var target vault.AttestationProfile
	var first string
	for _, v := range views {
		for _, p := range v.Pending {
			if vault.ProfileBindingDigest(p.Profile) != digest {
				continue
			}
			b, err := json.Marshal(p.Profile)
			if err != nil {
				return vault.AttestationProfile{}, nil, err
			}
			switch {
			case first == "":
				first, target = string(b), p.Profile
			case string(b) != first:
				return vault.AttestationProfile{}, nil, fmt.Errorf("the vaults hold different staged profiles of digest %s for %s (%s differs); nothing was approved", digest, handle, v.Endpoint)
			}
		}
	}
	if first == "" {
		return vault.AttestationProfile{}, nil, fmt.Errorf("no vault holds a staged profile of digest %s for %s", digest, handle)
	}
	return target, views[0].Policy, nil
}
