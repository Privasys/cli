// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/api"
)

// An app's TEE key is the key its own enclave created on the vaults: its F5
// derivation key. It follows the app's releases like its data key, but the
// platform's version records do not carry it.

// TeeKeyHandle reports whether handle is app appID's TEE key:
// exactly apps.privasys.org/<32 hex>/f5/derive.
func TeeKeyHandle(appID, handle string) bool {
	return handle == "apps.privasys.org/"+strings.ToLower(strings.ReplaceAll(appID, "-", ""))+"/f5/derive"
}

// ReadTeeKeyHandles lists the app's TEE keys the owner holds on every member
// (ListKeys with the owner's bearer). Every member must answer, with the same
// keys: a key only some members hold is not one this tooling changes.
func ReadTeeKeyHandles(ctx context.Context, d *api.VaultDirectory, tok, attTok, appID string) ([]string, error) {
	verify, err := verifyPolicy(d.MRENCLAVE, d.AttestationServer, attTok)
	if err != nil {
		return nil, err
	}
	var first []string
	for i, ep := range d.Endpoints {
		c, err := dialVault(ctx, vaultReg(ep), vault.DialOptions{VaultPolicy: verify, AuthToken: staticToken(tok)})
		if err != nil {
			return nil, fmt.Errorf("list the keys on %s: %w", ep, err)
		}
		keys, err := c.ListKeys(ctx)
		c.Close()
		if err != nil {
			return nil, fmt.Errorf("list the keys on %s: %w", ep, err)
		}
		var hs []string
		for _, k := range keys {
			if TeeKeyHandle(appID, k.Handle) {
				hs = append(hs, k.Handle)
			}
		}
		sort.Strings(hs)
		if i == 0 {
			first = hs
			continue
		}
		if strings.Join(hs, "\n") != strings.Join(first, "\n") {
			return nil, fmt.Errorf("the vaults hold different TEE keys for this app (%s: %v; %s: %v); nothing was changed",
				d.Endpoints[0], first, ep, hs)
		}
	}
	return first, nil
}

// TeeKeyState is one member's view of a TEE key: its policy and its staged
// profiles.
type TeeKeyState struct {
	Endpoint string
	Version  uint32
	Raw      json.RawMessage
	Pending  []vault.PendingProfile
}

// ReadTeeKeyStates reads a TEE key's policy and staged profiles on every member.
func ReadTeeKeyStates(ctx context.Context, d *api.VaultDirectory, tok, attTok, handle string) ([]TeeKeyState, error) {
	members, err := ReadMemberPolicies(ctx, d, tok, attTok, handle)
	if err != nil {
		return nil, err
	}
	verify, err := verifyPolicy(d.MRENCLAVE, d.AttestationServer, attTok)
	if err != nil {
		return nil, err
	}
	out := make([]TeeKeyState, 0, len(members))
	for _, m := range members {
		c, err := dialVault(ctx, vaultReg(m.Endpoint), vault.DialOptions{VaultPolicy: verify, AuthToken: staticToken(tok)})
		if err != nil {
			return nil, fmt.Errorf("read the staged releases on %s: %w", m.Endpoint, err)
		}
		list, err := c.ListPendingProfiles(ctx, handle)
		c.Close()
		if err != nil {
			return nil, fmt.Errorf("read the staged releases on %s: %w", m.Endpoint, err)
		}
		out = append(out, TeeKeyState{Endpoint: m.Endpoint, Version: m.Version, Raw: m.Raw, Pending: list})
	}
	return out, nil
}

// TeeKeyPromote is the promote of one TEE key to a release: on each member
// still to change, its own staged profile id; the profile digest, the same on
// every member, which the approval binds; and the one policy version the
// members to change share.
type TeeKeyPromote struct {
	Handle  string
	Digest  string
	Image   string
	Version uint32
	Pending map[string]uint32 // member endpoint -> its staged profile id
	Done    []string          // members that hold the release already
	Current json.RawMessage   // a member to change's policy: its rules decide the approval
}

// Admitted says every member holds the release already: nothing to promote.
func (p TeeKeyPromote) Admitted() bool { return len(p.Pending) == 0 }

// PlanTeeKeyPromote plans promoting a TEE key to want: the profile the
// platform staged for the release on the app's data key. On each member the
// key either holds a profile of want's digest among its enclaves already
// (done) or has exactly one staged profile equal to want byte for byte (to
// change). Anything else refuses the whole promote: a staged profile that is
// not the data key's is never promoted. The members to change must share
// their policy version, which the approval binds.
func PlanTeeKeyPromote(handle string, want vault.AttestationProfile, states []TeeKeyState) (TeeKeyPromote, error) {
	if len(states) == 0 {
		return TeeKeyPromote{}, fmt.Errorf("no vault holds %s", handle)
	}
	wantJSON, err := json.Marshal(want)
	if err != nil {
		return TeeKeyPromote{}, err
	}
	digest := vault.ProfileBindingDigest(want)
	p := TeeKeyPromote{Handle: handle, Digest: digest, Image: imageOf(want), Pending: map[string]uint32{}}
	var toChange []TeeKeyState
	for _, s := range states {
		held, err := HoldsRelease(s.Raw, digest)
		if err != nil {
			return TeeKeyPromote{}, fmt.Errorf("%s on %s: %w", handle, s.Endpoint, err)
		}
		var same, other int
		var id uint32
		for _, pp := range s.Pending {
			b, err := json.Marshal(pp.Profile)
			if err != nil {
				return TeeKeyPromote{}, err
			}
			switch {
			case string(b) == string(wantJSON):
				same++
				id = pp.ID
			case imageOf(pp.Profile) == p.Image:
				other++
			}
		}
		switch {
		case other > 0:
			return TeeKeyPromote{}, fmt.Errorf("%s on %s has a staged profile of image %s that is not the data key's; nothing was promoted", handle, s.Endpoint, short(p.Image))
		case held:
			p.Done = append(p.Done, s.Endpoint)
		case same == 0:
			return TeeKeyPromote{}, fmt.Errorf("%s on %s does not have the data key's staged profile: the platform has not staged this release on it; nothing was promoted", handle, s.Endpoint)
		case same > 1:
			return TeeKeyPromote{}, fmt.Errorf("%s on %s has the data key's profile staged %d times; nothing was promoted", handle, s.Endpoint, same)
		default:
			p.Pending[s.Endpoint] = id
			toChange = append(toChange, s)
		}
	}
	if len(toChange) == 0 {
		return p, nil
	}
	p.Version, p.Current = toChange[0].Version, toChange[0].Raw
	for _, s := range toChange[1:] {
		if s.Version != p.Version {
			return TeeKeyPromote{}, fmt.Errorf("the vaults left to change disagree on %s (%s at v%d, %s at v%d); nothing was promoted",
				handle, toChange[0].Endpoint, p.Version, s.Endpoint, s.Version)
		}
	}
	return p, nil
}

// LiveTeeKeyTarget is the profile a TEE key is promoted to when its data key
// holds nothing staged: the release was promoted on the data key alone, and
// the TEE key's own staged profile follows it. A staged profile qualifies only
// when it is, byte for byte, an enclave every member of the data key holds
// live (dataKey, the data key's policy on each member): a TEE key never gets
// a profile its data key does not hold. Any staged profile of the TEE key
// that does not qualify refuses the whole promote, as do two different ones
// that do. ok is false when the TEE key has nothing staged.
func LiveTeeKeyTarget(handle string, dataKey []MemberPolicy, states []TeeKeyState) (want vault.AttestationProfile, ok bool, err error) {
	if len(dataKey) == 0 {
		return vault.AttestationProfile{}, false, errors.New("no vault holds the app's data key")
	}
	// The data key's live enclaves held alike on every member.
	live := map[string]int{}
	for _, m := range dataKey {
		rs, err := Releases(m.Raw)
		if err != nil {
			return vault.AttestationProfile{}, false, fmt.Errorf("the data key on %s: %w", m.Endpoint, err)
		}
		seen := map[string]bool{}
		for _, r := range rs {
			b, err := json.Marshal(r.Profile)
			if err != nil {
				return vault.AttestationProfile{}, false, err
			}
			if !seen[string(b)] {
				seen[string(b)] = true
				live[string(b)]++
			}
		}
	}
	var chosen string
	for _, s := range states {
		for _, pp := range s.Pending {
			b, err := json.Marshal(pp.Profile)
			if err != nil {
				return vault.AttestationProfile{}, false, err
			}
			switch {
			case live[string(b)] != len(dataKey):
				return vault.AttestationProfile{}, false, fmt.Errorf("%s on %s has staged build #%d (digest %s), which the app's data key does not hold on every vault; nothing was promoted",
					handle, s.Endpoint, pp.ID, vault.ProfileBindingDigest(pp.Profile))
			case chosen == "":
				chosen, want = string(b), pp.Profile
			case chosen != string(b):
				return vault.AttestationProfile{}, false, fmt.Errorf("%s has two different staged builds its data key holds; nothing was promoted", handle)
			}
		}
	}
	return want, chosen != "", nil
}

// SameStagedProfile is the one profile every member holds staged as
// pendingID for the data key, or an error when they differ.
func SameStagedProfile(held []vault.AttestationProfile, pendingID uint32) (vault.AttestationProfile, error) {
	if len(held) == 0 {
		return vault.AttestationProfile{}, fmt.Errorf("no vault holds the data key's staged build #%d", pendingID)
	}
	first, err := json.Marshal(held[0])
	if err != nil {
		return vault.AttestationProfile{}, err
	}
	for _, h := range held[1:] {
		b, err := json.Marshal(h)
		if err != nil {
			return vault.AttestationProfile{}, err
		}
		if string(b) != string(first) {
			return vault.AttestationProfile{}, fmt.Errorf("the vaults hold different builds as the data key's staged #%d", pendingID)
		}
	}
	return held[0], nil
}

func imageOf(p vault.AttestationProfile) string {
	for _, o := range p.RequiredOIDs {
		if o.OID == OidImageDigest {
			return o.Value
		}
	}
	return ""
}

// ApplyTeeKeyPromote promotes each member's own staged profile, on the members
// still to change, and returns each member's error.
func ApplyTeeKeyPromote(ctx context.Context, d *api.VaultDirectory, attTok string, p TeeKeyPromote, a DirectApproval) map[string]error {
	out := map[string]error{}
	verify, err := verifyPolicy(d.MRENCLAVE, d.AttestationServer, attTok)
	eps := make([]string, 0, len(p.Pending))
	for ep := range p.Pending {
		eps = append(eps, ep)
	}
	sort.Strings(eps)
	for _, ep := range eps {
		if err != nil {
			out[ep] = err
			continue
		}
		c, derr := dialVault(ctx, vaultReg(ep), vault.DialOptions{VaultPolicy: verify,
			AuthToken: staticToken(a.Bearer), BindingMembers: a.BindingMembers})
		if derr != nil {
			out[ep] = derr
			continue
		}
		uctx := ctx
		if len(a.Approvals) > 0 {
			uctx = vault.WithApprovals(uctx, a.Approvals)
		}
		_, out[ep] = c.PromotePendingProfile(uctx, p.Handle, p.Pending[ep])
		c.Close()
	}
	return out
}

// TeeKeyHeld says which members hold the release (by digest) after a promote,
// from the members' policies read back. An error names those that do not.
func TeeKeyHeld(handle, digest string, after []MemberPolicy) error {
	var missing []string
	for _, m := range after {
		ok, err := HoldsRelease(m.Raw, digest)
		if err != nil || !ok {
			missing = append(missing, m.Endpoint)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("INCOMPLETE: %s does not hold the release on %s; run the same command again", handle, strings.Join(missing, ", "))
	}
	if len(after) == 0 {
		return errors.New("no vault could be read back")
	}
	return nil
}
