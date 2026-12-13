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

// PromoteState is one member's view of a promote: its policy, and the staged
// build it holds under the promote's pending id, if any.
type PromoteState struct {
	Endpoint string
	Version  uint32
	PD       string
	Raw      json.RawMessage
	Pending  *vault.AttestationProfile
}

// SplitPromote is an interrupted promote: one member still holds the staged
// build at the version before it, and every other member already holds that
// build, promoted, at the next version.
type SplitPromote struct {
	Lagging string
	// Version is the lagging member's policy version, which the approval
	// binds; Digest is the staged build's profile digest, its target.
	Version uint32
	Digest  string
	Ahead   []string
	// Current is the lagging member's policy: its rules decide the approval.
	Current json.RawMessage
}

// ErrNotSplit says the members agree on the key's policy version: the
// promote is an ordinary one.
var ErrNotSplit = errors.New("the vaults agree on the key's policy version")

// ReadPromoteStates reads every member's policy and staged build pendingID.
// Every member must answer.
func ReadPromoteStates(ctx context.Context, d *api.VaultDirectory, tok, attTok, handle string, pendingID uint32) ([]PromoteState, error) {
	members, err := ReadMemberPolicies(ctx, d, tok, attTok, handle)
	if err != nil {
		return nil, err
	}
	verify, err := verifyPolicy(d.MRENCLAVE, d.AttestationServer, attTok)
	if err != nil {
		return nil, err
	}
	out := make([]PromoteState, 0, len(members))
	for _, m := range members {
		c, err := dialVault(ctx, vaultReg(m.Endpoint), vault.DialOptions{VaultPolicy: verify, AuthToken: staticToken(tok)})
		if err != nil {
			return nil, fmt.Errorf("read the staged builds on %s: %w", m.Endpoint, err)
		}
		list, err := c.ListPendingProfiles(ctx, handle)
		c.Close()
		if err != nil {
			return nil, fmt.Errorf("read the staged builds on %s: %w", m.Endpoint, err)
		}
		s := PromoteState{Endpoint: m.Endpoint, Version: m.Version, PD: m.PD, Raw: m.Raw}
		for _, p := range list {
			if p.ID == pendingID {
				prof := p.Profile
				s.Pending = &prof
				break
			}
		}
		out = append(out, s)
	}
	return out, nil
}

// PlanSplitPromote recognises an interrupted promote of staged build
// pendingID, and nothing else. It is one only when:
//   - exactly one member (the lagging one) still holds the staged build;
//   - every other member holds the same policy (version and digest), one
//     version on from the lagging member's, with that build's profile among
//     its enclaves and no longer staged;
//   - the lagging member does not already hold the build among its enclaves.
//
// Members that agree on the version are ErrNotSplit; any other shape is
// refused with a description of the split.
func PlanSplitPromote(states []PromoteState, pendingID uint32) (SplitPromote, error) {
	if len(states) == 0 {
		return SplitPromote{}, errors.New("no vault holds the key")
	}
	same := true
	for _, s := range states[1:] {
		if s.Version != states[0].Version {
			same = false
		}
	}
	if same {
		return SplitPromote{}, ErrNotSplit
	}
	refuse := func(why string) (SplitPromote, error) {
		return SplitPromote{}, fmt.Errorf("the vaults disagree on the key (%s), and not as one interrupted promote of staged build #%d: %s; nothing was changed",
			describeSplit(states, pendingID), pendingID, why)
	}
	var lag *PromoteState
	var ahead []PromoteState
	for i := range states {
		if states[i].Pending != nil {
			if lag != nil {
				return refuse("more than one vault still holds it; if an earlier promote of another staged build stopped part way, finish that one first by promoting it again")
			}
			lag = &states[i]
			continue
		}
		ahead = append(ahead, states[i])
	}
	if lag == nil {
		return refuse("no vault still holds the staged build")
	}
	digest := vault.ProfileBindingDigest(*lag.Pending)
	for _, a := range ahead {
		if a.Version != ahead[0].Version || a.PD != ahead[0].PD {
			return refuse("the vaults that promoted it hold different policies")
		}
	}
	if ahead[0].Version != lag.Version+1 {
		return refuse(fmt.Sprintf("the vaults that promoted it are at v%d, not one version on from v%d", ahead[0].Version, lag.Version))
	}
	held, err := HoldsRelease(ahead[0].Raw, digest)
	if err != nil {
		return SplitPromote{}, err
	}
	if !held {
		return refuse("the vaults ahead do not hold the staged build among their enclaves")
	}
	if inLag, err := HoldsRelease(lag.Raw, digest); err != nil {
		return SplitPromote{}, err
	} else if inLag {
		return refuse("the lagging vault already holds the build among its enclaves")
	}
	p := SplitPromote{Lagging: lag.Endpoint, Version: lag.Version, Digest: digest, Current: lag.Raw}
	for _, a := range ahead {
		p.Ahead = append(p.Ahead, a.Endpoint)
	}
	return p, nil
}

// describeSplit lists each member's version and whether it holds the staged
// build, for a refusal.
func describeSplit(states []PromoteState, pendingID uint32) string {
	parts := make([]string, 0, len(states))
	for _, s := range states {
		staged := "not staged"
		if s.Pending != nil {
			staged = fmt.Sprintf("#%d staged", pendingID)
		}
		parts = append(parts, fmt.Sprintf("%s v%d %s", s.Endpoint, s.Version, staged))
	}
	sort.Strings(parts)
	return strings.Join(parts, "; ")
}

// SplitPromoteApproval is the owner's approval of completing the promote on
// the lagging member: op promote, target the staged build's digest, bound to
// that member's policy version.
func SplitPromoteApproval(handle string, p SplitPromote, pendingID uint32, ids []PinnedIdentity, audience string, context map[string]string) (ApprovalV2, error) {
	a := ApprovalV2{Operation: vault.BindPromote, Handle: handle, Target: p.Digest, PolicyVersion: uint64(p.Version),
		Identities: ids, Audience: audience, Context: context, PendingID: pendingID}
	return a, a.check()
}

// ApplySplitPromote promotes staged build pendingID on the lagging member
// only.
func ApplySplitPromote(ctx context.Context, d *api.VaultDirectory, attTok, handle string, p SplitPromote, pendingID uint32, a DirectApproval) error {
	verify, err := verifyPolicy(d.MRENCLAVE, d.AttestationServer, attTok)
	if err != nil {
		return err
	}
	c, err := dialVault(ctx, vaultReg(p.Lagging), vault.DialOptions{VaultPolicy: verify,
		AuthToken: staticToken(a.Bearer), BindingMembers: a.BindingMembers})
	if err != nil {
		return err
	}
	defer c.Close()
	if len(a.Approvals) > 0 {
		ctx = vault.WithApprovals(ctx, a.Approvals)
	}
	_, err = c.PromotePendingProfile(ctx, handle, pendingID)
	return err
}
