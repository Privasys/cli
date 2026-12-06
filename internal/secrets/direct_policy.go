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

// A direct policy change updates a key's policy on its vaults themselves,
// with the owner's approval as the bearer: the approval never passes through
// the control plane. It serves keys the control plane has no route for
// (machine data keys, registry credentials).

// MemberPolicy is a key's policy as one member holds it.
type MemberPolicy struct {
	Endpoint string
	Raw      json.RawMessage
	Version  uint32
	PD       string
}

// ReadMemberPolicies reads the key's policy from every member of d over
// pinned RA-TLS. Every member must answer: a change is never planned on a
// partial view. Every member holds a Shamir key or a threshold key; a whole
// key (signing, wrapping, MAC) is created on exactly one vault, so when
// exactly one holds it the members that answer it is not there are left out. An error matches
// ErrKeyNotFound only when every member answered that it does not hold the
// key.
func ReadMemberPolicies(ctx context.Context, d *api.VaultDirectory, ownerTok, attTok, handle string) ([]MemberPolicy, error) {
	verify, err := verifyPolicy(d.MRENCLAVE, d.AttestationServer, attTok)
	if err != nil {
		return nil, err
	}
	return memberPolicies(d.Endpoints, func(ep string) (json.RawMessage, uint32, vault.KeyType, error) {
		c, derr := vault.Dial(ctx, vaultReg(ep), vault.DialOptions{VaultPolicy: verify, AuthToken: staticToken(ownerTok)})
		if derr != nil {
			return nil, 0, "", derr
		}
		defer c.Close()
		raw, v, err := c.GetPolicyRaw(ctx, handle)
		if err != nil {
			return nil, 0, "", err
		}
		info, err := c.GetKeyInfo(ctx, handle)
		if err != nil {
			return nil, 0, "", fmt.Errorf("the key's type: %w", err)
		}
		return raw, v, info.KeyType, nil
	})
}

// wholeKey reports a key type a single vault holds whole.
func wholeKey(t vault.KeyType) bool {
	switch t {
	case vault.P256SigningKey, vault.Aes256GcmKey, vault.HmacSha256Key:
		return true
	}
	return false
}

func memberPolicies(endpoints []string, read func(ep string) (json.RawMessage, uint32, vault.KeyType, error)) ([]MemberPolicy, error) {
	out := make([]MemberPolicy, 0, len(endpoints))
	var without []string
	whole := true
	for _, ep := range endpoints {
		raw, v, kt, err := read(ep)
		if vaultSaysNotFound(err) {
			without = append(without, ep)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read the policy on %s: %w", ep, err)
		}
		pd, err := vault.PolicyDigestJSON(raw)
		if err != nil {
			return nil, fmt.Errorf("the policy on %s: %w", ep, err)
		}
		out = append(out, MemberPolicy{Endpoint: ep, Raw: raw, Version: v, PD: pd})
		whole = whole && wholeKey(kt)
	}
	switch {
	case len(without) > 0 && len(out) == 0:
		return nil, fmt.Errorf("none of its vaults holds the key: %w", ErrKeyNotFound)
	case len(without) > 0 && whole && len(out) == 1:
		// A whole key is created on one vault, which is its home. Two
		// holders and a vault without it could be a holder hiding the key
		// to keep its old rules: refused below.
	case len(without) > 0:
		return nil, fmt.Errorf("only some of its vaults hold the key: %s do not", strings.Join(without, ", "))
	case len(out) == 0:
		return nil, errors.New("the constellation has no vault")
	}
	return out, nil
}

// DirectPlan is what a direct change does: from Current (at Version) to
// Target, in the vaults' stored form, on the members in ToUpdate. Done are
// members that already hold Target (a re-run after a partial failure).
type DirectPlan struct {
	Current  json.RawMessage
	Version  uint32
	Target   json.RawMessage
	TargetPD string
	ToUpdate []string
	Done     []string
}

// PlanDirectChange works out the change from what the members hold. When
// they all agree, every member moves from their policy to expect(it). When
// they are split in two, it converges a partial earlier run: one group must
// hold the policy whose expected change the other group already holds, and
// only the first group is updated. Anything else is refused, naming which
// members hold which version.
func PlanDirectChange(ctx context.Context, members []MemberPolicy, expect func(json.RawMessage) (json.RawMessage, error), canon Canonicaliser) (DirectPlan, error) {
	groups := map[string][]MemberPolicy{}
	var order []string
	for _, m := range members {
		if _, ok := groups[m.PD]; !ok {
			order = append(order, m.PD)
		}
		groups[m.PD] = append(groups[m.PD], m)
	}
	target := func(from []MemberPolicy) (json.RawMessage, string, error) {
		next, err := expect(from[0].Raw)
		if err != nil {
			return nil, "", err
		}
		stored, err := canon(ctx, next)
		if vault.IsUnsupported(err) {
			// A vault build without the canonical call: the change is
			// computed from what the vaults store, so it is sent as it is,
			// and the read-back of every vault shows whether they hold it.
			stored, err = next, nil
		}
		if err != nil {
			return nil, "", err
		}
		pd, err := vault.PolicyDigestJSON(stored)
		return stored, pd, err
	}
	plan := func(cur MemberPolicy, from, done []MemberPolicy, t json.RawMessage, tpd string) DirectPlan {
		p := DirectPlan{Current: cur.Raw, Version: cur.Version, Target: t, TargetPD: tpd}
		for _, m := range from {
			p.ToUpdate = append(p.ToUpdate, m.Endpoint)
		}
		for _, m := range done {
			p.Done = append(p.Done, m.Endpoint)
		}
		return p
	}
	switch len(order) {
	case 1:
		g := groups[order[0]]
		for _, m := range g[1:] {
			if m.Version != g[0].Version {
				return DirectPlan{}, errors.New("the vaults hold the same policy at different versions; resolve that first")
			}
		}
		t, tpd, err := target(g)
		if err != nil {
			return DirectPlan{}, err
		}
		if tpd == order[0] {
			return plan(g[0], nil, g, t, tpd), nil // already done everywhere
		}
		return plan(g[0], g, nil, t, tpd), nil
	case 2:
		a, b := groups[order[0]], groups[order[1]]
		for _, pair := range [][2][]MemberPolicy{{a, b}, {b, a}} {
			from, done := pair[0], pair[1]
			t, tpd, err := target(from)
			if err == nil && tpd == done[0].PD {
				return plan(from[0], from, done, t, tpd), nil
			}
		}
	}
	return DirectPlan{}, fmt.Errorf("the vaults hold different policies, and not as one interrupted change: %s; resolve that first", describeMembers(members))
}

func describeMembers(members []MemberPolicy) string {
	parts := make([]string, 0, len(members))
	for _, m := range members {
		parts = append(parts, fmt.Sprintf("%s v%d (%s…)", m.Endpoint, m.Version, m.PD[:12]))
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

// DirectApproval is how the vaults take the change: the bearer (the owner's
// approval, or their token when the rule asks for none), the members a v2
// approval binds, and, for update_policy_from, the digest of the policy
// replaced.
type DirectApproval struct {
	Bearer         string
	BindingMembers []string
	ReplacedPD     string
	// Approvals are pinned wallet holders' proofs the key's rule requires
	// (wire formats §13.3), sent in binding.approvals.
	Approvals []vault.ApprovalEntry
	// Enrolments prove that security keys the change pins are held (wire
	// formats §15.5), sent in binding.enrolments.
	Enrolments []vault.Enrolment
}

// ApplyDirect sends the plan's target to each member of ToUpdate, and
// returns each member's error (nil when it took the change).
func ApplyDirect(ctx context.Context, d *api.VaultDirectory, attTok, handle string, p DirectPlan, a DirectApproval) map[string]error {
	out := map[string]error{}
	verify, err := verifyPolicy(d.MRENCLAVE, d.AttestationServer, attTok)
	for _, ep := range p.ToUpdate {
		if err != nil {
			out[ep] = err
			continue
		}
		c, derr := vault.Dial(ctx, vaultReg(ep), vault.DialOptions{VaultPolicy: verify,
			AuthToken: staticToken(a.Bearer), BindingMembers: a.BindingMembers})
		if derr != nil {
			out[ep] = derr
			continue
		}
		uctx := ctx
		if len(a.Approvals) > 0 {
			uctx = vault.WithApprovals(uctx, a.Approvals)
		}
		if len(a.Enrolments) > 0 {
			uctx = vault.WithEnrolments(uctx, a.Enrolments)
		}
		_, out[ep] = c.UpdatePolicyRawFrom(uctx, handle, p.Target, a.ReplacedPD)
		c.Close()
	}
	return out
}
