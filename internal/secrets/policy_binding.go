// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Privasys/cli/internal/api"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// BindingVersion is the approval binding a key's policy asks for op: 2 when a
// rule covering op asks for a step-up or an Approvals condition, 0 when none
// does. Whether the owner's approval is the bearer or a proof is PlanConsent's. Every vault reads a
// step-up as binding v2, whatever binding its rule names; a rule naming a
// binding this CLI does not know is refused rather than guessed.
func BindingVersion(p vault.KeyPolicy, op vault.Operation) (int, error) {
	version := 0
	for _, rule := range p.Operations {
		covers := false
		for _, o := range rule.Ops {
			if o == op {
				covers = true
				break
			}
		}
		if !covers {
			continue
		}
		for _, c := range rule.Requires {
			// An Approvals condition is verified over the binding v2 text
			// (wire formats §13.2), with or without a step-up beside it.
			if c.Approvals != nil {
				version = 2
			}
			if c.OidcStepUp == nil {
				continue
			}
			if c.OidcStepUp.Binding > 2 {
				return 0, fmt.Errorf("the key's policy asks for approval binding %d on %s, which this CLI does not know", c.OidcStepUp.Binding, op)
			}
			version = 2
		}
	}
	return version, nil
}

// KeyTarget is where a key lives, as the control plane reports it.
type KeyTarget struct {
	Handle    string
	Endpoints []string
	MRENCLAVE string
	AttServer string
	AttToken  string
	Bearer    string // a token the key's vaults accept, to read its policy
	// Source, when set, is the group the key is approved on, read with
	// VaultSourceDirectoryAt: its lost members are counted here, where the
	// key owner's destroyed marks may count. Never set for a key creation or
	// a group a key moves to.
	Source *SourceGroup
}

// SourceGroup is the group a key is approved on, and what its destroyed marks
// are checked with.
type SourceGroup struct {
	Dir *api.VaultDirectory
	// Issuer is the CLI's identity provider: a mark counts only when the
	// key's owner is a subject there.
	Issuer string
	// Audience is the platform audience of the CLI's environment.
	Audience string
	// Keys fetches the issuer's signing keys, only when there are marks.
	Keys func(ctx context.Context) (TokenVerifier, error)
	// Report is told the marks that count and the reasons others do not.
	Report func(counted []DestroyedMember, refused []string)
	// Tell is told about the group's lost members once the count passes.
	Tell func(*api.VaultDirectory)
	Now  func() time.Time
}

// countSource checks the group a key is approved on: with its lost members
// left out, and those its owner's verified marks say were destroyed taken out
// of the count, enough members must be left (api.CheckLiveMembers).
func countSource(ctx context.Context, s *SourceGroup, policy vault.KeyPolicy) error {
	d := s.Dir
	if d == nil || len(d.Lost) == 0 {
		return nil
	}
	destroyed := map[string]bool{}
	if len(d.DestroyedMarks) > 0 {
		counted, refused := verifySourceMarks(ctx, s, policy)
		for _, m := range d.Lost {
			if n, err := NormEndpoint(m.Endpoint); err == nil {
				if _, ok := counted[n]; ok {
					destroyed[m.Endpoint] = true
				}
			}
		}
		if s.Report != nil {
			var list []DestroyedMember
			for _, m := range d.Lost {
				if n, err := NormEndpoint(m.Endpoint); err == nil {
					if dm, ok := counted[n]; ok {
						list = append(list, dm)
					}
				}
			}
			s.Report(list, refused)
		}
	}
	if err := d.CheckLiveMembers(destroyed); err != nil {
		return err
	}
	if s.Tell != nil {
		s.Tell(d)
	}
	return nil
}

// verifySourceMarks verifies the group's marks against the key's owner. When
// none can be checked, every mark counts as nothing, with the reason.
func verifySourceMarks(ctx context.Context, s *SourceGroup, policy vault.KeyPolicy) (map[string]DestroyedMember, []string) {
	d := s.Dir
	none := func(why string) (map[string]DestroyedMember, []string) {
		return nil, []string{fmt.Sprintf("the %d destroyed marks of %s are not counted: %s", len(d.DestroyedMarks), d.Name, why)}
	}
	owner := policy.Principals.Owner.Oidc
	switch {
	case owner == nil || owner.Issuer == "" || owner.Sub == "":
		return none("the key's owner is not a subject of an identity provider")
	case owner.Issuer != s.Issuer:
		return none(fmt.Sprintf("the key's owner is at %s, not at this CLI's identity provider %s", owner.Issuer, s.Issuer))
	case s.Keys == nil:
		return none("no key set to check them with")
	}
	verify, err := s.Keys(ctx)
	if err != nil {
		return none(err.Error())
	}
	c := DestroyedCheck{
		GroupID: d.ID, Members: map[string]bool{}, Lost: map[string]time.Time{},
		OwnerIssuer: owner.Issuer, OwnerSub: owner.Sub, Audience: s.Audience,
		Verify: verify, Now: time.Now(),
	}
	if s.Now != nil {
		c.Now = s.Now()
	}
	for _, m := range d.Members {
		if n, err := NormEndpoint(m.Endpoint); err == nil {
			c.Members[n] = true
		}
	}
	for _, m := range d.Lost {
		if n, err := NormEndpoint(m.Endpoint); err == nil {
			c.Members[n] = true
			c.Lost[n] = m.LostAt
		}
	}
	marks := make([]DestroyedMark, 0, len(d.DestroyedMarks))
	for _, m := range d.DestroyedMarks {
		marks = append(marks, DestroyedMark{Statement: m.Statement, ApprovalToken: m.ApprovalToken})
	}
	return VerifyDestroyedMarks(marks, c)
}

// ErrPolicyUnreadable: none of a key's vaults returned its policy, so whether
// an operation on it needs an approval is unknown.
var ErrPolicyUnreadable = errors.New("the key's policy could not be read from its vaults")

// KeyApproval says how to approve op on a key: binding 2 with the members'
// identities when its policy asks for a step-up on op, 0 when it asks for no
// approval. It reads the key's policy at its vaults, which are the authority
// on it. A key whose vaults are not named, or whose policy none of them
// returns, is ErrPolicyUnreadable: whether it needs an approval is then
// unknown.
func KeyApproval(ctx context.Context, t KeyTarget, op vault.Operation) (binding int, ids []PinnedIdentity, policyVersion uint32, err error) {
	if len(t.Endpoints) == 0 || t.MRENCLAVE == "" {
		return 0, nil, 0, fmt.Errorf("%w: the platform does not name the vaults of %s", ErrPolicyUnreadable, t.Handle)
	}
	verify, err := verifyPolicy(t.MRENCLAVE, t.AttServer, t.AttToken)
	if err != nil {
		return 0, nil, 0, err
	}
	// Every member holding the key is read: an approval binds one policy
	// version, so members that disagree (a partial update) must be resolved
	// before anything is approved.
	var policy *vault.KeyPolicy
	for _, ep := range t.Endpoints {
		c, derr := vault.Dial(ctx, vaultReg(ep), vault.DialOptions{VaultPolicy: verify, AuthToken: staticToken(t.Bearer)})
		if derr != nil {
			continue
		}
		p, v, perr := c.GetPolicy(ctx, t.Handle)
		c.Close()
		if perr != nil {
			continue
		}
		if policy == nil {
			policy, policyVersion = &p, v
		} else if v != policyVersion {
			return 0, nil, 0, fmt.Errorf("the vaults hold %s at different policy versions (%d and %d): resolve that partial update first", t.Handle, policyVersion, v)
		}
	}
	if policy == nil {
		return 0, nil, 0, fmt.Errorf("%w (%s)", ErrPolicyUnreadable, t.Handle)
	}
	if t.Source != nil {
		if err := countSource(ctx, t.Source, *policy); err != nil {
			return 0, nil, 0, err
		}
	}
	binding, err = BindingVersion(*policy, op)
	if err != nil || binding != 2 {
		return binding, nil, policyVersion, err
	}
	ids, err = ConstellationIdentities(ctx, t.Endpoints, t.MRENCLAVE, t.AttServer, t.AttToken)
	if err != nil {
		return 0, nil, 0, fmt.Errorf("read the vaults' identities: %w", err)
	}
	return 2, ids, policyVersion, nil
}
