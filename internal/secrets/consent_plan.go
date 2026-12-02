// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// ConsentPlan is the consent the first rule granting an operation to the
// owner asks for (wire formats §13.2, §15.4, §15.12). Proofs from pinned
// holders and security keys are gathered by HolderApprovals and
// CredentialApprovals; this says what the owner gives:
//
//   - StepUp: an OidcStepUp. The owner's approval token is the call's bearer.
//   - OwnerRelayed: the owner's slot is named by an Approvals condition. The
//     owner's approval token goes in binding.approvals as a Relayed proof,
//     and the call is made with the owner's ordinary bearer. This is how a
//     key owned at a provider (which carries no OidcStepUp) is approved.
//
// A rule with only Approvals naming other slots asks the owner for nothing
// but the call.
type ConsentPlan struct {
	StepUp       bool
	Approvals    bool
	OwnerRelayed bool
	// OwnerIndex is the owner's provider index in the binding's approver
	// line (oidc:<index>:<subject>): 0 for the vault's default provider.
	OwnerIndex uint32
}

// Needed says whether the operation is approved on binding v2 at all.
func (c ConsentPlan) Needed() bool { return c.StepUp || c.Approvals }

// PlanConsent reads what the key's rule for op asks of its owner.
func PlanConsent(policy json.RawMessage, op vault.Operation) (ConsentPlan, error) {
	var p struct {
		Principals struct {
			Owner map[string]json.RawMessage `json:"owner"`
		} `json:"principals"`
		Providers []struct {
			Binds bool `json:"binds"`
		} `json:"providers"`
		Operations []struct {
			Ops        []vault.Operation    `json:"ops"`
			Principals []vault.PrincipalRef `json:"principals"`
			Requires   []vault.Condition    `json:"requires"`
		} `json:"operations"`
	}
	if err := json.Unmarshal(policy, &p); err != nil {
		return ConsentPlan{}, fmt.Errorf("the key's policy: %w", err)
	}
	var plan ConsentPlan
	for _, r := range p.Operations {
		covers, owner := false, false
		for _, o := range r.Ops {
			covers = covers || o == op
		}
		for _, pr := range r.Principals {
			owner = owner || pr.Owner
		}
		if !covers || !owner {
			continue
		}
		for _, c := range r.Requires {
			if c.OidcStepUp != nil {
				if c.OidcStepUp.Binding > 2 {
					return ConsentPlan{}, fmt.Errorf("the key's policy asks for approval binding %d on %s, which this CLI does not know", c.OidcStepUp.Binding, op)
				}
				plan.StepUp = true
			}
			if c.Approvals != nil {
				plan.Approvals = true
				for _, f := range c.Approvals.From {
					plan.OwnerRelayed = plan.OwnerRelayed || f.Owner
				}
			}
		}
		break
	}
	if !plan.OwnerRelayed {
		return plan, nil
	}
	var owner struct {
		Provider *uint32 `json:"provider"`
	}
	if raw, ok := p.Principals.Owner["Oidc"]; !ok || json.Unmarshal(raw, &owner) != nil {
		return ConsentPlan{}, errors.New("the key's rule asks for its owner's approval, but its owner is not a person at a provider")
	}
	if owner.Provider != nil {
		i := *owner.Provider
		if int(i) >= len(p.Providers) {
			return ConsentPlan{}, fmt.Errorf("the key's owner names provider %d, which the key does not list", i)
		}
		if !p.Providers[i].Binds {
			return ConsentPlan{}, fmt.Errorf("the key's rule asks for its owner's approval at provider %d, which cannot bind an operation: the vaults would refuse it", i)
		}
		plan.OwnerIndex = i
	}
	return plan, nil
}

// ReadConsentPlan reads the key's policy at its vaults and plans the
// owner's consent for op.
func ReadConsentPlan(ctx context.Context, t KeyTarget, op vault.Operation) (ConsentPlan, json.RawMessage, error) {
	verify, err := verifyPolicy(t.MRENCLAVE, t.AttServer, t.AttToken)
	if err != nil {
		return ConsentPlan{}, nil, err
	}
	for _, ep := range t.Endpoints {
		c, err := vault.Dial(ctx, vaultReg(ep), vault.DialOptions{VaultPolicy: verify, AuthToken: staticToken(t.Bearer)})
		if err != nil {
			continue
		}
		raw, _, err := c.GetPolicyRaw(ctx, t.Handle)
		c.Close()
		if err == nil {
			plan, err := PlanConsent(raw, op)
			return plan, raw, err
		}
	}
	return ConsentPlan{}, nil, fmt.Errorf("%w (%s)", ErrPolicyUnreadable, t.Handle)
}

// OwnerRelayedEntry is the owner's approval token as a Relayed proof of the
// owner's slot (wire formats §15.4).
func OwnerRelayedEntry(token string) vault.ApprovalEntry {
	return vault.ApprovalEntry{Approver: vault.RefOwner(), Proof: vault.ApprovalProof{Relayed: &vault.RelayedProof{Token: token}}}
}
