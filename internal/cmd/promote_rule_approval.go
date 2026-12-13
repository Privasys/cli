// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/secrets"
)

// promoteRuleApproval is the approval the key's PromoteProfile rule, read
// from current, asks for, given to the vaults directly: none (the plain
// bearer), or binding v2 with the approval build makes. The owner is asked
// through the Privasys Wallet, then any pinned wallet holders. A rule that
// also needs a security key's proof is refused before anyone is asked: this
// path cannot ask a security key yet. what completes "nothing was ...".
func promoteRuleApproval(cmd *cobra.Command, env *Env, dir *api.VaultDirectory, audience, vaultTok, attTok, handle string,
	current json.RawMessage, what string, build func([]secrets.PinnedIdentity) (secrets.ApprovalV2, error)) (secrets.DirectApproval, error) {
	ctx := cmd.Context()
	var kp vault.KeyPolicy
	if err := json.Unmarshal(current, &kp); err != nil {
		return secrets.DirectApproval{}, fmt.Errorf("the key's policy: %w", err)
	}
	binding, err := secrets.BindingVersion(kp, vault.OpPromoteProfile)
	if err != nil {
		return secrets.DirectApproval{}, err
	}
	ids, err := secrets.ConstellationIdentities(ctx, dir.Endpoints, dir.MRENCLAVE, dir.AttestationServer, attTok)
	if err != nil {
		return secrets.DirectApproval{}, fmt.Errorf("read the vaults' identities: %w", err)
	}
	if binding == 0 {
		return secrets.DirectApproval{Bearer: vaultTok, BindingMembers: secrets.MemberIDs(ids)}, nil
	}
	slots, err := secrets.CredentialsFor(current, string(vault.OpPromoteProfile))
	if err != nil {
		return secrets.DirectApproval{}, err
	}
	if len(slots) > 0 {
		return secrets.DirectApproval{}, fmt.Errorf("this key's rule also needs a security key's approval, which this command cannot ask for yet; nothing was %s", what)
	}
	a, err := build(ids)
	if err != nil {
		return secrets.DirectApproval{}, err
	}
	consent, err := secrets.PlanConsent(current, vault.OpPromoteProfile)
	if err != nil {
		return secrets.DirectApproval{}, err
	}
	tok := vaultTok
	var approvals []vault.ApprovalEntry
	if consent.StepUp || consent.OwnerRelayed {
		bearer, err := auth.AccessToken(ctx, env.Cfg.Issuer)
		if err != nil {
			return secrets.DirectApproval{}, err
		}
		oa := a
		if !consent.StepUp {
			oa.IssuerIndex = consent.OwnerIndex
		}
		owner, err := secrets.RequestApprovalV2(ctx, env.Cfg.Issuer, bearer, oa, secrets.OpenBrowser, cmd.ErrOrStderr())
		if errors.Is(err, secrets.ErrDeclined) {
			return secrets.DirectApproval{}, fmt.Errorf("%w: nothing was %s", err, what)
		}
		if err != nil {
			return secrets.DirectApproval{}, err
		}
		if consent.StepUp {
			tok = owner
		} else {
			approvals = append(approvals, secrets.OwnerRelayedEntry(owner))
		}
	}
	target := secrets.KeyTarget{Handle: handle, Endpoints: dir.Endpoints, MRENCLAVE: dir.MRENCLAVE,
		AttServer: dir.AttestationServer, AttToken: attTok, Bearer: vaultTok}
	approve, fetch := holderApprovers(cmd, env)
	holders, err := secrets.HolderApprovals(ctx, target, vault.OpPromoteProfile, a, approve, fetch, cmd.ErrOrStderr())
	if errors.Is(err, secrets.ErrDeclined) {
		return secrets.DirectApproval{}, fmt.Errorf("%w: nothing was %s", err, what)
	}
	if err != nil {
		return secrets.DirectApproval{}, err
	}
	approvals = append(approvals, holders...)
	return secrets.DirectApproval{Bearer: tok, BindingMembers: secrets.MemberIDs(ids), Approvals: approvals}, nil
}
