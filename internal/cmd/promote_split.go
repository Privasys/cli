// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/secrets"
)

// splitPromote finishes an interrupted promote of staged build pendingID, when
// the vaults are split exactly as one leaves them (secrets.PlanSplitPromote).
// handled is false when the vaults agree on the key's version, so the promote
// is an ordinary one. Any other split is refused, described, and nothing is
// changed.
func splitPromote(cmd *cobra.Command, env *Env, dir *api.VaultDirectory, audience, vaultTok, attTok, handle string, pendingID int) (res map[string]interface{}, handled bool, err error) {
	ctx := cmd.Context()
	states, err := secrets.ReadPromoteStates(ctx, dir, vaultTok, attTok, handle, uint32(pendingID))
	if err != nil {
		// Not readable from here: the ordinary promote decides, as before.
		return nil, false, nil
	}
	plan, err := secrets.PlanSplitPromote(states, uint32(pendingID))
	if errors.Is(err, secrets.ErrNotSplit) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	errOut := cmd.ErrOrStderr()
	fmt.Fprintf(errOut, "An earlier promote of staged build #%d stopped part way: %v hold it at v%d, %s is still at v%d.\n",
		pendingID, plan.Ahead, plan.Version+1, plan.Lagging, plan.Version)
	fmt.Fprintf(errOut, "Completing it on %s only, with a new approval.\n", plan.Lagging)
	actx := map[string]string{
		"summary": fmt.Sprintf("Complete an interrupted promote on one vault (%s): staged build #%d, %s", plan.Lagging, pendingID, shortPD(plan.Digest)),
		"change":  "complete an interrupted promote on one vault",
		"vault":   plan.Lagging,
	}
	actx = withCardName(actx, "key "+handle)
	// The wallet is shown the lagging vault's staged profile and its live
	// enclaves.
	for _, s := range states {
		if s.Endpoint == plan.Lagging && s.Pending != nil {
			if actx, err = secrets.WithPromoteProfiles(actx, *s.Pending, plan.Current); err != nil {
				return nil, true, err
			}
		}
	}
	appr, err := promoteRuleApproval(cmd, env, dir, audience, vaultTok, attTok, handle, plan.Current, "promoted",
		func(ids []secrets.PinnedIdentity) (secrets.ApprovalV2, error) {
			return secrets.SplitPromoteApproval(handle, plan, uint32(pendingID), ids, audience, actx)
		})
	if err != nil {
		return nil, true, err
	}
	sendErr := secrets.ApplySplitPromote(ctx, dir, attTok, handle, plan, uint32(pendingID), appr)

	// Every vault is read back: done only when all hold one policy.
	fresh, err := auth.VaultTokenFor(ctx, env.Cfg.Issuer, audience)
	if err != nil {
		return nil, true, fmt.Errorf("sent, but the vaults could not be read back, so it is NOT known to be complete: %w", err)
	}
	after, err := secrets.ReadMemberPolicies(ctx, dir, fresh, attTok, handle)
	if err != nil {
		return nil, true, fmt.Errorf("INCOMPLETE: the vaults could not all be read back: %w", err)
	}
	vaults := []map[string]any{}
	agree := len(after) > 0
	for _, m := range after {
		vaults = append(vaults, map[string]any{"vault": m.Endpoint, "version": m.Version, "pd": m.PD})
		if m.Version != after[0].Version || m.PD != after[0].PD {
			agree = false
		}
	}
	if !agree {
		msg := "INCOMPLETE: the vaults still disagree on the key"
		if sendErr != nil {
			msg += fmt.Sprintf(" (%s: %v)", plan.Lagging, sendErr)
		}
		return nil, true, fmt.Errorf("%s: %s", msg, describeMembers(after))
	}
	return map[string]interface{}{"status": "promoted", "completed_on": plan.Lagging, "pending_id": pendingID,
		"version": after[0].Version, "vaults": vaults}, true, nil
}

func describeMembers(ms []secrets.MemberPolicy) string {
	s := ""
	for i, m := range ms {
		if i > 0 {
			s += "; "
		}
		s += fmt.Sprintf("%s v%d pd %s", m.Endpoint, m.Version, shortPD(m.PD))
	}
	return s
}
