// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/secrets"
)

// keyPolicyChange is one change to an app data key's policy: what the
// owner's card says, the policy it must produce from the current one, and the
// control-plane call that makes it (newPolicy set only after a binding-v2
// approval of exactly those bytes).
type keyPolicyChange struct {
	summary string
	expect  func(current json.RawMessage) (json.RawMessage, error)
	call    func(c *api.Client, newPolicy json.RawMessage) (map[string]interface{}, error)
}

// changeKeyPolicy makes a policy change on an app's data key, with whatever
// approval the key's own UpdatePolicy rule asks for:
//   - a step-up: the control plane's 428, approved on binding v2 for the
//     exact new policy, checked against the key's vaults first;
//   - no step-up: the call as it is.
func changeKeyPolicy(cmd *cobra.Command, env *Env, client *api.Client, appID string, ch keyPolicyChange) (map[string]interface{}, error) {
	res, err := ch.call(client, nil)
	if pa, need := api.PolicyApprovalFrom(err); need {
		tok, aerr := approvePolicyChange(cmd, env, client, appID, pa, ch.summary,
			func(ctx context.Context, current, proposed json.RawMessage, canon secrets.Canonicaliser) error {
				expected, err := ch.expect(current)
				if err != nil {
					return err
				}
				same, err := secrets.SameStoredPolicy(ctx, canon, expected, proposed)
				if err != nil {
					return err
				}
				if !same {
					return fmt.Errorf("the requested change does more than this: %s", ch.summary)
				}
				return nil
			})
		if aerr != nil {
			return nil, aerr
		}
		sc := *client
		sc.Token = tok
		res, err = ch.call(&sc, pa.NewPolicy)
	}
	if err != nil {
		return nil, policyChangeError(err)
	}
	return res, nil
}

// refuseRunningProfile refuses, before any approval, to retire the profile
// the app is running on, as the control plane's /measurements marks it
// (running_profile). An older control plane without the mark is left to
// refuse it itself.
func refuseRunningProfile(cmd *cobra.Command, client *api.Client, appID string, p api.RetiredProfile) error {
	m, err := client.AppMeasurements(cmd.Context(), appID)
	if err != nil {
		return nil
	}
	list, _ := m["measurements"].([]interface{})
	eq := func(a, b string) bool { return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b)) }
	for _, x := range list {
		e, _ := x.(map[string]interface{})
		s := func(k string) string { v, _ := e[k].(string); return v }
		same := eq(s("workload_digest"), p.WorkloadDigest) && eq(s("mrtd"), p.MRTD) && eq(s("rtmr1"), p.RTMR1) && eq(s("rtmr2"), p.RTMR2)
		if p.ProfileDigest != "" {
			same = eq(s("profile_digest"), p.ProfileDigest)
		}
		if same {
			if running, _ := e["running_profile"].(bool); running {
				return errors.New("that is the profile the app is running on; it cannot be retired")
			}
		}
	}
	return nil
}

// requireRetireMode refuses, before any approval, a retire the control plane
// would make differently from what the CLI checks: it must list mode in
// /measurements' retire_modes ("digest_all": every profile of a build in one
// update; "profile": exactly one profile). Older control planes remove one
// profile per call and list nothing.
func requireRetireMode(cmd *cobra.Command, client *api.Client, appID, mode string) error {
	m, err := client.AppMeasurements(cmd.Context(), appID)
	if err != nil {
		return fmt.Errorf("read the app's measurements: %w", err)
	}
	modes, _ := m["retire_modes"].([]interface{})
	for _, x := range modes {
		if s, _ := x.(string); s == mode {
			return nil
		}
	}
	return errors.New("this control plane retires measurements another way than this CLI checks (it does not list retire mode " +
		mode + "); nothing was changed. Update the control plane first, or use an older CLI")
}
