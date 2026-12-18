// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/secrets"
)

// teeKeyPromoteOps are the promotes of the app's TEE key (its F5 key) to the
// profile pick gives for it: one per key that has exactly that profile staged
// and does not yet hold it on every member. pick gives nil for a key with
// nothing to promote. None for an app with no TEE keys, or a wasm app.
func teeKeyPromoteOps(cmd *cobra.Command, env *Env, client *api.Client, appID, vid string, dir *api.VaultDirectory, audience, attTok string, pick teeKeyTarget) ([]*approvalOp, error) {
	ctx := cmd.Context()
	app, err := client.GetApp(ctx, appID)
	if err != nil {
		return nil, err
	}
	if appType(app) != "container" {
		return nil, nil
	}
	tok, err := auth.VaultTokenFor(ctx, env.Cfg.Issuer, audience)
	if err != nil {
		return nil, err
	}
	handles, err := secrets.ReadTeeKeyHandles(ctx, dir, tok, attTok, appID)
	if err != nil || len(handles) == 0 {
		return nil, err
	}
	display := promoteApprovalContext(ctx, client, appID, vid)
	var ids []secrets.PinnedIdentity
	var ops []*approvalOp
	for _, h := range handles {
		states, err := secrets.ReadTeeKeyStates(ctx, dir, tok, attTok, h)
		if err != nil {
			return nil, err
		}
		want, err := pick(h, states)
		if err != nil {
			return nil, err
		}
		if want == nil {
			continue
		}
		plan, err := secrets.PlanTeeKeyPromote(h, *want, states)
		if err != nil {
			return nil, err
		}
		if plan.Admitted() {
			continue
		}
		var kp vault.KeyPolicy
		if err := json.Unmarshal(plan.Current, &kp); err != nil {
			return nil, fmt.Errorf("%s: the key's policy: %w", h, err)
		}
		binding, err := secrets.BindingVersion(kp, vault.OpPromoteProfile)
		if err != nil {
			return nil, err
		}
		consent, err := secrets.PlanConsent(plan.Current, vault.OpPromoteProfile)
		if err != nil {
			return nil, err
		}
		slots, err := secrets.CredentialsFor(plan.Current, string(vault.OpPromoteProfile))
		if err != nil {
			return nil, err
		}
		if len(slots) > 0 || consent.Approvals || (binding != 0 && !consent.StepUp) {
			return nil, fmt.Errorf("%s asks for an approval other than the owner's step-up, which this promote cannot ask for yet; nothing was promoted", h)
		}
		if ids == nil {
			if ids, err = secrets.ConstellationIdentities(ctx, dir.Endpoints, dir.MRENCLAVE, dir.AttestationServer, attTok); err != nil {
				return nil, fmt.Errorf("read the vaults' identities: %w", err)
			}
		}
		kind := "F5 key"
		ctxMap := withKeyType(display, kind)
		var v2 *secrets.ApprovalV2
		if binding != 0 {
			// The wallet is shown the profile and the key's live enclaves,
			// from the first member read.
			shown, err := secrets.WithPromoteProfiles(ctxMap, *want, states[0].Raw)
			if err != nil {
				return nil, err
			}
			v2 = &secrets.ApprovalV2{Operation: vault.BindPromote, Handle: h, Target: plan.Digest,
				PolicyVersion: uint64(plan.Version), Identities: ids, Audience: audience, Context: shown}
		}
		plan, memberIDs := plan, secrets.MemberIDs(ids)
		ops = append(ops, &approvalOp{
			V2: v2,
			BatchEntry: secrets.BatchEntry{Operation: "promote", Handle: h, MeasurementDigest: plan.Digest,
				PolicyVersion: uint64(plan.Version), Context: ctxMap},
			Audience: audience,
			Name:     h,
			Kind:     kind,
			Apply: func(ctx context.Context, token string) (string, error) {
				if v2 == nil {
					// No approval asked: the owner's own vault bearer.
					own, terr := auth.VaultTokenFor(ctx, env.Cfg.Issuer, audience)
					if terr != nil {
						return "", terr
					}
					token = own
				}
				sent := secrets.ApplyTeeKeyPromote(ctx, dir, attTok, plan, secrets.DirectApproval{Bearer: token, BindingMembers: memberIDs})
				fresh, err := auth.VaultTokenFor(ctx, env.Cfg.Issuer, audience)
				if err != nil {
					return "", fmt.Errorf("sent, but the vaults could not be read back, so it is NOT known to be complete: %w", err)
				}
				after, err := secrets.ReadMemberPolicies(ctx, dir, fresh, attTok, h)
				if err != nil {
					return "", fmt.Errorf("INCOMPLETE: the vaults could not all be read back: %w", err)
				}
				if err := secrets.TeeKeyHeld(h, plan.Digest, after); err != nil {
					for ep, e := range sent {
						if e != nil {
							err = fmt.Errorf("%w (%s: %v)", err, ep, e)
						}
					}
					return "", err
				}
				return fmt.Sprintf("every one of %d vaults holds the release", len(after)), nil
			},
		})
	}
	return ops, nil
}

// teeKeyTarget gives the profile a TEE key is promoted to, from its state on
// every member, or nil for none.
type teeKeyTarget func(handle string, states []secrets.TeeKeyState) (*vault.AttestationProfile, error)

// stagedOnDataKey promotes every TEE key to want, the profile staged on the
// data key for the release.
func stagedOnDataKey(want vault.AttestationProfile) teeKeyTarget {
	return func(string, []secrets.TeeKeyState) (*vault.AttestationProfile, error) { return &want, nil }
}

// liveOnDataKey promotes each TEE key to its own staged profile when that is
// one its data key holds live on every member (secrets.LiveTeeKeyTarget), and
// keeps what it chose in chosen, for the owner to see.
func liveOnDataKey(dataKey []secrets.MemberPolicy, chosen map[string]liveChoice) teeKeyTarget {
	return func(h string, states []secrets.TeeKeyState) (*vault.AttestationProfile, error) {
		want, ok, err := secrets.LiveTeeKeyTarget(h, dataKey, states)
		if err != nil || !ok {
			return nil, err
		}
		if chosen != nil {
			chosen[h] = liveChoice{Profile: want, Staged: stagedIDs(want, states)}
		}
		return &want, nil
	}
}

// liveChoice is what a TEE key is promoted to, and the id it is staged as on
// each member that has it staged.
type liveChoice struct {
	Profile vault.AttestationProfile
	Staged  string
}

// stagedIDs names, per member, the staged id holding want: a TEE key's own
// ids, which need not be the --pending given.
func stagedIDs(want vault.AttestationProfile, states []secrets.TeeKeyState) string {
	w, _ := json.Marshal(want)
	var parts []string
	for _, s := range states {
		for _, p := range s.Pending {
			if b, _ := json.Marshal(p.Profile); string(b) == string(w) {
				parts = append(parts, fmt.Sprintf("#%d on %s", p.ID, s.Endpoint))
			}
		}
	}
	return strings.Join(parts, ", ")
}

// promoteTeeKeysToLive promotes the app's TEE keys alone, when its data key
// holds nothing staged as pendingID: the release was promoted on the data key
// without them (enclaves promote-release promotes data keys only). Each TEE
// key's own staged profile is promoted only when it is one the data key holds
// live on every member; anything else is refused. The owner approves the TEE
// keys on their own card, as on any promote.
func promoteTeeKeysToLive(cmd *cobra.Command, env *Env, client *api.Client, appID, vid string, pendingID int,
	dir *api.VaultDirectory, audience, attTok, dataHandle string, dataKey []secrets.TeeKeyState) (map[string]interface{}, error) {
	ctx := cmd.Context()
	out := cmd.ErrOrStderr()
	policies := make([]secrets.MemberPolicy, 0, len(dataKey))
	for _, s := range dataKey {
		policies = append(policies, secrets.MemberPolicy{Endpoint: s.Endpoint, Version: s.Version, Raw: s.Raw})
	}
	chosen := map[string]liveChoice{}
	ops, err := teeKeyPromoteOps(cmd, env, client, appID, vid, dir, audience, attTok, liveOnDataKey(policies, chosen))
	if err != nil {
		return nil, err
	}
	if len(ops) == 0 {
		return nil, fmt.Errorf("pending profile #%d not found on the data key, and none of its TEE keys has a build of its own to promote; stage the measurement first", pendingID)
	}
	fmt.Fprintf(out, "The data key holds no staged build #%d: its release was promoted already. Its TEE keys get their own staged build, which the data key holds live (their own ids, which need not be #%d):\n", pendingID, pendingID)
	for _, op := range ops {
		c := chosen[op.Handle]
		b, _ := json.MarshalIndent(c.Profile, "    ", "  ")
		fmt.Fprintf(out, "  %-8s %s (policy v%d): promoting staged %s, digest %s:\n    %s\n", op.Kind, op.Handle, op.PolicyVersion, c.Staged, op.MeasurementDigest, b)
	}
	run := &approvalRun{
		Label:  "Promote the TEE keys of " + appFriendlyName(ctx, client, appID),
		Issuer: env.Cfg.Issuer,
		Targets: []approvalTarget{{Name: "TEE keys", Prepare: func(ctx context.Context) ([]*approvalOp, error) {
			// Read again, the data key too: what is approved is what the
			// vaults hold now, and must still be what was shown.
			tok, err := auth.VaultTokenFor(ctx, env.Cfg.Issuer, audience)
			if err != nil {
				return nil, err
			}
			now, err := secrets.ReadMemberPolicies(ctx, dir, tok, attTok, dataHandle)
			if err != nil {
				return nil, err
			}
			again := map[string]liveChoice{}
			ops, err := teeKeyPromoteOps(cmd, env, client, appID, vid, dir, audience, attTok, liveOnDataKey(now, again))
			if err != nil {
				return nil, err
			}
			for _, op := range ops {
				was, ok := chosen[op.Handle]
				shown, _ := json.Marshal(was.Profile)
				read, _ := json.Marshal(again[op.Handle].Profile)
				if !ok || string(shown) != string(read) || was.Staged != again[op.Handle].Staged {
					return nil, fmt.Errorf("%s changed since it was shown; nothing was promoted", op.Handle)
				}
			}
			return ops, nil
		}}},
		Bearer: func(ctx context.Context) (string, error) { return auth.AccessToken(ctx, env.Cfg.Issuer) },
		Refresh: func(ctx context.Context) error {
			tok, err := auth.AccessToken(ctx, env.Cfg.Issuer)
			if err == nil {
				client.Token = tok
			}
			return err
		},
		Ask:      func(prompt string) (bool, error) { return confirm(cmd, env, prompt) },
		Open:     secrets.OpenBrowser,
		Out:      out,
		OneByOne: oneByOne(cmd),
	}
	if err := run.Run(ctx); err != nil {
		return nil, err
	}
	return map[string]interface{}{"data_key": "promoted already", "tee_keys": len(ops)}, nil
}

// promoteWithTeeKeys promotes the app's data key and its TEE keys on one
// card. A data key whose rule asks for more than the owner's step-up (a
// security key, a wallet holder, an owner at a provider) keeps its own path,
// and the TEE keys follow on a second card.
func promoteWithTeeKeys(cmd *cobra.Command, env *Env, client *api.Client, appID, vid string, pendingID int,
	tgt *api.VaultExportTarget, audience string, target secrets.KeyTarget, want vault.AttestationProfile, teeOps []*approvalOp,
	dataKey func() (map[string]interface{}, error)) (map[string]interface{}, error) {
	ctx := cmd.Context()
	out := cmd.ErrOrStderr()
	plan, raw, err := secrets.ReadConsentPlan(ctx, target, vault.OpPromoteProfile)
	if err != nil {
		return nil, err
	}
	slots, err := secrets.CredentialsFor(raw, string(vault.OpPromoteProfile))
	if err != nil {
		return nil, err
	}
	dir := &api.VaultDirectory{Endpoints: tgt.Endpoints, MRENCLAVE: tgt.MRENCLAVE, AttestationServer: tgt.AttestationServer, OIDCAudience: tgt.OIDCAudience}
	attTok := target.AttToken
	tee := func(ctx context.Context) ([]*approvalOp, error) {
		return teeKeyPromoteOps(cmd, env, client, appID, vid, dir, audience, attTok, stagedOnDataKey(want))
	}
	var result map[string]interface{}
	var targets []approvalTarget
	if len(slots) > 0 || plan.Approvals || plan.OwnerRelayed {
		res, err := dataKey()
		if err != nil {
			return nil, err
		}
		result = res
		fmt.Fprintf(out, "The data key is promoted; its rule asks for its own approval, so the %d TEE keys follow on a second card.\n", len(teeOps))
		targets = []approvalTarget{{Name: "TEE keys", Prepare: tee}}
	} else {
		data := func(ctx context.Context) ([]*approvalOp, error) {
			digest, policyVersion, err := pendingStepUpBinding(ctx, client, appID, vid, pendingID)
			if err != nil {
				return nil, err
			}
			display := withKeyType(promoteApprovalContext(ctx, client, appID, vid), "app key")
			v2, err := promoteV2(ctx, env.Cfg.Issuer, audience, keyTargetOf(tgt, tgt.Handle), digest, uint64(policyVersion), display)
			if err != nil {
				return nil, err
			}
			return []*approvalOp{{
				V2: v2,
				BatchEntry: secrets.BatchEntry{Operation: "promote", Handle: tgt.Handle, MeasurementDigest: digest,
					PolicyVersion: uint64(policyVersion), Context: display},
				Audience: audience,
				Name:     appFriendlyName(ctx, client, appID),
				Kind:     "app key",
				Apply: func(ctx context.Context, token string) (string, error) {
					sc := *client
					sc.Token = token
					res, err := sc.PromoteProfile(ctx, appID, vid, pendingID, nil)
					if err != nil {
						return "", err
					}
					result = res
					return quorumNote(int(jsonNum(res["promoted"])))
				},
			}}, nil
		}
		targets = []approvalTarget{{Name: "app keys", Prepare: func(ctx context.Context) ([]*approvalOp, error) {
			ops, err := data(ctx)
			if err != nil {
				return nil, err
			}
			more, err := tee(ctx)
			return append(ops, more...), err
		}}}
	}
	run := &approvalRun{
		Label:   "Promote " + appFriendlyName(ctx, client, appID) + " and its TEE keys",
		Issuer:  env.Cfg.Issuer,
		Targets: targets,
		Bearer:  func(ctx context.Context) (string, error) { return auth.AccessToken(ctx, env.Cfg.Issuer) },
		Refresh: func(ctx context.Context) error {
			tok, err := auth.AccessToken(ctx, env.Cfg.Issuer)
			if err == nil {
				client.Token = tok
			}
			return err
		},
		Ask:      func(prompt string) (bool, error) { return confirm(cmd, env, prompt) },
		Open:     secrets.OpenBrowser,
		Out:      out,
		OneByOne: oneByOne(cmd),
	}
	if err := run.Run(ctx); err != nil {
		return nil, err
	}
	if result == nil {
		result = map[string]interface{}{}
	}
	result["tee_keys"] = len(teeOps)
	return result, nil
}

// showTeeKeyRelease shows, before anyone is asked, the exact profile every
// TEE key is promoted to (the data key's staged one) and each key.
func showTeeKeyRelease(out io.Writer, want vault.AttestationProfile, ops []*approvalOp) {
	b, _ := json.MarshalIndent(want, "  ", "  ")
	fmt.Fprintf(out, "The app's TEE keys get the data key's staged release, exactly this profile (digest %s):\n  %s\n",
		vault.ProfileBindingDigest(want), b)
	for _, op := range ops {
		fmt.Fprintf(out, "  %-8s %s (policy v%d)\n", op.Kind, op.Handle, op.PolicyVersion)
	}
}

// addOneByOneFlag lets a promote ask for each key's approval on its own card
// instead of one batch: for a wallet that does not show batches.
func addOneByOneFlag(c *cobra.Command) {
	c.Flags().Bool("one-by-one", false, "one approval per key, instead of one for all the keys a promote changes")
}

// oneByOne says whether the command was given --one-by-one.
func oneByOne(cmd *cobra.Command) bool {
	v, _ := cmd.Flags().GetBool("one-by-one")
	return v
}
