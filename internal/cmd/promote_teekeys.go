// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/secrets"
)

// teeKeyPromoteOps are the promotes of the app's TEE keys (its F5 key and
// anchors) to want, the profile the platform staged on its data key for the
// release: one per key that has exactly it staged and does not yet hold it on
// every member. None for an app with no TEE keys, or a wasm app.
func teeKeyPromoteOps(cmd *cobra.Command, env *Env, client *api.Client, appID, vid string, dir *api.VaultDirectory, audience, attTok string, want vault.AttestationProfile) ([]*approvalOp, error) {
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
		plan, err := secrets.PlanTeeKeyPromote(h, want, states)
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
		kind := teeKeyKind(appID, h)
		ctxMap := withKeyType(display, kind)
		var v2 *secrets.ApprovalV2
		if binding != 0 {
			v2 = &secrets.ApprovalV2{Operation: vault.BindPromote, Handle: h, Target: plan.Digest,
				PolicyVersion: uint64(plan.Version), Identities: ids, Audience: audience, Context: ctxMap}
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

// teeKeyKind names a TEE key for the card and the report.
func teeKeyKind(appID, handle string) string {
	if handle == "apps.privasys.org/"+hexID(appID)+"/f5/derive" {
		return "F5 key"
	}
	return "anchor"
}

func hexID(appID string) string {
	out := make([]byte, 0, 32)
	for i := 0; i < len(appID); i++ {
		if appID[i] != '-' {
			out = append(out, appID[i]|0x20)
		}
	}
	return string(out)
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
		return teeKeyPromoteOps(cmd, env, client, appID, vid, dir, audience, attTok, want)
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
		Ask:  func(prompt string) (bool, error) { return confirm(cmd, env, prompt) },
		Open: secrets.OpenBrowser,
		Out:  out,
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
