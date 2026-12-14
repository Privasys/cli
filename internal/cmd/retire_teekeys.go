// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/apptarget"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/secrets"
)

// retireTeeKeys retires the release of profile digest from every one of the
// app's TEE keys (its F5 key and anchors), on one card. It runs only once the
// release the app is running is held by every key on every vault, and never
// retires that release.
func retireTeeKeys(cmd *cobra.Command, env *Env, client *api.Client, appID, digest string, yes bool) error {
	ctx, err := approvalProofContext(cmd)
	if err != nil {
		return err
	}
	cmd.SetContext(ctx)
	out := cmd.ErrOrStderr()
	digest = strings.ToLower(strings.TrimSpace(digest))
	if len(digest) != 64 {
		return errors.New("--all-tee-keys names the release by its 64-hex profile digest (--tee): an index differs from key to key")
	}
	app, err := client.GetApp(ctx, appID)
	if err != nil {
		return err
	}
	_, pin, err := apptarget.Resolve(ctx, client, app, appID)
	if err != nil {
		return fmt.Errorf("the release the app runs, which every key must hold first: %w", err)
	}
	running := hex.EncodeToString(pin.CodeHash)
	tgt, err := client.GetVaultExportTarget(ctx, appID)
	if err != nil {
		return fmt.Errorf("the app's vaults: %w", err)
	}
	audience, err := vaultApprovalAudience(tgt.OIDCAudience)
	if err != nil {
		return err
	}
	dir := &api.VaultDirectory{Endpoints: tgt.Endpoints, MRENCLAVE: tgt.MRENCLAVE, AttestationServer: tgt.AttestationServer, OIDCAudience: tgt.OIDCAudience}
	attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")

	prepare := func(ctx context.Context) ([]*approvalOp, error) {
		tok, err := auth.VaultTokenFor(ctx, env.Cfg.Issuer, audience)
		if err != nil {
			return nil, err
		}
		handles, err := secrets.ReadTeeKeyHandles(ctx, dir, tok, attTok, appID)
		if err != nil {
			return nil, err
		}
		if len(handles) == 0 {
			return nil, errors.New("the app has no TEE keys on its vaults")
		}
		var ids []secrets.PinnedIdentity
		var ops []*approvalOp
		for _, h := range handles {
			members, err := secrets.ReadMemberPolicies(ctx, dir, tok, attTok, h)
			if err != nil {
				return nil, err
			}
			if err := holdsRunning(h, running, members); err != nil {
				return nil, err
			}
			plan, err := secrets.PlanRetireTee(members, digest)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", h, err)
			}
			if len(plan.ToRetire) == 0 {
				continue
			}
			if plan.Release.Image == running {
				return nil, fmt.Errorf("%s: release %s is the one the app runs; it is never retired", h, shortPD(digest))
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
			if binding == 0 || !consent.StepUp || consent.Approvals || len(slots) > 0 {
				return nil, fmt.Errorf("%s asks for an approval other than the owner's step-up; retire it with apps key retire-release --key %s", h, h)
			}
			if ids == nil {
				if ids, err = secrets.ConstellationIdentities(ctx, dir.Endpoints, dir.MRENCLAVE, dir.AttestationServer, attTok); err != nil {
					return nil, fmt.Errorf("read the vaults' identities: %w", err)
				}
			}
			kind := teeKeyKind(appID, h)
			display := withCardName(map[string]string{
				"summary":         "Remove release " + shortPD(digest) + " from " + h,
				"change":          "remove an older release",
				"retired_profile": digest,
				"retired_image":   plan.Release.Image,
				"key_type":        kind,
			}, "key "+h)
			a, err := secrets.RetireApproval(h, plan, ids, audience, display)
			if err != nil {
				return nil, err
			}
			h, plan, memberIDs := h, plan, secrets.MemberIDs(ids)
			ops = append(ops, &approvalOp{
				V2: &a,
				BatchEntry: secrets.BatchEntry{Operation: string(vault.BindRetireTee), Handle: h, MeasurementDigest: digest,
					PolicyVersion: uint64(plan.Version), Context: display},
				Audience: audience,
				Name:     h,
				Kind:     kind,
				Apply: func(ctx context.Context, token string) (string, error) {
					sent := secrets.ApplyRetireTee(ctx, dir, attTok, h, plan, secrets.DirectApproval{Bearer: token, BindingMembers: memberIDs})
					fresh, err := auth.VaultTokenFor(ctx, env.Cfg.Issuer, audience)
					if err != nil {
						return "", fmt.Errorf("sent, but the vaults could not be read back, so it is NOT known to be complete: %w", err)
					}
					after, err := secrets.ReadMemberPolicies(ctx, dir, fresh, attTok, h)
					if err != nil {
						return "", fmt.Errorf("INCOMPLETE: the vaults could not all be read back: %w", err)
					}
					var still []string
					for _, m := range after {
						if held, herr := secrets.HoldsRelease(m.Raw, digest); herr != nil || held {
							note := m.Endpoint
							if e := sent[m.Endpoint]; e != nil {
								note += " (" + e.Error() + ")"
							}
							still = append(still, note)
						}
					}
					if len(still) > 0 {
						return "", fmt.Errorf("INCOMPLETE: %s still hold the release; run the same command again", strings.Join(still, ", "))
					}
					return fmt.Sprintf("removed on all %d vaults", len(after)), nil
				},
			})
		}
		return ops, nil
	}
	ops, err := prepare(ctx)
	if err != nil {
		return err
	}
	if len(ops) == 0 {
		fmt.Fprintf(out, "No TEE key of the app holds release %s on any vault: nothing to retire.\n", shortPD(digest))
		return nil
	}
	fmt.Fprintf(out, "Every TEE key holds the release the app runs (image %s). Retiring release %s from:\n", shortPD(running), shortPD(digest))
	for _, op := range ops {
		fmt.Fprintf(out, "  %-8s %s (policy v%d)\n", op.Kind, op.Handle, op.PolicyVersion)
	}
	if !yes {
		ok, cErr := confirm(cmd, env, fmt.Sprintf("Remove release %s from these %d keys?", shortPD(digest), len(ops)))
		if cErr != nil {
			return cErr
		}
		if !ok {
			return fmt.Errorf("aborted")
		}
	}
	run := &approvalRun{
		Label:   "Retire release " + shortPD(digest) + " from " + appFriendlyName(ctx, client, appID) + "'s TEE keys",
		Issuer:  env.Cfg.Issuer,
		Targets: []approvalTarget{{Name: "TEE keys", Prepare: prepare}},
		Bearer:  func(ctx context.Context) (string, error) { return auth.AccessToken(ctx, env.Cfg.Issuer) },
		Ask:     func(prompt string) (bool, error) { return confirm(cmd, env, prompt) },
		Open:    secrets.OpenBrowser,
		Out:     out,
	}
	return run.Run(ctx)
}

// holdsRunning refuses a retire before the release the app runs (OID 4.2
// running) is held by the key on every member.
func holdsRunning(handle, running string, members []secrets.MemberPolicy) error {
	for _, m := range members {
		rs, err := secrets.Releases(m.Raw)
		if err != nil {
			return fmt.Errorf("%s on %s: %w", handle, m.Endpoint, err)
		}
		found := false
		for _, r := range rs {
			if r.Image == running {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("%s on %s does not hold the release the app runs (image %s) yet: promote it first; nothing was retired", handle, m.Endpoint, shortPD(running))
		}
	}
	return nil
}
