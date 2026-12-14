// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/secrets"
)

// f5DeriveHandle is the handle of an app's F5 derivation key: exactly
// apps.privasys.org/<32 lowercase hex>/f5/derive, as the vault matches it.
func f5DeriveHandle(appID string) string {
	return "apps.privasys.org/" + strings.ToLower(strings.ReplaceAll(appID, "-", "")) + "/f5/derive"
}

func newAppsKeyRetireReleaseCmd() *cobra.Command {
	var handle, tee string
	var yes, allTee bool
	cmd := &cobra.Command{
		Use:   "retire-release <app> --tee <index|profile-digest> [--key <handle>]",
		Short: "Remove an older release of the app from an F5 key or anchor",
		Long: `Removes one enclave release from a key that follows the app's releases: the
app's F5 derivation key (the default), or an anchor named with --key. Once it
is gone, that release can no longer reach the key.

The command reads the key from every vault, lists its releases with each one's
image (OID 4.2) and profile digest, and marks the one named by --tee: its index
in that list, or its profile digest. It then asks for your approval in the
Privasys Wallet, bound to that release, and removes it on every vault.

The vaults refuse to remove a key's last release, and any release of a key
whose rules name an enclave by its index; the command refuses those before it
asks you anything. It reports done only when every vault has removed the
release. If some have not, it says which, and running it again with the same
--tee finishes the job: until enough vaults have removed it, the old release
can still use the key.

With --all-tee-keys, the release, named by its profile digest, is removed from
every one of the app's TEE keys (its F5 key and anchors) on one card. That runs
only once every key holds the release the app runs on every vault, and never
removes that release.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(tee) == "" {
				return errors.New("--tee names the release to remove: its index in the key's list, or its profile digest")
			}
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			appID, err := resolveAppID(cmd.Context(), client, args[0])
			if err != nil {
				return err
			}
			if allTee {
				if handle != "" {
					return errors.New("--all-tee-keys and --key name different keys; give one")
				}
				return retireTeeKeys(cmd, env, client, appID, tee, yes)
			}
			if handle == "" {
				handle = f5DeriveHandle(appID)
			}
			return retireRelease(cmd, env, client, handle, tee, yes)
		},
	}
	cmd.Flags().StringVar(&tee, "tee", "", "the release to remove: its index in the key's list, or its 64-hex profile digest")
	cmd.Flags().StringVar(&handle, "key", "", "the key's handle (default: the app's F5 derivation key)")
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask before asking for the approval")
	cmd.Flags().BoolVar(&allTee, "all-tee-keys", false, "remove the release (named by its profile digest) from every one of the app's TEE keys, its F5 key and anchors, on one card")
	return cmd
}

func retireRelease(cmd *cobra.Command, env *Env, client *api.Client, handle, tee string, yes bool) error {
	ctx, err := approvalProofContext(cmd)
	if err != nil {
		return err
	}
	cmd.SetContext(ctx)
	errOut := cmd.ErrOrStderr()
	attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
	home, err := findKeyVaults(ctx, env, client, handle, attTok)
	if err != nil {
		return err
	}
	if err := home.mayChange(); err != nil {
		return err
	}
	dir := home.dir
	plan, err := secrets.PlanRetireTee(home.members, tee)
	if err != nil {
		return err
	}
	if len(plan.ToRetire) == 0 {
		fmt.Fprintf(errOut, "No vault of %s holds release %s of %s: it has been removed everywhere, or was never one of this key's.\n",
			dir.Name, shortPD(strings.ToLower(strings.TrimSpace(tee))), handle)
		return nil
	}
	if err := output.Emit(env.Format, map[string]any{"handle": handle, "constellation": dir.Name, "retire": plan.Release.Digest, "releases": releaseRows(plan)},
		func() output.Table {
			rows := [][]string{}
			for _, r := range plan.Releases {
				mark := ""
				if r.Digest == plan.Release.Digest {
					mark = "REMOVE"
				}
				rows = append(rows, []string{strconv.Itoa(r.Index), shortPD(r.Digest), orDash(r.Image), measurementOf(r.Profile), mark})
			}
			return output.Table{Headers: []string{"INDEX", "PROFILE", "IMAGE (4.2)", "MEASUREMENT", ""}, Rows: rows}
		}); err != nil {
		return err
	}
	if len(plan.Done) > 0 {
		fmt.Fprintf(errOut, "Finishing an earlier removal: %s no longer hold it; %s still do.\n",
			strings.Join(plan.Done, ", "), strings.Join(retireEndpoints(plan), ", "))
	}
	if !yes {
		ok, cErr := confirm(cmd, env, fmt.Sprintf("Remove release %s (image %s) from %s, on %s?",
			shortPD(plan.Release.Digest), orDash(plan.Release.Image), handle, dir.Name))
		if cErr != nil {
			return cErr
		}
		if !ok {
			return fmt.Errorf("aborted")
		}
	}
	appr, err := retireApproval(cmd, env, home, handle, plan, attTok)
	if err != nil {
		return err
	}
	results := secrets.ApplyRetireTee(ctx, dir, attTok, handle, plan, appr)

	// Every vault is read back: what each holds now is the result.
	fresh, err := auth.VaultTokenFor(ctx, env.Cfg.Issuer, home.audience)
	if err != nil {
		return fmt.Errorf("sent, but the vaults could not be read back, so it is NOT known to be complete: %w", err)
	}
	after, rerr := secrets.ReadMemberPolicies(ctx, dir, fresh, attTok, handle)
	rows := [][]string{}
	out := []map[string]any{}
	complete := rerr == nil
	var still []string
	for _, m := range after {
		holds, herr := secrets.HoldsRelease(m.Raw, plan.Release.Digest)
		state := "removed"
		if herr != nil || holds {
			complete = false
			still = append(still, m.Endpoint)
			state = "STILL HOLDS the release"
			if herr != nil {
				state = "unreadable: " + herr.Error()
			} else if e := results[m.Endpoint]; e != nil {
				state += ": " + e.Error()
			}
		}
		rows = append(rows, []string{m.Endpoint, fmt.Sprintf("v%d", m.Version), state})
		out = append(out, map[string]any{"vault": m.Endpoint, "version": m.Version, "removed": herr == nil && !holds})
	}
	if err := output.Emit(env.Format, map[string]any{"handle": handle, "constellation": dir.Name, "release": plan.Release.Digest, "vaults": out, "complete": complete},
		func() output.Table {
			return output.Table{Headers: []string{"VAULT", "VERSION", "RESULT"}, Rows: rows}
		}); err != nil {
		return err
	}
	if rerr != nil {
		return fmt.Errorf("INCOMPLETE: the vaults could not all be read back (%v); run the same command again with --tee %s", rerr, plan.Release.Digest)
	}
	if !complete {
		return fmt.Errorf("INCOMPLETE: %s still hold the release, which can still use the key until enough vaults remove it; run the same command again with --tee %s",
			strings.Join(still, ", "), plan.Release.Digest)
	}
	fmt.Fprintf(errOut, "Done: every vault of %s removed release %s from %s.\n", dir.Name, shortPD(plan.Release.Digest), handle)
	return nil
}

// retireApproval is the approval of removing the release: the key's promote
// rule, binding v2 op retire_tee bound to the release's profile digest.
func retireApproval(cmd *cobra.Command, env *Env, home *keyHome, handle string, plan secrets.RetirePlan, attTok string) (secrets.DirectApproval, error) {
	actx := map[string]string{
		"summary":         "Remove release " + shortPD(plan.Release.Digest) + " from " + handle,
		"change":          "remove an older release",
		"retired_profile": plan.Release.Digest,
	}
	if plan.Release.Image != "" {
		actx["retired_image"] = plan.Release.Image
	}
	actx = withCardName(actx, "key "+handle)
	return promoteRuleApproval(cmd, env, home.dir, home.audience, home.vaultTok, attTok, handle, plan.Current, "removed",
		func(ids []secrets.PinnedIdentity) (secrets.ApprovalV2, error) {
			return secrets.RetireApproval(handle, plan, ids, home.audience, actx)
		})
}

func releaseRows(p secrets.RetirePlan) []map[string]any {
	out := []map[string]any{}
	for _, r := range p.Releases {
		out = append(out, map[string]any{"index": r.Index, "profile": r.Digest, "image": r.Image,
			"measurement": measurementOf(r.Profile), "remove": r.Digest == p.Release.Digest})
	}
	return out
}

func retireEndpoints(p secrets.RetirePlan) []string {
	var out []string
	for _, m := range p.ToRetire {
		out = append(out, m.Endpoint)
	}
	return out
}

// measurementOf names a profile's first measurement, cut short for a table.
func measurementOf(p vault.AttestationProfile) string {
	if len(p.Measurements) == 0 {
		return "-"
	}
	m := p.Measurements[0]
	s := "-"
	switch {
	case m.Mrenclave != "":
		s = "mrenclave " + shortPD(m.Mrenclave)
	case m.Tdx != nil:
		s = "mrtd " + shortPD(m.Tdx.Mrtd)
	}
	if n := len(p.Measurements); n > 1 {
		s += fmt.Sprintf(" (+%d)", n-1)
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
