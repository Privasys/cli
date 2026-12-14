// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/idphttp"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/secrets"
)

// newVaultMarkDestroyedCmd states, by the owner's step-up, that a lost member
// of a vault group was destroyed with its host (or withdraws that statement),
// and hands the signed statement to the control plane to carry.
func newVaultMarkDestroyedCmd() *cobra.Command {
	var group, endpoint, evidence string
	var withdraw bool
	cmd := &cobra.Command{
		Use:   "mark-destroyed --group <id> --member <host:port> --evidence <text>",
		Short: "State, by your approval, that a lost vault member was destroyed with its host",
		Long: `Signs, by your approval in the Wallet, that one lost member of a vault group
was destroyed with its host, so it holds nothing. A key on that group whose
owner you are can then be approved with the members left, when they are at
least the group's threshold and a majority of the members not destroyed.

The statement names the group, the member, the members the group keeps and
your evidence, and the Wallet shows them. Only a member the platform marks
lost can be named, and one that still answers as a vault is refused.
--withdraw signs a withdrawal of an earlier statement: the latest one decides.`,
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			errOut := cmd.ErrOrStderr()
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			if group == "" || endpoint == "" || evidence == "" {
				return usagef("--group, --member and --evidence are required")
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			d, err := client.VaultSourceDirectoryAt(ctx, group)
			if err != nil {
				return fmt.Errorf("the vault group: %w", err)
			}
			if !withdraw {
				// A destroyed member does not answer. One that does is alive,
				// or another vault now runs there: either way, not this.
				attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
				dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
				ids, ierr := secrets.ConstellationIdentities(dctx, []string{endpoint}, d.MRENCLAVE, d.AttestationServer, attTok)
				cancel()
				if ierr == nil && len(ids) == 1 {
					return fmt.Errorf("%s answers as vault member %s: a destroyed member does not answer, so it is not stated destroyed", endpoint, ids[0].MemberID())
				}
			}
			bearer, err := auth.AccessToken(ctx, env.Cfg.Issuer)
			if err != nil {
				return err
			}
			audience := env.Cfg.PlatformAudience()
			// A retired group's statement keeps every member not yet stated
			// destroyed: those your own verified marks name are left out.
			destroyed := map[string]bool{}
			if d.Retired() && len(d.DestroyedMarks) > 0 {
				ks, err := idphttp.FetchKeySet(ctx, env.Cfg.Issuer)
				if err != nil {
					return err
				}
				claims, err := ks.VerifySigned(bearer)
				if err != nil {
					return fmt.Errorf("your sign-in token: %w", err)
				}
				sub, _ := claims["sub"].(string)
				marks := make([]secrets.DestroyedMark, 0, len(d.DestroyedMarks))
				for _, m := range d.DestroyedMarks {
					marks = append(marks, secrets.DestroyedMark{Statement: m.Statement, ApprovalToken: m.ApprovalToken})
				}
				counted, _ := secrets.VerifyDestroyedMarks(marks, ownDestroyedCheck(ks, d, env.Cfg.Issuer, audience, sub))
				for ep := range counted {
					destroyed[ep] = true
				}
			}
			statement, err := secrets.DraftDestroyedStatement(d, secrets.DraftDestroyed{
				Endpoint: endpoint, Evidence: evidence, Withdraw: withdraw, Now: time.Now(), Destroyed: destroyed,
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(errOut, "Statement to approve:\n%s\n", output.Cell(string(statement)))

			what := "destroyed with its host"
			if withdraw {
				what = "withdraw the statement that it was destroyed"
			}
			summary := "Vault member " + endpoint + ": " + what
			if d.Retired() && !withdraw && secrets.StatementKeepsNone(statement) {
				fmt.Fprintf(errOut, "No member of %s remains: it is retired, and every other member is already stated destroyed.\n", d.Name)
				summary += "; no member of this group remains"
			}
			actx := map[string]string{"summary": summary, "group": d.Name}
			token, err := secrets.RequestDestroyedApproval(ctx, env.Cfg.Issuer, bearer, audience, statement, actx, secrets.OpenBrowser, errOut)
			if err != nil {
				return fmt.Errorf("approval: %w", err)
			}
			mark := api.DestroyedMark{Statement: statement, ApprovalToken: token}

			// Checked as every count will check it, before it is stored.
			ks, err := idphttp.FetchKeySet(ctx, env.Cfg.Issuer)
			if err != nil {
				return err
			}
			if err := checkOwnMark(ks, d, mark, env.Cfg.Issuer, audience, withdraw); err != nil {
				return fmt.Errorf("the approved statement does not verify, so it is not stored: %w", err)
			}
			res, err := client.StoreDestroyedMark(ctx, d.ID, mark)
			if err != nil {
				return fmt.Errorf("store the statement: %w", err)
			}
			// Read back as the directory carries it.
			back, err := client.VaultSourceDirectoryAt(ctx, d.ID)
			if err != nil {
				return fmt.Errorf("read the statement back: %w", err)
			}
			found := false
			for _, m := range back.DestroyedMarks {
				if bytes.Equal(m.Statement, statement) && m.ApprovalToken == token {
					found = true
					if err := checkOwnMark(ks, back, m, env.Cfg.Issuer, audience, withdraw); err != nil {
						return fmt.Errorf("the stored statement does not verify: %w", err)
					}
				}
			}
			if !found {
				return errors.New("the statement was stored, but the directory does not carry it back")
			}
			result := map[string]interface{}{"status": "stored", "group": d.ID, "endpoint": endpoint, "withdrawn": withdraw, "control_plane": res}
			return output.Emit(env.Format, result, func() output.Table {
				msg := fmt.Sprintf("Stored: %s on %s %s, per your statement.", endpoint, d.Name, map[bool]string{false: "destroyed", true: "no longer stated destroyed"}[withdraw])
				return output.Table{Rows: [][]string{{msg}}}
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&group, "group", "", "the vault group (constellation id)")
	// Not --endpoint: that is the global flag naming the platform.
	f.StringVar(&endpoint, "member", "", "the lost member, host:port as the group names it")
	f.StringVar(&evidence, "evidence", "", "what shows the member was destroyed, one line, shown on the card")
	f.BoolVar(&withdraw, "withdraw", false, "withdraw an earlier statement about this member")
	return cmd
}

// checkOwnMark verifies a statement the caller approved, with the checks a
// count applies, the caller being the owner: a mark must count, a withdrawal
// must verify.
func checkOwnMark(ks *idphttp.KeySet, d *api.VaultDirectory, m api.DestroyedMark, issuer, audience string, withdraw bool) error {
	claims, err := ks.VerifySigned(m.ApprovalToken)
	if err != nil {
		return err
	}
	sub, _ := claims["sub"].(string)
	counted, refused := secrets.VerifyDestroyedMarks([]secrets.DestroyedMark{{Statement: m.Statement, ApprovalToken: m.ApprovalToken}}, ownDestroyedCheck(ks, d, issuer, audience, sub))
	if len(refused) > 0 {
		return errors.New(refused[0])
	}
	if !withdraw && len(counted) != 1 {
		return errors.New("it does not count")
	}
	return nil
}

// ownDestroyedCheck is the check a count applies to marks on group d, with sub
// as the owner.
func ownDestroyedCheck(ks *idphttp.KeySet, d *api.VaultDirectory, issuer, audience, sub string) secrets.DestroyedCheck {
	c := secrets.DestroyedCheck{GroupID: d.ID, Members: map[string]bool{}, Lost: map[string]time.Time{},
		OwnerIssuer: issuer, OwnerSub: sub, Audience: audience, Verify: ks.VerifySigned, Now: time.Now(), Retired: d.Retired()}
	for _, x := range d.Members {
		if n, err := secrets.NormEndpoint(x.Endpoint); err == nil {
			c.Members[n] = true
		}
	}
	for _, x := range d.Lost {
		if n, err := secrets.NormEndpoint(x.Endpoint); err == nil {
			c.Members[n] = true
			c.Lost[n] = x.LostAt
		}
	}
	return c
}
