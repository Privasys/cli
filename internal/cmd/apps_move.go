// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/output"
)

func newAppsMoveCmd() *cobra.Command {
	var to string
	var yes bool
	cmd := &cobra.Command{
		Use:   "move <app> --to <account>",
		Short: "Move an app to another of your accounts, which pays for it from then on",
		Long: `Moves an app to another account: its charges from then on (compute, storage,
volumes, backups, AI use), and who manages it beside its team (that account's
admins). Charges already made stay with the account it leaves.

The app keeps running, and keeps its creator, team, keys, deployments and
hostname.

You must be an admin of both accounts. --to is the account's id, short name
or name, among the accounts you administer. The account's balance must not
be empty.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(to) == "" {
				return usagef("--to <account> is required: the id, short name or name of an account you administer")
			}
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			client, err := apiClient(cmd, env)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			appID, err := resolveAppID(ctx, client, args[0])
			if err != nil {
				return err
			}
			target, err := resolveAdminAccount(ctx, client, to)
			if err != nil {
				return err
			}
			label := fmt.Sprintf("%q (%s)", safeAccountName(target["name"]), output.Str(target, "id"))
			if !yes {
				ok, cErr := confirm(cmd, env, fmt.Sprintf("Move %s to the account %s? That account pays for it from now on; past charges stay where they are.", args[0], label))
				if cErr != nil {
					return cErr
				}
				if !ok {
					return fmt.Errorf("aborted")
				}
			}
			res, err := client.MoveApp(ctx, appID, output.Str(target, "id"))
			if err != nil {
				return err
			}
			billing := output.Str(res, "billing_config")
			if structured(env.Format) {
				return output.Emit(env.Format, res, nil)
			}
			if !env.Quiet {
				output.Success(cmd.OutOrStdout(), "Moved %s to the account %s", output.Clean(args[0]), label)
			}
			// What the running app was told about its billing, when it had to be.
			if billing != "" && billing != "not needed" {
				fmt.Fprintf(cmd.ErrOrStderr(), "billing settings of the running app: %s\n", output.Clean(billing))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&to, "to", "", "the account to move the app to: its id, short name or name")
	cmd.Flags().BoolVar(&yes, "yes", false, "move without an interactive confirmation")
	return cmd
}

// resolveAdminAccount is api.AdminAccount, with its refusal classified.
func resolveAdminAccount(ctx context.Context, client *api.Client, ref string) (map[string]interface{}, error) {
	acc, err := client.AdminAccount(ctx, ref)
	var refErr *api.AccountRefError
	if errors.As(err, &refErr) {
		if refErr.Ambiguous {
			return nil, usagef("%s", output.Clean(refErr.Error()))
		}
		return nil, notFoundf("%s", output.Clean(refErr.Error()))
	}
	return acc, err
}
