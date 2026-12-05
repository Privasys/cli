// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/output"
)

func newAppsMoveCmd() *cobra.Command {
	var to string
	var yes, status, confirmMove, cancel bool
	cmd := &cobra.Command{
		Use:   "move <app> (--to <account> | --status | --confirm | --cancel)",
		Short: "Move an app to another of your accounts, which pays for it from then on",
		Long: `Moves an app to another account: its charges from then on (compute, storage,
volumes, backups, AI use), and who manages it beside its team. That account's
admins can manage the app and approve its key operations; the admins of the
account it leaves no longer can. Charges already made stay with the account
it leaves.

The app keeps running, and keeps its creator, team, keys, deployments and
hostname.

You must be an admin of both accounts. --to is the account's id, short name
or name, among the accounts you administer. The account's balance must not
be empty.

When the account the app leaves has other admins, the move waits up to 7 days
for one of them to confirm it, and the admins of both accounts are told.
--status shows the waiting move, --confirm confirms it and --cancel cancels it.
A confirmation is another admin than the one who asked, at a terminal: it is
the one check between one admin and the account's app, so --yes does not give
it, and neither does a script or an agent. The portal confirms it too.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			n := 0
			for _, set := range []bool{to != "", status, confirmMove, cancel} {
				if set {
					n++
				}
			}
			if n != 1 {
				return usagef("give one of --to <account>, --status, --confirm or --cancel")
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
			if to == "" {
				return decideMove(cmd, env, client, appID, args[0], status, confirmMove, yes)
			}
			if strings.TrimSpace(to) == "" {
				return usagef("--to <account> is required: the id, short name or name of an account you administer")
			}
			target, err := resolveAdminAccount(ctx, client, to)
			if err != nil {
				return err
			}
			label := fmt.Sprintf("%q (%s)", safeAccountName(target["name"]), output.Cell(output.Str(target, "id")))
			if !yes {
				ok, cErr := confirm(cmd, env, fmt.Sprintf("Move %s to the account %s? That account pays for it from now on, and its admins approve its key operations; past charges stay where they are.", args[0], label))
				if cErr != nil {
					return cErr
				}
				if !ok {
					return fmt.Errorf("aborted")
				}
			}
			res, err := client.MoveApp(ctx, appID, output.Str(target, "id"))
			if err != nil {
				return movePendingHint(err, args[0])
			}
			return showMoveResult(cmd, env, res, args[0], label)
		},
	}
	f := cmd.Flags()
	f.StringVar(&to, "to", "", "the account to move the app to: its id, short name or name")
	f.BoolVar(&status, "status", false, "show the move that waits for another admin's confirmation")
	f.BoolVar(&confirmMove, "confirm", false, "confirm the waiting move (another admin than the one who asked)")
	f.BoolVar(&cancel, "cancel", false, "cancel the waiting move")
	f.BoolVar(&yes, "yes", false, "move or cancel without an interactive confirmation (never confirms a waiting move)")
	return cmd
}

// showMoveResult reports a move: done, or waiting for another admin, which is
// not a success and not an error.
func showMoveResult(cmd *cobra.Command, env *Env, res map[string]interface{}, app, label string) error {
	if structured(env.Format) {
		return output.Emit(env.Format, res, nil)
	}
	if output.Str(res, "status") == "pending" {
		m, _ := res["move"].(map[string]interface{})
		fmt.Fprintf(cmd.OutOrStdout(), "Not moved yet: the move waits for another admin of %s to confirm it, until %s.\n",
			moveAccount(m, "from_name", "from_account"), moveUntil(m))
		fmt.Fprintf(cmd.OutOrStdout(), "They confirm it with `privasys apps move %s --confirm`, or in the portal. The admins of both accounts are told.\n", output.Cell(app))
		return nil
	}
	if !env.Quiet {
		output.Success(cmd.OutOrStdout(), "Moved %s to the account %s", output.Cell(app), label)
	}
	// What the running app was told about its billing, when it had to be.
	if billing := output.Str(res, "billing_config"); billing != "" && billing != "not needed" {
		fmt.Fprintf(cmd.ErrOrStderr(), "billing settings of the running app: %s\n", output.Clean(billing))
	}
	return nil
}

// decideMove shows, confirms or cancels the move that waits on the app. What
// is confirmed or cancelled is the move shown, by its id.
func decideMove(cmd *cobra.Command, env *Env, client *api.Client, appID, app string, status, confirmMove, yes bool) error {
	ctx := cmd.Context()
	m, err := client.PendingAppMove(ctx, appID)
	if err != nil {
		return err
	}
	if status {
		if structured(env.Format) {
			return output.Emit(env.Format, map[string]interface{}{"move": m}, nil)
		}
		if m == nil {
			fmt.Fprintln(cmd.OutOrStdout(), "No move of this app waits for confirmation.")
			return nil
		}
		fmt.Fprintln(cmd.OutOrStdout(), describeMove(m))
		return nil
	}
	if m == nil {
		return notFoundf("no move of %s waits for confirmation", output.Cell(app))
	}
	if confirmMove && (yes || env.NoInput || !stdoutIsTTY() || !isTTY(os.Stdin)) {
		return usagef("a move is confirmed by a person at a terminal, without --yes, or in the portal")
	}
	verb, decision := "Cancel", "cancel"
	if confirmMove {
		verb, decision = "Confirm", "confirm"
	}
	// Shown whatever the format: nobody confirms what they were not shown.
	fmt.Fprintln(cmd.ErrOrStderr(), describeMove(m))
	if !yes {
		prompt := verb + " this move?"
		if confirmMove {
			prompt = "Confirm this move? The account it goes to pays for the app from now on, and its admins approve the app's key operations instead of yours."
		}
		ok, cErr := confirm(cmd, env, prompt)
		if cErr != nil {
			return cErr
		}
		if !ok {
			return fmt.Errorf("aborted")
		}
	}
	res, err := client.DecideAppMove(ctx, appID, output.Str(m, "id"), decision)
	if err != nil {
		return err
	}
	if !confirmMove {
		return emitDone(cmd, env, res, "Cancelled the move of %s", app)
	}
	return showMoveResult(cmd, env, res, app, moveAccount(m, "to_name", "to_account"))
}

// describeMove is a waiting move for a person. Names are chosen by others:
// each is cleaned, cut and quoted.
func describeMove(m map[string]interface{}) string {
	who := safeAccountName(m["requester_name"])
	if who == "" {
		who = output.Cell(output.Str(m, "requested_by"))
	}
	return fmt.Sprintf("A move waits for another admin of %s to confirm it:\n  to       %s\n  asked by %q, %s\n  until    %s",
		moveAccount(m, "from_name", "from_account"), moveAccount(m, "to_name", "to_account"),
		who, output.Cell(output.When(output.Str(m, "created_at"))), moveUntil(m))
}

func moveAccount(m map[string]interface{}, name, id string) string {
	return fmt.Sprintf("%q (%s)", safeAccountName(m[name]), output.Cell(output.Str(m, id)))
}

func moveUntil(m map[string]interface{}) string {
	return output.Cell(output.When(output.Str(m, "expires_at")))
}

// movePendingHint adds what to do when a move already waits on the app.
func movePendingHint(err error, app string) error {
	var se *api.StatusError
	if errors.As(err, &se) && se.Status == 409 {
		var body struct {
			Move map[string]interface{} `json:"move"`
		}
		if se.Decode(&body) == nil && body.Move != nil {
			return fmt.Errorf("%w (see it with `privasys apps move %s --status`; cancel it with --cancel)", err, output.Cell(app))
		}
	}
	return err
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
