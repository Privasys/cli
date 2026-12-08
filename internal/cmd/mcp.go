// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/mcp"
)

func newMcpCmd() *cobra.Command {
	c := &cobra.Command{Use: "mcp", Short: "Model Context Protocol server"}
	c.AddCommand(&cobra.Command{
		Use:         "serve",
		Annotations: rawOutput,
		Short:       "Serve the platform as MCP tools over stdio (for AI agents)",
		Long:        "Exposes the CLI's full command surface as MCP tools over newline-delimited JSON-RPC on stdio. Authenticates with the current session or a service account, exactly like the CLI.",
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := loadEnv(cmd)
			if err != nil {
				return err
			}
			// Rebuild per call so tokens refresh. Not-signed-in is not an error
			// here (onboarding tools run before there is a session); it surfaces
			// as Authed=false and only auth-required tools reject it.
			deps := func(ctx context.Context) (mcp.Deps, error) {
				d := mcp.Deps{Issuer: env.Cfg.Issuer, Endpoint: env.Cfg.Endpoint}
				if token, err := auth.AccessToken(ctx, env.Cfg.Issuer); err == nil {
					d.Token = token
					d.Client = api.New(env.Cfg.Endpoint, token)
					// A write in a chosen account is named in the tool's
					// result (not on stderr, which is only a log here).
					var acted string
					d.Client.SetAccount(env.Cfg.Account, func(ctx context.Context, c *api.Client) {
						acted = accountLabel(ctx, c)
					})
					d.ActedIn = func() string { return acted }
					// A vault group's lost members, left out of an approval,
					// are named in the tool's result for the approver.
					var (
						notesMu sync.Mutex
						notes   []string
					)
					d.Client.OnLostMembers(func(dir *api.VaultDirectory) {
						notesMu.Lock()
						defer notesMu.Unlock()
						notes = append(notes, lostMembersNote(dir))
					})
					d.Notes = func() []string {
						notesMu.Lock()
						defer notesMu.Unlock()
						return append([]string(nil), notes...)
					}
					d.Authed = true
				}
				return d, nil
			}
			// The server's lifetime is bound to its MCP client. Cancel on a
			// signal (clean shutdown / taskkill) and, as a backstop for an
			// orphaned pipe that never delivers EOF, when the spawning client
			// process dies — so an idle server can't linger indefinitely.
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			go mcp.WatchParentDeath(ctx, stop)

			srv := mcp.NewServer(deps, resolveVersion())
			return srv.Serve(ctx, os.Stdin, os.Stdout)
		},
	})
	return c
}
