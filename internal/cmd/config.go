// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/config"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/vaultrelease"
)

// checkVaultReleaseSetting checks a private deployment's vault release
// settings before they are saved. They are refused for the two Privasys
// platforms, whose vault release sources are fixed.
func checkVaultReleaseSetting(env *Env, key, value string) error {
	k := strings.ToLower(key)
	if !strings.HasPrefix(k, "vault-release-") {
		return nil
	}
	saved := env.File.Configurations[env.File.Current]
	endpoint := config.DefaultEndpoint
	if saved != nil && saved.Endpoint != "" {
		endpoint = saved.Endpoint
	}
	if config.IsProduction(endpoint) || config.IsTestEndpoint(endpoint) {
		return usagef("%s is for a private deployment: the Privasys platforms' vault releases are fixed", key)
	}
	switch k {
	case "vault-release-source":
		return vaultrelease.CheckSource(value)
	case "vault-release-asset":
		return vaultrelease.CheckAsset(value)
	case "vault-release-keys":
		_, err := vaultrelease.ParseKeys(strings.Split(value, ","))
		return err
	}
	return nil
}

func newConfigCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "config",
		Short: "Manage CLI configuration",
	}
	c.AddCommand(
		&cobra.Command{
			Use:   "set <key> <value>",
			Short: "Set a configuration value (endpoint, issuer, account, audience, format; for a private deployment, vault-release-source, vault-release-asset, vault-release-keys)",
			Args:  cobra.ExactArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				env, err := loadEnv(cmd)
				if err != nil {
					return err
				}
				if err := checkVaultReleaseSetting(env, args[0], args[1]); err != nil {
					return err
				}
				if err := env.File.Set(args[0], args[1]); err != nil {
					return err
				}
				if err := emitDone(cmd, env, map[string]interface{}{"status": "set", "key": args[0], "value": args[1]}, "Set %s = %s", args[0], args[1]); err != nil {
					return err
				}
				if saved := env.File.Configurations[env.File.Current]; strings.EqualFold(args[0], "endpoint") && saved.PlatformAudience() == "" && !env.Quiet {
					fmt.Fprintln(cmd.ErrOrStderr(), "This is not a Privasys platform: save its audience too, with `privasys config set audience <audience>`.")
				}
				return nil
			},
		},
		&cobra.Command{
			Use:         "get <key>",
			Annotations: rawOutput,
			Short:       "Get a configuration value",
			Args:        cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				env, err := loadEnv(cmd)
				if err != nil {
					return err
				}
				v, err := env.File.Get(args[0])
				if err != nil {
					return err
				}
				fmt.Println(v)
				return nil
			},
		},
		&cobra.Command{
			Use:   "list",
			Short: "Show the active configuration",
			RunE: func(cmd *cobra.Command, args []string) error {
				env, err := loadEnv(cmd)
				if err != nil {
					return err
				}
				view := map[string]string{
					"endpoint": env.Cfg.Endpoint,
					"issuer":   env.Cfg.Issuer,
					"account":  env.Cfg.Account,
					"audience": env.Cfg.PlatformAudience(),
					"format":   env.Format,
				}
				return output.Emit(env.Format, view, func() output.Table {
					return output.Table{
						Headers: []string{"KEY", "VALUE"},
						Rows: [][]string{
							{"endpoint", env.Cfg.Endpoint},
							{"issuer", env.Cfg.Issuer},
							{"account", env.Cfg.Account},
							{"audience", env.Cfg.PlatformAudience()},
							{"format", env.Format},
						},
					}
				})
			},
		},
	)
	return c
}
