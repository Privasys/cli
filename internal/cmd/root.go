// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package cmd builds the privasys CLI command tree.
package cmd

import (
	"context"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/config"
	"github.com/Privasys/cli/internal/pqtls"
	"github.com/Privasys/cli/internal/vaultrelease"
)

// Build version, injected via -ldflags at release time.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// Env is the resolved per-invocation context: the active configuration with
// flag/env overrides applied.
type Env struct {
	File    *config.File
	Cfg     *config.Configuration
	Format  string
	NoInput bool
	Quiet   bool
	// PlatformFrom is where the choice of platform came from when no flag made
	// it (choosePlatform).
	PlatformFrom string
}

// NewRoot builds the root command.
func NewRoot() *cobra.Command {
	root := &cobra.Command{
		Use:           "privasys",
		Short:         "Privasys platform CLI — deploy and manage confidential apps",
		Long:          "privasys is the command-line interface to the Privasys confidential-computing platform: authenticate with the wallet, deploy apps, manage teams and billing, and verify attestation. Designed for developers, CI, and AI agents.",
		SilenceUsage:  true,
		SilenceErrors: true,
		// A format nobody can produce is refused for every command, also for
		// those that never format anything.
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			_, err := flagFormat(cmd)
			return err
		},
		// `privasys --version` prints the same version as `privasys version`.
		Version: Version,
	}
	root.SetVersionTemplate("privasys {{.Version}}\n")

	root.PersistentFlags().String("format", "", "output format: table|json|yaml")
	root.PersistentFlags().Bool("json", false, "short for --format json")
	root.PersistentFlags().String("endpoint", "", "platform API base URL, for a custom environment")
	root.PersistentFlags().Bool("prod", false, "use the production platform, whatever your saved configuration says")
	root.PersistentFlags().Bool("test", false, "use the Privasys test platform")
	root.PersistentFlags().String("issuer", "", "identity provider issuer URL")
	root.PersistentFlags().String("account", "", "account id to act on")
	root.PersistentFlags().Bool("no-input", false, "never prompt; fail instead")
	root.PersistentFlags().BoolP("quiet", "q", false, "suppress non-essential output")

	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usagef("%v", err) })

	root.AddCommand(
		newAuthCmd(),
		newConfigCmd(),
		newAppsCmd(),
		newInstancesCmd(),
		newVolumesCmd(),
		newBackupsCmd(),
		newAccountCmd(),
		newTeamCmd(),
		newBillingCmd(),
		newAttestCmd(),
		newMcpCmd(),
		newAgentsCmd(),
		newSecretsCmd(),
		newVaultCmd(),
		newKeyPolicyCmd(),
		newEnclavesCmd(),
		newOAuthClientsCmd(),
		newRegistryCmd(),
		newVersionCmd(),
		newUpdateCmd(),
		newDevCmd(),
	)
	applyGroups(root)
	applyExamples(root)
	addCompletion(root)
	return root
}

// Execute runs the CLI.
func Execute() {
	installUserAgent()
	root := NewRoot()
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], cobra.ShellCompRequestCmd) {
		// Cobra says on stderr how a completion ended, for debugging. PowerShell
		// lets it through to the line being typed.
		root.SetErr(io.Discard)
	}
	err := checkSubcommand(root, os.Args[1:])
	cmd := root
	if err == nil {
		cmd, err = root.ExecuteContextC(withPollBearers(context.Background()))
	}
	if err != nil {
		// Cobra printed nothing (SilenceErrors).
		writeError(os.Stderr, askedFormat(cmd), err)
		os.Exit(exitCode(err))
	}
}

// noteOnce keeps the platform note to one line per run.
var noteOnce sync.Once

// stdoutIsTTY reports whether stdout is an interactive terminal.
func stdoutIsTTY() bool { return isTTY(os.Stdout) }

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// loadEnv resolves the configuration with persistent-flag and env overrides.
func loadEnv(cmd *cobra.Command) (*Env, error) {
	f, err := config.Load()
	if err != nil {
		return nil, err
	}
	cfg := f.Active() // applies PRIVASYS_* env overrides

	from, err := choosePlatform(cmd, cfg)
	if err != nil {
		return nil, err
	}
	if v, _ := cmd.Flags().GetString("issuer"); v != "" {
		cfg.Issuer = v
	}
	if err := checkPlatform(cmd, cfg); err != nil {
		return nil, err
	}
	// The platform and identity provider this command talks to must
	// negotiate the post-quantum key exchange, a private deployment's too.
	// (checkPlatform has refused plain http already; commands that never
	// talk to a platform, such as config, may hold a bad address to fix.)
	if usesPlatform(cmd) {
		for _, u := range []string{cfg.Endpoint, cfg.Issuer} {
			if err := pqtls.RequireURL(u); err != nil {
				return nil, usagef("%v; nothing was sent", err)
			}
		}
	}
	// The vault builds this run trusts follow the endpoint, like the audience:
	// each Privasys platform's published vault releases, and none for a
	// private deployment, whose vaults need a signed release source of their
	// own. The configuration cannot change this for the Privasys platforms.
	switch {
	case config.IsProduction(cfg.Endpoint):
		vaultrelease.UseProduction()
	case config.IsTestEndpoint(cfg.Endpoint):
		vaultrelease.UseTest()
	default:
		// A configuration that cannot be used trusts no vault, and each
		// vault command says why; the rest of the CLI works.
		_ = vaultrelease.UsePrivate(vaultrelease.Private{
			Source: cfg.VaultReleaseSource, Asset: cfg.VaultReleaseAsset, Keys: cfg.VaultReleaseKeys,
		})
	}
	if v, _ := cmd.Flags().GetString("account"); v != "" {
		cfg.Account = v
	}
	// The test platform takes its own audience: tokens follow the endpoint
	// unless the configuration names one.
	auth.SetPlatformAudience(cfg.PlatformAudience())
	setRunIssuer(cfg.Issuer)
	format, err := flagFormat(cmd)
	if err != nil {
		return nil, err
	}
	// Agent-friendly default: when the format wasn't explicitly chosen and the
	// (human) table format would apply, emit JSON when stdout is piped.
	formatExplicit := format != "" || os.Getenv("PRIVASYS_FORMAT") != ""
	if format == "" {
		format = cfg.Format
		if err := checkFormat("the configured format", format); err != nil {
			return nil, err
		}
	}
	if !formatExplicit && format == "table" && !stdoutIsTTY() {
		format = "json"
	}
	noInput, _ := cmd.Flags().GetBool("no-input")
	switch strings.ToLower(os.Getenv("PRIVASYS_NO_INPUT")) {
	case "", "0", "false", "no":
	default:
		noInput = true
	}
	quiet, _ := cmd.Flags().GetBool("quiet")

	env := &Env{File: f, Cfg: cfg, Format: format, NoInput: noInput, Quiet: quiet, PlatformFrom: from}
	noteOnce.Do(func() { platformNote(env) })
	return env, nil
}
