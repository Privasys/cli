// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package cmd builds the privasys CLI command tree.
package cmd

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/config"
	"github.com/Privasys/cli/internal/ratls"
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
}

// NewRoot builds the root command.
func NewRoot() *cobra.Command {
	root := &cobra.Command{
		Use:           "privasys",
		Short:         "Privasys platform CLI — deploy and manage confidential apps",
		Long:          "privasys is the command-line interface to the Privasys confidential-computing platform: authenticate with the wallet, deploy apps, manage teams and billing, and verify attestation. Designed for developers, CI, and AI agents.",
		SilenceUsage:  true,
		SilenceErrors: true,
		// `privasys --version` prints the same version as `privasys version`.
		Version: Version,
	}
	root.SetVersionTemplate("privasys {{.Version}}\n")

	root.PersistentFlags().String("format", "", "output format: table|json|yaml")
	root.PersistentFlags().String("endpoint", "", "platform API base URL (custom environment; overrides --test)")
	root.PersistentFlags().Bool("test", false, "use the Privasys test/dev environment (default is production)")
	root.PersistentFlags().String("issuer", "", "identity provider issuer URL")
	root.PersistentFlags().String("account", "", "account id to act on")
	root.PersistentFlags().Bool("no-input", false, "never prompt; fail instead")
	root.PersistentFlags().BoolP("quiet", "q", false, "suppress non-essential output")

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
	return root
}

// Execute runs the CLI.
func Execute() {
	installUserAgent()
	if err := NewRoot().ExecuteContext(withPollBearers(context.Background())); err != nil {
		// Cobra already printed nothing (SilenceErrors); print to stderr.
		os.Stderr.WriteString("error: " + err.Error() + "\n")
		os.Exit(exitCode(err))
	}
}

// exitCode maps an error to a stable process exit code so scripts and agents
// can branch on the failure class.
//
//	1 generic   3 not authenticated   4 not authorized   5 not found
//
// A refusal to send to an enclave that could not be verified is generic (1),
// whatever its message quotes (it may say an OID was "not found").
func exitCode(err error) int {
	if errors.Is(err, ratls.ErrRefused) {
		return 1
	}
	if errors.Is(err, auth.ErrNotLoggedIn) {
		return 3
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "not authenticated"):
		return 3
	case strings.Contains(s, "not authorized"):
		return 4
	case strings.Contains(s, "404") || strings.Contains(s, "not found"):
		return 5
	default:
		return 1
	}
}

// stdoutIsTTY reports whether stdout is an interactive terminal.
func stdoutIsTTY() bool {
	fi, err := os.Stdout.Stat()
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

	// Endpoint precedence: --endpoint (custom) > --test (dev preset) >
	// PRIVASYS_ENDPOINT / config > default (production).
	if test, _ := cmd.Flags().GetBool("test"); test {
		cfg.Endpoint = config.TestEndpoint
	}
	if v, _ := cmd.Flags().GetString("endpoint"); v != "" {
		cfg.Endpoint = v
	}
	if v, _ := cmd.Flags().GetString("issuer"); v != "" {
		cfg.Issuer = v
	}
	if v, _ := cmd.Flags().GetString("account"); v != "" {
		cfg.Account = v
	}
	// The test platform takes its own audience: tokens follow the endpoint
	// unless the configuration names one.
	auth.SetPlatformAudience(cfg.PlatformAudience())
	setRunIssuer(cfg.Issuer)
	format := cfg.Format
	if v, _ := cmd.Flags().GetString("format"); v != "" {
		format = v
	}
	// Agent-friendly default: when the format wasn't explicitly chosen and the
	// (human) table format would apply, emit JSON when stdout is piped.
	formatExplicit := cmd.Flags().Changed("format") || os.Getenv("PRIVASYS_FORMAT") != ""
	if !formatExplicit && format == "table" && !stdoutIsTTY() {
		format = "json"
	}
	noInput, _ := cmd.Flags().GetBool("no-input")
	quiet, _ := cmd.Flags().GetBool("quiet")

	return &Env{File: f, Cfg: cfg, Format: format, NoInput: noInput, Quiet: quiet}, nil
}
