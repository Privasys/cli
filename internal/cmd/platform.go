// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/config"
	"github.com/Privasys/cli/internal/output"
)

// endpointVariable names the platform's address in the environment.
const endpointVariable = "PRIVASYS_ENDPOINT"

// choosePlatform sets the platform this run talks to, and says where the
// choice came from: "" for a flag, else the environment or the saved
// configuration, which a person may have forgotten. In order: --endpoint,
// --prod or --test, PRIVASYS_ENDPOINT, the saved configuration, production.
func choosePlatform(cmd *cobra.Command, cfg *config.Configuration) (from string, err error) {
	endpoint, _ := cmd.Flags().GetString("endpoint")
	test, _ := cmd.Flags().GetBool("test")
	prod, _ := cmd.Flags().GetBool("prod")
	switch {
	case prod && (test || endpoint != ""):
		return "", usagef("--prod cannot be combined with --test or --endpoint: each names a platform")
	case endpoint != "":
		cfg.UseEndpoint(endpoint)
		if aud := os.Getenv("PRIVASYS_AUDIENCE"); aud != "" {
			cfg.Audience = aud
		}
		return "", nil
	case prod, test:
		cfg.Endpoint = config.DefaultEndpoint
		if test {
			cfg.Endpoint = config.TestEndpoint
		}
		return "", nil
	case os.Getenv(endpointVariable) != "":
		return endpointVariable, nil
	}
	return "your saved configuration", nil
}

// checkPlatform refuses to go on when the CLI would have to send a token to an
// address it should not, or does not know which token the platform takes. It
// runs before any command that talks to a platform: those that do not (the
// configuration among them, which is how to put it right) are left alone.
func checkPlatform(cmd *cobra.Command, cfg *config.Configuration) error {
	if !usesPlatform(cmd) {
		return nil
	}
	if err := config.CheckEndpoint(cfg.Endpoint); err != nil {
		return usagef("%v; nothing was sent", err)
	}
	if err := config.CheckIssuer(cfg.Issuer); err != nil {
		return usagef("%v; nothing was sent", err)
	}
	// A token given for this run is sent as it is: there is none to ask for.
	if cfg.PlatformAudience() == "" && os.Getenv("PRIVASYS_ACCESS_TOKEN") == "" {
		return usagef("%s is not a Privasys platform, so the CLI does not know which token it takes; nothing was sent. "+
			"Name its audience with PRIVASYS_AUDIENCE, or save both: `privasys config set endpoint %s`, then `privasys config set audience <audience>`",
			cfg.Endpoint, cfg.Endpoint)
	}
	return nil
}

// usesPlatform is false for the commands that never talk to a platform.
func usesPlatform(cmd *cobra.Command) bool {
	for cmd.HasParent() && cmd.Parent().HasParent() {
		cmd = cmd.Parent()
	}
	switch cmd.Name() {
	case "config", "version", "update", "agents", "completion", "help":
		return false
	}
	return true
}

// platformNote names the platform on stderr when it is not production, so a
// person never mistakes one for the other, and why it is that one when no flag
// asked for it. Scripts and agents do not get it, unless PRIVASYS_ENDPOINT made
// this a run for the test platform.
func platformNote(env *Env) {
	if env.Quiet {
		return
	}
	if !output.IsTTY(os.Stderr) || !stdoutIsTTY() {
		if platformFromEnvironment(env) {
			fmt.Fprintln(os.Stderr, platformLabel(env.Cfg.Endpoint, env.PlatformFrom))
		}
		return
	}
	if note := platformLabel(env.Cfg.Endpoint, env.PlatformFrom); note != "" {
		fmt.Fprintln(os.Stderr, output.Amber(note))
	}
}

// platformFromEnvironment reports whether this run is for the test platform
// because PRIVASYS_ENDPOINT says so: a variable set elsewhere is easy to miss,
// and it decides which machines the run accepts.
func platformFromEnvironment(env *Env) bool {
	return env.PlatformFrom == endpointVariable && config.IsTestEndpoint(env.Cfg.Endpoint)
}

func platformLabel(endpoint, from string) string {
	if config.IsProduction(endpoint) {
		return ""
	}
	name := output.Cell(strings.TrimPrefix(endpoint, "https://"))
	if config.IsTestEndpoint(endpoint) {
		name = "test platform"
	}
	if from == "" {
		return "[" + name + "]"
	}
	return "[" + name + ", from " + from + "; --prod for production]"
}
