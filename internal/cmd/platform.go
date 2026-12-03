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
		cfg.Endpoint = endpoint
		return "", nil
	case prod, test:
		cfg.Endpoint = config.DefaultEndpoint
		if test {
			cfg.Endpoint = config.TestEndpoint
		}
		// A configured audience belongs to the configured endpoint. Keeping it
		// would ask for one platform's token and send it to the other.
		cfg.Audience = ""
		return "", nil
	case os.Getenv("PRIVASYS_ENDPOINT") != "":
		return "PRIVASYS_ENDPOINT", nil
	}
	return "your saved configuration", nil
}

// platformNote names the platform on stderr when it is not production, so a
// person never mistakes one for the other, and why it is that one when no flag
// asked for it. Scripts and agents do not get it.
func platformNote(env *Env) {
	if env.Quiet || !output.IsTTY(os.Stderr) || !stdoutIsTTY() {
		return
	}
	if note := platformLabel(env.Cfg.Endpoint, env.PlatformFrom); note != "" {
		fmt.Fprintln(os.Stderr, output.Amber(note))
	}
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
