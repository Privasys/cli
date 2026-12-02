// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/secrets"
)

func newKeyPolicyShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show <key-handle>",
		Short: "Show a key's policy as each of its vaults holds it",
		Long: `Reads the key's policy from every one of its vaults, over attested
connections, and changes nothing. The table names the constellation it read and
lists the builds the key is released to: measurements, attestation servers, TCB
rule and machines. With --json, the whole policy each vault holds is printed.

After a vault roll an older constellation keeps the key's old copy. The active
constellation is read first, and the command says so when the policy shown
comes from another one, or when a constellation could not be read.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, client, err := keyPolicyEnv(cmd)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			attTok, _ := auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server")
			home, err := findKeyVaults(ctx, env, client, args[0], attTok)
			if err != nil {
				return err
			}
			warnKeyHome(cmd.ErrOrStderr(), home)
			return output.Emit(env.Format, keyPolicyView(args[0], home), func() output.Table {
				return output.Table{Headers: []string{"CONSTELLATION", "VAULTS", "VERSION", "PD", "BUILD"}, Rows: keyPolicyRows(home)}
			})
		},
	}
}

// warnKeyHome says what makes the policy shown less than the whole answer.
func warnKeyHome(w io.Writer, home *keyHome) {
	for _, s := range home.skipped {
		fmt.Fprintf(w, "Could not be read, and may hold this key too: %s\n", output.Cell(s))
	}
	if !home.active {
		fmt.Fprintf(w, "This is the copy on %s, which is NOT the active constellation.\n", output.Cell(home.dir.Name))
	}
	if !samePolicies(home.members) {
		fmt.Fprintf(w, "The vaults of %s do NOT all hold the same policy.\n", output.Cell(home.dir.Name))
	}
}

// samePolicies reports whether every member holds the same policy at the same
// version.
func samePolicies(ms []secrets.MemberPolicy) bool {
	for _, m := range ms {
		if m.Version != ms[0].Version {
			return false
		}
	}
	return samePDs(ms)
}

func keyPolicyView(handle string, home *keyHome) map[string]any {
	vaults := make([]map[string]any, 0, len(home.members))
	for _, m := range home.members {
		vaults = append(vaults, map[string]any{"vault": m.Endpoint, "version": m.Version, "pd": m.PD, "policy": m.Raw})
	}
	notRead := home.skipped
	if notRead == nil {
		notRead = []string{}
	}
	return map[string]any{"handle": handle, "constellation": home.dir.Name, "active": home.active, "not_read": notRead,
		"same_policy": samePolicies(home.members), "vaults": vaults}
}

// keyPolicyRows is one row per build, for each distinct policy and version:
// the vaults that hold it are named on its first row.
func keyPolicyRows(home *keyHome) [][]string {
	type held struct {
		pd      string
		version uint32
	}
	holders := map[held][]string{}
	var order []secrets.MemberPolicy
	for _, m := range home.members {
		k := held{m.PD, m.Version}
		if holders[k] == nil {
			order = append(order, m)
		}
		holders[k] = append(holders[k], m.Endpoint)
	}
	constellation := home.dir.Name
	if !home.active {
		constellation += " (NOT active)"
	}
	var rows [][]string
	for _, m := range order {
		vaults := strings.Join(holders[held{m.PD, m.Version}], ", ")
		if len(order) == 1 {
			vaults = fmt.Sprintf("all %d", len(home.members))
		}
		for i, b := range acceptedBuilds(m.Raw) {
			if i == 0 {
				rows = append(rows, []string{constellation, vaults, fmt.Sprintf("v%d", m.Version), shortPD(m.PD), b})
				continue
			}
			rows = append(rows, []string{"", "", "", "", b})
		}
	}
	return rows
}
