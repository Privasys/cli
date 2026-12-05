// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/output"
)

// resolveAppID accepts an app id (UUID) or name and returns the id. Names are
// resolved client-side (the API's /apps/{id} requires a UUID), so developers
// can use the friendly name everywhere.
func resolveAppID(ctx context.Context, client *api.Client, ref string) (string, error) {
	if isUUID(ref) {
		return ref, nil
	}
	apps, err := client.ListApps(ctx)
	if err != nil {
		return "", err
	}
	var match string
	for _, a := range apps {
		if output.Str(a, "name") == ref {
			if match != "" {
				return "", fmt.Errorf("multiple apps named %q; use the id", ref)
			}
			match = output.Str(a, "id")
		}
	}
	if match == "" {
		return "", notFoundf("no app named %q (see `privasys apps list`)", ref)
	}
	return match, nil
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func newAppsCmd() *cobra.Command {
	c := &cobra.Command{Use: "apps", Short: "Manage confidential apps"}
	c.AddCommand(
		newAppsListCmd(),
		newAppsDescribeCmd(),
		newAppsCreateCmd(),
		newAppsSizesCmd(),
		newAppsLocationsCmd(),
		newAppsRenameCmd(),
		newAppsStoreListingCmd(),
		newAppsDeleteCmd(),
		newAppsUploadCmd(),
		newAppsVersionsCmd(),
		newAppsDeployCmd(),
		newAppsUpdateCmd(),
		newAppsUpgradeCmd(),
		newAppsRotateKeyCmd(),
		newAppsExportKeyCmd(),
		newAppsKeyCmd(),
		newAppsBackupCmd(),
		newAppsMigrateConstellationCmd(),
		newAppsMeasurementsCmd(),
		newAppsRetireMeasurementCmd(),
		newAppsTCBPolicyCmd(),
		newAppsAutoMigrateCmd(),
		newAppsDeploymentsCmd(),
		newAppsStopCmd(),
		newAppsAPICmd(),
		newAppsMcpCmd(),
		newAttestCmd(),
		newAppsCallCmd(),
		newAppsLogsCmd(),
		newAppsConfigureCmd(),
		newAppsDependenciesCmd(),
		newAppsAllowedCallersCmd(),
		newAppsPolicyCmd(),
		newAppsDomainsCmd(),
		newAppsActionCmd(),
		newAppsBuildsCmd(),
		newAppsOwnersCmd(),
		newAppsMoveCmd(),
	)
	return c
}

// apiClient builds an authenticated platform API client for the invocation.
func apiClient(cmd *cobra.Command, env *Env) (*api.Client, error) {
	token, err := auth.AccessToken(cmd.Context(), env.Cfg.Issuer)
	if err != nil {
		return nil, err
	}
	c := api.New(env.Cfg.Endpoint, token)
	// A chosen account is named on stderr before the first change made in
	// it, so nothing is created or deleted in an account the user did not see.
	c.SetAccount(env.Cfg.Account, func(ctx context.Context, c *api.Client) {
		fmt.Fprintf(cmd.ErrOrStderr(), "Acting in account %s\n", accountLabel(ctx, c))
	})
	return c, nil
}

func appType(a map[string]interface{}) string {
	if v := output.Str(a, "app_type"); v != "" {
		return v
	}
	return output.Str(a, "type")
}

// accountLabel names the client's chosen account: its name and id, or the id
// alone when the name cannot be read.
func accountLabel(ctx context.Context, c *api.Client) string {
	view, err := c.GetAccount(ctx)
	if err == nil {
		if acc, ok := view["account"].(map[string]interface{}); ok {
			if name := safeAccountName(acc["name"]); name != "" {
				return fmt.Sprintf("%q (%s)", name, c.Account)
			}
		}
	}
	return c.Account
}

// safeAccountName is an account's name fit to show a person or an agent: the
// name is chosen by whoever administers that account, so control, format and
// line-separator characters are dropped and it is cut to 64 characters. The
// caller quotes it, so it cannot read as anything but a name.
func safeAccountName(v interface{}) string {
	name, _ := v.(string)
	var b strings.Builder
	n := 0
	for _, r := range output.Cell(name) {
		if n == 64 {
			b.WriteRune('…')
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}
